//! Elasticsearch exporter

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use elasticsearch::{
    http::transport::Transport, indices::IndicesCreateParts, BulkParts, Elasticsearch,
};
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tracing::{debug, warn};

use crate::error::{DnsxError, Result};
use crate::export::Exporter;
use crate::types::DnsRecord;

/// Inspect an Elasticsearch `_bulk` JSON response and return `(failed_count, first_reason)`
/// when `"errors": true` is reported.
fn extract_bulk_failures(body: &Value) -> Option<(usize, String)> {
    if !body.get("errors").and_then(Value::as_bool).unwrap_or(false) {
        return None;
    }

    let items = body.get("items").and_then(Value::as_array)?;
    let mut failed_count = 0usize;
    let mut first_reason: Option<String> = None;

    for item in items {
        let Some(action) = item.as_object().and_then(|obj| obj.values().next()) else {
            continue;
        };
        if let Some(err) = action.get("error") {
            failed_count += 1;
            if first_reason.is_none() {
                let err_type = err
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown_error");
                let reason = err
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("no reason");
                first_reason = Some(format!("{}: {}", err_type, reason));
            }
        }
    }

    if failed_count == 0 {
        return Some((
            1,
            "Elasticsearch bulk response reported errors=true".to_string(),
        ));
    }
    Some((
        failed_count,
        first_reason.unwrap_or_else(|| "bulk item error".to_string()),
    ))
}

/// Elasticsearch exporter
pub struct ElasticsearchExporter {
    client: Arc<Elasticsearch>,
    index: String,
    batch_size: usize,
    buffer: Arc<Mutex<Vec<Value>>>,
}

impl ElasticsearchExporter {
    /// Create a new Elasticsearch exporter
    pub async fn new(url: &str, index: &str, batch_size: usize) -> Result<Self> {
        let transport = Transport::single_node(url)
            .map_err(|e| DnsxError::Export(format!("Failed to create transport: {}", e)))?;
        let client = Arc::new(Elasticsearch::new(transport));

        // Ensure index exists with proper mapping
        ensure_index(&client, index).await?;

        Ok(Self {
            client,
            index: index.to_string(),
            batch_size: batch_size.max(1),
            buffer: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Flush buffer to Elasticsearch
    async fn flush_buffer(&self) -> Result<()> {
        let mut buffer = self.buffer.lock().await;
        if buffer.is_empty() {
            return Ok(());
        }

        let doc_count = buffer.len();
        debug!(
            "Flushing {} documents to Elasticsearch index {}",
            doc_count, self.index
        );

        // Build payload before clearing buffer so transport failures don't drop data
        let action_line = serde_json::to_string(&json!({"index": {}}))
            .map_err(|e| DnsxError::Serialization(e.to_string()))?;
        let mut bulk_body = String::with_capacity(doc_count * 192);
        for doc in buffer.iter() {
            let doc_line =
                serde_json::to_string(doc).map_err(|e| DnsxError::Serialization(e.to_string()))?;
            bulk_body.push_str(&action_line);
            bulk_body.push('\n');
            bulk_body.push_str(&doc_line);
            bulk_body.push('\n');
        }

        let response = self
            .client
            .bulk(BulkParts::Index(&self.index))
            .body(vec![bulk_body])
            .send()
            .await
            .map_err(|e| DnsxError::Export(format!("Elasticsearch bulk request failed: {}", e)))?;

        let status = response.status_code();
        if !status.is_success() {
            let error_text = response
                .text()
                .await
                .unwrap_or_else(|_| "Unavailable".to_string());
            warn!(
                "Elasticsearch bulk export failed with status {}: {}",
                status, error_text
            );
            return Err(DnsxError::Export(format!(
                "Elasticsearch bulk export failed ({}): {}",
                status, error_text
            )));
        }

        let body: Value = response.json().await.map_err(|e| {
            DnsxError::Export(format!(
                "Failed to parse Elasticsearch bulk response JSON: {}",
                e
            ))
        })?;

        // Clear buffer now that the server processed the batch (avoiding duplicate re-indexing
        // of documents in the batch that succeeded), then report any item-level errors.
        buffer.clear();

        if let Some((failed, reason)) = extract_bulk_failures(&body) {
            warn!(
                "Elasticsearch bulk export had {}/{} failed documents: {}",
                failed, doc_count, reason
            );
            return Err(DnsxError::Export(format!(
                "Elasticsearch bulk export failed for {}/{} documents ({})",
                failed, doc_count, reason
            )));
        }

        debug!(
            "Successfully flushed {} documents to Elasticsearch",
            doc_count
        );
        Ok(())
    }
}

/// Ensure index exists with proper mapping
async fn ensure_index(client: &Elasticsearch, index: &str) -> Result<()> {
    let mapping = json!({
        "mappings": {
            "properties": {
                "@timestamp": {
                    "type": "date"
                },
                "domain": {
                    "type": "keyword"
                },
                "record_type": {
                    "type": "keyword"
                },
                "value": {
                    "type": "text",
                    "fields": {
                        "keyword": {
                            "type": "keyword"
                        }
                    }
                },
                "resolver": {
                    "type": "keyword"
                },
                "ttl": {
                    "type": "integer"
                },
                "response_code": {
                    "type": "keyword"
                },
                "query_time_ms": {
                    "type": "float"
                }
            }
        }
    });

    let result = client
        .indices()
        .create(IndicesCreateParts::Index(index))
        .body(mapping)
        .send()
        .await;

    let response =
        result.map_err(|e| DnsxError::Export(format!("Failed to reach Elasticsearch: {}", e)))?;
    let status = response.status_code();
    if status.is_success() {
        debug!("Created Elasticsearch index: {}", index);
    } else {
        let body = response.text().await.unwrap_or_default();
        if body.contains("resource_already_exists_exception") {
            debug!("Elasticsearch index {} already exists", index);
        } else {
            return Err(DnsxError::Export(format!(
                "Failed to create Elasticsearch index {}: {} {}",
                index, status, body
            )));
        }
    }

    Ok(())
}

#[async_trait]
impl Exporter for ElasticsearchExporter {
    async fn export(&self, record: DnsRecord) -> Result<()> {
        let timestamp = DateTime::<Utc>::from(record.timestamp);

        let doc = json!({
            "@timestamp": timestamp.to_rfc3339(),
            "domain": record.domain,
            "record_type": format!("{}", record.record_type),
            "value": record.value.to_string(),
            "resolver": record.resolver,
            "ttl": record.ttl,
            "response_code": format!("{}", record.response_code),
            "query_time_ms": record.query_time_ms,
        });

        let mut buffer = self.buffer.lock().await;
        buffer.push(doc);

        if buffer.len() >= self.batch_size {
            drop(buffer);
            self.flush_buffer().await?;
        }

        Ok(())
    }

    async fn flush(&self) -> Result<()> {
        self.flush_buffer().await
    }
}

#[cfg(test)]
mod tests {
    use super::extract_bulk_failures;
    use serde_json::json;

    #[test]
    fn bulk_response_without_errors_passes() {
        let body = json!({
            "took": 5,
            "errors": false,
            "items": [
                { "index": { "_index": "dnsx", "_id": "1", "status": 201 } }
            ]
        });
        assert!(extract_bulk_failures(&body).is_none());
    }

    #[test]
    fn bulk_response_extracts_item_failures() {
        let body = json!({
            "took": 7,
            "errors": true,
            "items": [
                { "index": { "_index": "dnsx", "_id": "1", "status": 201 } },
                { "index": {
                    "_index": "dnsx",
                    "_id": "2",
                    "status": 400,
                    "error": {
                        "type": "mapper_parsing_exception",
                        "reason": "failed to parse field [ttl]"
                    }
                } }
            ]
        });
        let (count, reason) = extract_bulk_failures(&body).expect("detects failure");
        assert_eq!(count, 1);
        assert!(reason.contains("mapper_parsing_exception"));
        assert!(reason.contains("ttl"));
    }
}
