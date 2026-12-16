//! Concurrent processing utilities for high-performance DNS scanning

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::stream::{self, StreamExt};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::{info, warn};

use crate::error::{DnsxError, Result};
use crate::types::DnsRecord;

/// Configuration for concurrent processing
#[derive(Debug, Clone)]
pub struct ConcurrencyConfig {
    /// Maximum concurrent requests
    pub max_concurrent: usize,
    /// Batch size for chunked processing
    pub batch_size: usize,
    /// Per-item safety timeout (`Duration::ZERO` disables the outer timeout when the
    /// inner client already enforces per-query timeouts)
    pub timeout: Duration,
    /// Rate limit (requests per second, 0 = unlimited)
    pub rate_limit: u64,
}

impl Default for ConcurrencyConfig {
    fn default() -> Self {
        Self {
            max_concurrent: 100,
            batch_size: 1000,
            timeout: Duration::from_secs(5),
            rate_limit: 0,
        }
    }
}

/// Performance metrics for concurrent processing
#[derive(Debug, Default, Clone)]
pub struct ProcessingMetrics {
    pub total_domains: usize,
    pub successful_queries: usize,
    pub failed_queries: usize,
    pub total_query_time: Duration,
    pub average_query_time: Duration,
    pub queries_per_second: f64,
}

enum ItemOutcome {
    Success {
        records: Vec<DnsRecord>,
        elapsed: Duration,
    },
    Failed {
        elapsed: Duration,
    },
}

/// Concurrent DNS query processor
pub struct ConcurrentProcessor<T, F> {
    config: ConcurrencyConfig,
    semaphore: Arc<Semaphore>,
    query_fn: Arc<F>,
    _phantom: std::marker::PhantomData<T>,
}

impl<T, F> ConcurrentProcessor<T, F> {
    /// Get the concurrency config
    pub fn config(&self) -> &ConcurrencyConfig {
        &self.config
    }

    /// Get the query function
    pub fn query_fn(&self) -> &Arc<F> {
        &self.query_fn
    }
}

impl<T, F> ConcurrentProcessor<T, F>
where
    T: Send + Clone + 'static,
    F: Fn(T) -> futures::future::BoxFuture<'static, Result<Vec<DnsRecord>>> + Send + Sync + 'static,
{
    /// Create a new concurrent processor
    pub fn new(mut config: ConcurrencyConfig, query_fn: F) -> Self {
        config.max_concurrent = config.max_concurrent.max(1);
        config.batch_size = config.batch_size.max(1);
        let semaphore = Arc::new(Semaphore::new(config.max_concurrent));
        Self {
            config,
            semaphore,
            query_fn: Arc::new(query_fn),
            _phantom: std::marker::PhantomData,
        }
    }

    /// Process items concurrently, invoking `on_records` incrementally as each item completes
    /// so callers can stream output without buffering the entire result set in memory.
    pub async fn process_stream_for_each<I, H, Fut>(
        &self,
        items: I,
        mut on_records: H,
    ) -> Result<ProcessingMetrics>
    where
        I: Iterator<Item = T> + Send,
        T: Send + 'static,
        H: FnMut(Vec<DnsRecord>) -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        let start_time = Instant::now();
        let mut metrics = ProcessingMetrics::default();

        let rate_limiter = if self.config.rate_limit > 0 {
            Some(RateLimiter::new(self.config.rate_limit))
        } else {
            None
        };

        let max_concurrent = self.config.max_concurrent.max(1);
        let semaphore = Arc::clone(&self.semaphore);
        let query_fn = Arc::clone(&self.query_fn);
        let timeout_duration = self.config.timeout;

        let mut stream = stream::iter(items)
            .map(|item| {
                let semaphore = Arc::clone(&semaphore);
                let query_fn = Arc::clone(&query_fn);
                let rate_limiter = rate_limiter.clone();

                async move {
                    let _permit = semaphore
                        .acquire()
                        .await
                        .expect("ConcurrentProcessor semaphore is never closed");

                    if let Some(ref limiter) = rate_limiter {
                        limiter.wait().await;
                    }

                    let item_start = Instant::now();
                    let result = if timeout_duration.is_zero() {
                        Ok(query_fn(item).await)
                    } else {
                        timeout(timeout_duration, query_fn(item)).await
                    };
                    let elapsed = item_start.elapsed();

                    match result {
                        Ok(Ok(records)) => ItemOutcome::Success { records, elapsed },
                        Ok(Err(e)) => {
                            warn!("Query failed: {}", e);
                            ItemOutcome::Failed { elapsed }
                        }
                        Err(_) => {
                            warn!("Query timed out after {:?}", timeout_duration);
                            ItemOutcome::Failed { elapsed }
                        }
                    }
                }
            })
            .buffer_unordered(max_concurrent);

        let mut count = 0usize;
        while let Some(outcome) = stream.next().await {
            count += 1;
            match outcome {
                ItemOutcome::Success { records, elapsed } => {
                    metrics.successful_queries += 1;
                    metrics.total_query_time += elapsed;
                    if !records.is_empty() {
                        on_records(records).await?;
                    }
                }
                ItemOutcome::Failed { elapsed } => {
                    metrics.failed_queries += 1;
                    metrics.total_query_time += elapsed;
                }
            }
        }

        metrics.total_domains = count;

        let wall_time = start_time.elapsed();
        if metrics.total_domains > 0 {
            metrics.average_query_time =
                metrics.total_query_time / (metrics.total_domains.min(u32::MAX as usize) as u32);
        }
        if wall_time.as_secs_f64() > 0.0 {
            metrics.queries_per_second = metrics.total_domains as f64 / wall_time.as_secs_f64();
        }

        info!(
            "Processed {} domains in {:.2}s ({:.1} qps, avg latency: {:.1}ms, ok: {}, failed: {})",
            metrics.total_domains,
            wall_time.as_secs_f64(),
            metrics.queries_per_second,
            metrics.average_query_time.as_secs_f64() * 1000.0,
            metrics.successful_queries,
            metrics.failed_queries,
        );

        Ok(metrics)
    }

    /// Process items concurrently and collect all records into a vector
    pub async fn process_stream<I>(&self, items: I) -> Result<(Vec<DnsRecord>, ProcessingMetrics)>
    where
        I: Iterator<Item = T> + Send,
        T: Send + 'static,
    {
        let mut all_records = Vec::new();
        let metrics = self
            .process_stream_for_each(items, |records| {
                all_records.extend(records);
                async { Ok(()) }
            })
            .await?;
        Ok((all_records, metrics))
    }
}

/// Rate limiter for controlling request frequency
#[derive(Clone)]
pub struct RateLimiter {
    interval: Duration,
    last_request: std::sync::Arc<std::sync::Mutex<Instant>>,
}

impl RateLimiter {
    /// Create a new rate limiter
    pub fn new(requests_per_second: u64) -> Self {
        let interval = 1_000_000u64
            .checked_div(requests_per_second)
            .map(Duration::from_micros)
            .unwrap_or(Duration::from_micros(0));

        Self {
            interval,
            last_request: std::sync::Arc::new(std::sync::Mutex::new(Instant::now())),
        }
    }

    /// Wait until the next request can be made without holding lock across await
    pub async fn wait(&self) {
        if self.interval.as_micros() == 0 {
            return;
        }

        let sleep_duration = {
            let mut last_request = self.last_request.lock().unwrap();
            let now = Instant::now();
            let scheduled = if *last_request > now {
                *last_request + self.interval
            } else {
                now + self.interval
            };
            *last_request = scheduled;
            scheduled.saturating_duration_since(now)
        };

        if !sleep_duration.is_zero() {
            tokio::time::sleep(sleep_duration).await;
        }
    }
}

/// Stream-based domain reader for memory-efficient processing
pub struct DomainStreamer<R> {
    reader: R,
    buffer_size: usize,
}

impl DomainStreamer<std::io::BufReader<std::fs::File>> {
    /// Open a domain list file using a buffered reader of `buffer_size` bytes
    pub fn open(path: impl AsRef<Path>, buffer_size: usize) -> Result<Self> {
        let cap = buffer_size.max(1024);
        let file = std::fs::File::open(path.as_ref()).map_err(|e| {
            DnsxError::Other(format!(
                "Failed to open domain list {}: {}",
                path.as_ref().display(),
                e
            ))
        })?;
        Ok(Self {
            reader: std::io::BufReader::with_capacity(cap, file),
            buffer_size: cap,
        })
    }
}

impl<R: std::io::BufRead> DomainStreamer<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            buffer_size: 8192, // 8KB default chunk hint
        }
    }

    pub fn with_buffer_size(mut self, size: usize) -> Self {
        self.buffer_size = size.max(1024);
        self
    }

    /// Configured buffer size in bytes
    pub fn buffer_size(&self) -> usize {
        self.buffer_size
    }

    /// Stream domains one by one without loading everything into memory
    pub fn stream_domains(self) -> impl Iterator<Item = Result<String>> {
        let mut lines = self.reader.lines();

        std::iter::from_fn(move || loop {
            match lines.next() {
                Some(Ok(line)) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    return Some(Ok(trimmed.to_string()));
                }
                Some(Err(e)) => return Some(Err(DnsxError::Other(format!("IO error: {}", e)))),
                None => return None,
            }
        })
    }
}

/// Adaptive chunk sizer for streaming batches based on observed throughput
pub struct AdaptiveBatchSizer {
    current_size: usize,
    min_size: usize,
    max_size: usize,
    target_qps: f64,
    adjustment_factor: f64,
}

impl AdaptiveBatchSizer {
    pub fn new(initial_size: usize, min_size: usize, max_size: usize) -> Self {
        let min_size = min_size.max(1);
        let max_size = max_size.max(min_size);
        Self {
            current_size: initial_size.clamp(min_size, max_size),
            min_size,
            max_size,
            target_qps: 1000.0,
            adjustment_factor: 1.2,
        }
    }

    /// Adjust chunk size based on observed QPS: grow chunks when throughput exceeds
    /// target to amortize scheduling overhead, and shrink chunks when throughput drops
    /// so progress feedback and backpressure stay responsive.
    pub fn adjust(&mut self, current_qps: f64) {
        if current_qps > self.target_qps * 1.1 {
            self.current_size =
                ((self.current_size as f64 * self.adjustment_factor) as usize).min(self.max_size);
        } else if current_qps < self.target_qps * 0.9 {
            self.current_size =
                ((self.current_size as f64 / self.adjustment_factor) as usize).max(self.min_size);
        }
    }

    pub fn current_size(&self) -> usize {
        self.current_size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_rate_limiter() {
        let limiter = RateLimiter::new(10); // 10 requests per second
        let start = Instant::now();

        for _ in 0..5 {
            limiter.wait().await;
        }

        let elapsed = start.elapsed();
        // Should take at least 0.4 seconds for 5 requests at 10/s
        assert!(elapsed >= Duration::from_millis(400));
    }

    #[test]
    fn test_adaptive_batch_sizer() {
        let mut sizer = AdaptiveBatchSizer::new(100, 10, 1000);

        // High throughput grows chunk size
        sizer.adjust(1200.0);
        assert!(sizer.current_size() > 100);

        // Low throughput shrinks chunk size
        let before_decrease = sizer.current_size();
        sizer.adjust(800.0);
        assert!(sizer.current_size() < before_decrease);
    }

    #[test]
    fn domain_streamer_skips_comments_and_blanks() {
        let input = b"# header comment\n\n  example.com  \n   # another comment\napi.example.com\n";
        let streamer = DomainStreamer::new(&input[..]).with_buffer_size(4096);
        assert_eq!(streamer.buffer_size(), 4096);
        let domains: Vec<String> = streamer
            .stream_domains()
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert_eq!(domains, vec!["example.com", "api.example.com"]);
    }

    #[tokio::test]
    async fn processor_tracks_failures_and_latency() {
        let processor = ConcurrentProcessor::new(
            ConcurrencyConfig {
                max_concurrent: 4,
                batch_size: 10,
                timeout: Duration::from_secs(1),
                rate_limit: 0,
            },
            |domain: String| {
                Box::pin(async move {
                    if domain == "fail.test" {
                        Err(DnsxError::resolve("simulated error"))
                    } else {
                        Ok(Vec::new())
                    }
                })
            },
        );

        let (_, metrics) = processor
            .process_stream(vec!["ok1.test".to_string(), "fail.test".to_string()].into_iter())
            .await
            .unwrap();
        assert_eq!(metrics.total_domains, 2);
        assert_eq!(metrics.successful_queries, 1);
        assert_eq!(metrics.failed_queries, 1);
    }
}
