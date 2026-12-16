//! DNS response caching to avoid redundant queries

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use tracing::debug;

use crate::error::Result;
use crate::query::QueryResponse;
use crate::types::{DnsRecord, RecordType, ResponseCode};

/// Cache key combining domain and record type
#[derive(Debug, Clone, Eq)]
pub struct CacheKey {
    pub domain: String,
    pub record_type: RecordType,
}

impl CacheKey {
    pub fn new(domain: impl Into<String>, record_type: RecordType) -> Self {
        let normalized = domain
            .into()
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        Self {
            domain: normalized,
            record_type,
        }
    }
}

impl Hash for CacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.domain.hash(state);
        self.record_type.hash(state);
    }
}

impl PartialEq for CacheKey {
    fn eq(&self, other: &Self) -> bool {
        self.domain == other.domain && self.record_type == other.record_type
    }
}

/// Cached DNS response with TTL information
#[derive(Debug, Clone)]
pub struct CachedResponse {
    pub records: Vec<DnsRecord>,
    pub response_code: ResponseCode,
    pub cached_at: Instant,
    pub ttl: Duration,
}

impl CachedResponse {
    pub fn new(records: Vec<DnsRecord>, ttl: Duration) -> Self {
        Self {
            records,
            response_code: ResponseCode::NoError,
            cached_at: Instant::now(),
            ttl,
        }
    }

    /// Check if the cached response is still valid
    pub fn is_valid(&self) -> bool {
        self.cached_at.elapsed() < self.ttl
    }

    /// Get remaining TTL
    pub fn remaining_ttl(&self) -> Duration {
        if let Some(remaining) = self.ttl.checked_sub(self.cached_at.elapsed()) {
            remaining
        } else {
            Duration::from_secs(0)
        }
    }
}

/// DNS response cache with TTL support
pub struct DnsCache {
    cache: Arc<RwLock<HashMap<CacheKey, CachedResponse>>>,
    max_size: usize,
    default_ttl: Duration,
}

impl DnsCache {
    /// Create a new DNS cache
    pub fn new(max_size: usize, default_ttl: Duration) -> Self {
        Self {
            cache: Arc::new(RwLock::new(HashMap::new())),
            max_size,
            default_ttl,
        }
    }

    /// Get cached records if they exist and are still valid
    pub fn get(&self, key: &CacheKey) -> Option<Vec<DnsRecord>> {
        self.get_with_rcode(key).map(|(records, _)| records)
    }

    /// Get cached records and response code if they exist and are still valid
    pub fn get_with_rcode(&self, key: &CacheKey) -> Option<(Vec<DnsRecord>, ResponseCode)> {
        let cache = self.cache.read();

        match cache.get(key) {
            Some(cached) if cached.is_valid() => {
                debug!("Cache hit for {} {:?}", key.domain, key.record_type);
                Some((cached.records.clone(), cached.response_code))
            }
            _ => None, // Missing, or expired (cleaned up on next put)
        }
    }

    /// Store a response in the cache
    pub fn put(&self, key: CacheKey, records: Vec<DnsRecord>, ttl: Option<Duration>) {
        self.put_with_rcode(key, records, ResponseCode::NoError, ttl)
    }

    /// Store a response and its response code in the cache
    pub fn put_with_rcode(
        &self,
        key: CacheKey,
        records: Vec<DnsRecord>,
        response_code: ResponseCode,
        ttl: Option<Duration>,
    ) {
        let ttl = ttl.unwrap_or(self.default_ttl);
        let mut cached_response = CachedResponse::new(records, ttl);
        cached_response.response_code = response_code;

        let mut cache = self.cache.write();

        // Clean up expired entries if we're at capacity
        if cache.len() >= self.max_size {
            self.cleanup_expired(&mut cache);
        }

        // If still at capacity, remove oldest entries
        if cache.len() >= self.max_size {
            self.evict_oldest(&mut cache);
        }

        cache.insert(key, cached_response);
        debug!("Cached response, cache size: {}", cache.len());
    }

    /// Get cache statistics
    pub fn stats(&self) -> CacheStats {
        let cache = self.cache.read();
        let mut valid_entries = 0;
        let mut expired_entries = 0;
        let mut total_ttl = Duration::from_secs(0);

        for cached in cache.values() {
            if cached.is_valid() {
                valid_entries += 1;
                total_ttl += cached.remaining_ttl();
            } else {
                expired_entries += 1;
            }
        }

        let avg_ttl = if valid_entries > 0 {
            total_ttl / valid_entries as u32
        } else {
            Duration::from_secs(0)
        };

        CacheStats {
            total_entries: cache.len(),
            valid_entries,
            expired_entries,
            average_ttl: avg_ttl,
        }
    }

    /// Clear all cached entries
    pub fn clear(&self) {
        let mut cache = self.cache.write();
        cache.clear();
    }

    /// Clean up expired entries
    fn cleanup_expired(&self, cache: &mut HashMap<CacheKey, CachedResponse>) {
        cache.retain(|_, cached| cached.is_valid());
    }

    /// Evict oldest entries based on cached_at timestamp
    fn evict_oldest(&self, cache: &mut HashMap<CacheKey, CachedResponse>) {
        let to_remove = (cache.len() / 10).max(1);
        let mut entries: Vec<(CacheKey, Instant)> = cache
            .iter()
            .map(|(k, v)| (k.clone(), v.cached_at))
            .collect();
        if to_remove < entries.len() {
            entries.select_nth_unstable_by_key(to_remove, |&(_, cached_at)| cached_at);
            entries.truncate(to_remove);
        }

        for (key, _) in entries {
            cache.remove(&key);
        }
    }
}

/// Cache statistics
#[derive(Debug, Clone)]
pub struct CacheStats {
    pub total_entries: usize,
    pub valid_entries: usize,
    pub expired_entries: usize,
    pub average_ttl: Duration,
}

impl std::fmt::Display for CacheStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Cache: {} total ({} valid, {} expired), avg TTL: {:.1}s",
            self.total_entries,
            self.valid_entries,
            self.expired_entries,
            self.average_ttl.as_secs_f64()
        )
    }
}

/// Cached DNS client wrapper
pub struct CachedDnsClient<C> {
    client: C,
    cache: DnsCache,
}

impl<C> CachedDnsClient<C>
where
    C: DnsQuery,
{
    /// Create a new cached DNS client
    pub fn new(client: C, cache: DnsCache) -> Self {
        Self { client, cache }
    }

    /// Query with caching
    pub async fn query(&self, domain: &str, record_type: RecordType) -> Result<Vec<DnsRecord>> {
        Ok(self.query_response(domain, record_type).await?.records)
    }

    /// Query with caching, keeping the response code
    pub async fn query_response(
        &self,
        domain: &str,
        record_type: RecordType,
    ) -> Result<QueryResponse> {
        let key = CacheKey::new(domain, record_type);

        if let Some((records, response_code)) = self.cache.get_with_rcode(&key) {
            return Ok(QueryResponse {
                domain: domain.to_string(),
                record_type,
                response_code,
                resolver: records
                    .first()
                    .map(|r| r.resolver.clone())
                    .unwrap_or_else(|| "cache".to_string()),
                query_time_ms: 0.0,
                records,
            });
        }

        let response = self.client.query_response(domain, record_type).await?;

        // Use the minimum TTL from the records, or a short negative-cache TTL for
        // empty results so transient NXDOMAIN/NODATA answers don't stick around
        let min_ttl = response
            .records
            .iter()
            .map(|r| Duration::from_secs(r.ttl as u64))
            .min()
            .unwrap_or(Duration::from_secs(30));

        self.cache.put_with_rcode(
            key,
            response.records.clone(),
            response.response_code,
            Some(min_ttl),
        );

        Ok(response)
    }

    /// Get cache statistics
    pub fn cache_stats(&self) -> CacheStats {
        self.cache.stats()
    }

    /// Clear the cache
    pub fn clear_cache(&self) {
        self.cache.clear();
    }
}

/// Trait for DNS query operations
#[async_trait::async_trait]
pub trait DnsQuery {
    /// Query and return the full response, including the response code
    async fn query_response(&self, domain: &str, record_type: RecordType) -> Result<QueryResponse>;

    /// Query and return only the answer records
    async fn query(&self, domain: &str, record_type: RecordType) -> Result<Vec<DnsRecord>> {
        Ok(self.query_response(domain, record_type).await?.records)
    }
}

#[async_trait::async_trait]
impl DnsQuery for crate::client::DnsxClient {
    async fn query_response(&self, domain: &str, record_type: RecordType) -> Result<QueryResponse> {
        crate::client::DnsxClient::query_response(self, domain, record_type).await
    }
}

#[async_trait::async_trait]
impl<C> DnsQuery for CachedDnsClient<C>
where
    C: DnsQuery + Send + Sync,
{
    async fn query_response(&self, domain: &str, record_type: RecordType) -> Result<QueryResponse> {
        CachedDnsClient::query_response(self, domain, record_type).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_record(domain: &str, record_type: RecordType) -> DnsRecord {
        DnsRecord::new(
            domain.to_string(),
            record_type,
            crate::types::RecordValue::Domain("test.example.com".to_string()),
            300,
            ResponseCode::NoError,
            "127.0.0.1".to_string(),
            10.5,
        )
    }

    #[test]
    fn test_cache_key() {
        let key1 = CacheKey::new("example.com", RecordType::A);
        let key2 = CacheKey::new("EXAMPLE.COM.", RecordType::A);
        let key3 = CacheKey::new("example.com", RecordType::Aaaa);

        assert_eq!(key1, key2);
        assert_ne!(key1, key3);
    }

    #[test]
    fn test_cache_operations() {
        let cache = DnsCache::new(100, Duration::from_secs(60));
        let key = CacheKey::new("example.com", RecordType::A);
        let records = vec![create_test_record("example.com", RecordType::A)];

        // Initially empty
        assert!(cache.get(&key).is_none());

        // Store and retrieve
        cache.put(key.clone(), records.clone(), Some(Duration::from_secs(60)));
        assert_eq!(cache.get(&key), Some(records));

        // Test stats
        let stats = cache.stats();
        assert_eq!(stats.total_entries, 1);
        assert_eq!(stats.valid_entries, 1);
    }

    #[tokio::test]
    async fn test_cached_client() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingDnsClient {
            calls: AtomicUsize,
        }

        #[async_trait::async_trait]
        impl DnsQuery for CountingDnsClient {
            async fn query_response(
                &self,
                domain: &str,
                record_type: RecordType,
            ) -> Result<QueryResponse> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(QueryResponse {
                    domain: domain.to_string(),
                    record_type,
                    response_code: ResponseCode::NoError,
                    resolver: "127.0.0.1:53".to_string(),
                    query_time_ms: 1.5,
                    records: vec![create_test_record(domain, record_type)],
                })
            }
        }

        let client = CountingDnsClient {
            calls: AtomicUsize::new(0),
        };
        let cache = DnsCache::new(100, Duration::from_secs(60));
        let cached_client = CachedDnsClient::new(client, cache);

        // First query populates cache
        let result1 = cached_client
            .query("example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(result1.len(), 1);

        // Second query with different case and trailing dot must hit cache
        let result2 = cached_client
            .query("EXAMPLE.COM.", RecordType::A)
            .await
            .unwrap();
        assert_eq!(result2.len(), 1);
        assert_eq!(cached_client.client.calls.load(Ordering::SeqCst), 1);

        let stats = cached_client.cache_stats();
        assert_eq!(stats.total_entries, 1);
        assert_eq!(stats.valid_entries, 1);
    }
}
