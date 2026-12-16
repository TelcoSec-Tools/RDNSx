//! DNS resolver pool implementation

use crate::hickory_ext::LookupExt;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::config::{ResolveHosts, ResolverConfig, ResolverOpts};
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::rr::RData;
use hickory_resolver::TokioResolver;
use tokio::sync::Semaphore;
use tracing::{debug, trace, warn};

use crate::concurrency::RateLimiter;
use crate::config::DnsxOptions;
use crate::error::{DnsxError, Result};
use crate::types::{RecordType, ResponseCode};
use crate::utils;

/// DNS resolver pool with connection reuse
pub struct ResolverPool {
    /// Resolvers with their addresses; the first one is the primary
    resolvers: Vec<(Arc<TokioResolver>, String)>,
    /// Lazily initialized DNSSEC-validating resolvers (same servers)
    validated_resolvers: std::sync::OnceLock<Vec<(Arc<TokioResolver>, String)>>,
    /// Concurrency semaphore
    semaphore: Arc<Semaphore>,
    /// Per-attempt query timeout
    timeout: Duration,
    /// Attempts per resolver before failing over
    attempts: u32,
    /// Round-robin index for load balancing
    rr_index: std::sync::atomic::AtomicUsize,
    /// Optional global rate limiter (queries per second)
    rate_limiter: Option<RateLimiter>,
}

/// Result of a single DNS query, including the response code
pub struct QueryOutcome {
    /// Records returned (empty for negative answers)
    pub lookup: hickory_resolver::lookup::Lookup,
    /// Address of the resolver that produced this answer
    pub resolver: String,
    /// DNS response code
    pub response_code: ResponseCode,
}

fn empty_lookup(
    name: &hickory_resolver::proto::rr::Name,
    record_type: RecordType,
) -> hickory_resolver::lookup::Lookup {
    hickory_resolver::lookup::Lookup::new_with_max_ttl(
        hickory_resolver::proto::op::Query::query(name.clone(), record_type.to_hickory()),
        Vec::new(),
    )
}

impl ResolverPool {
    /// Create a new resolver pool
    pub fn new(options: &DnsxOptions) -> Result<Self> {
        let resolvers = if options.resolvers.is_empty() {
            return Err(DnsxError::validation("At least one resolver is required"));
        } else {
            options.resolvers.clone()
        };

        // Parse and validate resolvers
        let mut resolver_configs = Vec::new();
        for resolver_str in &resolvers {
            let addr = utils::parse_resolver(resolver_str)?;
            resolver_configs.push(addr);
        }

        let attempts = options.retries.max(1);
        let mut resolver_opts = ResolverOpts::default();
        resolver_opts.timeout = options.timeout;
        resolver_opts.attempts = attempts as usize;
        resolver_opts.validate = false; // Don't validate, just resolve
        resolver_opts.use_hosts_file = ResolveHosts::Never; // Don't use hosts file

        let mut pool = Vec::with_capacity(resolver_configs.len());
        for addr in &resolver_configs {
            let config = create_resolver_config(&[addr.to_string()])?;
            debug!("Creating resolver for {}", addr);
            let resolver = build_resolver(config, resolver_opts.clone())?;
            pool.push((Arc::new(resolver), addr.to_string()));
        }

        let rate_limiter = if options.rate_limit > 0 {
            Some(RateLimiter::new(options.rate_limit))
        } else {
            None
        };

        Ok(Self {
            resolvers: pool,
            validated_resolvers: std::sync::OnceLock::new(),
            semaphore: Arc::new(Semaphore::new(options.concurrency.max(1))),
            timeout: options.timeout,
            attempts,
            rr_index: std::sync::atomic::AtomicUsize::new(0),
            rate_limiter,
        })
    }

    /// Query DNS with a specific record type.
    ///
    /// Negative answers (NXDOMAIN, NODATA, SERVFAIL, REFUSED...) are returned as an
    /// empty lookup. Use [`ResolverPool::query_full`] to also get the response code.
    pub async fn query(
        &self,
        domain: &str,
        record_type: RecordType,
    ) -> Result<(hickory_resolver::lookup::Lookup, String)> {
        let outcome = self.query_full(domain, record_type).await?;
        Ok((outcome.lookup, outcome.resolver))
    }

    /// Query DNS and return the lookup together with the response code and resolver used.
    ///
    /// Resolvers are chosen round-robin. A definitive answer (NOERROR or NXDOMAIN) is
    /// returned immediately; SERVFAIL/REFUSED/timeouts fail over to the next resolver.
    /// If every resolver answered with an error code, the last code is returned with an
    /// empty lookup. Only when no resolver answered at all is an error returned.
    pub async fn query_full(&self, domain: &str, record_type: RecordType) -> Result<QueryOutcome> {
        let _permit = self
            .semaphore
            .acquire()
            .await
            .map_err(|e| DnsxError::Other(format!("Failed to acquire semaphore: {}", e)))?;

        if let Some(limiter) = &self.rate_limiter {
            limiter.wait().await;
        }

        let domain_name = hickory_resolver::proto::rr::Name::parse(domain, None)
            .map_err(|e| DnsxError::invalid_input(format!("Invalid domain name: {}", e)))?;

        let total = self.resolvers.len();
        let start = self
            .rr_index
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            % total;

        let mut last_negative: Option<QueryOutcome> = None;
        let mut last_error: Option<String> = None;

        for offset in 0..total {
            let index = (start + offset) % total;
            let (resolver, resolver_addr) = &self.resolvers[index];

            debug!(
                "Querying {} ({}) using resolver at {}",
                domain, record_type, resolver_addr
            );
            let result = tokio::time::timeout(
                self.lookup_budget(),
                resolver.lookup(domain_name.clone(), record_type.to_hickory()),
            )
            .await;

            match result {
                Ok(Ok(lookup)) => {
                    trace!(
                        "Query successful for {} ({}): {} records",
                        domain,
                        record_type,
                        lookup.iter().count()
                    );
                    return Ok(QueryOutcome {
                        lookup,
                        resolver: resolver_addr.clone(),
                        response_code: ResponseCode::NoError,
                    });
                }
                Ok(Err(e)) => {
                    let negative_code = match &e {
                        NetError::Dns(DnsError::NoRecordsFound(no_records)) => {
                            Some(no_records.response_code)
                        }
                        NetError::Dns(DnsError::ResponseCode(code)) => Some(*code),
                        _ => None,
                    };
                    if let Some(code) = negative_code {
                        let code = ResponseCode::from_hickory(code);
                        let outcome = QueryOutcome {
                            lookup: empty_lookup(&domain_name, record_type),
                            resolver: resolver_addr.clone(),
                            response_code: code,
                        };
                        // NOERROR (NODATA) and NXDOMAIN are authoritative answers: stop here.
                        if matches!(code, ResponseCode::NoError | ResponseCode::NxDomain) {
                            return Ok(outcome);
                        }
                        debug!(
                            "Resolver {} returned {} for {}, trying next",
                            resolver_addr, code, domain
                        );
                        last_negative = Some(outcome);
                    } else {
                        debug!("Resolver {} failed for {}: {}", resolver_addr, domain, e);
                        last_error = Some(format!("{}: {}", resolver_addr, e));
                    }
                }
                Err(_) => {
                    warn!(
                        "Query timeout for {} ({}) on resolver {}",
                        domain, record_type, resolver_addr
                    );
                    last_error = Some(format!("{}: timeout", resolver_addr));
                }
            }
        }

        if let Some(outcome) = last_negative {
            return Ok(outcome);
        }

        Err(DnsxError::resolve(format!(
            "All resolvers failed for {} ({}): {}",
            domain,
            record_type,
            last_error.unwrap_or_else(|| "no resolvers".to_string())
        )))
    }

    /// Time allowed for one resolver, covering all of hickory's attempts
    fn lookup_budget(&self) -> Duration {
        self.timeout * self.attempts + Duration::from_millis(500)
    }

    /// Get primary resolver address
    pub fn primary_resolver(&self) -> &str {
        &self.resolvers[0].1
    }

    /// Configured per-attempt query timeout
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Apply the pool's global rate limiter (used by direct/raw queries)
    pub async fn throttle(&self) {
        if let Some(limiter) = &self.rate_limiter {
            limiter.wait().await;
        }
    }

    /// Build or fetch cached DNSSEC-validating resolvers for all configured servers
    fn get_validated_resolvers(&self) -> Result<&Vec<(Arc<TokioResolver>, String)>> {
        if let Some(pool) = self.validated_resolvers.get() {
            return Ok(pool);
        }

        let mut opts = ResolverOpts::default();
        opts.timeout = self.timeout;
        opts.attempts = self.attempts as usize;
        opts.validate = true;
        opts.use_hosts_file = ResolveHosts::Never;

        let mut pool = Vec::with_capacity(self.resolvers.len());
        for (_, addr) in &self.resolvers {
            let config = create_resolver_config(std::slice::from_ref(addr))?;
            let resolver = build_resolver(config, opts.clone())?;
            pool.push((Arc::new(resolver), addr.clone()));
        }

        let _ = self.validated_resolvers.set(pool);
        Ok(self.validated_resolvers.get().expect("just initialized"))
    }

    /// Look up `domain` with DNSSEC validation enabled (hickory's validator, anchored
    /// at the IANA root key). Succeeds only if the answer, or the proof of
    /// non-existence, validates.
    pub async fn validated_lookup(&self, domain: &str, record_type: RecordType) -> Result<()> {
        let _permit = self
            .semaphore
            .acquire()
            .await
            .map_err(|e| DnsxError::Other(format!("Failed to acquire semaphore: {}", e)))?;
        self.throttle().await;

        let name = hickory_resolver::proto::rr::Name::parse(domain, None)
            .map_err(|e| DnsxError::invalid_input(format!("Invalid domain name: {}", e)))?;

        let resolvers = self.get_validated_resolvers()?;
        let total = resolvers.len();
        let start = self
            .rr_index
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            % total;
        let budget = self.timeout.saturating_mul(4);
        let mut last_err = String::from("validation failed");

        for offset in 0..total {
            let (resolver, addr) = &resolvers[(start + offset) % total];
            match tokio::time::timeout(
                budget,
                resolver.lookup(name.clone(), record_type.to_hickory()),
            )
            .await
            {
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(e)) => last_err = format!("{}: {}", addr, e),
                Err(_) => last_err = format!("{}: validation timed out", addr),
            }
        }

        Err(DnsxError::resolve(last_err))
    }

    /// Addresses of all configured resolvers, primary first
    pub fn resolver_addresses(&self) -> Vec<String> {
        self.resolvers
            .iter()
            .map(|(_, addr)| addr.clone())
            .collect()
    }

    /// Lookup A records (IPv4)
    pub async fn lookup_ipv4(&self, domain: &str) -> Result<Vec<std::net::Ipv4Addr>> {
        let (lookup, _) = self.query(domain, RecordType::A).await?;
        let mut ips = Vec::new();

        for rdata in lookup.iter() {
            if let RData::A(ipv4) = rdata {
                ips.push(**ipv4);
            }
        }

        Ok(ips)
    }

    /// Lookup AAAA records (IPv6)
    pub async fn lookup_ipv6(&self, domain: &str) -> Result<Vec<std::net::Ipv6Addr>> {
        let (lookup, _) = self.query(domain, RecordType::Aaaa).await?;
        let mut ips = Vec::new();

        for rdata in lookup.iter() {
            if let RData::AAAA(ipv6) = rdata {
                ips.push(**ipv6);
            }
        }

        Ok(ips)
    }
}

/// Create resolver config from resolver addresses
fn create_resolver_config(addrs: &[String]) -> Result<ResolverConfig> {
    use hickory_resolver::config::{ConnectionConfig, NameServerConfig};
    use std::net::{SocketAddr, ToSocketAddrs};

    let mut name_servers = Vec::with_capacity(addrs.len());

    for addr in addrs {
        let socket_addr: SocketAddr = addr
            .to_socket_addrs()
            .map_err(|e| {
                DnsxError::ResolverConfig(format!("Invalid resolver address {}: {}", addr, e))
            })?
            .next()
            .ok_or_else(|| DnsxError::ResolverConfig(format!("Failed to resolve {}", addr)))?;

        // UDP with TCP fallback for truncated answers
        let mut udp = ConnectionConfig::udp();
        udp.port = socket_addr.port();
        let mut tcp = ConnectionConfig::tcp();
        tcp.port = socket_addr.port();
        let server = NameServerConfig::new(socket_addr.ip(), false, vec![udp, tcp]);
        name_servers.push(server);
    }

    Ok(ResolverConfig::from_name_servers(name_servers))
}

/// Build a tokio resolver from a config and options
fn build_resolver(config: ResolverConfig, opts: ResolverOpts) -> Result<TokioResolver> {
    use hickory_resolver::net::runtime::TokioRuntimeProvider;

    hickory_resolver::Resolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(opts)
        .build()
        .map_err(|e| DnsxError::ResolverConfig(format!("Failed to build resolver: {}", e)))
}
