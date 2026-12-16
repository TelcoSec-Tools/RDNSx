//! Query command implementation

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use clap::Args;
use futures::stream::{self, StreamExt};
use rdnsx_core::{
    config::DnsxOptions, lookup_ip_asn, CachedDnsClient, DnsCache, DnsxClient, IpAsnRecord,
    RecordType, RecordValue, ResolverPool, ResponseCode, WildcardFilter,
};
use tokio::sync::RwLock;

use crate::cli::Config;
use crate::exporters::{CassandraTuning, ExportSink};
use crate::output_writer::OutputWriter;

#[derive(Args)]
pub struct QueryArgs {
    /// Domains to query
    #[arg(value_name = "DOMAIN")]
    pub domains: Vec<String>,

    /// Input file (default: stdin)
    #[arg(short, long)]
    pub list: Option<String>,

    /// DNS record types to query (can be repeated)
    #[arg(short = 't', long = "record-type", value_name = "TYPE", action = clap::ArgAction::Append)]
    pub record_type: Vec<String>,

    /// A records (default if no record types specified)
    #[arg(short, long)]
    pub a: bool,

    /// AAAA records
    #[arg(long)]
    pub aaaa: bool,

    /// CNAME records
    #[arg(long)]
    pub cname: bool,

    /// MX records
    #[arg(long)]
    pub mx: bool,

    /// TXT records
    #[arg(long)]
    pub txt: bool,

    /// NS records
    #[arg(long)]
    pub ns: bool,

    /// SOA records
    #[arg(long)]
    pub soa: bool,

    /// PTR records
    #[arg(long)]
    pub ptr: bool,

    /// SRV records
    #[arg(long)]
    pub srv: bool,

    /// AFSDB records
    #[arg(long)]
    pub afsdb: bool,

    /// CAA records
    #[arg(long)]
    pub caa: bool,

    /// CERT records
    #[arg(long)]
    pub cert: bool,

    /// DNAME records
    #[arg(long)]
    pub dname: bool,

    /// DNSKEY records
    #[arg(long)]
    pub dnskey: bool,

    /// DS records
    #[arg(long)]
    pub ds: bool,

    /// HINFO records
    #[arg(long)]
    pub hinfo: bool,

    /// HTTPS records
    #[arg(long)]
    pub https: bool,

    /// KEY records
    #[arg(long)]
    pub key: bool,

    /// LOC records
    #[arg(long)]
    pub loc: bool,

    /// NAPTR records
    #[arg(long)]
    pub naptr: bool,

    /// NSEC records
    #[arg(long)]
    pub nsec: bool,

    /// NSEC3 records
    #[arg(long)]
    pub nsec3: bool,

    /// RRSIG records
    #[arg(long)]
    pub rrsig: bool,

    /// SSHFP records
    #[arg(long)]
    pub sshfp: bool,

    /// SVCB records
    #[arg(long)]
    pub svcb: bool,

    /// TLSA records
    #[arg(long)]
    pub tlsa: bool,

    /// URI records
    #[arg(long)]
    pub uri: bool,

    /// Add the origin ASN, prefix and registry country of each address
    /// (Team Cymru DNS lookup: the addresses are sent to asn.cymru.com)
    #[arg(long)]
    pub asn: bool,

    /// Filter by response code (comma-separated)
    #[arg(long)]
    pub rcode: Option<String>,

    /// Domain for wildcard detection
    #[arg(short = 'w', long)]
    pub wildcard_domain: Option<String>,

    /// Response values only
    #[arg(long)]
    pub resp_only: bool,

    /// Deprecated, no effect: input is always read lazily and results are
    /// written as each domain completes
    #[arg(long, hide = true)]
    pub stream: bool,

    /// Enable DNS response caching (reduces redundant queries)
    #[arg(long)]
    pub cache: bool,

    /// Cache TTL in seconds (default: 300)
    #[arg(long, default_value = "300")]
    pub cache_ttl: u64,

    /// Maximum cache size (default: 10000)
    #[arg(long, default_value = "10000")]
    pub cache_size: usize,

    /// Cassandra batch size (default: 1000)
    #[arg(long, default_value = "1000")]
    pub cassandra_batch_size: usize,

    /// Number of Cassandra worker threads (default: 4)
    #[arg(long, default_value = "4")]
    pub cassandra_workers: usize,
}

type AsnCache = Arc<RwLock<HashMap<IpAddr, Option<IpAsnRecord>>>>;

pub async fn run(args: QueryArgs, config: Config) -> Result<()> {
    let record_types = determine_record_types(&args)?;

    let dns_options = DnsxOptions {
        resolvers: config.core_config.resolvers.servers.clone(),
        timeout: Duration::from_secs(config.core_config.resolvers.timeout),
        retries: config.core_config.resolvers.retries,
        concurrency: config.core_config.performance.threads,
        rate_limit: config.core_config.performance.rate_limit,
    };
    let resolver_pool = Arc::new(ResolverPool::new(&dns_options)?);
    let client = DnsxClient::from_pool(Arc::clone(&resolver_pool));

    let wildcard_filter: Option<WildcardFilter> = args
        .wildcard_domain
        .as_ref()
        .map(|base| WildcardFilter::new(Some(base.clone()), Arc::clone(&resolver_pool), 3));

    let allowed_rcodes = parse_rcodes(&args.rcode)?;

    let mut output = OutputWriter::new(
        config.output_file.clone(),
        config.json_output,
        config.silent,
    )?;

    let sink = ExportSink::from_config(
        &config,
        CassandraTuning {
            batch_size: args.cassandra_batch_size,
            workers: args.cassandra_workers,
        },
    )
    .await?;

    let (client, cached_client): (
        Arc<dyn rdnsx_core::DnsQuery + Send + Sync>,
        Option<Arc<CachedDnsClient<DnsxClient>>>,
    ) = if args.cache {
        if !config.silent {
            eprintln!(
                "DNS caching enabled (TTL: {}s, max size: {})",
                args.cache_ttl, args.cache_size
            );
        }
        let cache = DnsCache::new(args.cache_size, Duration::from_secs(args.cache_ttl));
        let cached = Arc::new(CachedDnsClient::new(client, cache));
        (cached.clone(), Some(cached))
    } else {
        (Arc::new(client), None)
    };

    let asn_cache: Option<AsnCache> = args.asn.then(|| Arc::new(RwLock::new(HashMap::new())));

    // Domains are read lazily and results are written as soon as each domain
    // completes, so memory use does not grow with the size of the input.
    let domains = domain_source(&args)?;
    let concurrency = config.core_config.performance.threads.max(1);
    let start = Instant::now();

    let results = stream::iter(domains)
        .filter_map(|line| async move {
            match line {
                Ok(d) => {
                    let d = d.trim().to_string();
                    (!d.is_empty() && !d.starts_with('#')).then_some(d)
                }
                Err(e) => {
                    eprintln!("Error reading domain: {}", e);
                    None
                }
            }
        })
        .map(|domain| {
            let client = Arc::clone(&client);
            let resolver_pool = Arc::clone(&resolver_pool);
            let record_types = record_types.clone();
            let allowed_rcodes = allowed_rcodes.clone();
            let wildcard_filter = wildcard_filter.clone();
            let asn_cache = asn_cache.clone();
            async move {
                let mut records = Vec::new();
                let mut errors = Vec::new();
                for record_type in &record_types {
                    match client.query_response(&domain, *record_type).await {
                        Ok(response) => {
                            // With an rcode filter, report negative answers too (as
                            // "domain [NXDOMAIN]") and keep only the matching codes.
                            let found = if allowed_rcodes.is_empty() {
                                response.records
                            } else if allowed_rcodes.contains(&response.response_code) {
                                response.into_records_or_negative()
                            } else {
                                Vec::new()
                            };
                            let mut found = match &wildcard_filter {
                                Some(filter) => match filter.filter(found.clone()).await {
                                    Ok(kept) => kept,
                                    Err(e) => {
                                        errors.push(format!(
                                            "Wildcard filtering failed for {}: {}",
                                            domain, e
                                        ));
                                        found
                                    }
                                },
                                None => found,
                            };

                            if let Some(cache) = &asn_cache {
                                for rec in &mut found {
                                    if let RecordValue::Ip(ip) = rec.value {
                                        let cached = { cache.read().await.get(&ip).cloned() };
                                        let asn_info = match cached {
                                            Some(hit) => hit,
                                            None => {
                                                let fetched =
                                                    lookup_ip_asn(&resolver_pool, &ip).await.ok();
                                                cache.write().await.insert(ip, fetched.clone());
                                                fetched
                                            }
                                        };
                                        rec.asn = asn_info;
                                    }
                                }
                            }

                            records.extend(found);
                        }
                        Err(e) => errors.push(format!(
                            "Error querying {} ({}): {}",
                            domain, record_type, e
                        )),
                    }
                }
                (records, errors, record_types.len())
            }
        })
        .buffer_unordered(concurrency);
    let mut results = std::pin::pin!(results);

    let mut total_domains = 0usize;
    let mut total_queries = 0usize;
    let mut failed_queries = 0usize;
    let mut total_records = 0usize;
    while let Some((records, errors, queries)) = results.next().await {
        total_domains += 1;
        total_queries += queries;
        failed_queries += errors.len();
        for error in &errors {
            eprintln!("{}", error);
        }
        for record in &records {
            output.write_record(record, args.resp_only)?;
            sink.export(record).await;
        }
        total_records += records.len();
        output.flush()?;
    }

    if total_domains == 0 && !config.silent {
        eprintln!(
            "No domains to process. Use --list to specify a file or provide domains as arguments."
        );
    }

    if !config.silent {
        let secs = start.elapsed().as_secs_f64();
        eprintln!(
            "Processed {} domains, collected {} records ({:.1} queries/s)",
            total_domains,
            total_records,
            if secs > 0.0 {
                total_queries as f64 / secs
            } else {
                0.0
            }
        );
        if let Some(cached) = &cached_client {
            let stats = cached.cache_stats();
            eprintln!(
                "Cache: {} total entries ({} valid, {} expired)",
                stats.total_entries, stats.valid_entries, stats.expired_entries
            );
        }
    }

    sink.finish().await?;
    output.flush()?;

    if total_queries > 0 && failed_queries == total_queries {
        anyhow::bail!(
            "All {} queries failed (no resolver answered); check --resolvers and network access",
            total_queries
        );
    }
    Ok(())
}

/// Domains to query, read lazily: the `--list` file, or stdin when no domains
/// were given on the command line, followed by the command-line domains.
fn domain_source(
    args: &QueryArgs,
) -> Result<Box<dyn Iterator<Item = std::io::Result<String>> + Send>> {
    use std::io::{BufRead, IsTerminal};

    let cli: Vec<std::io::Result<String>> = args.domains.iter().cloned().map(Ok).collect();
    let input: Box<dyn Iterator<Item = std::io::Result<String>> + Send> =
        if let Some(path) = &args.list {
            let file = std::fs::File::open(path)
                .map_err(|e| anyhow::anyhow!("Cannot open {}: {}", path, e))?;
            Box::new(std::io::BufReader::new(file).lines())
        } else if args.domains.is_empty() && !std::io::stdin().is_terminal() {
            Box::new(std::io::BufReader::new(std::io::stdin()).lines())
        } else {
            Box::new(std::iter::empty())
        };
    Ok(Box::new(input.chain(cli)))
}

fn determine_record_types(args: &QueryArgs) -> Result<Vec<RecordType>> {
    let mut types = Vec::new();

    if !args.record_type.is_empty() {
        for rt in &args.record_type {
            for part in rt.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                match part.parse::<RecordType>() {
                    Ok(RecordType::Opt) | Err(_) => bail!("Unknown record type '{}'", part),
                    Ok(parsed) => {
                        if !types.contains(&parsed) {
                            types.push(parsed);
                        }
                    }
                }
            }
        }
        if types.is_empty() {
            bail!("No valid record types specified");
        }
        return Ok(types);
    }

    let flag_map = [
        (args.a, RecordType::A),
        (args.aaaa, RecordType::Aaaa),
        (args.cname, RecordType::Cname),
        (args.mx, RecordType::Mx),
        (args.txt, RecordType::Txt),
        (args.ns, RecordType::Ns),
        (args.soa, RecordType::Soa),
        (args.ptr, RecordType::Ptr),
        (args.srv, RecordType::Srv),
        (args.afsdb, RecordType::Afsdb),
        (args.caa, RecordType::Caa),
        (args.cert, RecordType::Cert),
        (args.dname, RecordType::Dname),
        (args.dnskey, RecordType::Dnskey),
        (args.ds, RecordType::Ds),
        (args.hinfo, RecordType::Hinfo),
        (args.https, RecordType::Https),
        (args.key, RecordType::Key),
        (args.loc, RecordType::Loc),
        (args.naptr, RecordType::Naptr),
        (args.nsec, RecordType::Nsec),
        (args.nsec3, RecordType::Nsec3),
        (args.rrsig, RecordType::Rrsig),
        (args.sshfp, RecordType::Sshfp),
        (args.svcb, RecordType::Svcb),
        (args.tlsa, RecordType::Tlsa),
        (args.uri, RecordType::Uri),
    ];

    for (enabled, rtype) in flag_map {
        if enabled && !types.contains(&rtype) {
            types.push(rtype);
        }
    }

    if types.is_empty() {
        types.push(RecordType::A);
    }

    Ok(types)
}

fn parse_rcodes(rcode_str: &Option<String>) -> Result<Vec<ResponseCode>> {
    let Some(rcodes) = rcode_str else {
        return Ok(Vec::new()); // No filter
    };
    rcodes
        .split(',')
        .filter(|c| !c.trim().is_empty())
        .map(|c| {
            ResponseCode::from_name(c)
                .ok_or_else(|| anyhow::anyhow!("Unknown response code '{}'", c.trim()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        query: QueryArgs,
    }

    #[test]
    fn parses_all_record_types_including_afsdb() {
        let cli = TestCli::parse_from(["rdnsx", "example.com", "-t", "AFSDB", "-t", "HTTPS,SVCB"]);
        let types = determine_record_types(&cli.query).unwrap();
        assert_eq!(
            types,
            vec![RecordType::Afsdb, RecordType::Https, RecordType::Svcb]
        );

        let cli_flag = TestCli::parse_from(["rdnsx", "example.com", "--afsdb"]);
        assert_eq!(
            determine_record_types(&cli_flag.query).unwrap(),
            vec![RecordType::Afsdb]
        );
    }

    #[test]
    fn rejects_unknown_record_type_and_rcode() {
        let cli = TestCli::parse_from(["rdnsx", "example.com", "-t", "NOT_A_TYPE"]);
        assert!(determine_record_types(&cli.query).is_err());
        let opt_cli = TestCli::parse_from(["rdnsx", "example.com", "-t", "OPT"]);
        assert!(determine_record_types(&opt_cli.query).is_err());
        assert!(parse_rcodes(&Some("BADCODE".to_string())).is_err());
    }
}
