//! 3GPP & Telecom DNS command implementation (`rdnsx 3gpp`)

use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use clap::Args;
use rdnsx_core::{
    build_plmn_candidates, config::DnsxOptions, threegpp::parse_u32_hex_or_dec, EnumLookupResult,
    PlmnId, ResolverPool, SnaptrResolution, ThreeGppEnumerator, ThreeGppPlmnResult,
    ThreeGppScanOptions,
};

use crate::cli::Config;
use crate::output_writer::OutputWriter;

#[derive(Args)]
pub struct ThreeGppArgs {
    /// Target PLMN (e.g., 234-15, 310-260, or mnc015.mcc234.3gppnetwork.org)
    #[arg(long)]
    pub plmn: Option<String>,

    /// 3-digit Mobile Country Code (alternative to --plmn, requires --mnc)
    #[arg(long)]
    pub mcc: Option<String>,

    /// 2- or 3-digit Mobile Network Code (alternative to --plmn, requires --mcc)
    #[arg(long)]
    pub mnc: Option<String>,

    /// Resolve a 3GPP FQDN via TS 29.303 S-NAPTR chain (NAPTR -> SRV -> A/AAAA)
    #[arg(long)]
    pub snaptr: Option<String>,

    /// Perform an E.164 ENUM lookup (e.g., +447700900123)
    #[arg(long = "enum", value_name = "E164_NUMBER")]
    pub enum_number: Option<String>,

    /// ENUM root zone suffix (default: e164.arpa; use custom suffix for private IPX ENUM)
    #[arg(long, default_value = "e164.arpa")]
    pub enum_zone: String,

    /// Only generate/probe public `.pub.3gppnetwork.org` names (ePDG VoWiFi, N3IWF, BSF, RCS, XCAP)
    #[arg(long)]
    pub public_only: bool,

    /// Additional APN / 5G DNN names to include (comma-separated, e.g. internet,ims,iot)
    #[arg(long, value_delimiter = ',')]
    pub apn: Vec<String>,

    /// Tracking Area Codes to include in hex or decimal (comma-separated, e.g. 0x0001,0x1a2b,256)
    #[arg(long, value_delimiter = ',')]
    pub tac: Vec<String>,

    /// 2G/3G Location Area Codes to include in hex or decimal (comma-separated, e.g. 0x1000,100)
    #[arg(long, value_delimiter = ',')]
    pub lac: Vec<String>,

    /// Skip probing the built-in common APN/DNN list
    #[arg(long)]
    pub no_common_apns: bool,

    /// Skip probing the built-in 5G Core SBA Network Function list
    #[arg(long)]
    pub no_5gc_nfs: bool,

    /// Generate TS 23.003 FQDNs offline without sending any DNS queries
    #[arg(long)]
    pub generate_only: bool,
}

impl ThreeGppArgs {
    fn resolve_plmn(&self) -> Result<Option<PlmnId>> {
        if let Some(plmn) = &self.plmn {
            return Ok(Some(plmn.parse()?));
        }
        match (&self.mcc, &self.mnc) {
            (Some(mcc), Some(mnc)) => Ok(Some(PlmnId::new(mcc, mnc)?)),
            (Some(_), None) | (None, Some(_)) => {
                bail!("Both --mcc and --mnc must be provided together (or use --plmn MCC-MNC)")
            }
            (None, None) => Ok(None),
        }
    }

    fn build_scan_options(&self, default_threads: usize) -> Result<ThreeGppScanOptions> {
        let mut tacs = Vec::with_capacity(self.tac.len());
        for t in &self.tac {
            if !t.trim().is_empty() {
                tacs.push(parse_u32_hex_or_dec(t)?);
            }
        }

        let mut lacs = Vec::with_capacity(self.lac.len());
        for l in &self.lac {
            if !l.trim().is_empty() {
                let val = parse_u32_hex_or_dec(l)?;
                let lac16 = u16::try_from(val).map_err(|_| {
                    anyhow::anyhow!("LAC '{}' exceeds 16-bit range (0..=0xFFFF)", l)
                })?;
                lacs.push(lac16);
            }
        }

        let extra_apns = self
            .apn
            .iter()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect();

        Ok(ThreeGppScanOptions {
            public_only: self.public_only,
            include_common_apns: !self.no_common_apns,
            include_5gc_nfs: !self.no_5gc_nfs,
            extra_apns,
            tacs,
            lacs,
            concurrency: default_threads.clamp(1, 50),
        })
    }
}

pub async fn run(args: ThreeGppArgs, config: Config) -> Result<()> {
    let plmn = args.resolve_plmn()?;
    if plmn.is_none() && args.snaptr.is_none() && args.enum_number.is_none() {
        bail!(
            "Specify at least one 3GPP action: --plmn <MCC-MNC> (or --mcc/--mnc), --snaptr <FQDN>, or --enum <E164>"
        );
    }

    let mut output = OutputWriter::new(
        config.output_file.clone(),
        config.json_output,
        config.silent,
    )?;

    let scan_options = args.build_scan_options(config.core_config.performance.threads)?;

    // Offline FQDN generation requires no network or resolver setup
    if args.generate_only {
        let Some(plmn) = plmn else {
            bail!("--generate-only requires --plmn <MCC-MNC> or --mcc/--mnc");
        };
        let candidates = build_plmn_candidates(&plmn, &scan_options)?;
        if output.is_json() {
            output.write_json(&candidates)?;
        } else {
            for candidate in &candidates {
                output.write_line(&candidate.fqdn)?;
            }
        }
        output.flush()?;
        return Ok(());
    }

    let dns_options = DnsxOptions {
        resolvers: config.core_config.resolvers.servers.clone(),
        timeout: Duration::from_secs(config.core_config.resolvers.timeout),
        retries: config.core_config.resolvers.retries,
        concurrency: config.core_config.performance.threads,
        rate_limit: config.core_config.performance.rate_limit,
    };
    let resolver_pool = Arc::new(ResolverPool::new(&dns_options)?);
    let engine = ThreeGppEnumerator::new(resolver_pool);

    if let Some(ref plmn) = plmn {
        let result = engine.enumerate_plmn(plmn, &scan_options).await?;
        write_plmn_result(&result, &mut output)?;
    }

    if let Some(ref fqdn) = args.snaptr {
        let result = engine.resolve_snaptr(fqdn).await?;
        write_snaptr_result(&result, &mut output)?;
    }

    if let Some(ref number) = args.enum_number {
        let result = engine.lookup_enum(number, &args.enum_zone).await?;
        write_enum_result(&result, &mut output)?;
    }

    output.flush()?;
    Ok(())
}

pub fn write_plmn_result(result: &ThreeGppPlmnResult, output: &mut OutputWriter) -> Result<()> {
    if output.is_json() {
        output.write_json(result)?;
        return Ok(());
    }

    output.write_line(&format!("📡 3GPP PLMN Enumeration: {}", result.plmn))?;
    output.write_line(&"=".repeat(56))?;
    output.write_line(&format!(
        "Tested {} TS 23.003 FQDNs • Discovered {} active endpoints/zones\n",
        result.candidates_tested,
        result.active_hosts.len()
    ))?;

    if result.active_hosts.is_empty() {
        output.write_line("No active 3GPP FQDNs resolved via the configured DNS servers.")?;
        output.write_line(
            "Tip: Only `.pub.3gppnetwork.org` names (e.g. VoWiFi ePDG) resolve on public DNS; private `.3gppnetwork.org` zones require an operator/GRX/IPX resolver (-r).",
        )?;
        return Ok(());
    }

    for host in &result.active_hosts {
        let zone_badge = if host.public_zone {
            "PUBLIC"
        } else {
            "CORE/GRX"
        };
        output.write_line(&format!(
            "• {} [{}] — {}",
            host.fqdn, zone_badge, host.category
        ))?;
        if !host.direct_addresses.is_empty() {
            let ips: Vec<String> = host
                .direct_addresses
                .iter()
                .map(ToString::to_string)
                .collect();
            output.write_line(&format!("    IPs: {}", ips.join(", ")))?;
        }
        if !host.nameservers.is_empty() {
            output.write_line(&format!("    NS:  {}", host.nameservers.join(", ")))?;
        }
        for ep in &host.snaptr.endpoints {
            format_endpoint_line(ep, "    ", output)?;
        }
    }

    Ok(())
}

pub fn write_snaptr_result(result: &SnaptrResolution, output: &mut OutputWriter) -> Result<()> {
    if output.is_json() {
        output.write_json(result)?;
        return Ok(());
    }

    output.write_line(&format!("🔗 3GPP S-NAPTR Resolution: {}", result.fqdn))?;
    output.write_line(&"=".repeat(56))?;

    if result.naptr_records.is_empty() {
        output.write_line("No NAPTR records returned.")?;
        return Ok(());
    }

    output.write_line("\nNAPTR Chain:")?;
    for n in &result.naptr_records {
        output.write_line(&format!(
            "  • {} [order={} pref={} flags=\"{}\" service=\"{}\"] → {}",
            n.owner,
            n.order,
            n.preference,
            n.flags,
            n.services,
            if n.replacement.is_empty() {
                n.regexp.as_str()
            } else {
                n.replacement.as_str()
            }
        ))?;
    }

    if !result.endpoints.is_empty() {
        output.write_line("\nResolved Core Network Endpoints:")?;
        for ep in &result.endpoints {
            format_endpoint_line(ep, "  ", output)?;
        }
    }

    if !result.uris.is_empty() {
        output.write_line("\nTerminal URIs:")?;
        for uri in &result.uris {
            output.write_line(&format!("  • {}", uri))?;
        }
    }

    Ok(())
}

pub fn write_enum_result(result: &EnumLookupResult, output: &mut OutputWriter) -> Result<()> {
    if output.is_json() {
        output.write_json(result)?;
        return Ok(());
    }

    output.write_line(&format!(
        "☎️  E.164 ENUM Lookup: {} ({})",
        result.e164_number, result.enum_fqdn
    ))?;
    output.write_line(&"=".repeat(56))?;

    if result.naptr_records.is_empty() {
        output.write_line("No ENUM NAPTR records found.")?;
        return Ok(());
    }

    for n in &result.naptr_records {
        output.write_line(&format!(
            "  • [order={} pref={} flags=\"{}\" service=\"{}\"] {}",
            n.order, n.preference, n.flags, n.services, n.regexp
        ))?;
    }

    if !result.resolved_uris.is_empty() {
        output.write_line("\nResolved Routing URIs:")?;
        for uri in &result.resolved_uris {
            output.write_line(&format!("  → {}", uri))?;
        }
    }

    Ok(())
}

fn format_endpoint_line(
    ep: &rdnsx_core::ThreeGppEndpoint,
    indent: &str,
    output: &mut OutputWriter,
) -> Result<()> {
    let port_suffix = ep.port.map(|p| format!(":{}", p)).unwrap_or_default();
    let role = ep.node_type.as_deref().unwrap_or(ep.via_service.as_str());
    let ifaces = if ep.interfaces.is_empty() {
        String::new()
    } else {
        format!(" [{}]", ep.interfaces.join(", "))
    };
    let ips = if ep.addresses.is_empty() {
        "unresolved".to_string()
    } else {
        ep.addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    output.write_line(&format!(
        "{}↳ {}{} ({}) — {}{}",
        indent, ep.hostname, port_suffix, ips, role, ifaces
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        args: ThreeGppArgs,
    }

    #[test]
    fn parses_plmn_tac_and_lac_cli_arguments() {
        let parsed = TestCli::parse_from([
            "rdnsx",
            "--mcc",
            "234",
            "--mnc",
            "15",
            "--tac",
            "0x1a2b,256",
            "--lac",
            "0x1000",
            "--apn",
            "internet,iot",
        ]);
        let plmn = parsed.args.resolve_plmn().unwrap().unwrap();
        assert_eq!(plmn.mcc, "234");
        assert_eq!(plmn.mnc_padded, "015");

        let opts = parsed.args.build_scan_options(20).unwrap();
        assert_eq!(opts.tacs, vec![0x1a2b, 256]);
        assert_eq!(opts.lacs, vec![0x1000]);
        assert_eq!(opts.extra_apns, vec!["internet", "iot"]);
    }
}
