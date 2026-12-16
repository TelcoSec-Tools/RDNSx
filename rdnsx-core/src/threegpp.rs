//! 3GPP & Telecom DNS discovery, S-NAPTR chain resolution, and E.164 ENUM
//!
//! Implements:
//! - **3GPP TS 23.003** PLMN (`MCC`/`MNC`) FQDN construction for EPC, 5GC, IMS,
//!   public access (`ePDG`, `N3IWF`, `BSF`, `GAN`, `RCS`, `XCAP`), APNs/DNNs,
//!   4G/5G TACs, 2G/3G LAC/RACs, and MME GUMMEI identifiers.
//! - **3GPP TS 29.303 / RFC 3958** S-NAPTR chain resolution (`NAPTR` -> `SRV` -> `A`/`AAAA`
//!   and non-terminal `NAPTR` hops) and `x-3gpp-*` node/interface service decoding.
//! - **RFC 6116 / GSMA IR.67** E.164 (`e164.arpa`) number reversal, `NAPTR` lookup,
//!   and URI regular-expression substitution.

use std::collections::HashSet;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use futures::stream::{self, StreamExt};
use hickory_resolver::proto::rr::RData;
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

use crate::error::{DnsxError, Result};
use crate::hickory_ext::LookupExt;
use crate::resolver::ResolverPool;
use crate::types::RecordType;

/// Common mobile APNs / 5G DNNs probed during PLMN enumeration
pub const COMMON_3GPP_APNS: &[&str] = &[
    "internet",
    "ims",
    "sos",
    "mms",
    "hos",
    "wap",
    "iot",
    "nbiot",
    "m2m",
    "fwa",
    "enterprise",
];

/// Common 5G Core Service-Based Architecture (SBA) Network Function labels
pub const COMMON_5GC_NFS: &[&str] = &[
    "nrf", "sepp", "scp", "amf", "smf", "upf", "ausf", "udm", "pcf", "nssf", "bsf", "nef", "smsf",
];

/// Validated 3GPP Public Land Mobile Network identifier (`MCC` + `MNC`)
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PlmnId {
    /// 3-digit Mobile Country Code (e.g., `"234"`, `"310"`)
    pub mcc: String,
    /// Original 2- or 3-digit Mobile Network Code (e.g., `"15"`, `"260"`)
    pub mnc: String,
    /// 3-digit zero-padded MNC per 3GPP TS 23.003 (e.g., `"015"`, `"260"`)
    pub mnc_padded: String,
}

impl PlmnId {
    /// Construct and validate a PLMN ID from `mcc` (3 digits) and `mnc` (2 or 3 digits).
    pub fn new(mcc: &str, mnc: &str) -> Result<Self> {
        let mcc = mcc.trim();
        let mnc = mnc.trim();

        if mcc.len() != 3 || !mcc.chars().all(|c| c.is_ascii_digit()) {
            return Err(DnsxError::invalid_input(format!(
                "Invalid MCC '{}': expected exactly 3 decimal digits",
                mcc
            )));
        }
        if !(mnc.len() == 2 || mnc.len() == 3) || !mnc.chars().all(|c| c.is_ascii_digit()) {
            return Err(DnsxError::invalid_input(format!(
                "Invalid MNC '{}': expected 2 or 3 decimal digits",
                mnc
            )));
        }

        let mnc_num: u16 = mnc.parse().unwrap_or(0);
        let mnc_padded = format!("{:03}", mnc_num);

        Ok(Self {
            mcc: mcc.to_string(),
            mnc: mnc.to_string(),
            mnc_padded,
        })
    }

    /// Private `.3gppnetwork.org` PLMN suffix: `mnc<MNC>.mcc<MCC>.3gppnetwork.org`
    pub fn home_domain(&self) -> String {
        format!("mnc{}.mcc{}.3gppnetwork.org", self.mnc_padded, self.mcc)
    }

    /// Public `.pub.3gppnetwork.org` PLMN suffix: `mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org`
    pub fn pub_domain(&self) -> String {
        format!("mnc{}.mcc{}.pub.3gppnetwork.org", self.mnc_padded, self.mcc)
    }

    /// EPC home network realm (TS 23.003 §19.4.2.2)
    pub fn epc_domain(&self) -> String {
        format!("epc.{}", self.home_domain())
    }

    /// 5G Core home network realm (TS 23.003 §28.3.2)
    pub fn fivegc_domain(&self) -> String {
        format!("5gc.{}", self.home_domain())
    }

    /// IMS home network domain (TS 23.003 §13.2)
    pub fn ims_domain(&self) -> String {
        format!("ims.{}", self.home_domain())
    }

    /// Public ePDG FQDN used by UEs for VoWiFi / untrusted WLAN attachment (TS 23.003 §19.4.2.9)
    pub fn epdg_pub_fqdn(&self) -> String {
        format!("epdg.epc.{}", self.pub_domain())
    }

    /// Legacy GPRS PLMN domain: `mnc<MNC>.mcc<MCC>.gprs` (TS 23.003 §9)
    pub fn gprs_domain(&self) -> String {
        format!("mnc{}.mcc{}.gprs", self.mnc_padded, self.mcc)
    }

    /// EPC APN FQDN: `<apn>.apn.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org` (TS 23.003 §19.4.2.2)
    pub fn apn_epc_fqdn(&self, apn: &str) -> Result<String> {
        let label = sanitize_dns_labels(apn)?;
        Ok(format!("{}.apn.{}", label, self.epc_domain()))
    }

    /// Legacy GPRS APN FQDN: `<apn>.mnc<MNC>.mcc<MCC>.gprs`
    pub fn apn_gprs_fqdn(&self, apn: &str) -> Result<String> {
        let label = sanitize_dns_labels(apn)?;
        Ok(format!("{}.{}", label, self.gprs_domain()))
    }

    /// 5G Core Data Network Name (DNN) FQDN: `<dnn>.dnn.5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`
    pub fn dnn_5gc_fqdn(&self, dnn: &str) -> Result<String> {
        let label = sanitize_dns_labels(dnn)?;
        Ok(format!("{}.dnn.{}", label, self.fivegc_domain()))
    }

    /// 4G EPC 16-bit Tracking Area Code FQDN (TS 23.003 §19.4.2.3):
    /// `tac-lb<LL>.tac-hb<HH>.tac.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`
    pub fn tac_epc_fqdn(&self, tac: u16) -> String {
        let hb = (tac >> 8) as u8;
        let lb = (tac & 0xff) as u8;
        format!(
            "tac-lb{:02x}.tac-hb{:02x}.tac.{}",
            lb,
            hb,
            self.epc_domain()
        )
    }

    /// 5G Core 24-bit Tracking Area Code FQDN (TS 23.003 §28.3.2.3):
    /// `tac-lb<LL>.tac-mb<MM>.tac-hb<TT>.tac.5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`
    pub fn tac_5gc_fqdn(&self, tac_24bit: u32) -> Result<String> {
        if tac_24bit > 0x00ff_ffff {
            return Err(DnsxError::invalid_input(format!(
                "5G TAC 0x{:x} exceeds 24-bit range (max 0xFFFFFF)",
                tac_24bit
            )));
        }
        let hb = ((tac_24bit >> 16) & 0xff) as u8;
        let mb = ((tac_24bit >> 8) & 0xff) as u8;
        let lb = (tac_24bit & 0xff) as u8;
        Ok(format!(
            "tac-lb{:02x}.tac-mb{:02x}.tac-hb{:02x}.tac.{}",
            lb,
            mb,
            hb,
            self.fivegc_domain()
        ))
    }

    /// 2G/3G Location Area Code (LAC) FQDN (TS 23.003 §19.4.2.5)
    pub fn lac_epc_fqdn(&self, lac: u16) -> String {
        format!("lac{:04x}.lac.{}", lac, self.epc_domain())
    }

    /// 2G/3G Routing Area Code (RAC + LAC) FQDN (TS 23.003 §19.4.2.5)
    pub fn rac_epc_fqdn(&self, lac: u16, rac: u8) -> String {
        format!("rac{:04x}.lac{:04x}.rac.{}", rac, lac, self.epc_domain())
    }

    /// MME single-node FQDN from GUMMEI (`MMEGI` + `MMEC`, TS 23.003 §19.4.2.4)
    pub fn mme_fqdn(&self, mmegi: u16, mmec: u8) -> String {
        format!(
            "mmec{:02x}.mmegi{:04x}.mme.{}",
            mmec,
            mmegi,
            self.epc_domain()
        )
    }

    /// MME pool FQDN from `MMEGI` (TS 23.003 §19.4.2.4)
    pub fn mme_pool_fqdn(&self, mmegi: u16) -> String {
        format!("mmegi{:04x}.mme.{}", mmegi, self.epc_domain())
    }

    /// Standard base FQDNs defined for a PLMN across public and private 3GPP zones
    pub fn standard_candidates(&self) -> Vec<ThreeGppCandidate> {
        let pub_dom = self.pub_domain();
        let home_dom = self.home_domain();
        let epc = self.epc_domain();
        let fivegc = self.fivegc_domain();
        let ims = self.ims_domain();

        vec![
            // Publicly routable `.pub.3gppnetwork.org` services
            ThreeGppCandidate::new(
                format!("epdg.epc.{}", pub_dom),
                "VoWiFi ePDG (Public)",
                true,
            ),
            ThreeGppCandidate::new(
                format!("n3iwf.5gc.{}", pub_dom),
                "5G N3IWF Untrusted Non-3GPP Access (Public)",
                true,
            ),
            ThreeGppCandidate::new(
                format!("tngf.5gc.{}", pub_dom),
                "5G TNGF Trusted WLAN Access (Public)",
                true,
            ),
            ThreeGppCandidate::new(
                format!("bsf.{}", pub_dom),
                "GBA Bootstrapping Server Function (Public)",
                true,
            ),
            ThreeGppCandidate::new(
                format!("bsf.ims.{}", pub_dom),
                "IMS GBA Bootstrapping Server Function (Public)",
                true,
            ),
            ThreeGppCandidate::new(
                format!("xcap.ims.{}", pub_dom),
                "VoLTE Ut/XCAP Supplementary Services (Public)",
                true,
            ),
            ThreeGppCandidate::new(
                format!("config.rcs.{}", pub_dom),
                "GSMA RCS Auto-Configuration Server (Public)",
                true,
            ),
            ThreeGppCandidate::new(
                format!("gan.{}", pub_dom),
                "Generic Access Network / UMA Controller (Public)",
                true,
            ),
            ThreeGppCandidate::new(
                format!("sepp.5gc.{}", pub_dom),
                "5G N32 Security Edge Protection Proxy (Public)",
                true,
            ),
            ThreeGppCandidate::new(pub_dom, "PLMN Public Root Zone", true),
            // Operator / GRX / IPX `.3gppnetwork.org` & `.gprs` realms
            ThreeGppCandidate::new(home_dom, "PLMN Private Root Zone", false),
            ThreeGppCandidate::new(epc.clone(), "4G EPC Home Realm", false),
            ThreeGppCandidate::new(format!("epdg.{}", epc), "4G ePDG (Private/Roaming)", false),
            ThreeGppCandidate::new(ims.clone(), "IMS Core Domain", false),
            ThreeGppCandidate::new(format!("pcscf.{}", ims), "IMS Proxy-CSCF", false),
            ThreeGppCandidate::new(format!("icscf.{}", ims), "IMS Interrogating-CSCF", false),
            ThreeGppCandidate::new(
                format!("mmtel.{}", ims),
                "IMS MMTel Application Server",
                false,
            ),
            ThreeGppCandidate::new(fivegc.clone(), "5G Core Home Realm", false),
            ThreeGppCandidate::new(self.gprs_domain(), "Legacy GPRS Realm", false),
        ]
    }
}

impl std::fmt::Display for PlmnId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}-{} (mnc{}.mcc{})",
            self.mcc, self.mnc, self.mnc_padded, self.mcc
        )
    }
}

impl FromStr for PlmnId {
    type Err = DnsxError;

    /// Parse `"310-260"`, `"234/15"`, `"234:15"`, `"23415"` (5–6 digits),
    /// or `"mnc015.mcc234[.3gppnetwork.org]"`.
    fn from_str(s: &str) -> Result<Self> {
        let trimmed = s.trim().trim_end_matches('.');
        let lower = trimmed.to_ascii_lowercase();

        // Handle 3GPP domain fragments such as "epc.mnc015.mcc234.3gppnetwork.org"
        if lower.contains("mnc") && lower.contains("mcc") {
            let mut mcc = None;
            let mut mnc = None;
            for label in lower.split('.') {
                if let Some(rest) = label.strip_prefix("mcc") {
                    if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                        mcc = Some(rest);
                    }
                } else if let Some(rest) = label.strip_prefix("mnc") {
                    if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                        mnc = Some(rest);
                    }
                }
            }
            if let (Some(mcc), Some(mnc)) = (mcc, mnc) {
                return Self::new(mcc, mnc);
            }
        }

        for sep in ['-', '/', ':', '_', ' '] {
            if let Some((mcc, mnc)) = trimmed.split_once(sep) {
                return Self::new(mcc, mnc);
            }
        }

        if (trimmed.len() == 5 || trimmed.len() == 6) && trimmed.chars().all(|c| c.is_ascii_digit())
        {
            return Self::new(&trimmed[..3], &trimmed[3..]);
        }

        Err(DnsxError::invalid_input(format!(
            "Invalid PLMN '{}': use MCC-MNC (e.g., 234-15 or 310-260) or mnc<MNC>.mcc<MCC>",
            s
        )))
    }
}

fn sanitize_dns_labels(input: &str) -> Result<String> {
    let clean = input.trim().trim_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return Err(DnsxError::invalid_input("APN/DNN label cannot be empty"));
    }
    for label in clean.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(DnsxError::invalid_input(format!(
                "Invalid DNS label '{}' in 3GPP identifier '{}'",
                label, input
            )));
        }
    }
    Ok(clean)
}

/// Parse a decimal or `0x`-prefixed hexadecimal integer (`u32`)
pub fn parse_u32_hex_or_dec(s: &str) -> Result<u32> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16)
            .map_err(|e| DnsxError::invalid_input(format!("Invalid hex value '{}': {}", s, e)))
    } else {
        trimmed
            .parse::<u32>()
            .map_err(|e| DnsxError::invalid_input(format!("Invalid numeric value '{}': {}", s, e)))
    }
}

/// Candidate 3GPP FQDN to generate or probe
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreeGppCandidate {
    pub fqdn: String,
    pub category: String,
    /// Whether this FQDN lives under `.pub.3gppnetwork.org` (resolvable via public DNS)
    pub public_zone: bool,
}

impl ThreeGppCandidate {
    pub fn new(fqdn: impl Into<String>, category: impl Into<String>, public_zone: bool) -> Self {
        Self {
            fqdn: fqdn.into(),
            category: category.into(),
            public_zone,
        }
    }
}

/// Decoded 3GPP TS 29.303 / IMS / Diameter service metadata from a `NAPTR` `services` string
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreeGppServiceProfile {
    pub raw: String,
    /// Inferred core network function (e.g., `"PGW"`, `"SGW"`, `"MME"`, `"AMF"`, `"IMS SIP"`, `"Diameter"`)
    pub node_type: Option<String>,
    /// Decoded 3GPP interfaces or transport protocols (e.g., `["S5-GTP", "S8-GTP"]`)
    pub interfaces: Vec<String>,
}

/// Parse a `NAPTR` service field such as `"x-3gpp-pgw:x-s5-gtp:x-s8-gtp"`, `"SIP+D2U"`,
/// `"AAA+D2S"`, or `"E2U+sip"`.
pub fn decode_3gpp_service(service: &str) -> ThreeGppServiceProfile {
    let raw = service.trim().to_string();
    let lower = raw.to_ascii_lowercase();

    if lower.is_empty() {
        return ThreeGppServiceProfile {
            raw,
            node_type: None,
            interfaces: Vec::new(),
        };
    }

    // 3GPP TS 29.303 Annex B colon-delimited S-NAPTR format: app-service:app-protocol...
    if lower.contains("x-3gpp-") || lower.contains(":x-") {
        let mut parts = lower.split(':');
        let app_service = parts.next().unwrap_or("");
        let node_type = match app_service {
            "x-3gpp-pgw" => Some("PGW (Packet Data Network Gateway)"),
            "x-3gpp-sgw" => Some("SGW (Serving Gateway)"),
            "x-3gpp-mme" => Some("MME (Mobility Management Entity)"),
            "x-3gpp-sgsn" => Some("SGSN (Serving GPRS Support Node)"),
            "x-3gpp-ggsn" => Some("GGSN (Gateway GPRS Support Node)"),
            "x-3gpp-epdg" => Some("ePDG (Evolved Packet Data Gateway)"),
            "x-3gpp-twag" => Some("TWAG (Trusted WLAN Access Gateway)"),
            "x-3gpp-msc" => Some("MSC Server"),
            "x-3gpp-amf" => Some("AMF (5G Access and Mobility Management Function)"),
            "x-3gpp-smf" => Some("SMF (5G Session Management Function)"),
            "x-3gpp-upf" => Some("UPF (5G User Plane Function)"),
            "x-3gpp-nrf" => Some("NRF (5G Network Repository Function)"),
            "x-3gpp-sepp" => Some("SEPP (5G Security Edge Protection Proxy)"),
            other if other.starts_with("x-3gpp-") => {
                return ThreeGppServiceProfile {
                    raw,
                    node_type: Some(other.trim_start_matches("x-3gpp-").to_ascii_uppercase()),
                    interfaces: parts.map(decode_protocol_tag).collect(),
                };
            }
            _ => None,
        }
        .map(str::to_string);

        let interfaces = parts.map(decode_protocol_tag).collect();
        return ThreeGppServiceProfile {
            raw,
            node_type,
            interfaces,
        };
    }

    // IMS / Diameter / ENUM service tags
    match lower.as_str() {
        "sip+d2u" => ThreeGppServiceProfile {
            raw,
            node_type: Some("IMS SIP".to_string()),
            interfaces: vec!["SIP/UDP".to_string()],
        },
        "sip+d2t" => ThreeGppServiceProfile {
            raw,
            node_type: Some("IMS SIP".to_string()),
            interfaces: vec!["SIP/TCP".to_string()],
        },
        "sip+d2s" => ThreeGppServiceProfile {
            raw,
            node_type: Some("IMS SIP".to_string()),
            interfaces: vec!["SIP/SCTP".to_string()],
        },
        "sips+d2t" => ThreeGppServiceProfile {
            raw,
            node_type: Some("IMS SIPS".to_string()),
            interfaces: vec!["SIPS/TLS".to_string()],
        },
        "aaa+d2s" => ThreeGppServiceProfile {
            raw,
            node_type: Some("Diameter Peer".to_string()),
            interfaces: vec!["Diameter/SCTP".to_string()],
        },
        "aaa+d2t" => ThreeGppServiceProfile {
            raw,
            node_type: Some("Diameter Peer".to_string()),
            interfaces: vec!["Diameter/TCP".to_string()],
        },
        s if s.starts_with("e2u+") => ThreeGppServiceProfile {
            raw,
            node_type: Some("ENUM URI".to_string()),
            interfaces: s
                .trim_start_matches("e2u+")
                .split('+')
                .map(|p| p.to_ascii_uppercase())
                .collect(),
        },
        _ => ThreeGppServiceProfile {
            raw,
            node_type: None,
            interfaces: Vec::new(),
        },
    }
}

fn decode_protocol_tag(tag: &str) -> String {
    match tag {
        "x-s5-gtp" => "S5-GTP".to_string(),
        "x-s8-gtp" => "S8-GTP".to_string(),
        "x-s5-pmip" => "S5-PMIP".to_string(),
        "x-s8-pmip" => "S8-PMIP".to_string(),
        "x-s2a-gtp" => "S2a-GTP".to_string(),
        "x-s2a-pmip" => "S2a-PMIP".to_string(),
        "x-s2b-gtp" => "S2b-GTP".to_string(),
        "x-s2b-pmip" => "S2b-PMIP".to_string(),
        "x-s2c-dsmip" => "S2c-DSMIP".to_string(),
        "x-s4" => "S4-GTP".to_string(),
        "x-s10" => "S10-GTPv2C".to_string(),
        "x-s11" => "S11-GTPv2C".to_string(),
        "x-s12" => "S12-GTP-U".to_string(),
        "x-s16" => "S16".to_string(),
        "x-s1-u" => "S1-U".to_string(),
        "x-s1-mme" => "S1-MME".to_string(),
        "x-sv" => "Sv (SRVCC)".to_string(),
        "x-gn" => "Gn/Gp (GTPv1)".to_string(),
        "x-gp" => "Gp (Roaming GTPv1)".to_string(),
        "x-n2" => "N2 (NGAP)".to_string(),
        "x-n4" => "N4 (PFCP)".to_string(),
        "x-n9" => "N9 (5G Roaming UPF)".to_string(),
        "x-n11" => "N11 (5G AMF-SMF)".to_string(),
        "x-n26" => "N26 (5GC-EPC Interworking)".to_string(),
        "x-n32" => "N32 (SEPP Inter-PLMN)".to_string(),
        other => other.trim_start_matches("x-").to_ascii_uppercase(),
    }
}

/// Raw NAPTR entry captured during S-NAPTR or ENUM resolution
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NaptrEntry {
    pub owner: String,
    pub order: u16,
    pub preference: u16,
    pub flags: String,
    pub services: String,
    pub regexp: String,
    pub replacement: String,
    pub profile: ThreeGppServiceProfile,
}

/// Resolved 3GPP network element endpoint
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreeGppEndpoint {
    pub hostname: String,
    pub addresses: Vec<IpAddr>,
    pub port: Option<u16>,
    pub priority: Option<u16>,
    pub weight: Option<u16>,
    pub node_type: Option<String>,
    pub interfaces: Vec<String>,
    pub via_service: String,
}

/// Full S-NAPTR resolution outcome for a 3GPP FQDN
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnaptrResolution {
    pub fqdn: String,
    pub naptr_records: Vec<NaptrEntry>,
    pub endpoints: Vec<ThreeGppEndpoint>,
    /// Terminal URIs produced by `"u"`-flag NAPTR records
    pub uris: Vec<String>,
}

/// Options controlling PLMN 3GPP enumeration
#[derive(Debug, Clone)]
pub struct ThreeGppScanOptions {
    /// Only probe `.pub.3gppnetwork.org` names (safe & fast over public Internet DNS)
    pub public_only: bool,
    /// Probe built-in common APN/DNN names (`internet`, `ims`, `sos`, `mms`, ...)
    pub include_common_apns: bool,
    /// Probe built-in common 5G Core SBA NF names (`nrf`, `sepp`, `amf`, ...)
    pub include_5gc_nfs: bool,
    /// Additional APN/DNN names to probe
    pub extra_apns: Vec<String>,
    /// Specific 16-bit 4G EPC or 24-bit 5GC Tracking Area Codes to probe
    pub tacs: Vec<u32>,
    /// Specific 16-bit 2G/3G Location Area Codes to probe
    pub lacs: Vec<u16>,
    /// Maximum concurrent FQDN probes
    pub concurrency: usize,
}

impl Default for ThreeGppScanOptions {
    fn default() -> Self {
        Self {
            public_only: false,
            include_common_apns: true,
            include_5gc_nfs: true,
            extra_apns: Vec::new(),
            tacs: Vec::new(),
            lacs: Vec::new(),
            concurrency: 20,
        }
    }
}

/// Discovered 3GPP service/domain during PLMN enumeration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredThreeGppHost {
    pub fqdn: String,
    pub category: String,
    pub public_zone: bool,
    pub direct_addresses: Vec<IpAddr>,
    pub nameservers: Vec<String>,
    pub snaptr: SnaptrResolution,
}

/// Full result of enumerating a PLMN
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreeGppPlmnResult {
    pub plmn: PlmnId,
    pub candidates_tested: usize,
    pub active_hosts: Vec<DiscoveredThreeGppHost>,
}

/// E.164 ENUM lookup result (RFC 6116)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnumLookupResult {
    /// Normalized E.164 number (e.g., `"+447700900123"`)
    pub e164_number: String,
    /// Queried ENUM FQDN (e.g., `"3.2.1.0.0.9.0.0.7.7.4.4.e164.arpa"`)
    pub enum_fqdn: String,
    pub naptr_records: Vec<NaptrEntry>,
    /// Resolved URIs after applying NAPTR `regexp` replacements
    pub resolved_uris: Vec<String>,
}

/// Normalize an MSISDN / E.164 phone number and convert it to an ENUM domain
/// under `zone_suffix` (typically `"e164.arpa"`).
pub fn e164_to_enum_domain(number: &str, zone_suffix: &str) -> Result<(String, String)> {
    let digits: String = number
        .trim()
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '(' | ')' | '.'))
        .collect();
    let digits = digits.strip_prefix('+').unwrap_or(&digits);

    if digits.len() < 3 || digits.len() > 15 || !digits.chars().all(|c| c.is_ascii_digit()) {
        return Err(DnsxError::invalid_input(format!(
            "Invalid E.164 number '{}': expected 3 to 15 digits",
            number
        )));
    }

    let suffix = zone_suffix.trim().trim_matches('.');
    if suffix.is_empty() {
        return Err(DnsxError::invalid_input("ENUM zone suffix cannot be empty"));
    }

    let reversed_labels: Vec<String> = digits.chars().rev().map(|c| c.to_string()).collect();
    let enum_fqdn = format!("{}.{}", reversed_labels.join("."), suffix);
    Ok((format!("+{}", digits), enum_fqdn))
}

/// Evaluate a simple RFC 3402 DDDS substitution expression (`!<pattern>!<replacement>![i]`)
/// commonly used in ENUM / IMS NAPTR records (e.g. `!^.*$!sip:+447700900123@ims.example.org!`).
pub fn apply_naptr_regexp(e164_input: &str, regexp: &str) -> Option<String> {
    let expr = regexp.trim();
    let delim = expr.chars().next()?;
    if delim.is_ascii_alphanumeric() || delim == '\\' {
        return None;
    }
    let rest = &expr[delim.len_utf8()..];
    let (pattern, tail) = rest.split_once(delim)?;
    let (replacement, _flags) = tail.split_once(delim).unwrap_or((tail, ""));

    // Handle the universal match patterns (`^.*$`, `.*`, `^\+?(.*)$`) without pulling a regex crate
    let digits = e164_input.trim_start_matches('+');
    let out = if pattern == "^.*$" || pattern == ".*" || pattern == "^(.*)$" {
        replacement
            .replace("\\1", e164_input)
            .replace("$1", e164_input)
    } else if pattern == "^\\+?(.*)$" || pattern == "^\\+(.*)$" {
        replacement.replace("\\1", digits).replace("$1", digits)
    } else if let Some(prefix_digits) = pattern
        .strip_prefix("^\\+?")
        .or_else(|| pattern.strip_prefix("^\\+"))
        .and_then(|p| p.strip_suffix("(.*)$"))
    {
        let rest_digits = digits.strip_prefix(prefix_digits)?;
        replacement
            .replace("\\1", rest_digits)
            .replace("$1", rest_digits)
    } else if !replacement.contains('\\') && !replacement.contains('$') {
        replacement.to_string()
    } else {
        return None;
    };

    Some(out)
}

/// Build the full deduplicated candidate list for `plmn` and `options`
pub fn build_plmn_candidates(
    plmn: &PlmnId,
    options: &ThreeGppScanOptions,
) -> Result<Vec<ThreeGppCandidate>> {
    let mut candidates = plmn.standard_candidates();

    if !options.public_only {
        if options.include_common_apns {
            for apn in COMMON_3GPP_APNS {
                candidates.push(ThreeGppCandidate::new(
                    plmn.apn_epc_fqdn(apn)?,
                    format!("4G EPC APN ({})", apn),
                    false,
                ));
                candidates.push(ThreeGppCandidate::new(
                    plmn.dnn_5gc_fqdn(apn)?,
                    format!("5G Core DNN ({})", apn),
                    false,
                ));
            }
        }

        for apn in &options.extra_apns {
            candidates.push(ThreeGppCandidate::new(
                plmn.apn_epc_fqdn(apn)?,
                format!("4G EPC Custom APN ({})", apn),
                false,
            ));
            candidates.push(ThreeGppCandidate::new(
                plmn.dnn_5gc_fqdn(apn)?,
                format!("5G Core Custom DNN ({})", apn),
                false,
            ));
            candidates.push(ThreeGppCandidate::new(
                plmn.apn_gprs_fqdn(apn)?,
                format!("Legacy GPRS Custom APN ({})", apn),
                false,
            ));
        }

        if options.include_5gc_nfs {
            let fivegc = plmn.fivegc_domain();
            for nf in COMMON_5GC_NFS {
                candidates.push(ThreeGppCandidate::new(
                    format!("{}.{}", nf, fivegc),
                    format!("5G Core SBA NF ({})", nf.to_ascii_uppercase()),
                    false,
                ));
            }
        }

        for &tac in &options.tacs {
            if let Ok(tac16) = u16::try_from(tac) {
                candidates.push(ThreeGppCandidate::new(
                    plmn.tac_epc_fqdn(tac16),
                    format!("4G EPC TAC (0x{:04x})", tac16),
                    false,
                ));
            }
            if tac <= 0x00ff_ffff {
                candidates.push(ThreeGppCandidate::new(
                    plmn.tac_5gc_fqdn(tac)?,
                    format!("5G Core TAC (0x{:06x})", tac),
                    false,
                ));
            }
        }

        for &lac in &options.lacs {
            candidates.push(ThreeGppCandidate::new(
                plmn.lac_epc_fqdn(lac),
                format!("2G/3G LAC (0x{:04x})", lac),
                false,
            ));
        }
    } else {
        candidates.retain(|c| c.public_zone);
    }

    let mut seen = HashSet::new();
    candidates.retain(|c| seen.insert(c.fqdn.clone()));
    Ok(candidates)
}

/// 3GPP DNS discovery and S-NAPTR resolution engine
pub struct ThreeGppEnumerator {
    resolver_pool: Arc<ResolverPool>,
}

impl ThreeGppEnumerator {
    pub fn new(resolver_pool: Arc<ResolverPool>) -> Self {
        Self { resolver_pool }
    }

    /// Resolve IPv4 and IPv6 addresses for a target host
    async fn resolve_ips(&self, hostname: &str) -> Vec<IpAddr> {
        let host = hostname.trim_end_matches('.');
        if host.is_empty() {
            return Vec::new();
        }
        let mut ips = Vec::new();
        if let Ok(v4s) = self.resolver_pool.lookup_ipv4(host).await {
            ips.extend(v4s.into_iter().map(IpAddr::V4));
        }
        if let Ok(v6s) = self.resolver_pool.lookup_ipv6(host).await {
            ips.extend(v6s.into_iter().map(IpAddr::V6));
        }
        ips
    }

    /// Resolve a 3GPP FQDN using TS 29.303 / RFC 3958 S-NAPTR rules, following
    /// non-terminal `""` chains, `"s"` (`SRV` -> `A`/`AAAA`), `"a"` (`A`/`AAAA`), and `"u"` URIs.
    pub async fn resolve_snaptr(&self, fqdn: &str) -> Result<SnaptrResolution> {
        let root = fqdn.trim().trim_end_matches('.').to_string();
        let mut all_naptrs = Vec::new();
        let mut endpoints = Vec::new();
        let mut uris = Vec::new();

        let mut queue: Vec<(String, usize)> = vec![(root.clone(), 0)];
        let mut visited = HashSet::new();
        const MAX_DEPTH: usize = 5;

        while let Some((current, depth)) = queue.pop() {
            if depth > MAX_DEPTH || !visited.insert(current.to_ascii_lowercase()) {
                continue;
            }

            let Ok((lookup, _)) = self.resolver_pool.query(&current, RecordType::Naptr).await
            else {
                continue;
            };

            let mut hop_entries = Vec::new();
            for rdata in lookup.iter() {
                if let RData::NAPTR(naptr) = rdata {
                    let services = String::from_utf8_lossy(&naptr.services).to_string();
                    let profile = decode_3gpp_service(&services);
                    hop_entries.push(NaptrEntry {
                        owner: current.clone(),
                        order: naptr.order,
                        preference: naptr.preference,
                        flags: String::from_utf8_lossy(&naptr.flags).to_string(),
                        services,
                        regexp: String::from_utf8_lossy(&naptr.regexp).to_string(),
                        replacement: naptr
                            .replacement
                            .to_string()
                            .trim_end_matches('.')
                            .to_string(),
                        profile,
                    });
                }
            }

            hop_entries.sort_by_key(|e| (e.order, e.preference));

            for entry in &hop_entries {
                let flag = entry.flags.trim().to_ascii_lowercase();
                match flag.as_str() {
                    "a" => {
                        if !entry.replacement.is_empty() {
                            let addresses = self.resolve_ips(&entry.replacement).await;
                            endpoints.push(ThreeGppEndpoint {
                                hostname: entry.replacement.clone(),
                                addresses,
                                port: None,
                                priority: None,
                                weight: None,
                                node_type: entry.profile.node_type.clone(),
                                interfaces: entry.profile.interfaces.clone(),
                                via_service: entry.services.clone(),
                            });
                        }
                    }
                    "s" => {
                        if !entry.replacement.is_empty() {
                            if let Ok((srv_lookup, _)) = self
                                .resolver_pool
                                .query(&entry.replacement, RecordType::Srv)
                                .await
                            {
                                let mut srvs: Vec<_> = srv_lookup
                                    .iter()
                                    .filter_map(|r| match r {
                                        RData::SRV(srv) => Some(srv),
                                        _ => None,
                                    })
                                    .collect();
                                srvs.sort_by_key(|s| (s.priority, s.weight));

                                for srv in srvs {
                                    let target =
                                        srv.target.to_string().trim_end_matches('.').to_string();
                                    let addresses = self.resolve_ips(&target).await;
                                    endpoints.push(ThreeGppEndpoint {
                                        hostname: target,
                                        addresses,
                                        port: Some(srv.port),
                                        priority: Some(srv.priority),
                                        weight: Some(srv.weight),
                                        node_type: entry.profile.node_type.clone(),
                                        interfaces: entry.profile.interfaces.clone(),
                                        via_service: entry.services.clone(),
                                    });
                                }
                            }
                        }
                    }
                    "u" => {
                        if let Some(uri) = apply_naptr_regexp(&current, &entry.regexp) {
                            uris.push(uri);
                        } else if !entry.regexp.is_empty() {
                            uris.push(entry.regexp.clone());
                        }
                    }
                    "" => {
                        if !entry.replacement.is_empty() {
                            queue.push((entry.replacement.clone(), depth + 1));
                        }
                    }
                    other => {
                        debug!("Unhandled NAPTR flag '{}' on {}", other, current);
                    }
                }
            }

            all_naptrs.extend(hop_entries);
        }

        Ok(SnaptrResolution {
            fqdn: root,
            naptr_records: all_naptrs,
            endpoints,
            uris,
        })
    }

    /// Enumerate 3GPP infrastructure for a PLMN (`MCC`/`MNC`), resolving direct A/AAAA,
    /// NS delegations, and S-NAPTR topology records on active FQDNs.
    pub async fn enumerate_plmn(
        &self,
        plmn: &PlmnId,
        options: &ThreeGppScanOptions,
    ) -> Result<ThreeGppPlmnResult> {
        let candidates = build_plmn_candidates(plmn, options)?;
        let candidates_tested = candidates.len();
        let concurrency = options.concurrency.max(1);

        info!(
            "Enumerating 3GPP FQDNs for PLMN {} ({} candidates)",
            plmn, candidates_tested
        );

        let mut active_hosts: Vec<DiscoveredThreeGppHost> = stream::iter(candidates)
            .map(|candidate| async move {
                let direct_addresses = self.resolve_ips(&candidate.fqdn).await;
                let nameservers =
                    crate::raw::authoritative_nameservers(&self.resolver_pool, &candidate.fqdn)
                        .await
                        .unwrap_or_default();
                let snaptr = self
                    .resolve_snaptr(&candidate.fqdn)
                    .await
                    .unwrap_or_else(|_| SnaptrResolution {
                        fqdn: candidate.fqdn.clone(),
                        naptr_records: Vec::new(),
                        endpoints: Vec::new(),
                        uris: Vec::new(),
                    });

                let is_active = !direct_addresses.is_empty()
                    || !nameservers.is_empty()
                    || !snaptr.naptr_records.is_empty()
                    || !snaptr.endpoints.is_empty();

                if is_active {
                    Some(DiscoveredThreeGppHost {
                        fqdn: candidate.fqdn,
                        category: candidate.category,
                        public_zone: candidate.public_zone,
                        direct_addresses,
                        nameservers,
                        snaptr,
                    })
                } else {
                    None
                }
            })
            .buffer_unordered(concurrency)
            .filter_map(|item| async move { item })
            .collect()
            .await;

        active_hosts.sort_by(|a, b| a.fqdn.cmp(&b.fqdn));

        Ok(ThreeGppPlmnResult {
            plmn: plmn.clone(),
            candidates_tested,
            active_hosts,
        })
    }

    /// Perform an E.164 ENUM lookup (`e164.arpa` or custom IPX ENUM root)
    pub async fn lookup_enum(&self, number: &str, zone_suffix: &str) -> Result<EnumLookupResult> {
        let (e164_number, enum_fqdn) = e164_to_enum_domain(number, zone_suffix)?;
        info!(
            "Performing E.164 ENUM lookup for {} ({})",
            e164_number, enum_fqdn
        );

        let mut naptr_records = Vec::new();
        let mut resolved_uris = Vec::new();

        if let Ok((lookup, _)) = self
            .resolver_pool
            .query(&enum_fqdn, RecordType::Naptr)
            .await
        {
            for rdata in lookup.iter() {
                if let RData::NAPTR(naptr) = rdata {
                    let services = String::from_utf8_lossy(&naptr.services).to_string();
                    let regexp = String::from_utf8_lossy(&naptr.regexp).to_string();
                    if let Some(uri) = apply_naptr_regexp(&e164_number, &regexp) {
                        if !resolved_uris.contains(&uri) {
                            resolved_uris.push(uri);
                        }
                    }
                    naptr_records.push(NaptrEntry {
                        owner: enum_fqdn.clone(),
                        order: naptr.order,
                        preference: naptr.preference,
                        flags: String::from_utf8_lossy(&naptr.flags).to_string(),
                        profile: decode_3gpp_service(&services),
                        services,
                        regexp,
                        replacement: naptr
                            .replacement
                            .to_string()
                            .trim_end_matches('.')
                            .to_string(),
                    });
                }
            }
        }

        naptr_records.sort_by_key(|e| (e.order, e.preference));

        Ok(EnumLookupResult {
            e164_number,
            enum_fqdn,
            naptr_records,
            resolved_uris,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_ts_23_003_fqdns_with_zero_padded_mnc() {
        let uk: PlmnId = "234-15".parse().unwrap();
        assert_eq!(uk.mcc, "234");
        assert_eq!(uk.mnc_padded, "015");
        assert_eq!(uk.epc_domain(), "epc.mnc015.mcc234.3gppnetwork.org");
        assert_eq!(uk.fivegc_domain(), "5gc.mnc015.mcc234.3gppnetwork.org");
        assert_eq!(uk.ims_domain(), "ims.mnc015.mcc234.3gppnetwork.org");
        assert_eq!(
            uk.epdg_pub_fqdn(),
            "epdg.epc.mnc015.mcc234.pub.3gppnetwork.org"
        );
        assert_eq!(
            uk.apn_epc_fqdn("internet").unwrap(),
            "internet.apn.epc.mnc015.mcc234.3gppnetwork.org"
        );
        assert_eq!(
            uk.tac_epc_fqdn(0x1a2b),
            "tac-lb2b.tac-hb1a.tac.epc.mnc015.mcc234.3gppnetwork.org"
        );
        assert_eq!(
            uk.tac_5gc_fqdn(0x010203).unwrap(),
            "tac-lb03.tac-mb02.tac-hb01.tac.5gc.mnc015.mcc234.3gppnetwork.org"
        );
        assert_eq!(
            uk.mme_fqdn(0x8001, 0x02),
            "mmec02.mmegi8001.mme.epc.mnc015.mcc234.3gppnetwork.org"
        );

        let us: PlmnId = "epc.mnc260.mcc310.3gppnetwork.org".parse().unwrap();
        assert_eq!(us.mcc, "310");
        assert_eq!(us.mnc_padded, "260");
    }

    #[test]
    fn decodes_ts_29_303_services() {
        let pgw = decode_3gpp_service("x-3gpp-pgw:x-s5-gtp:x-s8-gtp:x-gn");
        assert_eq!(
            pgw.node_type.as_deref(),
            Some("PGW (Packet Data Network Gateway)")
        );
        assert_eq!(pgw.interfaces, vec!["S5-GTP", "S8-GTP", "Gn/Gp (GTPv1)"]);

        let sip = decode_3gpp_service("SIP+D2U");
        assert_eq!(sip.node_type.as_deref(), Some("IMS SIP"));
        assert_eq!(sip.interfaces, vec!["SIP/UDP"]);
    }

    #[test]
    fn converts_e164_and_evaluates_enum_regexp() {
        let (e164, domain) = e164_to_enum_domain("+44 7700 900123", "e164.arpa").unwrap();
        assert_eq!(e164, "+447700900123");
        assert_eq!(domain, "3.2.1.0.0.9.0.0.7.7.4.4.e164.arpa");

        let uri = apply_naptr_regexp(
            &e164,
            "!^.*$!sip:+447700900123@ims.mnc015.mcc234.3gppnetwork.org!",
        )
        .unwrap();
        assert_eq!(uri, "sip:+447700900123@ims.mnc015.mcc234.3gppnetwork.org");

        let captured =
            apply_naptr_regexp(&e164, "!^\\+44(.*)$!sip:0\\1@carrier.example.net!").unwrap();
        assert_eq!(captured, "sip:07700900123@carrier.example.net");
    }
}
