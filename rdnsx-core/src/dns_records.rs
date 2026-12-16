//! DNS record structures and implementations

use serde::{Deserialize, Deserializer, Serialize};
use std::time::SystemTime;

use crate::asn::IpAsnRecord;
use crate::{RecordType, RecordValue, ResponseCode};

/// DNS record
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct DnsRecord {
    /// Domain name queried
    pub domain: String,
    /// Record type
    pub record_type: RecordType,
    /// Record value(s)
    pub value: RecordValue,
    /// Time to live
    pub ttl: u32,
    /// Response code
    pub response_code: ResponseCode,
    /// Resolver used
    pub resolver: String,
    /// Query timestamp
    pub timestamp: SystemTime,
    /// Query time in milliseconds
    pub query_time_ms: f64,
    /// Optional origin ASN information (populated when ASN enrichment is enabled)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<IpAsnRecord>,
}

impl<'de> Deserialize<'de> for DnsRecord {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawDnsRecord {
            domain: String,
            record_type: RecordType,
            #[serde(default)]
            value: serde_json::Value,
            ttl: u32,
            response_code: ResponseCode,
            resolver: String,
            timestamp: SystemTime,
            query_time_ms: f64,
            #[serde(default)]
            asn: Option<IpAsnRecord>,
        }

        let raw = RawDnsRecord::deserialize(deserializer)?;
        let value = RecordValue::from_json_for_type(raw.record_type, raw.value)
            .map_err(serde::de::Error::custom)?;

        Ok(DnsRecord {
            domain: raw.domain,
            record_type: raw.record_type,
            value,
            ttl: raw.ttl,
            response_code: raw.response_code,
            resolver: raw.resolver,
            timestamp: raw.timestamp,
            query_time_ms: raw.query_time_ms,
            asn: raw.asn,
        })
    }
}

impl DnsRecord {
    /// Create a new DNS record
    pub fn new(
        domain: String,
        record_type: RecordType,
        value: RecordValue,
        ttl: u32,
        response_code: ResponseCode,
        resolver: String,
        query_time_ms: f64,
    ) -> Self {
        Self {
            domain,
            record_type,
            value,
            ttl,
            response_code,
            resolver,
            timestamp: SystemTime::now(),
            query_time_ms,
            asn: None,
        }
    }

    /// Create a placeholder record describing a negative answer
    /// (NXDOMAIN, SERVFAIL, REFUSED, or NOERROR with no data).
    pub fn negative(
        domain: String,
        record_type: RecordType,
        response_code: ResponseCode,
        resolver: String,
        query_time_ms: f64,
    ) -> Self {
        Self::new(
            domain,
            record_type,
            RecordValue::Empty,
            0,
            response_code,
            resolver,
            query_time_ms,
        )
    }

    /// Whether this record represents a negative answer rather than data
    pub fn is_negative(&self) -> bool {
        matches!(self.value, RecordValue::Empty)
    }
}

impl std::fmt::Display for DnsRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_negative() {
            write!(f, "{} [{}]", self.domain, self.response_code)
        } else if let Some(asn) = &self.asn {
            write!(
                f,
                "{} [{}] [AS{} {}{}{}]",
                self.domain,
                self.value,
                asn.asn,
                asn.prefix,
                asn.country
                    .as_deref()
                    .map(|c| format!(" {}", c))
                    .unwrap_or_default(),
                asn.as_name
                    .as_deref()
                    .map(|n| format!(" {}", n))
                    .unwrap_or_default()
            )
        } else {
            write!(f, "{} [{}]", self.domain, self.value)
        }
    }
}
