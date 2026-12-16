//! DNS record value types and implementations

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// DNS record value
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RecordValue {
    /// IP address (A or AAAA)
    Ip(IpAddr),
    /// Domain name (CNAME, NS, PTR, DNAME)
    Domain(String),
    /// Text value (TXT)
    Text(String),
    /// MX record with priority
    Mx { priority: u16, exchange: String },
    /// SRV record
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    /// SOA record
    Soa {
        mname: String,
        rname: String,
        serial: u32,
        refresh: i32,
        retry: i32,
        expire: i32,
        minimum: u32,
    },
    /// CAA record (Certification Authority Authorization)
    Caa {
        flags: u8,
        tag: String,
        value: String,
    },
    /// CERT record
    Cert {
        cert_type: u16,
        key_tag: u16,
        algorithm: u8,
        certificate: Vec<u8>,
    },
    /// DNSKEY record (DNSSEC)
    Dnskey {
        flags: u16,
        protocol: u8,
        algorithm: u8,
        public_key: Vec<u8>,
    },
    /// DS record (DNSSEC)
    Ds {
        key_tag: u16,
        algorithm: u8,
        digest_type: u8,
        digest: Vec<u8>,
    },
    /// HINFO record
    Hinfo { cpu: String, os: String },
    /// HTTPS record (similar to SVCB)
    Https {
        priority: u16,
        target: String,
        params: Vec<String>,
    },
    /// KEY record
    Key {
        flags: u16,
        protocol: u8,
        algorithm: u8,
        public_key: Vec<u8>,
    },
    /// LOC record (location)
    Loc {
        version: u8,
        size: u8,
        horiz_pre: u8,
        vert_pre: u8,
        latitude: u32,
        longitude: u32,
        altitude: u32,
    },
    /// NAPTR record
    Naptr {
        order: u16,
        preference: u16,
        flags: String,
        services: String,
        regexp: String,
        replacement: String,
    },
    /// SSHFP record
    Sshfp {
        algorithm: u8,
        fingerprint_type: u8,
        fingerprint: Vec<u8>,
    },
    /// SVCB record (service binding)
    Svcb {
        priority: u16,
        target: String,
        params: Vec<String>,
    },
    /// TLSA record
    Tlsa {
        cert_usage: u8,
        selector: u8,
        matching_type: u8,
        cert_data: Vec<u8>,
    },
    /// URI record
    Uri {
        priority: u16,
        weight: u16,
        target: String,
    },
    /// Generic record value
    Other(String),
    /// No data: used for negative answers (NXDOMAIN, SERVFAIL, NODATA...)
    Empty,
}

impl std::fmt::Display for RecordValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordValue::Ip(ip) => write!(f, "{}", ip),
            RecordValue::Domain(d) => write!(f, "{}", d),
            RecordValue::Text(t) => write!(f, "{}", t),
            RecordValue::Mx { priority, exchange } => write!(f, "{} {}", priority, exchange),
            RecordValue::Srv {
                priority,
                weight,
                port,
                target,
            } => write!(f, "{} {} {} {}", priority, weight, port, target),
            RecordValue::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => write!(
                f,
                "{} {} {} {} {} {} {}",
                mname, rname, serial, refresh, retry, expire, minimum
            ),
            RecordValue::Caa { flags, tag, value } => write!(f, "{} {} {}", flags, tag, value),
            RecordValue::Cert {
                cert_type,
                key_tag,
                algorithm,
                certificate,
            } => {
                write!(
                    f,
                    "{} {} {} {}",
                    cert_type,
                    key_tag,
                    algorithm,
                    encode_base64(certificate)
                )
            }
            RecordValue::Dnskey {
                flags,
                protocol,
                algorithm,
                public_key,
            } => {
                write!(
                    f,
                    "{} {} {} {}",
                    flags,
                    protocol,
                    algorithm,
                    encode_base64(public_key)
                )
            }
            RecordValue::Ds {
                key_tag,
                algorithm,
                digest_type,
                digest,
            } => {
                write!(
                    f,
                    "{} {} {} {}",
                    key_tag,
                    algorithm,
                    digest_type,
                    hex::encode(digest)
                )
            }
            RecordValue::Hinfo { cpu, os } => write!(f, "{} {}", cpu, os),
            RecordValue::Https {
                priority,
                target,
                params,
            } => {
                if params.is_empty() {
                    write!(f, "{} {}", priority, target)
                } else {
                    write!(f, "{} {} {}", priority, target, params.join(" "))
                }
            }
            RecordValue::Key {
                flags,
                protocol,
                algorithm,
                public_key,
            } => {
                write!(
                    f,
                    "{} {} {} {}",
                    flags,
                    protocol,
                    algorithm,
                    encode_base64(public_key)
                )
            }
            RecordValue::Loc {
                latitude,
                longitude,
                altitude,
                ..
            } => {
                // RFC 1876: thousandths of an arc second offset by 2^31; altitude in
                // centimetres above a base 100,000 m below the WGS 84 spheroid
                let deg = |v: u32| (f64::from(v) - 2_147_483_648.0) / 3_600_000.0;
                let alt = f64::from(*altitude) / 100.0 - 100_000.0;
                write!(
                    f,
                    "{:.6} {:.6} {:.2}m",
                    deg(*latitude),
                    deg(*longitude),
                    alt
                )
            }
            RecordValue::Naptr {
                order,
                preference,
                flags,
                services,
                regexp,
                replacement,
            } => {
                write!(
                    f,
                    "{} {} {} {} {} {}",
                    order, preference, flags, services, regexp, replacement
                )
            }
            RecordValue::Sshfp {
                algorithm,
                fingerprint_type,
                fingerprint,
            } => {
                write!(
                    f,
                    "{} {} {}",
                    algorithm,
                    fingerprint_type,
                    hex::encode(fingerprint)
                )
            }
            RecordValue::Svcb {
                priority,
                target,
                params,
            } => {
                if params.is_empty() {
                    write!(f, "{} {}", priority, target)
                } else {
                    write!(f, "{} {} {}", priority, target, params.join(" "))
                }
            }
            RecordValue::Tlsa {
                cert_usage,
                selector,
                matching_type,
                cert_data,
            } => {
                write!(
                    f,
                    "{} {} {} {}",
                    cert_usage,
                    selector,
                    matching_type,
                    hex::encode(cert_data)
                )
            }
            RecordValue::Uri {
                priority,
                weight,
                target,
            } => {
                write!(f, "{} {} {}", priority, weight, target)
            }
            RecordValue::Other(o) => write!(f, "{}", o),
            RecordValue::Empty => Ok(()),
        }
    }
}

/// Disambiguate untagged JSON `RecordValue` variants using the record's `RecordType`.
impl RecordValue {
    pub(crate) fn from_json_for_type(
        record_type: crate::RecordType,
        raw: serde_json::Value,
    ) -> std::result::Result<Self, serde_json::Error> {
        use crate::RecordType;

        if raw.is_null() {
            return Ok(RecordValue::Empty);
        }

        if let Some(s) = raw.as_str() {
            return match record_type {
                RecordType::A | RecordType::Aaaa => {
                    if let Ok(ip) = s.parse::<IpAddr>() {
                        Ok(RecordValue::Ip(ip))
                    } else {
                        Ok(RecordValue::Other(s.to_string()))
                    }
                }
                RecordType::Txt => Ok(RecordValue::Text(s.to_string())),
                RecordType::Cname | RecordType::Ns | RecordType::Ptr | RecordType::Dname => {
                    Ok(RecordValue::Domain(s.to_string()))
                }
                _ => {
                    if let Ok(ip) = s.parse::<IpAddr>() {
                        Ok(RecordValue::Ip(ip))
                    } else {
                        Ok(RecordValue::Other(s.to_string()))
                    }
                }
            };
        }

        let parsed: RecordValue = serde_json::from_value(raw)?;
        Ok(match (record_type, parsed) {
            (
                RecordType::Key,
                RecordValue::Dnskey {
                    flags,
                    protocol,
                    algorithm,
                    public_key,
                },
            ) => RecordValue::Key {
                flags,
                protocol,
                algorithm,
                public_key,
            },
            (
                RecordType::Svcb,
                RecordValue::Https {
                    priority,
                    target,
                    params,
                },
            ) => RecordValue::Svcb {
                priority,
                target,
                params,
            },
            (_, other) => other,
        })
    }
}

/// Standard RFC 4648 Base64 encoder for DNSKEY / KEY / CERT presentation format.
fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
