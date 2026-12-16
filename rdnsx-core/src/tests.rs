use crate::types::{DnsRecord, RecordType, RecordValue, ResponseCode};

#[test]
fn test_record_type_display() {
    assert_eq!(format!("{}", RecordType::A), "A");
    assert_eq!(format!("{}", RecordType::Aaaa), "AAAA");
    assert_eq!(format!("{}", RecordType::Caa), "CAA");
    assert_eq!(format!("{}", RecordType::Mx), "MX");
    assert_eq!(format!("{}", RecordType::Txt), "TXT");
}

#[test]
fn test_record_type_hickory_conversion() {
    // Test a few key conversions
    assert_eq!(
        RecordType::A.to_hickory(),
        hickory_resolver::proto::rr::RecordType::A
    );
    assert_eq!(
        RecordType::Aaaa.to_hickory(),
        hickory_resolver::proto::rr::RecordType::AAAA
    );
    assert_eq!(
        RecordType::Caa.to_hickory(),
        hickory_resolver::proto::rr::RecordType::CAA
    );
    assert_eq!(
        RecordType::Mx.to_hickory(),
        hickory_resolver::proto::rr::RecordType::MX
    );
}

#[test]
fn test_dns_record_creation() {
    let record = DnsRecord::new(
        "example.com".to_string(),
        RecordType::A,
        RecordValue::Ip("127.0.0.1".parse().unwrap()),
        300,
        ResponseCode::NoError,
        "8.8.8.8:53".to_string(),
        42.5,
    );

    assert_eq!(record.domain, "example.com");
    assert_eq!(record.record_type, RecordType::A);
    assert_eq!(record.ttl, 300);
    assert_eq!(record.response_code, ResponseCode::NoError);
    assert_eq!(record.resolver, "8.8.8.8:53");
    assert_eq!(record.query_time_ms, 42.5);
}

#[test]
fn test_record_value_to_string() {
    let ip_value = RecordValue::Ip("127.0.0.1".parse().unwrap());
    assert_eq!(ip_value.to_string(), "127.0.0.1");

    let domain_value = RecordValue::Domain("example.com".to_string());
    assert_eq!(domain_value.to_string(), "example.com");

    let text_value = RecordValue::Text("Hello World".to_string());
    assert_eq!(text_value.to_string(), "Hello World");

    let other_value = RecordValue::Other("Custom data".to_string());
    assert_eq!(other_value.to_string(), "Custom data");
}

#[test]
fn test_response_code_display() {
    assert_eq!(format!("{}", ResponseCode::NoError), "NOERROR");
    assert_eq!(format!("{}", ResponseCode::NxDomain), "NXDOMAIN");
    assert_eq!(format!("{}", ResponseCode::ServFail), "SERVFAIL");
}

#[test]
fn test_caa_record_value() {
    let caa_value = RecordValue::Caa {
        flags: 0,
        tag: "issue".to_string(),
        value: "letsencrypt.org".to_string(),
    };
    assert_eq!(caa_value.to_string(), "0 issue letsencrypt.org");
}

#[test]
fn record_type_from_str_round_trips_all_variants() {
    for rtype in RecordType::all() {
        let s = rtype.to_string();
        let parsed: RecordType = s.parse().expect("parses uppercase");
        assert_eq!(parsed, rtype);
        let parsed_lower: RecordType = s.to_lowercase().parse().expect("parses lowercase");
        assert_eq!(parsed_lower, rtype);
    }
    assert!("UNKNOWN_TYPE".parse::<RecordType>().is_err());
}

#[test]
fn cryptographic_record_values_display_full_payloads() {
    let ds = RecordValue::Ds {
        key_tag: 2371,
        algorithm: 13,
        digest_type: 2,
        digest: vec![0xde, 0xad, 0xbe, 0xef],
    };
    assert_eq!(ds.to_string(), "2371 13 2 deadbeef");

    let sshfp = RecordValue::Sshfp {
        algorithm: 4,
        fingerprint_type: 2,
        fingerprint: vec![0x01, 0x23, 0x45, 0x67],
    };
    assert_eq!(sshfp.to_string(), "4 2 01234567");

    let tlsa = RecordValue::Tlsa {
        cert_usage: 3,
        selector: 1,
        matching_type: 1,
        cert_data: vec![0xca, 0xfe],
    };
    assert_eq!(tlsa.to_string(), "3 1 1 cafe");

    let dnskey = RecordValue::Dnskey {
        flags: 257,
        protocol: 3,
        algorithm: 13,
        public_key: b"abc".to_vec(),
    };
    assert_eq!(dnskey.to_string(), "257 3 13 YWJj");
}

#[test]
fn dns_record_json_round_trips_ambiguous_variants() {
    let samples = vec![
        DnsRecord::new(
            "example.com".to_string(),
            RecordType::Txt,
            RecordValue::Text("v=spf1 -all".to_string()),
            300,
            ResponseCode::NoError,
            "8.8.8.8:53".to_string(),
            1.2,
        ),
        DnsRecord::new(
            "alias.example.com".to_string(),
            RecordType::Cname,
            RecordValue::Domain("target.example.com.".to_string()),
            300,
            ResponseCode::NoError,
            "8.8.8.8:53".to_string(),
            1.2,
        ),
        DnsRecord::new(
            "example.com".to_string(),
            RecordType::Afsdb,
            RecordValue::Other("TYPE18 \\# 2 0001".to_string()),
            300,
            ResponseCode::NoError,
            "8.8.8.8:53".to_string(),
            1.2,
        ),
        DnsRecord::new(
            "example.com".to_string(),
            RecordType::Key,
            RecordValue::Key {
                flags: 256,
                protocol: 3,
                algorithm: 13,
                public_key: vec![1, 2, 3, 4],
            },
            300,
            ResponseCode::NoError,
            "8.8.8.8:53".to_string(),
            1.2,
        ),
        DnsRecord::new(
            "_dns.example.com".to_string(),
            RecordType::Svcb,
            RecordValue::Svcb {
                priority: 1,
                target: "dns.example.com.".to_string(),
                params: vec!["alpn=h2".to_string()],
            },
            300,
            ResponseCode::NoError,
            "8.8.8.8:53".to_string(),
            1.2,
        ),
        DnsRecord::negative(
            "missing.example.com".to_string(),
            RecordType::A,
            ResponseCode::NxDomain,
            "8.8.8.8:53".to_string(),
            0.9,
        ),
    ];

    for record in samples {
        let json = serde_json::to_string(&record).expect("serializes");
        let decoded: DnsRecord = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(decoded, record, "round-trip mismatch for JSON: {}", json);
    }
}

#[test]
fn parse_rdata_decodes_cert_key_loc_uri_dname_and_afsdb() {
    use crate::query::parse_rdata;
    use hickory_resolver::proto::dnssec::rdata::{DNSSECRData, KEY};
    use hickory_resolver::proto::dnssec::Algorithm as DnssecAlg;
    use hickory_resolver::proto::rr::rdata::cert::{Algorithm as CertAlg, CertType, CERT};
    use hickory_resolver::proto::rr::rdata::NULL;
    use hickory_resolver::proto::rr::{Name, RData, RecordType as HRecordType};
    use hickory_resolver::proto::serialize::binary::BinEncodable;
    use std::str::FromStr;

    // 1. Native CERT RData
    let cert_rdata = RData::CERT(CERT::new(
        CertType::PKIX,
        1234,
        CertAlg::ECDSAP256SHA256,
        vec![0xaa, 0xbb, 0xcc],
    ));
    assert_eq!(
        parse_rdata(&cert_rdata).unwrap(),
        RecordValue::Cert {
            cert_type: 1,
            key_tag: 1234,
            algorithm: 13,
            certificate: vec![0xaa, 0xbb, 0xcc],
        }
    );

    // 2. Native DNSSEC KEY RData
    #[allow(deprecated)]
    let key_rdata = RData::DNSSEC(DNSSECRData::KEY(KEY::new(
        Default::default(),
        Default::default(),
        Default::default(),
        Default::default(),
        DnssecAlg::ED25519,
        vec![0x11, 0x22, 0x33],
    )));
    match parse_rdata(&key_rdata).unwrap() {
        RecordValue::Key {
            algorithm,
            public_key,
            ..
        } => {
            assert_eq!(algorithm, 15);
            assert_eq!(public_key, vec![0x11, 0x22, 0x33]);
        }
        other => panic!("expected RecordValue::Key, got {:?}", other),
    }

    // 3. RFC 1876 LOC (16-byte wire format)
    let mut loc_wire = vec![0u8, 0x12, 0x16, 0x13];
    loc_wire.extend_from_slice(&2_147_483_648u32.to_be_bytes());
    loc_wire.extend_from_slice(&2_147_483_648u32.to_be_bytes());
    loc_wire.extend_from_slice(&10_000_000u32.to_be_bytes());
    let loc_rdata = RData::Unknown {
        code: HRecordType::Unknown(29),
        rdata: NULL::with(loc_wire),
    };
    assert_eq!(
        parse_rdata(&loc_rdata).unwrap(),
        RecordValue::Loc {
            version: 0,
            size: 0x12,
            horiz_pre: 0x16,
            vert_pre: 0x13,
            latitude: 2_147_483_648,
            longitude: 2_147_483_648,
            altitude: 10_000_000,
        }
    );

    // 4. RFC 7553 URI wire format
    let mut uri_wire = Vec::new();
    uri_wire.extend_from_slice(&10u16.to_be_bytes());
    uri_wire.extend_from_slice(&20u16.to_be_bytes());
    uri_wire.extend_from_slice(b"https://rdnsx.telcosec.net/");
    let uri_rdata = RData::Unknown {
        code: HRecordType::Unknown(256),
        rdata: NULL::with(uri_wire),
    };
    assert_eq!(
        parse_rdata(&uri_rdata).unwrap(),
        RecordValue::Uri {
            priority: 10,
            weight: 20,
            target: "https://rdnsx.telcosec.net/".to_string(),
        }
    );

    // 5. RFC 6672 DNAME wire format
    let target_bytes = Name::from_str("target.example.org.")
        .unwrap()
        .to_bytes()
        .unwrap();
    let dname_rdata = RData::Unknown {
        code: HRecordType::DNAME,
        rdata: NULL::with(target_bytes.clone()),
    };
    assert_eq!(
        parse_rdata(&dname_rdata).unwrap(),
        RecordValue::Domain("target.example.org.".to_string())
    );

    // 6. RFC 1183 AFSDB wire format
    let mut afsdb_wire = 1u16.to_be_bytes().to_vec();
    afsdb_wire.extend_from_slice(&target_bytes);
    let afsdb_rdata = RData::Unknown {
        code: HRecordType::Unknown(18),
        rdata: NULL::with(afsdb_wire),
    };
    assert_eq!(
        parse_rdata(&afsdb_rdata).unwrap(),
        RecordValue::Other("1 target.example.org.".to_string())
    );
}
