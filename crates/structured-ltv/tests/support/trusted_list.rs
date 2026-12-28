use structured_asn1::length::DerLength;
use structured_ltv::validation::{
    long_term::Object,
    qualified::{Lookup, PathOrigin},
    trusted_list::{Binding, CA_QC, Comparison, Condition, Entry, Facts, Issuer, State},
};
use structured_pkix::{oid, temporal::Instant};

pub const CERT: Object = Object(1);
pub const ISSUED: Instant = Instant::new(1_735_689_600, 0).unwrap();
pub const BEST: Instant = Instant::new(1_735_776_000, 0).unwrap();
pub const LOOKUP: Lookup = Lookup {
    certificate: CERT,
    not_before: ISSUED,
    best_signature_time: BEST,
    path: Some((PathOrigin::Historical, 0)),
};
pub const FACTS: Facts<'static> = Facts {
    certificate: CERT,
    country: "GR",
    not_before: ISSUED,
    organization: true,
    key_usage: Some(1),
    policies: &[],
    extended_usage: &[],
    subject: &[oid::COMMON_NAME],
    compliance: true,
    types: &[],
    unrecognized_types: 0,
    device: true,
};
pub const CONDITIONS: &[Condition<'static>] = &[
    Condition::KeyUsage {
        required: 1,
        forbidden: 2,
    },
    Condition::Subject(&[oid::COMMON_NAME]),
    Condition::All(&[0, 1]),
];
pub const BINDING: Binding = Binding {
    certificate: CERT,
    identity: Object(2),
    time: BEST,
    origin: PathOrigin::Historical,
    path: 0,
    comparison: Comparison::Validated,
};
pub const BINDINGS: &[Binding] = &[
    BINDING,
    Binding {
        time: ISSUED,
        ..BINDING
    },
];
pub const SIGNATURE: &str = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures";
pub const STATE: State<'static> = State {
    source: Object(3),
    start: ISSUED,
    status: "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted",
    services: &[SIGNATURE],
    qualifications: &[],
    unknown_critical: None,
};
pub const ENTRY: Entry<'static> = Entry {
    provider: Object(4),
    names: &["Issuer"],
    trade_names: &[],
    issuer: Issuer::Confirmed,
    service_type: CA_QC,
    current: STATE,
    history: &[],
    bindings: BINDINGS,
};

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut result = vec![tag];
    result.extend_from_slice(DerLength::new(value.len() as u64).as_bytes());
    result.extend_from_slice(value);
    result
}

// Structural fixture for the certificate reader. The signature is never verified.
pub fn certificate(kind: &[u8]) -> Vec<u8> {
    let attribute = |id: structured_asn1::Oid<'_>, value: &[u8]| {
        tlv(
            0x31,
            &tlv(0x30, &[tlv(6, id.as_bytes()), tlv(0x13, value)].concat()),
        )
    };
    let issuer = tlv(
        0x30,
        &[
            attribute(oid::COUNTRY, b"GR"),
            attribute(oid::ORGANIZATION, b"Issuer"),
        ]
        .concat(),
    );
    let subject = tlv(0x30, &attribute(oid::COMMON_NAME, b"Leaf"));
    let algorithm = tlv(0x30, &tlv(6, &[42, 134, 72, 206, 61, 4, 3, 2]));
    let key = tlv(
        0x30,
        &[
            tlv(
                0x30,
                &[
                    tlv(6, oid::EC_PUBLIC_KEY.as_bytes()),
                    tlv(6, &[42, 134, 72, 206, 61, 3, 1, 7]),
                ]
                .concat(),
            ),
            tlv(3, &[0, 2, 1]),
        ]
        .concat(),
    );
    let extension = |id: structured_asn1::Oid<'_>, value: &[u8]| {
        tlv(0x30, &[tlv(6, id.as_bytes()), tlv(4, value)].concat())
    };
    let statements = tlv(
        0x30,
        &[
            tlv(0x30, &tlv(6, oid::QC_COMPLIANCE.as_bytes())),
            tlv(0x30, &tlv(6, oid::QC_SSCD.as_bytes())),
            tlv(
                0x30,
                &[tlv(6, oid::QC_TYPE.as_bytes()), tlv(0x30, &tlv(6, kind))].concat(),
            ),
        ]
        .concat(),
    );
    let extensions = tlv(
        0xa3,
        &tlv(
            0x30,
            &[
                extension(oid::KEY_USAGE, &tlv(3, &[7, 0x80])),
                extension(oid::QC_STATEMENTS, &statements),
                extension(
                    oid::CERTIFICATE_POLICIES,
                    &tlv(0x30, &tlv(0x30, &tlv(6, &[42, 3]))),
                ),
                extension(oid::EXT_KEY_USAGE, &tlv(0x30, &tlv(6, &[42, 4]))),
            ]
            .concat(),
        ),
    );
    let tbs = tlv(
        0x30,
        &[
            vec![0xa0, 3, 2, 1, 2, 2, 1, 7],
            algorithm.clone(),
            issuer,
            tlv(
                0x30,
                &[tlv(0x17, b"250101000000Z"), tlv(0x17, b"260101000000Z")].concat(),
            ),
            subject,
            key,
            extensions,
        ]
        .concat(),
    );
    tlv(0x30, &[tbs, algorithm, tlv(3, &[0, 1])].concat())
}
