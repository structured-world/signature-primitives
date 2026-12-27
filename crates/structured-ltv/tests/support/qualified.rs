//! Public-API fixture with distinct issuance, proof and validation instants.
use structured_ltv::{
    pki::status::{ExpiryEvidence, Status as RevocationStatus},
    validation::{
        Anchor, Chain, Changes, Context, ETSI_TS_119_312_V2_1_1, Element, Elements, Facts, Format,
        Order, Path, Recognition, Reference, Requirements, Signer, Time, Value,
        long_term::{Inputs, Object, RetryCause, Signature, Validity, ValidityModel},
        qualified::{
            At, CertificatePurpose, Device, Evidence, Legislation, PathOrigin, Process, Rules,
            Service, Status, StatusSource,
        },
    },
};
use structured_pkix::temporal::{Instant, LeapTable};

pub const fn at(seconds: i64) -> Instant {
    match Instant::new(seconds, 0) {
        Some(at) => at,
        None => panic!("whole second"),
    }
}
pub const CERT: Object = Object(1);
pub const ISSUANCE: Instant = at(10_000);
pub const BEST: Instant = at(100_000);
pub const NOW: Instant = at(120_000);
pub const POLICY: Requirements<'static> = Requirements {
    crypto: ETSI_TS_119_312_V2_1_1,
    elements: Elements::NONE,
    timestamp_delay: None,
};
pub const PATH: Path<'static> = Path {
    chain: Chain::Valid,
    anchor: Anchor {
        current: Recognition::Recognized,
        over_interval: Recognition::Mixed,
    },
    authorities: &[],
    materials: &[],
    revocation_issuers: &[],
    revocation_retry: None,
};
pub fn facts() -> Facts<'static> {
    Facts {
        format: Format::Conformant,
        context: Context::Ready,
        signer: Some(Signer {
            not_before: ISSUANCE,
            not_after: at(200_000),
            expiry_evidence: ExpiryEvidence::CaAssuranceAtSigning,
            revocation: RevocationStatus::NotRevoked {
                basis: 0,
                later: None,
            },
        }),
        references: &[Reference::Intact],
        value: Value::Verified,
        materials: &[],
        signed_attribute_materials: &[],
        elements: Elements::NONE.with(Element::SigningCertificate),
        time: Time {
            after: None,
            before: Some(BEST),
        },
        content_timestamp: None,
        paths: &[PATH],
        truncated: false,
        order: Order::Coherent,
        signature_timestamp: true,
        signature_timestamps: &[],
        claimed_signing_time: Some(at(99_000)),
        utc: None,
        changes: Changes::NotApplicable,
        now: NOW,
    }
}
pub fn inputs<'a>(facts: &'a Facts<'a>) -> Inputs<'a> {
    Inputs {
        object_count: 6,
        present: &[Object(0), CERT, Object(2), Object(3), Object(4), Object(5)],
        initial: &[],
        current: facts,
        signature: Signature {
            value: Object(0),
            validity: Validity {
                not_before: ISSUANCE,
                not_after: at(200_000),
            },
            candidates: &[],
            model: ValidityModel::Shell,
            revoked_ca_at: None,
            revocations: &[],
            affected_crypto: &[],
            retry: RetryCause::Other,
        },
        records: &[],
        timestamps: &[],
        has_long_term_attributes: false,
        require_long_term_attributes: false,
    }
}
pub fn evidence<'a>(utc: &'a LeapTable<'a>) -> Evidence<'a> {
    Evidence {
        certificate: Some(CERT),
        service: Some(At {
            certificate: CERT,
            time: ISSUANCE,
            result: Process::Passed(Service {
                identity: Object(2),
                origin: PathOrigin::Current,
                path: 0,
            }),
        }),
        qc: Some(At {
            certificate: CERT,
            time: BEST,
            result: Process::Passed(CertificatePurpose::Signature),
        }),
        qscd: Some(At {
            certificate: CERT,
            time: BEST,
            result: Process::Passed(Device::Qualified),
        }),
        status: Some(Status {
            object: Object(3),
            certificate: CERT,
            source: StatusSource::Ocsp,
            issued: at(100_001),
            next_update: None,
        }),
        utc: Some(utc),
        legislation: Legislation::Eidas,
        rules: Rules::Etsi("2.1.1"),
        identity: None,
        pseudonym: None,
        signed_data: &[Object(4)],
        signed_attributes: &[Object(5)],
        unsigned_attributes: &[],
        times: &[],
        format_warnings: &[],
        unsupported_suites: &[],
        security_warnings: &[],
        additional: &[],
    }
}
