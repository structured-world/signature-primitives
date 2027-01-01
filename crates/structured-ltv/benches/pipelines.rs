//! Release-mode microbenchmarks for common validation operations.
//! Run with `cargo bench -p structured-ltv --bench pipelines`.

#[path = "../tests/support/qualified.rs"]
mod fixture;
#[path = "../tests/support/report.rs"]
mod report_fixture;
#[path = "../tests/support/trusted_list.rs"]
mod trust_fixture;

use sha2::{Digest as _, Sha256};
use std::{hint::black_box, sync::Arc, time::Instant as Clock};
use structured_asn1::{
    Encoding, Limits, Parser,
    digest::{Digest, Resolution},
    length::DerLength,
    memory::{Memory, MemoryAccount, MemoryError, Work},
};
use structured_cms::{
    digest::{DigestBatch, SingleDigest},
    provider::ProviderSession,
};
use structured_ltv::{
    pki::status::{ExpiryEvidence, Status},
    validation::{
        Anchor, Chain, Changes, Context, ETSI_TS_119_312_V2_1_1, Elements, Facts, Format, Order,
        Path, Recognition, Reference, Requirements, Signer, Time, Value, validate,
    },
};
use structured_pkix::{crl::CertificateList, temporal::Instant};

fn measure(label: &str, iterations: u32, mut operation: impl FnMut()) {
    measure_with_setup(label, iterations, || (), |()| operation());
}

// Prepare consumed inputs outside the timed interval, once per batch.
fn measure_with_setup<T>(
    label: &str,
    iterations: u32,
    mut setup: impl FnMut() -> T,
    mut operation: impl FnMut(&mut T),
) {
    const SAMPLES: usize = 61;
    let mut warmup = setup();
    for _ in 0..iterations {
        operation(&mut warmup);
    }
    let mut samples = [0.0; SAMPLES];
    for sample in &mut samples {
        let mut batch = setup();
        let start = Clock::now();
        for _ in 0..iterations {
            operation(&mut batch);
        }
        *sample = start.elapsed().as_secs_f64() * 1e9 / f64::from(iterations);
    }
    samples.sort_unstable_by(f64::total_cmp);
    println!(
        "{label}: p50 {:.2} ns/op, p95 {:.2} ns/op (batches of {iterations})",
        samples[SAMPLES / 2],
        samples[(SAMPLES - 1) * 95 / 100]
    );
}

fn lengths(memory: &Memory) {
    let mut value = vec![0x04, 0x82, 0x01, 0x00];
    value.resize(260, 0xa5);
    let parser = Parser::new(
        Encoding::Der,
        Limits {
            max_work: u64::MAX,
            ..Limits::default()
        },
        memory.clone(),
    );
    measure("asn1/two-octet-length", 4096, || {
        let mut reader = parser.read(black_box(&value), 0).unwrap();
        black_box(reader.next_element().unwrap().unwrap().contents());
    });
}

fn tlv(tag: u8, bytes: &[u8]) -> Vec<u8> {
    let mut output = vec![tag];
    output.extend_from_slice(DerLength::new(bytes.len() as u64).as_bytes());
    output.extend_from_slice(bytes);
    output
}

fn crl_fixture(extra_extensions: u8) -> Vec<u8> {
    let algorithm = tlv(0x30, &tlv(0x06, &[42, 134, 72, 206, 61, 4, 3, 2]));
    let name = tlv(
        0x30,
        &tlv(0x31, &tlv(0x30, b"\x06\x03\x55\x04\x03\x0c\x01R")),
    );
    let mut extensions = Vec::new();
    for i in 0..extra_extensions {
        extensions.extend(tlv(0x30, &[6, 3, 42, 3, i, 4, 2, 5, 0]));
    }
    // A synthetic noncritical IDP exercises lookup through the complete
    // catalogue. This benchmark measures no authentication or signature math.
    extensions.extend(tlv(0x30, b"\x06\x03\x55\x1d\x1c\x04\x02\x30\x00"));
    let tbs = tlv(
        0x30,
        &[
            tlv(2, &[1]),
            algorithm.clone(),
            name,
            tlv(0x17, b"250104000000Z"),
            tlv(0xa0, &tlv(0x30, &extensions)),
        ]
        .concat(),
    );
    tlv(0x30, &[tbs, algorithm, tlv(3, &[0, 1])].concat())
}

fn crl_access(memory: &Memory) {
    let parser = Parser::new(
        Encoding::Der,
        Limits {
            max_work: u64::MAX,
            ..Limits::default()
        },
        memory.clone(),
    );
    for extra in [0, 32] {
        let bytes = crl_fixture(extra);
        let list = CertificateList::read(&parser, &bytes, 0).unwrap();
        let label = format!("pkix/idp-lookup/{}", extra + 1);
        measure(&label, 4096, || {
            black_box(
                black_box(&list)
                    .noncritical_issuing_distribution_point(memory)
                    .unwrap(),
            );
        });
        let label = format!("pkix/crl-read/{}", extra + 1);
        measure(&label, 512, || {
            let parser = Parser::der(memory.clone());
            black_box(CertificateList::read(&parser, black_box(&bytes), 0).unwrap());
        });
    }
}

struct Hash;
impl Digest<'_> for Hash {
    type Identity = ();
    type State = Sha256;
    type Output = [u8; 32];
    type Error = MemoryError;

    fn width(&self, (): &()) -> Option<usize> {
        Some(32)
    }
    fn compare<W: Work>(
        &self,
        (): &(),
        (): &(),
        work: &W,
    ) -> Result<std::cmp::Ordering, MemoryError> {
        work.charge_work(1)?;
        Ok(std::cmp::Ordering::Equal)
    }
    fn start<W: Work>(&self, (): &(), work: &W) -> Result<Resolution<Sha256>, MemoryError> {
        work.charge_work(1)?;
        Ok(Resolution::Supported(Sha256::new()))
    }
    fn update<W: Work>(
        &self,
        state: &mut Sha256,
        bytes: &[u8],
        work: &W,
    ) -> Result<(), MemoryError> {
        work.charge_work(bytes.len() as u64)?;
        state.update(bytes);
        Ok(())
    }
    fn finish<W: Work>(&self, state: Sha256, work: &W) -> Result<Self::Output, MemoryError> {
        work.charge_work(64)?;
        Ok(state.finalize().into())
    }
    fn matches<W: Work>(
        &self,
        (): &(),
        output: &Self::Output,
        expected: &[u8],
        work: &W,
    ) -> Result<bool, MemoryError> {
        work.charge_work(32)?;
        Ok(output == expected)
    }
}

fn digest_batches(memory: &Memory) {
    let provider = ProviderSession::new(Hash);
    for count in [1, 4] {
        let label = format!("cms/prepare/{count}");
        measure(&label, 4096, || {
            let mut identities = memory.vector();
            for _ in 0..count {
                identities.try_push(()).unwrap();
            }
            black_box(
                DigestBatch::prepare(&provider, black_box(identities), memory, "bench", 0).unwrap(),
            );
        });
    }
}

fn digest_single(memory: &Memory) {
    let provider = ProviderSession::new(Hash);
    let data = [0x5a; 4096];
    for length in [64, 4096] {
        let bytes = &data[..length];
        measure(&format!("cms/one/batch/{length}"), 4096, || {
            let mut identities = memory.vector();
            identities.try_push(()).unwrap();
            let memo = DigestBatch::prepare(&provider, identities, memory, "bench", 0)
                .unwrap()
                .run(&mut [black_box(bytes)], memory)
                .unwrap();
            black_box(memo.for_request(0, memory).unwrap().unwrap().as_bytes());
        });
        measure(&format!("cms/one/direct/{length}"), 4096, || {
            let output = SingleDigest::prepare(&provider, (), memory, "bench", 0)
                .unwrap()
                .run(&mut [black_box(bytes)], memory)
                .unwrap();
            black_box(output.as_bytes());
        });
    }
}

fn validate_paths(memory: &Memory) {
    let now = Instant::new(1000, 0).unwrap();
    let policy = Requirements {
        crypto: ETSI_TS_119_312_V2_1_1,
        elements: Elements::NONE,
        timestamp_delay: None,
    };
    let anchor = Anchor {
        current: Recognition::Recognized,
        over_interval: Recognition::Recognized,
    };
    let ordinary = Path {
        chain: Chain::Valid,
        anchor,
        authorities: &[],
        materials: &[],
        revocation_issuers: &[],
        revocation_retry: None,
    };
    let mut paths = [ordinary; 64];
    for scenario in [0, 1, 2] {
        let paths = match scenario {
            0 => &paths[..1],
            1 => &paths[..],
            _ => {
                paths[63].chain = Chain::DirectTrust;
                &paths[..]
            }
        };
        let facts = Facts {
            format: Format::Conformant,
            context: Context::Ready,
            signer: Some(Signer {
                not_before: Instant::new(500, 0).unwrap(),
                not_after: Instant::new(2000, 0).unwrap(),
                revocation: Status::NotRevoked {
                    basis: 0,
                    later: None,
                },
                expiry_evidence: ExpiryEvidence::Unestablished,
            }),
            references: &[Reference::Intact],
            value: Value::Verified,
            materials: &[],
            signed_attribute_materials: &[],
            elements: Elements::NONE,
            time: Time {
                after: None,
                before: None,
            },
            content_timestamp: None,
            paths,
            truncated: false,
            order: Order::Coherent,
            signature_timestamp: false,
            signature_timestamps: &[],
            claimed_signing_time: None,
            utc: None,
            changes: Changes::NotApplicable,
            now,
        };
        let label = ["ltv/one-path", "ltv/64-ordinary", "ltv/64-last-direct"][scenario];
        measure(label, 4096, || {
            black_box(validate(black_box(&facts), black_box(&policy), memory).unwrap());
        });
    }
}

fn measure_prepared(
    memory: &Memory,
    inputs: &structured_ltv::validation::long_term::Inputs<'_>,
    evidence: &structured_ltv::validation::qualified::Evidence<'_>,
) {
    use structured_ltv::validation::qualified::{Profile, prepare};
    let profile = Profile::RealTimeRequired;
    let policy = fixture::POLICY;
    let start = || {
        prepare(
            black_box(profile),
            black_box(inputs),
            black_box(evidence.certificate),
            black_box(policy),
            memory,
        )
        .unwrap()
    };
    measure("qualified/prepare", 4096, || {
        black_box(start());
    });
    let prepared = start();
    measure("qualified/Prepared::lookup", 32_768, || {
        black_box(black_box(&prepared).lookup());
    });
    measure_with_setup(
        "qualified/Prepared::finish",
        4096,
        || (0..4096).map(|_| start()).collect::<Vec<_>>().into_iter(),
        |batch| {
            black_box(
                black_box(batch.next().unwrap())
                    .finish(black_box(evidence))
                    .unwrap(),
            );
        },
    );
    measure("qualified/prepare-lookup-finish", 4096, || {
        let prepared = start();
        black_box(prepared.lookup());
        black_box(prepared.finish(black_box(evidence)).unwrap());
    });
}

fn qualified_signatures(memory: &Memory) {
    use structured_ltv::validation::{
        long_term::Proof,
        qualified::{CertificatePurpose, Outcome, Profile, Qualified, assess},
    };
    use structured_pkix::temporal::{LeapTable, Transition};

    let profile = Profile::RealTimeRequired;
    let policy = fixture::POLICY;
    measure("qualified/Profile::oid", 32_768, || {
        black_box(black_box(profile).oid());
    });
    measure("qualified/Profile::max_freshness_seconds", 32_768, || {
        black_box(black_box(profile).max_freshness_seconds());
    });
    measure("qualified/Profile::requirements", 32_768, || {
        black_box(black_box(profile).requirements(black_box(policy)));
    });
    measure("qualified/Qualified::oid", 32_768, || {
        black_box(black_box(Qualified::Seal).oid());
    });
    let entries = [Transition::new(1_483_228_800, 1)];
    let utc = LeapTable::new(0, 1_500_000_000, &entries).unwrap();
    measure("temporal/LeapTable::elapsed_nanos", 32_768, || {
        black_box(
            utc.elapsed_nanos(black_box(fixture::BEST), black_box(fixture::NOW))
                .unwrap(),
        );
    });
    let facts = fixture::facts();
    let mut inputs = fixture::inputs(&facts);
    let mut evidence = fixture::evidence(&utc);
    measure_prepared(memory, &inputs, &evidence);
    let proofs = [Proof {
        object: inputs.signature.value,
        at: fixture::BEST,
    }];
    for (label, profile, expected, historical) in [
        (
            "qualified/assess/QES",
            profile,
            Some(Qualified::Signature),
            false,
        ),
        (
            "qualified/assess/QSeal",
            Profile::RealTimeNotRequired,
            Some(Qualified::Seal),
            false,
        ),
        (
            "qualified/assess/long-term",
            profile,
            Some(Qualified::Seal),
            true,
        ),
        ("qualified/assess/missing-QC", profile, None, false),
    ] {
        match expected {
            Some(Qualified::Signature) => {}
            Some(Qualified::Seal) => {
                evidence.qc.as_mut().unwrap().result =
                    structured_ltv::validation::qualified::Process::Passed(
                        CertificatePurpose::Seal,
                    );
            }
            None => evidence.qc = None,
        }
        inputs.has_long_term_attributes = historical;
        inputs.require_long_term_attributes = historical;
        inputs.initial = if historical { &proofs } else { &[] };
        let run = || {
            assess(
                black_box(profile),
                black_box(&inputs),
                black_box(&evidence),
                black_box(policy),
                memory,
            )
            .unwrap()
        };
        let outcome = run().outcome;
        match expected {
            Some(kind) => assert_eq!(outcome, Outcome::Suitable(kind)),
            None => assert!(matches!(outcome, Outcome::Indeterminate(_))),
        }
        measure(label, 4096, || {
            black_box(run());
        });
    }
}

fn validation_report(memory: &Memory) {
    use report_fixture::{CERT, CERTIFICATE, LINK, LIST, SECOND, SIGNATURE, TOKEN, source};
    use std::fmt::Write as _;
    use structured_ltv::{
        report::{
            Kind, Object, Origin, Reference, Signature, build, revocation_reason, status,
            sub_indication,
        },
        validation::{SubIndication, long_term::Decision},
    };
    use structured_pkix::crl::Reason;

    let objects = [
        CERTIFICATE,
        LIST,
        TOKEN,
        Object {
            source: source(2, 1, 1),
            ..CERTIFICATE
        },
    ];
    let signatures = [
        SIGNATURE,
        Signature {
            source: SECOND,
            ..SIGNATURE
        },
    ];
    let links = [
        LINK,
        Reference {
            from: SECOND,
            targets: &[objects[3].source],
            ..LINK
        },
    ];
    let make = || {
        build(
            black_box(&objects),
            black_box(&signatures),
            black_box(&links),
            memory,
        )
        .unwrap()
    };
    let report = make();
    assert_eq!(report.objects().len(), 3);
    measure("report/build/two-signatures", 1024, || {
        black_box(make());
    });
    let repeated: [Object<'_>; 64] = core::array::from_fn(|i| Object {
        source: source(3, 1, i),
        ..CERTIFICATE
    });
    measure("report/build/64-repeated", 128, || {
        black_box(build(black_box(&repeated), &signatures, &[], memory).unwrap());
    });
    measure("report/objects", 32_768, || {
        black_box(black_box(&report).objects());
    });
    measure("report/occurrences", 32_768, || {
        black_box(black_box(&report).occurrences());
    });
    measure("report/signatures", 32_768, || {
        black_box(black_box(&report).signatures());
    });
    measure("report/links", 32_768, || {
        black_box(black_box(&report).links());
    });
    measure("report/targets", 32_768, || {
        black_box(black_box(&report).targets(black_box(1)));
    });
    measure("report/id", 4096, || {
        black_box(report.id(black_box(CERT), memory).unwrap());
    });
    let mut buffer = String::with_capacity(32);
    let id = report.objects()[0].id;
    measure("report/Id::fmt", 4096, || {
        buffer.clear();
        write!(&mut buffer, "{}", black_box(id)).unwrap();
        black_box(&buffer);
    });
    measure("report/Kind::uri", 32_768, || {
        black_box(black_box(Kind::Ocsp).uri());
    });
    measure("report/Origin::uri", 32_768, || {
        black_box(black_box(Origin::Validation).uri());
    });
    let sub = SubIndication::TryLater;
    measure("report/status", 32_768, || {
        black_box(status(black_box(Decision::Finding(sub)), black_box(false)));
    });
    measure("report/sub_indication", 32_768, || {
        black_box(sub_indication(black_box(sub)));
    });
    measure("report/revocation_reason", 32_768, || {
        black_box(revocation_reason(black_box(Reason::KeyCompromise)));
    });
}

fn trusted_lists(memory: &Memory) {
    use structured_ltv::validation::trusted_list::{
        CA_QC, CertificateFacts, Entry, List, Rule, State, applies, determine, services,
    };
    use structured_pkix::{Certificate, oid};
    use trust_fixture::{BEST, CERT, CONDITIONS, ENTRY, FACTS, LOOKUP, STATE, certificate};

    let bytes = certificate(oid::QCT_ESIGN.as_bytes());
    let parser = Parser::new(
        Encoding::Der,
        Limits {
            max_work: u64::MAX,
            ..Limits::default()
        },
        memory.clone(),
    );
    let cert = Certificate::read(&parser, &bytes, 0).unwrap();
    let statements = cert
        .tbs()
        .extensions()
        .qc_statements(memory)
        .unwrap()
        .unwrap();
    measure("pkix/types-with-count", 2048, || {
        black_box(black_box(&statements).types_with_count(memory).unwrap());
    });
    measure("trusted-list/read", 512, || {
        black_box(CertificateFacts::read(CERT, black_box(&cert), memory).unwrap());
    });
    let decoded = CertificateFacts::read(CERT, &cert, memory).unwrap();
    measure("trusted-list/facts", 8192, || {
        black_box(black_box(&decoded).facts());
    });
    let facts = decoded.facts();
    measure("trusted-list/applies", 4096, || {
        black_box(applies(black_box(CONDITIONS), &facts, memory).unwrap());
    });
    let rules = [Rule {
        source: STATE.source,
        critical: false,
        conditions: CONDITIONS,
        qualifiers: &["http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCWithQSCD"],
    }];
    let entries = [Entry {
        current: State {
            start: BEST,
            qualifications: &rules,
            ..STATE
        },
        history: &[STATE],
        ..ENTRY
    }];
    let list = List {
        country: "EL",
        territories: &["EL"],
        entries: &entries,
    };
    measure("trusted-list/services", 4096, || {
        black_box(services(black_box(&list), CERT, CA_QC, BEST, memory).unwrap());
    });
    let found = services(&list, CERT, CA_QC, BEST, memory).unwrap();
    measure("trusted-list/select", 8192, || {
        black_box(black_box(&found).select(LOOKUP.path, memory).unwrap());
    });
    measure("trusted-list/determine/two-instants", 1024, || {
        black_box(determine(black_box(&list), &facts, LOOKUP, memory).unwrap());
    });
    let same = structured_ltv::validation::qualified::Lookup {
        best_signature_time: FACTS.not_before,
        ..LOOKUP
    };
    measure("trusted-list/determine/same-instant", 2048, || {
        black_box(determine(black_box(&list), &facts, same, memory).unwrap());
    });
}

fn main() {
    let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 24, usize::MAX)));
    trusted_lists(&memory);
    lengths(&memory);
    crl_access(&memory);
    validate_paths(&memory);
    qualified_signatures(&memory);
    validation_report(&memory);
    digest_batches(&memory);
    digest_single(&memory);
}
