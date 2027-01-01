//! Public report catalogue and mapping boundaries.
#[path = "support/report.rs"]
mod fixture;

use fixture::*;
use std::sync::Arc;
use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
use structured_ltv::{
    report::*,
    validation::{Retry, SubIndication as Sub, long_term::Decision},
};
use structured_pkix::{crl::Reason, temporal::Instant};

#[test]
fn malformed_signature_does_not_require_a_fabricated_digest() {
    // §4.3.3.1 permits omitting identification for FORMAT_FAILURE.
    let budget = work(1 << 20, usize::MAX);
    let signatures = [Signature {
        decision: Decision::Finding(Sub::FormatFailure),
        identification: None,
        ..SIGNATURE
    }];
    let report = build(&[], &signatures, &[], &budget).unwrap();
    assert_eq!(
        report.signatures()[0].status.sub,
        Some("urn:etsi:019102:subindication:FORMAT_FAILURE")
    );
    let ordinary = Signature {
        identification: None,
        ..SIGNATURE
    };
    assert!(matches!(
        build(&[], &[ordinary], &[], &budget),
        Err(Error::Identification(_))
    ));
    let broken = Signature {
        identification: Some(Identification {
            dtbsr: Digest {
                algorithm: "",
                value: &[],
            },
            ..SIGNATURE.identification.unwrap()
        }),
        ..signatures[0]
    };
    assert!(matches!(
        build(&[], &[broken], &[], &budget),
        Err(Error::Identification(_))
    ));
    let nested = Signature {
        source: SECOND,
        nested_object: Some(STAMP),
        ..ordinary
    };
    let both = [SIGNATURE, nested];
    assert!(build(&[TOKEN], &both, &[], &budget).is_ok());
    let crypto = Reference {
        role: Role::Crypto {
            algorithm: DIGEST.algorithm,
            secure: true,
            not_after: None,
        },
        targets: &[SECOND],
        ..LINK
    };
    assert!(matches!(
        build(&[TOKEN], &both, &[crypto], &budget),
        Err(Error::WrongType(_))
    ));
}

fn work(bytes: usize, units: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(bytes, units)))
}

#[test]
fn shared_values_keep_every_source_and_signature() {
    // Equal bytes of the same kind share an entry. Neither an equal hash,
    // a retrieval URI, nor the same ordinal in a new revision is identity.
    let budget = work(1 << 20, usize::MAX);
    let repeat = source(2, 1, 1);
    let revised = source(1, 2, 1);
    let objects = [
        CERTIFICATE,
        Object {
            source: repeat,
            representations: &[
                Representation::Base64(b"certificate"),
                Representation::Digest(DIGEST),
            ],
            ..CERTIFICATE
        },
        Object {
            source: revised,
            representations: &[Representation::Direct(b"changed")],
            ..CERTIFICATE
        },
        Object {
            source: CRL,
            kind: Kind::Crl,
            ..CERTIFICATE
        },
        TOKEN,
        Object {
            source: source(2, 1, 5),
            ..TOKEN
        },
        Object {
            source: source(2, 1, 6),
            representations: &[Representation::Uri("urn:test")],
            ..TOKEN
        },
        Object {
            source: source(2, 1, 7),
            representations: &[Representation::Uri("urn:test")],
            ..TOKEN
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
            targets: &[repeat],
            ..LINK
        },
    ];
    let report = build(&objects, &signatures, &links, &budget).unwrap();
    assert_eq!(report.objects().len(), objects.len() - 1);
    assert_eq!(report.occurrences().len(), objects.len());
    let first = report.id(CERT, &budget).unwrap().unwrap();
    assert_eq!(report.id(repeat, &budget).unwrap(), Some(first));
    assert_ne!(report.id(revised, &budget).unwrap(), Some(first));
    assert_ne!(report.id(CRL, &budget).unwrap(), Some(first));
    assert_eq!(report.id(source(1, 3, 1), &budget).unwrap(), None);
    assert_eq!(report.targets(0), Some([first].as_slice()));
    assert_eq!(report.targets(1), report.targets(0));
    assert_eq!(report.targets(2), None);
    let mut ids = std::collections::BTreeSet::new();
    for id in report
        .objects()
        .iter()
        .map(|o| o.id)
        .chain(report.signatures().iter().map(|s| s.id))
    {
        let name = id.to_string();
        assert!(name.starts_with("vo") || name.starts_with("sig"));
        assert!(ids.insert(name));
    }
    assert_eq!(report.links()[1].from, report.signatures()[1].id);
}

#[test]
fn proof_origins_and_nested_reports_use_the_main_catalogue() {
    // A later occurrence can contribute the earliest proof. Nested reports
    // and provisioning resolve the same IDs without flattening signatures.
    let budget = work(1 << 20, usize::MAX);
    let early = Proof {
        time: Instant::new(80, 1).unwrap(),
        origin: Origin::Provided,
        essential: Some(STAMP),
    };
    let late = Proof {
        time: Instant::new(90, 0).unwrap(),
        origin: Origin::Policy,
        essential: None,
    };
    let objects = [
        Object {
            proofs: &[late],
            ..CERTIFICATE
        },
        Object {
            source: source(2, 1, 1),
            proofs: &[early, late],
            ..CERTIFICATE
        },
        TOKEN,
        LIST,
    ];
    let signatures = [
        Signature {
            best: Some(early),
            ..SIGNATURE
        },
        Signature {
            source: SECOND,
            nested_object: Some(STAMP),
            decision: Decision::Finding(Sub::HashFailure),
            ..SIGNATURE
        },
    ];
    let targets = [CERT, SIG, CRL, CERT];
    let refs = [
        Reference {
            from: STAMP,
            role: Role::Provision { time: early.time },
            targets: &targets,
        },
        Reference {
            from: SECOND,
            role: Role::Related,
            targets: &[CRL],
        },
    ];
    let report = build(&objects, &signatures, &refs, &budget).unwrap();
    let proof = report.objects()[0].earliest.unwrap();
    assert_eq!(proof.time, early.time);
    assert_eq!(proof.origin, Origin::Provided);
    assert_eq!(proof.essential, report.id(STAMP, &budget).unwrap());
    assert_eq!(report.signatures()[0].best, Some(proof));
    assert_eq!(report.signatures()[1].nested_object, proof.essential);
    assert_eq!(
        report.signatures()[1].status.main,
        "urn:etsi:019102:mainindication:failed"
    );
    for (&source, &id) in targets.iter().zip(report.targets(0).unwrap()) {
        assert_eq!(report.id(source, &budget).unwrap(), Some(id));
    }
}

#[test]
fn required_evidence_is_typed_and_ordered() {
    // A revocation claim needs the certificate and UTC time. An insecure
    // algorithm finding cannot be satisfied by an unrelated secure suite.
    let budget = work(1 << 20, usize::MAX);
    let key = source(3, 1, 1);
    let objects = [
        CERTIFICATE,
        LIST,
        Object {
            source: key,
            kind: Kind::PublicKey,
            signed: false,
            ..CERTIFICATE
        },
    ];
    let signatures = [Signature {
        decision: Decision::Finding(Sub::Revoked),
        additional: &[Sub::CryptoConstraintsFailure],
        ..SIGNATURE
    }];
    let links = [
        Reference {
            role: Role::Chain,
            targets: &[CERT, key],
            ..LINK
        },
        Reference {
            role: Role::Revocation {
                time: Instant::new(10, 0).unwrap(),
                reason: Some(Reason::KeyCompromise),
            },
            targets: &[CERT, CRL],
            ..LINK
        },
        Reference {
            role: Role::Crypto {
                algorithm: DIGEST.algorithm,
                secure: false,
                not_after: None,
            },
            targets: &[SIG],
            ..LINK
        },
    ];
    let report = build(&objects, &signatures, &links, &budget).unwrap();
    assert_eq!(
        report.targets(1).unwrap()[1],
        report.id(CRL, &budget).unwrap().unwrap()
    );
    assert_eq!(report.targets(2).unwrap()[0], report.signatures()[0].id);
    for subset in [&links[..1], &links[..2], &links[2..]] {
        assert!(
            matches!(build(&objects,&signatures,subset,&budget), Err(Error::MissingEvidence(source)) if source == SIG)
        );
    }
    for wrong in [
        Reference {
            targets: &[CRL],
            ..LINK
        },
        Reference {
            targets: &[key, CERT],
            ..links[0]
        },
        Reference {
            targets: &[CERT, key],
            ..links[1]
        },
        Reference {
            targets: &[key],
            ..links[2]
        },
    ] {
        assert!(matches!(
            build(&objects, &signatures, &[wrong], &budget),
            Err(Error::WrongType(_))
        ));
    }
}

#[test]
fn malformed_or_dangling_inputs_never_publish_partial_results() {
    // Reject duplicate declarations, missing targets and contradictory
    // representations before exposing any report-local ID.
    let budget = work(1 << 20, usize::MAX);
    let signatures = [SIGNATURE];
    let conflicting = Object {
        source: source(2, 1, 1),
        signed: false,
        ..CERTIFICATE
    };
    assert!(
        matches!(build(&[CERTIFICATE, conflicting], &signatures, &[], &budget),
        Err(Error::Representation(source)) if source == conflicting.source)
    );
    assert!(matches!(
        build(&[], &[], &[], &budget),
        Err(Error::MissingSignature)
    ));
    assert!(matches!(
        build(&[CERTIFICATE, CERTIFICATE], &signatures, &[], &budget),
        Err(Error::Duplicate(_))
    ));
    assert!(matches!(
        build(
            &[CERTIFICATE],
            &signatures,
            &[Reference {
                targets: &[source(1, 2, 1)],
                ..LINK
            }],
            &budget
        ),
        Err(Error::Missing(_))
    ));
    assert!(matches!(
        build(
            &[CERTIFICATE],
            &signatures,
            &[Reference {
                targets: &[],
                ..LINK
            }],
            &budget
        ),
        Err(Error::InvalidReference(_))
    ));
    for representations in [
        &[][..],
        &[Representation::Uri("")],
        &[Representation::Direct(b"a"), Representation::Base64(b"b")],
    ] {
        assert!(matches!(
            build(
                &[Object {
                    representations,
                    ..CERTIFICATE
                }],
                &signatures,
                &[],
                &budget
            ),
            Err(Error::Representation(_))
        ));
    }
    assert_eq!(budget.used(), 0);
}

#[test]
fn budget_is_exact_and_retained_until_drop() {
    // One top-level signature excludes seed-dependent candidate comparisons.
    // A later source lookup must still admit its own work.
    let signatures = [SIGNATURE];
    let baseline = work(1 << 20, usize::MAX);
    let report = build(&[], &signatures, &[], &baseline).unwrap();
    let units = baseline.work_used();
    assert!(baseline.used() > 0);
    assert_eq!(report.id(SIG, &work(0, 0)), Err(MemoryError::WorkExceeded));
    drop(report);
    assert_eq!(baseline.used(), 0);
    let exact = work(1 << 20, units);
    drop(build(&[], &signatures, &[], &exact).unwrap());
    assert_eq!(exact.work_used(), units);
    assert_eq!(exact.used(), 0);
    let short = work(1 << 20, units - 1);
    assert!(matches!(
        build(&[], &signatures, &[], &short),
        Err(Error::Resource(MemoryError::WorkExceeded))
    ));
    assert_eq!(short.used(), 0);

    // The full catalogue must release its storage even when admission
    // fails partway through construction. Later probes can cost extra work.
    let objects = [CERTIFICATE, LIST, TOKEN];
    let links = [LINK];
    let full = work(1 << 20, usize::MAX);
    let report = build(&objects, &signatures, &links, &full).unwrap();
    assert!(full.used() > 0);
    assert_eq!(report.id(CERT, &work(0, 0)), Err(MemoryError::WorkExceeded));
    drop(report);
    assert_eq!(full.used(), 0);
    for (bytes, cost) in [(0, usize::MAX), (1 << 20, units)] {
        let short = work(bytes, cost);
        assert!(matches!(
            build(&objects, &signatures, &links, &short),
            Err(Error::Resource(_))
        ));
        assert_eq!(short.used(), 0);
    }
}

#[test]
fn vocabulary_preserves_context_and_unlisted_reasons() {
    // Table 2 predates two EN findings. Preserve their reason without
    // inventing a registered URI for them.
    assert_eq!(
        Kind::Ocsp.uri(),
        "urn:etsi:019102:validationObject:OCSPResponse"
    );
    assert_eq!(
        Kind::EvidenceRecord.uri(),
        "urn:etsi:019102:validationObject:evidencerecord"
    );
    assert_eq!(
        Origin::Validation.uri(),
        "urn:etsi:019102:poetype:validation"
    );
    assert_eq!(
        revocation_reason(Reason::AuthorityCompromise),
        "urn:etsi:019102:revocationReason:cACompromise"
    );
    assert_eq!(
        sub_indication(Sub::SigCryptoFailure),
        "urn:etsi:019102:subindication:SIG_CRYPTO_FAILURE"
    );
    assert_eq!(
        status(Decision::Passed, true).main,
        "urn:etsi:019102:mainindication:passed"
    );
    assert_eq!(
        status(Decision::Passed, false).main,
        "urn:etsi:019102:mainindication:total-passed"
    );
    let finding = Decision::Finding(Sub::OutOfBoundsNotRevoked);
    let mapped = status(finding, false);
    assert_eq!(mapped.decision, finding);
    assert_eq!(mapped.retry, Some(Retry::ProofOfExistence));
    assert_eq!(mapped.sub, Some("urn:etsi:019102:subindication:CUSTOM"));
}
