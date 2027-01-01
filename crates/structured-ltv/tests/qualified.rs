//! Public technical applicability and historical evidence boundaries.
#[path = "support/qualified.rs"]
mod fixture;
use fixture::*;
use std::sync::Arc;
use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
use structured_ltv::validation::{
    Chain, Element, Elements, Indication, Reference, SubIndication, Value,
    long_term::{
        self, Candidate, Member, Object, Proof, Revocation, RevocationCheck, RevocationData,
        Validity,
    },
    qualified::*,
};
use structured_pkix::temporal::{Instant, LeapTable};

fn memory(work: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(0, work)))
}
fn run<'a>(
    profile: Profile,
    input: &'a long_term::Inputs<'a>,
    evidence: &'a Evidence<'a>,
) -> Report<'a, Memory> {
    let work = Memory::new(Arc::new(MemoryAccount::new(1 << 20, 1_000_000)));
    assess(profile, input, evidence, POLICY, &work).unwrap()
}

#[test]
fn profiles_and_types_match_annex_a() {
    // The policy and signature type branches are distinct OID subtrees.
    assert!(SCOPE.contains("Directive 1999/93/EC"));
    assert!(SCOPE.contains("Regulation (EU) No 910/2014"));
    let prefix = [4, 0, 139, 217, 108, 1];
    for (profile, code, age) in [
        (Profile::RealTimeRequired, 1, 86_400),
        (Profile::RealTimeNotRequired, 2, 0),
    ] {
        assert_eq!(
            profile.oid().as_bytes(),
            [prefix.as_slice(), &[1, code]].concat()
        );
        assert_eq!(profile.max_freshness_seconds(), age);
        let mut policy = POLICY;
        policy.elements = policy.elements.with(Element::ContentType);
        let applied = profile.requirements(policy);
        assert!(applied.elements.contains(Element::SigningCertificate));
        assert!(applied.elements.contains(Element::ContentType));
    }
    for (kind, code) in [(Qualified::Signature, 1), (Qualified::Seal, 4)] {
        assert_eq!(
            kind.oid().as_bytes(),
            [prefix.as_slice(), &[2, code]].concat()
        );
    }
}

#[test]
fn qualified_signature_and_seal_need_all_three_positive_results() {
    // Conformance and TSA list warnings survive the decision without
    // displacing an otherwise complete validation.
    let table = LeapTable::new(0, 300_000, &[]).unwrap();
    let facts = facts();
    let input = inputs(&facts);
    let mut evidence = evidence(&table);
    let warnings = [Diagnostic {
        object: Some(Object(0)),
        detail: "legacy profile",
    }];
    let times = [TimeEvidence {
        kind: TimeKind::Signature,
        object: Object(5),
        at: BEST,
        relevance: "existence",
        assurance: "verified",
        policy: None,
        accuracy: None,
        qualified: Some(false),
        listed_tsa: Some(false),
    }];
    evidence.format_warnings = &warnings;
    evidence.times = &times;
    evidence.pseudonym = Some(true);
    for (purpose, expected) in [
        (CertificatePurpose::Signature, Qualified::Signature),
        (CertificatePurpose::Seal, Qualified::Seal),
    ] {
        evidence.qc.as_mut().unwrap().result = Process::Passed(purpose);
        for profile in [Profile::RealTimeRequired, Profile::RealTimeNotRequired] {
            let report = run(profile, &input, &evidence);
            assert_eq!(report.outcome, Outcome::Suitable(expected));
            assert_eq!(report.certificate, Step::Passed(expected));
            assert_eq!(report.device, Step::Passed(Device::Qualified));
            assert_eq!(report.validation.best_signature_time, BEST);
            assert_eq!(report.validation.decision, long_term::Decision::Passed);
            assert_eq!(report.evidence.format_warnings[0].detail, "legacy profile");
            assert_eq!(report.evidence.times[0].listed_tsa, Some(false));
            assert_eq!(report.evidence.pseudonym, Some(true));
        }
    }
}

#[test]
fn certificate_and_device_stops_are_distinct() {
    // REQ-4.4.2-02 and -05 require PROCESS_PASSED, including for a
    // procedure that also returned an apparently positive result.
    let table = LeapTable::new(0, 300_000, &[]).unwrap();
    let facts = facts();
    let input = inputs(&facts);
    let mut e = evidence(&table);
    let profile = Profile::RealTimeRequired;
    for result in [
        Process::Passed(CertificatePurpose::Website),
        Process::Passed(CertificatePurpose::NotQualified),
        Process::Passed(CertificatePurpose::Indeterminate),
        Process::Passed(CertificatePurpose::Conflicting),
        Process::PassedWithWarning(CertificatePurpose::Signature),
        Process::Failed,
        Process::Missing,
        Process::Indeterminate,
        Process::IncompleteHistory,
        Process::ConflictingHistory,
        Process::Unsupported,
        Process::NotEvaluated,
    ] {
        e.qc.as_mut().unwrap().result = result;
        let report = run(profile, &input, &e);
        assert_eq!(report.outcome, Outcome::Indeterminate(Reason::Certificate));
        assert_eq!(report.certificate, Step::Stopped(Reason::Certificate));
        assert_eq!(report.device, Step::NotReached);
    }
    e.qc.as_mut().unwrap().result = Process::Passed(CertificatePurpose::Seal);
    for result in [
        Process::Passed(Device::NotQualified),
        Process::Passed(Device::Indeterminate),
        Process::PassedWithWarning(Device::Qualified),
        Process::NotEvaluated,
        Process::Missing,
        Process::Failed,
    ] {
        e.qscd.as_mut().unwrap().result = result;
        let report = run(profile, &input, &e);
        assert_eq!(report.outcome, Outcome::Indeterminate(Reason::Device));
        assert_eq!(report.certificate, Step::Passed(Qualified::Seal));
        assert_eq!(report.device, Step::Stopped(Reason::Device));
    }
    e.qscd = None;
    assert_eq!(
        run(profile, &input, &e).outcome,
        Outcome::Indeterminate(Reason::Device)
    );
    e.qc = None;
    assert_eq!(
        run(profile, &input, &e).outcome,
        Outcome::Indeterminate(Reason::Certificate)
    );
}

#[test]
fn trust_binds_the_original_certificate_path_and_instant() {
    // A current list result cannot stand in for the result at signing time.
    let table = LeapTable::new(0, 300_000, &[]).unwrap();
    let facts = facts();
    let input = inputs(&facts);
    let e = evidence(&table);
    let profile = Profile::RealTimeRequired;
    let mut wrong = e;
    wrong.qc.as_mut().unwrap().time = NOW;
    assert_eq!(
        run(profile, &input, &wrong).outcome,
        Outcome::Indeterminate(Reason::ForeignEvidence)
    );
    wrong = e;
    wrong.qscd.as_mut().unwrap().certificate = Object(2);
    assert_eq!(
        run(profile, &input, &wrong).outcome,
        Outcome::Indeterminate(Reason::ForeignEvidence)
    );
    wrong = e;
    wrong.service.as_mut().unwrap().time = BEST;
    assert_eq!(
        run(profile, &input, &wrong).outcome,
        Outcome::Indeterminate(Reason::ForeignEvidence)
    );
    wrong = e;
    wrong.service = None;
    assert_eq!(
        run(profile, &input, &wrong).outcome,
        Outcome::Indeterminate(Reason::Service)
    );
    wrong = e;
    wrong.service.as_mut().unwrap().result = Process::Passed(Service {
        identity: Object(2),
        path: 0,
        origin: PathOrigin::Historical,
    });
    assert_eq!(
        run(profile, &input, &wrong).outcome,
        Outcome::Indeterminate(Reason::ForeignEvidence)
    );
    wrong = e;
    wrong.certificate = None;
    assert_eq!(
        run(profile, &input, &wrong).outcome,
        Outcome::NotEvaluated(Reason::SigningCertificate)
    );
}

#[test]
fn freshness_windows_are_exclusive_and_direct_anchors_are_exempt() {
    // EN 319 102-1 §5.2.5.4: equality is stale even for a zero window.
    let table = LeapTable::new(0, 300_000, &[]).unwrap();
    let mut facts = facts();
    let input = inputs(&facts);
    let mut e = evidence(&table);
    for (profile, threshold) in [
        (Profile::RealTimeRequired, 13_600),
        (Profile::RealTimeNotRequired, 100_000),
    ] {
        for (issued, expected) in [
            (threshold - 1, Freshness::Stale),
            (threshold, Freshness::Stale),
            (threshold + 1, Freshness::Fresh),
            (120_001, Freshness::Future),
        ] {
            e.status.as_mut().unwrap().source = StatusSource::Crl;
            e.status.as_mut().unwrap().issued = at(issued);
            let report = run(profile, &input, &e);
            assert_eq!(report.freshness, expected);
            assert_eq!(
                report.age_nanos,
                Some(i128::from(100_000 - issued) * 1_000_000_000)
            );
            assert_eq!(
                report.outcome == Outcome::Suitable(Qualified::Signature),
                expected == Freshness::Fresh
            );
        }
    }
    e.status.as_mut().unwrap().issued = BEST;
    e.status.as_mut().unwrap().certificate = Object(2);
    assert_eq!(
        run(Profile::RealTimeRequired, &input, &e).freshness,
        Freshness::Foreign
    );
    e.status.as_mut().unwrap().certificate = CERT;
    e.utc = None;
    assert_eq!(
        run(Profile::RealTimeRequired, &input, &e).freshness,
        Freshness::Uncertain
    );
    e.status = None;
    assert_eq!(
        run(Profile::RealTimeRequired, &input, &e).freshness,
        Freshness::Missing
    );
    facts.paths = &[structured_ltv::validation::Path {
        chain: Chain::DirectTrust,
        ..PATH
    }];
    let input = inputs(&facts);
    let report = run(Profile::RealTimeNotRequired, &input, &e);
    assert_eq!(report.freshness, Freshness::TrustAnchor);
    assert_eq!(report.outcome, Outcome::Suitable(Qualified::Signature));
}

#[test]
fn signature_validation_and_unsupported_suites_keep_their_reasons() {
    // An unsupported algorithm is not a failed mathematical verification.
    let table = LeapTable::new(0, 300_000, &[]).unwrap();
    let mut facts = facts();
    let mut e = evidence(&table);
    let profile = Profile::RealTimeRequired;
    facts.value = Value::Mismatch;
    let input = inputs(&facts);
    let result = run(profile, &input, &e);
    assert_eq!(result.outcome, Outcome::NotSuitable(Reason::Validation));
    assert_eq!(
        result.validation.decision,
        long_term::Decision::Finding(SubIndication::SigCryptoFailure)
    );
    facts.value = Value::Unsupported;
    let input = inputs(&facts);
    let result = run(profile, &input, &e);
    assert!(result.unsupported_suite);
    let mut missing = e;
    missing.qc = None;
    let stopped = run(profile, &input, &missing);
    assert!(stopped.unsupported_suite);
    assert_eq!(stopped.device, Step::NotReached);
    assert_eq!(
        result.outcome,
        Outcome::Indeterminate(Reason::UnsupportedSuite)
    );
    assert_eq!(
        result.validation.decision.indication(),
        Indication::Indeterminate
    );
    facts.value = Value::Verified;
    facts.elements = Elements::NONE;
    let input = inputs(&facts);
    let result = run(profile, &input, &e);
    assert!(
        result
            .validation
            .current
            .missing_elements
            .contains(Element::SigningCertificate)
    );
    assert_eq!(result.outcome, Outcome::Indeterminate(Reason::Validation));
    facts.elements = Elements::NONE.with(Element::SigningCertificate);
    facts.references = &[Reference::Missing];
    let input = inputs(&facts);
    assert_eq!(
        run(profile, &input, &e).outcome,
        Outcome::Indeterminate(Reason::Validation)
    );
    facts.references = &[Reference::Intact];
    let input = inputs(&facts);
    let warnings = [Diagnostic {
        object: Some(Object(0)),
        detail: "unsupported scheme",
    }];
    e.unsupported_suites = &warnings;
    assert_eq!(
        run(profile, &input, &e).outcome,
        Outcome::Indeterminate(Reason::UnsupportedSuite)
    );
}

fn select_history<'a>(
    table: &'a LeapTable<'a>,
    query: Lookup,
    history: &[(PathOrigin, Instant, CertificatePurpose)],
) -> Evidence<'a> {
    let (origin, path) = query.path.unwrap();
    let (_, time, purpose) = history
        .iter()
        .copied()
        .find(|(domain, at, _)| *domain == origin && *at == query.best_signature_time)
        .unwrap();
    let mut e = evidence(table);
    e.qc = Some(At {
        certificate: query.certificate,
        time,
        result: Process::Passed(purpose),
    });
    e.qscd = Some(At {
        certificate: query.certificate,
        time,
        result: Process::Passed(Device::Qualified),
    });
    e.service = Some(At {
        certificate: query.certificate,
        time: query.not_before,
        result: Process::Passed(Service {
            identity: Object(2),
            origin,
            path,
        }),
    });
    e
}

#[test]
fn historical_recovery_uses_the_final_proof_and_candidate() {
    // The signer has expired today. Historical PoE moves the best time
    // earlier than the preliminary answer and selects a different path domain.
    let table = LeapTable::new(0, 300_000, &[]).unwrap();
    let mut facts = facts();
    let validity = Validity {
        not_before: ISSUANCE,
        not_after: at(110_000),
    };
    facts.signer.as_mut().unwrap().not_after = validity.not_after;
    facts.time.before = None;
    facts.signature_timestamp = false;
    let revocations = [RevocationData {
        object: Object(3),
        base: None,
        issuer: Object(2),
        issuer_validity: validity,
        issued: at(100_001),
        fresh_before: Some(at(110_000)),
        status: Revocation::Clear,
        reasons: structured_pkix::crl::Reasons::ALL,
        crypto: &[],
        delegated: None,
    }];
    let members = [Member {
        object: CERT,
        crypto: &[],
        revocations: RevocationCheck::Required(&revocations),
    }];
    let paths = [Candidate {
        chain: Chain::Valid,
        recognized: true,
        anchor_sunset: None,
        validity,
        members: &members,
    }];
    let proofs = [
        Proof {
            object: CERT,
            at: at(50_000),
        },
        Proof {
            object: Object(2),
            at: at(50_000),
        },
        Proof {
            object: Object(3),
            at: at(100_002),
        },
        Proof {
            object: Object(0),
            at: BEST,
        },
    ];
    let mut input = inputs(&facts);
    input.initial = &proofs;
    input.has_long_term_attributes = true;
    input.signature.validity = validity;
    input.signature.candidates = &paths;
    // Both catalogues have path zero. Only the historical service and
    // the earlier qualification record can establish the signature.
    let profile = Profile::RealTimeNotRequired;
    let history = [
        (PathOrigin::Current, NOW, CertificatePurpose::NotQualified),
        (PathOrigin::Historical, BEST, CertificatePurpose::Signature),
    ];
    let account = || Memory::new(Arc::new(MemoryAccount::new(1 << 20, 1_000_000)));
    let baseline = account();
    let direct = long_term::validate(&input, &profile.requirements(POLICY), &baseline).unwrap();
    assert_eq!(direct.decision, long_term::Decision::Passed);
    let work = account();
    let prepared = prepare(profile, &input, Some(CERT), POLICY, &work).unwrap();
    let query = prepared.lookup().unwrap();
    assert_eq!(work.work_used(), baseline.work_used() + 64);
    assert_eq!(query.certificate, CERT);
    assert_eq!(query.not_before, ISSUANCE);
    let mut e = select_history(&table, query, &history);

    let result = prepared.finish(&e).unwrap();
    let single = account();
    let expected = assess(profile, &input, &e, POLICY, &single).unwrap();
    assert_eq!(work.work_used(), single.work_used());
    assert_eq!(result.validation.decision, expected.validation.decision);
    assert_eq!(result.outcome, expected.outcome);
    assert_eq!(result.certificate, expected.certificate);
    assert_eq!(result.device, expected.device);
    assert_eq!(result.freshness, expected.freshness);
    assert_eq!(result.age_nanos, expected.age_nanos);
    assert_eq!(query.path, Some((PathOrigin::Historical, 0)));
    assert_eq!(result.validation.best_signature_time, BEST);
    assert_eq!(
        result.validation.current.indication,
        Indication::Indeterminate
    );
    assert_eq!(result.outcome, Outcome::Suitable(Qualified::Signature));
    e.qscd.as_mut().unwrap().time = NOW;
    assert_eq!(
        run(Profile::RealTimeNotRequired, &input, &e).outcome,
        Outcome::Indeterminate(Reason::ForeignEvidence)
    );
}

#[test]
fn budget_refusal_never_returns_a_partial_report() {
    // The entire successful decision fits exactly in the measured work,
    // with no live storage even when the caller supplied zero capacity.
    let table = LeapTable::new(0, 300_000, &[]).unwrap();
    let facts = facts();
    let input = inputs(&facts);
    let e = evidence(&table);
    let profile = Profile::RealTimeRequired;
    let work = memory(1_000_000);
    let report = assess(profile, &input, &e, POLICY, &work).unwrap();
    assert_eq!(work.used(), 0);
    assert_eq!(report.outcome, Outcome::Suitable(Qualified::Signature));
    let exact = work.work_used();
    let short = memory(exact - 1);
    let prepared = prepare(profile, &input, Some(CERT), POLICY, &short).unwrap();
    assert!(matches!(
        prepared.finish(&e),
        Err(long_term::Error::Resource(MemoryError::WorkExceeded))
    ));
    assert!(assess(profile, &input, &e, POLICY, &memory(exact)).is_ok());
    for units in [0, exact - 1] {
        assert!(matches!(
            assess(profile, &input, &e, POLICY, &memory(units)),
            Err(long_term::Error::Resource(MemoryError::WorkExceeded))
        ));
    }
}

#[test]
fn lookup_preserves_absence_and_rejects_rebinding() {
    // An unknown signer has no lookup coordinates. An identified signer
    // with no path must not inherit index zero from another catalogue.
    let table = LeapTable::new(0, 300_000, &[]).unwrap();
    let facts = facts();
    let input = inputs(&facts);
    let profile = Profile::RealTimeRequired;
    let work = memory(1_000_000);
    let e = evidence(&table);
    for certificate in [None, Some(Object(usize::MAX))] {
        let prepared = prepare(profile, &input, certificate, POLICY, &work).unwrap();
        assert_eq!(prepared.lookup(), None);
        assert_eq!(
            prepared.finish(&e).unwrap().outcome,
            Outcome::Indeterminate(Reason::ForeignEvidence)
        );
    }
    let prepared = prepare(profile, &input, Some(Object(2)), POLICY, &work).unwrap();
    let result = prepared.finish(&e).unwrap();
    assert_eq!(
        result.outcome,
        Outcome::Indeterminate(Reason::ForeignEvidence)
    );
    assert_eq!(result.device, Step::NotReached);
    let mut absent = facts;
    absent.signer = None;
    let no_signer = inputs(&absent);
    assert_eq!(
        prepare(profile, &no_signer, Some(CERT), POLICY, &work)
            .unwrap()
            .lookup(),
        None
    );
    absent.signer = facts.signer;
    absent.paths = &[];
    let no_path = inputs(&absent);
    let prepared = prepare(profile, &no_path, Some(CERT), POLICY, &work).unwrap();
    assert_eq!(prepared.lookup().unwrap().path, None);
    assert!(!matches!(
        prepared.finish(&e).unwrap().outcome,
        Outcome::Suitable(_)
    ));
}

#[test]
fn fresh_evidence_and_early_stops_use_the_same_work() {
    // The local evidence outlives only the result. A failed QC stops
    // before QSCD and costs exactly as much as the one-call entry point.
    let facts = facts();
    let input = inputs(&facts);
    let profile = Profile::RealTimeRequired;
    let work = memory(1_000_000);
    let prepared = prepare(profile, &input, Some(CERT), POLICY, &work).unwrap();
    let query = prepared.lookup().unwrap();
    assert_eq!(query.path, Some((PathOrigin::Current, 0)));
    let table = LeapTable::new(0, 300_000, &[]).unwrap();
    let mut e = evidence(&table);
    e.qc = None;
    let result = prepared.finish(&e).unwrap();
    let single = memory(1_000_000);
    let expected = assess(profile, &input, &e, POLICY, &single).unwrap();
    assert_eq!(result.outcome, expected.outcome);
    assert_eq!(result.device, Step::NotReached);
    assert_eq!(work.work_used(), single.work_used());
    assert_eq!(work.used(), 0);
}

#[test]
fn basic_signature_uses_validation_time_and_retains_subsecond_precision() {
    // A claimed signing time cannot make an old CRL fresh. The basic
    // signature has no proof before validation, so the 24h window ends now.
    let table = LeapTable::new(0, 300_000, &[]).unwrap();
    let mut facts = facts();
    facts.signature_timestamp = false;
    facts.time.before = None;
    let input = inputs(&facts);
    let mut e = evidence(&table);
    e.qc.as_mut().unwrap().time = NOW;
    e.qscd.as_mut().unwrap().time = NOW;
    let status = e.status.as_mut().unwrap();
    status.issued = at(33_600);
    let profile = Profile::RealTimeRequired;
    let report = run(profile, &input, &e);
    assert_eq!(report.validation.best_signature_time, NOW);
    assert_eq!(report.freshness, Freshness::Stale);
    e.status.as_mut().unwrap().issued = Instant::new(33_600, 1).unwrap();
    let report = run(profile, &input, &e);
    assert_eq!(report.age_nanos, Some(86_400_000_000_000 - 1));
    assert_eq!(report.outcome, Outcome::Suitable(Qualified::Signature));
    assert_eq!(
        run(Profile::RealTimeNotRequired, &input, &e).outcome,
        Outcome::Indeterminate(Reason::Revocation)
    );
}
