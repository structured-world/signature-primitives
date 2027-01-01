//! ETSI TS 119 615 §§4.3–4.5 on an authenticated service history.

#[path = "support/trusted_list.rs"]
mod fixture;
#[path = "support/qualified.rs"]
mod validation_fixture;

use fixture::*;
use std::sync::Arc;
use structured_asn1::{
    Oid, Parser,
    memory::{Memory, MemoryAccount, MemoryError},
};
use structured_ltv::validation::{
    long_term::Object,
    qualified::{CertificatePurpose as Purpose, Device, Lookup, PathOrigin, Process, Service},
    trusted_list::{
        CA_QC, CertificateFacts, Check, Comparison, Condition, Entry, Facts, Failure, Issuer, List,
        Match, Rule, State, applies, determine, services,
    },
};
use structured_pkix::{Certificate, oid, qualified::QualifiedType, temporal::Instant};

fn budget(bytes: usize, work: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(bytes, work)))
}

fn memory() -> Memory {
    budget(1 << 20, 1 << 20)
}

// The final applicability decision consumes exactly the service and purpose
// established for the coordinates returned by the completed validation.
#[test]
fn prepared_lookup_to_finish() {
    use structured_ltv::validation::qualified::{Outcome, Profile, Qualified, prepare};
    use structured_pkix::temporal::LeapTable;
    use validation_fixture as v;
    let work = memory();
    let validation = v::facts();
    let inputs = v::inputs(&validation);
    let prepared = prepare(
        Profile::RealTimeNotRequired,
        &inputs,
        Some(CERT),
        v::POLICY,
        &work,
    )
    .unwrap();
    let lookup = prepared.lookup().unwrap();
    let bindings =
        [v::ISSUANCE, v::BEST].map(|time| structured_ltv::validation::trusted_list::Binding {
            time,
            origin: PathOrigin::Current,
            ..BINDING
        });
    let entries = [Entry {
        current: State {
            start: v::ISSUANCE,
            ..STATE
        },
        bindings: &bindings,
        ..ENTRY
    }];
    let list = publication(&entries);
    let facts = Facts {
        not_before: v::ISSUANCE,
        ..FACTS
    };
    let result = determine(&list, &facts, lookup, &work).unwrap();
    let table = LeapTable::new(0, 300_000, &[]).unwrap();
    let evidence = structured_ltv::validation::qualified::Evidence {
        service: Some(result.service),
        qc: Some(result.qc),
        qscd: Some(result.qscd),
        ..v::evidence(&table)
    };
    assert_eq!(
        prepared.finish(&evidence).unwrap().outcome,
        Outcome::Suitable(Qualified::Signature)
    );
}

// Table 5 includes the two policy identifiers independently, and
// Table 6 makes an explicit SSCD qualifier override either claim.
#[test]
fn directive_tables() {
    let time = Instant::new(1_400_000_000, 0).unwrap();
    let bindings = [structured_ltv::validation::trusted_list::Binding { time, ..BINDING }];
    let lookup = Lookup {
        best_signature_time: time,
        not_before: time,
        ..LOOKUP
    };
    let work = memory();
    let plus = Oid::from_bytes(&[4, 0, 0x8b, 0x30, 1, 1]);
    let basic = Oid::from_bytes(&[4, 0, 0x8b, 0x30, 1, 2]);
    let statement = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCStatement";
    let negative = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/NotQualified";
    let with = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCWithSSCD";
    let without = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCNoSSCD";
    let as_in_cert = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCSSCDStatusAsInCert";
    for (compliance, policies) in [
        (true, &[][..]),
        (false, &[basic][..]),
        (false, &[plus][..]),
        (true, &[basic, plus][..]),
        (false, &[][..]),
    ] {
        let facts = Facts {
            not_before: time,
            compliance,
            policies,
            device: false,
            ..FACTS
        };
        for qualifiers in [&[][..], &[statement][..], &[negative][..]] {
            let rules = [rule(qualifiers)];
            let entries = [Entry {
                current: State {
                    start: time,
                    qualifications: &rules,
                    ..STATE
                },
                bindings: &bindings,
                ..ENTRY
            }];
            let list = publication(&entries);
            let result = determine(&list, &facts, lookup, &work).unwrap();
            let positive = !qualifiers.contains(&negative)
                && (compliance || !policies.is_empty() || qualifiers.contains(&statement));
            let purpose = if positive {
                Purpose::Signature
            } else {
                Purpose::NotQualified
            };
            assert_eq!(result.qc.result, Process::Passed(purpose));
        }
    }
    for device in [true, false] {
        let facts = Facts {
            not_before: time,
            device,
            ..FACTS
        };
        let claim = if device {
            Device::Qualified
        } else {
            Device::NotQualified
        };
        for (qualifiers, expected) in [
            (&[with][..], Process::Passed(Device::Qualified)),
            (&[without], Process::Passed(Device::NotQualified)),
            (&[as_in_cert], Process::Passed(claim)),
            (
                &[with, without],
                Process::PassedWithWarning(Device::Indeterminate),
            ),
            (
                &[as_in_cert, with],
                Process::PassedWithWarning(Device::Indeterminate),
            ),
            (
                &[as_in_cert, without],
                Process::PassedWithWarning(Device::Indeterminate),
            ),
        ] {
            let rules = [rule(qualifiers)];
            let entries = [Entry {
                current: State {
                    start: time,
                    qualifications: &rules,
                    ..STATE
                },
                bindings: &bindings,
                ..ENTRY
            }];
            let list = publication(&entries);
            assert_eq!(
                determine(&list, &facts, lookup, &work).unwrap().qscd.result,
                expected
            );
        }
    }
}

const SEAL: &str = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSeals";
const WEB: &str = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForWebSiteAuthentication";
const WITHDRAWN: &str = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn";
const WITH: &str = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCWithQSCD";
const NO: &str = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCNoQSCD";
const AS_IN_CERT: &str = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCQSCDStatusAsInCert";

fn publication<'a>(entries: &'a [Entry<'a>]) -> List<'a> {
    List {
        country: "EL",
        territories: &["EL"],
        entries,
    }
}

fn rule<'a>(qualifiers: &'a [&'a str]) -> Rule<'a> {
    Rule {
        source: Object(8),
        critical: false,
        conditions: CONDITIONS,
        qualifiers,
    }
}

// A complete, empty SI search is the explicit negative of PRO-4.4.4-05.
#[test]
fn no_confirmation_is_not_a_path_failure() {
    let entries = [Entry {
        bindings: &[fixture::BINDING],
        service_type: "other",
        ..ENTRY
    }];
    let list = publication(&entries);
    let result = determine(&list, &FACTS, LOOKUP, &memory()).unwrap();
    assert_eq!(result.qc.result, Process::Passed(Purpose::NotQualified));
    assert_eq!(result.qscd.result, Process::Passed(Device::Indeterminate));
    assert_eq!(result.service.result, Process::Missing);
    assert!(result.issuance.is_none());
    assert_eq!(
        result.requested.basis,
        structured_ltv::validation::trusted_list::Basis::NoConfirmation
    );
}

// Unknown type identifiers must not trigger the no-QcType default in Table 1.
#[test]
fn unknown_type_is_not_an_absent_statement() {
    let parser = Parser::der(memory());
    let bytes = certificate(&[42, 3, 5]);
    let cert = Certificate::read(&parser, &bytes, 0).unwrap();
    let decoded = CertificateFacts::read(CERT, &cert, &memory()).unwrap();
    let entries = [ENTRY];
    let list = publication(&entries);
    let result = determine(&list, &decoded.facts(), LOOKUP, &memory()).unwrap();
    assert_eq!(
        result.qc.result,
        Process::PassedWithWarning(Purpose::Indeterminate)
    );
}

// An issuer's two-letter code is uppercased before the GB and GR substitutions.
#[test]
fn country_mapping() {
    let entries = [ENTRY];
    for (country, territory, expected) in [
        ("gr", "EL", None),
        ("Gb", "UK", None),
        ("GB", "EL", Some(Failure::Country)),
        ("US", "US", Some(Failure::Country)),
    ] {
        let list = List {
            country: territory,
            territories: &["EL", "UK"],
            entries: &entries,
        };
        let result = determine(&list, &Facts { country, ..FACTS }, LOOKUP, &memory()).unwrap();
        assert_eq!(result.failure, expected);
    }
}

// PRO-4.3.4-01 stops for a territory outside the caller's set. Membership is
// data: the crate must neither admit nor refuse a state on its own, and a
// refused publication must not yield matches from its entries.
#[test]
fn caller_selects_the_territories() {
    let entries = [ENTRY];
    let refused = Some(Failure::Country);
    for (country, territories, expected) in [
        ("XX", &["DE", "XX"][..], None),
        ("DE", &["XX"], refused),
        ("DE", &[], refused),
        // GB and GR are written UK and EL in the lists, in either input.
        ("UK", &["GB"], None),
        ("GB", &["UK"], None),
        ("EL", &["GR"], None),
        ("GR", &["EL"], None),
        // The publication carries two capital letters; nothing is repaired.
        ("xx", &["XX"], refused),
        ("XXX", &["XXX"], refused),
        ("", &[""], refused),
        ("1X", &["1X"], refused),
    ] {
        let list = List {
            country,
            territories,
            entries: &entries,
        };
        let work = memory();
        let found = services(&list, CERT, CA_QC, BEST, &work).unwrap();
        assert_eq!(found.failure, expected, "{country} in {territories:?}");
        assert_eq!(found.matches.len(), usize::from(expected.is_none()));
    }

    // Each examined territory is paid for before it is compared.
    let list = List {
        country: "DE",
        territories: &["AT", "BE", "BG"],
        entries: &entries,
    };
    let work = memory();
    services(&list, CERT, CA_QC, BEST, &work).unwrap();
    let cost = work.work_used();
    assert!(services(&list, CERT, CA_QC, BEST, &budget(1 << 20, cost)).is_ok());
    assert!(matches!(
        services(&list, CERT, CA_QC, BEST, &budget(1 << 20, cost - 1)),
        Err(MemoryError::WorkExceeded)
    ));
}

// A path at issuance cannot authorize a different anchor at the requested time.
#[test]
fn path_must_cover_both_instants() {
    let bindings = [
        BINDING,
        structured_ltv::validation::trusted_list::Binding {
            time: ISSUED,
            identity: Object(12),
            ..BINDING
        },
    ];
    let entries = [Entry {
        bindings: &bindings,
        ..ENTRY
    }];
    let list = publication(&entries);
    let result = determine(&list, &FACTS, LOOKUP, &memory()).unwrap();
    assert_eq!(result.failure, Some(Failure::Path));
    assert_eq!(result.service.result, Process::ConflictingHistory);
    assert_eq!(result.qc.result, Process::Failed);
}

// A repeated current service is not a duplicate previous status under -33(c).
#[test]
fn directive_duplicate_previous_status_only() {
    let time = Instant::new(1_400_000_000, 0).unwrap();
    let bindings = [structured_ltv::validation::trusted_list::Binding { time, ..BINDING }];
    let entries = [
        Entry {
            current: State {
                start: time,
                ..STATE
            },
            bindings: &bindings,
            ..ENTRY
        },
        Entry {
            current: State {
                start: time,
                status: "other",
                ..STATE
            },
            bindings: &bindings,
            ..ENTRY
        },
    ];
    let list = publication(&entries);
    let result = determine(
        &list,
        &Facts {
            not_before: time,
            ..FACTS
        },
        Lookup {
            not_before: time,
            best_signature_time: time,
            ..LOOKUP
        },
        &memory(),
    )
    .unwrap();
    assert_eq!(result.qc.result, Process::Passed(Purpose::Signature));
}

// A real DER reader supplies all criterion inputs once, under both accounts.
#[test]
fn original_certificate_facts() {
    let parser = Parser::der(memory());
    let bytes = certificate(oid::QCT_ESIGN.as_bytes());
    let cert = Certificate::read(&parser, &bytes, 0).unwrap();
    let work = memory();
    let decoded = CertificateFacts::read(CERT, &cert, &work).unwrap();
    let facts = decoded.facts();
    assert_eq!(facts.country, "GR");
    assert_eq!(facts.not_before, ISSUED);
    assert_eq!(facts.key_usage, Some(1));
    assert!(facts.organization && facts.compliance && facts.device);
    assert_eq!(facts.types, &[QualifiedType::ElectronicSignature]);
    assert_eq!(facts.subject, &[oid::COMMON_NAME]);
    assert_eq!(facts.policies, &[Oid::from_bytes(&[42, 3])]);
    assert_eq!(facts.extended_usage, &[Oid::from_bytes(&[42, 4])]);
    assert!(
        CertificateFacts::read(CERT, &cert, &budget(0, 0))
            .err()
            .unwrap()
            .is_resource()
    );
    drop(decoded);
    assert_eq!(work.used(), 0);
}

// A service at the inclusive boundary wins over its previous state, but
// an invalid older history still fails the entire search (PRO-4.3.4-03A).
#[test]
fn history_and_evidence() {
    let earlier = State {
        source: Object(7),
        ..STATE
    };
    let entries = [Entry {
        current: State {
            start: BEST,
            ..STATE
        },
        history: &[earlier],
        ..ENTRY
    }];
    let list = publication(&entries);
    let work = memory();
    for (time, source) in [(ISSUED, earlier.source), (BEST, STATE.source)] {
        let found = services(&list, CERT, CA_QC, time, &work).unwrap();
        assert_eq!(found.matches[0].state.unwrap().source, source);
    }
    // PRO-4.3.4-03A rejects duplicate and reversed previous starts
    // even when the current state already covers the query.
    let older = State {
        source: Object(9),
        start: Instant::new(ISSUED.seconds() - 1, 0).unwrap(),
        ..earlier
    };
    for first in [earlier, older] {
        let history = [first, earlier];
        let entries = [Entry {
            current: State {
                start: BEST,
                ..STATE
            },
            history: &history,
            ..ENTRY
        }];
        let invalid = publication(&entries);
        assert_eq!(
            services(&invalid, CERT, CA_QC, BEST, &work)
                .unwrap()
                .failure,
            Some(Failure::HistoryOrder(earlier.source))
        );
    }
    let entries = [Entry {
        current: State {
            start: BEST,
            ..STATE
        },
        ..ENTRY
    }];
    let incomplete = publication(&entries);
    assert_eq!(
        services(&incomplete, CERT, CA_QC, ISSUED, &work)
            .unwrap()
            .failure,
        Some(Failure::IncompleteHistory(STATE.source))
    );
    for (comparison, failure) in [
        (Comparison::Rejected, None),
        (
            Comparison::Unchecked,
            Some(Failure::MissingEvidence(STATE.source)),
        ),
    ] {
        let bindings = [
            fixture::BINDING,
            structured_ltv::validation::trusted_list::Binding {
                comparison,
                ..BINDING
            },
        ];
        let entries = [Entry {
            bindings: &bindings[1..],
            ..ENTRY
        }];
        let list = publication(&entries);
        let found = services(&list, CERT, CA_QC, BEST, &work).unwrap();
        assert_eq!(found.failure, failure);
        assert!(found.matches.is_empty());
    }
}

// PRO-4.3.4-03(b) selects the current state at its inclusive start.
// A tied previous start must not bring a withdrawn status into QC.
#[test]
fn current_wins_over_tied_history() {
    let history = [
        State {
            source: Object(7),
            status: WITHDRAWN,
            ..STATE
        },
        State {
            source: Object(8),
            start: Instant::new(ISSUED.seconds() - 1, 0).unwrap(),
            ..STATE
        },
    ];
    let entries = [Entry {
        history: &history,
        ..ENTRY
    }];
    let list = publication(&entries);
    let work = memory();
    for time in [ISSUED, BEST] {
        let services = services(&list, CERT, CA_QC, time, &work).unwrap();
        assert_eq!(services.failure, None);
        assert_eq!(services.matches[0].state.unwrap().source, STATE.source);
        assert_eq!(
            services.matches[0].entry.history[0].source,
            history[0].source
        );
    }
    let result = determine(&list, &FACTS, LOOKUP, &work).unwrap();
    assert_eq!(result.qc.result, Process::Passed(Purpose::Signature));
    assert_eq!(result.qscd.result, Process::Passed(Device::Qualified));
    let bindings = [structured_ltv::validation::trusted_list::Binding {
        time: history[1].start,
        ..BINDING
    }];
    let entries = [Entry {
        history: &history,
        bindings: &bindings,
        ..ENTRY
    }];
    let earlier = publication(&entries);
    let result = services(&earlier, CERT, CA_QC, history[1].start, &work).unwrap();
    assert_eq!(result.matches[0].state.unwrap().source, history[1].source);
}

// The same ordinal in two catalogues must not select the other anchor.
#[test]
fn path_domains_and_duplicates() {
    let bindings = [
        BINDING,
        structured_ltv::validation::trusted_list::Binding {
            identity: Object(5),
            origin: PathOrigin::Current,
            comparison: Comparison::Direct,
            ..BINDING
        },
    ];
    let entries = [
        Entry {
            bindings: &bindings,
            ..ENTRY
        },
        Entry {
            bindings: &bindings,
            ..ENTRY
        },
    ];
    let list = publication(&entries);
    let work = memory();
    let found = services(&list, CERT, CA_QC, BEST, &work).unwrap();
    assert_eq!(found.duplicates.warnings, 1);
    for (origin, identity) in [
        (PathOrigin::Current, Object(5)),
        (PathOrigin::Historical, Object(2)),
    ] {
        assert_eq!(
            found.select(Some((origin, 0)), &work).unwrap().result,
            Process::Passed(Service {
                identity,
                origin,
                path: 0
            })
        );
    }
    let entries = [
        ENTRY,
        Entry {
            names: &["Another provider"],
            ..ENTRY
        },
    ];
    let other = publication(&entries);
    assert_eq!(
        services(&other, CERT, CA_QC, BEST, &work).unwrap().failure,
        Some(Failure::ProviderConflict)
    );
}

// The first positive purpose must not hide a changed seal indication.
#[test]
fn exact_results_and_issuer() {
    let history = [State {
        source: Object(6),
        ..STATE
    }];
    let entries = [
        Entry {
            current: State {
                start: BEST,
                ..STATE
            },
            history: &history,
            ..ENTRY
        },
        Entry {
            current: State {
                start: BEST,
                status: "unrecognized",
                services: &[SEAL],
                ..STATE
            },
            history: &[State {
                services: &[SEAL],
                ..STATE
            }],
            ..ENTRY
        },
    ];
    let list = publication(&entries);
    let work = memory();
    let result = determine(&list, &FACTS, LOOKUP, &work).unwrap();
    assert_eq!(
        result.requested.checks,
        [Check::Qualified, Check::Indeterminate, Check::NotQualified]
    );
    assert_eq!(result.failure, Some(Failure::ChangedResults));
    assert_eq!(result.qscd.result, Process::Failed);
    let entries = [Entry {
        issuer: Issuer::Mismatch,
        ..ENTRY
    }];
    let wrong = publication(&entries);
    assert_eq!(
        determine(&wrong, &FACTS, LOOKUP, &work).unwrap().failure,
        Some(Failure::IssuerMismatch)
    );
    assert_eq!(
        determine(
            &wrong,
            &Facts {
                organization: false,
                ..FACTS
            },
            LOOKUP,
            &work
        )
        .unwrap()
        .qc
        .result,
        Process::Passed(Purpose::Signature)
    );
}

// Unknown and absent operands are different under none and atLeastOne.
#[test]
fn criteria() {
    let work = memory();
    let conditions = [Condition::Unknown, Condition::None(&[0])];
    assert_eq!(applies(&conditions, &FACTS, &work).unwrap(), Match::Unknown);
    let conditions = [
        Condition::Unknown,
        Condition::Subject(&[oid::COMMON_NAME]),
        Condition::AtLeastOne(&[0, 1]),
    ];
    assert_eq!(applies(&conditions, &FACTS, &work).unwrap(), Match::Yes);
    let conditions = [
        Condition::Policies(&[oid::COMMON_NAME]),
        Condition::None(&[0]),
    ];
    assert_eq!(applies(&conditions, &FACTS, &work).unwrap(), Match::Yes);
    assert_eq!(
        applies(&[Condition::All(&[0])], &FACTS, &work).unwrap(),
        Match::Unknown
    );
    assert_eq!(
        applies(
            CONDITIONS,
            &Facts {
                key_usage: None,
                ..FACTS
            },
            &work
        )
        .unwrap(),
        Match::No
    );
}

// Small and large trees share the same semantics, including malformed
// forward references. Only the large tree needs allocator capacity.
#[test]
fn criterion_scratch() {
    let mut conditions = [Condition::Subject(&[oid::COMMON_NAME]); 9];
    conditions[7] = Condition::All(&[0, 1, 2, 3, 4, 5, 6]);
    conditions[8] = Condition::All(&[7]);
    let work = budget(0, 1000);
    assert_eq!(
        applies(&conditions[..8], &FACTS, &work).unwrap(),
        Match::Yes
    );
    assert_eq!(
        applies(&conditions, &FACTS, &work),
        Err(MemoryError::LimitExceeded)
    );
    let work = memory();
    assert_eq!(applies(&conditions, &FACTS, &work).unwrap(), Match::Yes);
    assert_eq!(work.used(), 0);
    conditions[7] = Condition::All(&[8]);
    assert_eq!(applies(&conditions, &FACTS, &work).unwrap(), Match::Unknown);
    assert_eq!(work.used(), 0);
}

// Tables 6 and 7 override the certificate only for applicable qualifiers.
#[test]
fn device_qualifiers() {
    let work = memory();
    let managed = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCQSCDManagedOnBehalf";
    let old = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCWithSSCD";
    for (qualifiers, device, expected) in [
        (&[WITH][..], false, Process::Passed(Device::Qualified)),
        (&[NO], true, Process::Passed(Device::NotQualified)),
        (&[AS_IN_CERT], false, Process::Passed(Device::NotQualified)),
        (&[managed], false, Process::Passed(Device::Qualified)),
        (
            &[managed, NO],
            false,
            Process::PassedWithWarning(Device::Indeterminate),
        ),
        (
            &[WITH, AS_IN_CERT],
            true,
            Process::PassedWithWarning(Device::Indeterminate),
        ),
        (
            &[old],
            true,
            Process::PassedWithWarning(Device::Indeterminate),
        ),
        (&[old, WITH], false, Process::Passed(Device::Qualified)),
        (
            &["unknown"],
            true,
            Process::PassedWithWarning(Device::Qualified),
        ),
    ] {
        let rules = [rule(qualifiers)];
        let entries = [Entry {
            current: State {
                qualifications: &rules,
                ..STATE
            },
            ..ENTRY
        }];
        let list = publication(&entries);
        let result = determine(&list, &Facts { device, ..FACTS }, LOOKUP, &work).unwrap();
        assert_eq!(result.qscd.result, expected);
        assert_eq!(result.requested.applicable[0].element, rules[0].source);
    }
    let rules = [Rule {
        critical: true,
        ..rule(&["unknown"])
    }];
    let entries = [Entry {
        current: State {
            qualifications: &rules,
            ..STATE
        },
        ..ENTRY
    }];
    let list = publication(&entries);
    let result = determine(&list, &FACTS, LOOKUP, &work).unwrap();
    assert_eq!(result.qscd.result, Process::Failed);
    assert_eq!(result.unknown_qualifier, Some(rules[0].source));
}

// Both regimes use the actual UTC transition and the old QCP+ policy
// only supplies a legacy device claim (PRO-4.4.4-07 and PRO-4.5.4-03).
#[test]
fn directive_boundary() {
    let change = Instant::new(1_467_324_000, 0).unwrap();
    let before = Instant::new(1_467_323_999, 999_999_999).unwrap();
    let qcp = [Oid::from_bytes(&[4, 0, 0x8b, 0x30, 1, 1])];
    let work = memory();
    for (issued, time, purpose, device) in [
        (before, before, Purpose::Signature, Device::Qualified),
        (before, change, Purpose::Signature, Device::NotQualified),
        (change, change, Purpose::NotQualified, Device::Indeterminate),
    ] {
        let bindings = [
            structured_ltv::validation::trusted_list::Binding {
                time: issued,
                ..BINDING
            },
            structured_ltv::validation::trusted_list::Binding { time, ..BINDING },
        ];
        let entries = [Entry {
            bindings: &bindings,
            current: State {
                start: before,
                ..STATE
            },
            ..ENTRY
        }];
        let list = publication(&entries);
        let facts = Facts {
            not_before: issued,
            device: false,
            compliance: false,
            policies: &qcp,
            ..FACTS
        };
        let result = determine(
            &list,
            &facts,
            Lookup {
                not_before: issued,
                best_signature_time: time,
                ..LOOKUP
            },
            &work,
        )
        .unwrap();
        assert_eq!(result.qc.result, Process::Passed(purpose));
        assert_eq!(result.qscd.result, Process::Passed(device));
    }
}

// Every result retains its own allocation charge. A one-unit shortfall
// releases all partial storage and never becomes a negative QC answer.
#[test]
fn budgets() {
    let rules = [rule(&[NO])];
    let entries = [Entry {
        current: State {
            qualifications: &rules,
            ..STATE
        },
        ..ENTRY
    }];
    let list = publication(&entries);
    let work = memory();
    let answer = determine(&list, &FACTS, LOOKUP, &work).unwrap();
    let cost = work.work_used();
    assert!(work.used() > 0);
    drop(answer);
    assert_eq!(work.used(), 0);
    let exact = budget(1 << 20, cost);
    assert!(determine(&list, &FACTS, LOOKUP, &exact).is_ok());
    let short = budget(1 << 20, cost - 1);
    assert!(matches!(
        determine(&list, &FACTS, LOOKUP, &short),
        Err(MemoryError::WorkExceeded)
    ));
    assert_eq!(short.used(), 0);
    assert!(matches!(
        determine(&list, &FACTS, LOOKUP, &budget(0, cost)),
        Err(MemoryError::LimitExceeded)
    ));
}

// Table 4 rejects two positives while retaining both original results.
#[test]
fn conflicts() {
    let work = memory();
    let entries = [
        ENTRY,
        Entry {
            current: State {
                status: WITHDRAWN,
                ..STATE
            },
            ..ENTRY
        },
    ];
    let list = publication(&entries);
    let result = determine(&list, &FACTS, LOOKUP, &work).unwrap();
    assert_eq!(result.requested.services.duplicates.errors, 1);
    assert_eq!(
        result.qc.result,
        Process::PassedWithWarning(Purpose::Indeterminate)
    );
    let rules = [rule(&[
        "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCForESeal",
    ])];
    let entries = [
        ENTRY,
        Entry {
            current: State {
                services: &[SEAL],
                qualifications: &rules,
                ..STATE
            },
            ..ENTRY
        },
    ];
    let both = publication(&entries);
    assert_eq!(
        determine(&both, &FACTS, LOOKUP, &work).unwrap().failure,
        Some(Failure::PurposeConflict)
    );
    let entries = [Entry {
        current: State {
            services: &[WEB],
            ..STATE
        },
        ..ENTRY
    }];
    let website = publication(&entries);
    let result = determine(
        &website,
        &Facts {
            types: &[QualifiedType::WebsiteAuthentication],
            ..FACTS
        },
        LOOKUP,
        &work,
    )
    .unwrap();
    assert_eq!(result.qc.result, Process::Passed(Purpose::Website));
    assert_eq!(result.qscd.result, Process::Passed(Device::Indeterminate));
}
