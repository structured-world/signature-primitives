//! End-to-end original path, CRL and OCSP revocation assessment.

mod support;

use core::{cell::Cell, cmp::Ordering};
use p256::ecdsa::SigningKey;
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use structured_asn1::{
    Oid, Parser,
    digest::{Digest, Resolution},
    memory::{MemoryError, Work},
};
use structured_ltv::pki::{
    self, CrlAuthority, PathOutcome,
    status::{self, ExpiryEvidence, Finding, Interval, Query, Source, Status, Unusable, When},
};
use structured_pkix::{
    Certificate,
    algorithm::digest::{Algorithm, AsnDigest},
    crl::{CertificateList, Reason},
    ocsp::{self, BasicResponse},
    oid,
    path::{self, Anchor, ValidationBounds, ValidationContext},
    temporal::{Instant, LeapTable, Uncertainty},
};
use support::certificate_with_expiry;
use support::{Oracle, certificate, certificate_with_extensions, memory, name, signed, tlv};

const ECDSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
const SHA256: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];

#[derive(Clone, Copy)]
struct List<'a> {
    number: u8,
    issued: &'a str,
    next: &'a str,
    entry: Option<(&'a str, u8)>,
    base: Option<u8>,
    partition: Option<bool>,
    /// onlySomeReasons of a partition, as BIT STRING content.
    some_reasons: &'static [u8],
    retains_expired: bool,
}

const KEY_COMPROMISE: &[u8] = &[6, 0x40];
const CA_COMPROMISE: &[u8] = &[5, 0x20];

impl List<'_> {
    const fn empty() -> Self {
        Self {
            number: 1,
            issued: "250104000000Z",
            next: "250109000000Z",
            entry: None,
            base: None,
            partition: None,
            some_reasons: KEY_COMPROMISE,
            retains_expired: false,
        }
    }

    fn sign(self, key: &SigningKey) -> Vec<u8> {
        let mut extensions = ext(oid::CRL_NUMBER, false, &tlv(2, &[self.number]));
        if let Some(base) = self.base {
            extensions.extend(ext(oid::DELTA_CRL_INDICATOR, true, &tlv(2, &[base])));
            extensions.extend(ext(
                oid::AUTHORITY_KEY_IDENTIFIER,
                false,
                &tlv(0x30, &tlv(0x80, b"key")),
            ));
        } else {
            extensions.extend(ext(
                oid::AUTHORITY_KEY_IDENTIFIER,
                false,
                &tlv(0x30, &tlv(0x80, b"key")),
            ));
        }
        if let Some(critical) = self.partition {
            extensions.extend(ext(
                oid::ISSUING_DISTRIBUTION_POINT,
                critical,
                &tlv(0x30, &tlv(0x83, self.some_reasons)),
            ));
        }
        if self.retains_expired {
            extensions.extend(ext(
                oid::EXPIRED_CERTS_ON_CRL,
                false,
                &tlv(0x18, b"20250102000000Z"),
            ));
        }
        let mut fields = [
            tlv(2, &[1]),
            tlv(0x30, &tlv(6, ECDSA)),
            name("Root"),
            tlv(0x17, self.issued.as_bytes()),
            tlv(0x17, self.next.as_bytes()),
        ]
        .concat();
        if let Some((at, reason)) = self.entry {
            fields.extend(tlv(
                0x30,
                &tlv(
                    0x30,
                    &[
                        tlv(2, &[7]),
                        tlv(0x17, at.as_bytes()),
                        tlv(0x30, &ext(oid::CRL_REASON, false, &tlv(10, &[reason]))),
                    ]
                    .concat(),
                ),
            ));
        }
        fields.extend(tlv(0xa0, &tlv(0x30, &extensions)));
        signed(tlv(0x30, &fields), key)
    }
}

fn ext(oid: Oid<'_>, critical: bool, content: &[u8]) -> Vec<u8> {
    let mut value = tlv(6, oid.as_bytes());
    if critical {
        value.extend(tlv(1, &[0xff]));
    }
    value.extend(tlv(4, content));
    tlv(0x30, &value)
}

fn signed_response(
    key: &SigningKey,
    signer_name: &str,
    signer: &SigningKey,
    status: &[u8],
    serial: u8,
    extended: bool,
) -> Vec<u8> {
    let extension = extended.then(|| ext(oid::OCSP_EXTENDED_REVOKE, false, &tlv(5, &[])));
    signed_response_with_extension(key, signer_name, signer, status, serial, extension)
}

fn signed_response_with_extension(
    key: &SigningKey,
    signer_name: &str,
    signer: &SigningKey,
    status: &[u8],
    serial: u8,
    extension: Option<Vec<u8>>,
) -> Vec<u8> {
    let single = assertion(key, status, serial, Algorithm::Sha256);
    sign_response(signer, tlv(0xa1, &name(signer_name)), &single, extension)
}

fn assertion(key: &SigningKey, status: &[u8], serial: u8, algorithm: Algorithm) -> Vec<u8> {
    let point = key.verifying_key().to_sec1_point(false);
    let (oid, issuer, public) = match algorithm {
        Algorithm::Sha256 => (
            SHA256,
            Sha256::digest(name("Root")).to_vec(),
            Sha256::digest(point.as_bytes()).to_vec(),
        ),
        Algorithm::Sha1 => (
            oid::SHA1.as_bytes(),
            Sha1::digest(name("Root")).to_vec(),
            Sha1::digest(point.as_bytes()).to_vec(),
        ),
        _ => unreachable!(),
    };
    let certificate_id = tlv(
        0x30,
        &[
            tlv(0x30, &tlv(6, oid)),
            tlv(4, &issuer),
            tlv(4, &public),
            tlv(2, &[serial]),
        ]
        .concat(),
    );
    tlv(
        0x30,
        &[
            certificate_id,
            status.to_vec(),
            tlv(0x18, b"20250104000000Z"),
            tlv(0xa0, &tlv(0x18, b"20250109000000Z")),
        ]
        .concat(),
    )
}

fn sign_response(
    signer: &SigningKey,
    responder: Vec<u8>,
    entries: &[u8],
    extension: Option<Vec<u8>>,
) -> Vec<u8> {
    let mut body = [responder, tlv(0x18, b"20250104010000Z"), tlv(0x30, entries)].concat();
    if let Some(extension) = extension {
        body.extend(tlv(0xa1, &tlv(0x30, &extension)));
    }
    tlv(
        0x30,
        &[
            tlv(10, &[0]),
            tlv(
                0xa0,
                &tlv(
                    0x30,
                    &[
                        tlv(6, oid::OCSP_BASIC.as_bytes()),
                        tlv(4, &signed(tlv(0x30, &body), signer)),
                    ]
                    .concat(),
                ),
            ),
        ]
        .concat(),
    )
}

fn basic<'a>(parser: &'a Parser, der: &'a [u8]) -> BasicResponse<'a> {
    let ocsp::Response::Successful(response) = ocsp::Response::read(parser, der, 900).unwrap()
    else {
        panic!("expected a successful response envelope")
    };
    response.into_basic(parser.memory()).unwrap().unwrap()
}

#[test]
fn unsolicited_legacy_nonce_leaves_signed_status_usable() {
    assess_legacy_nonce(None);
}

#[test]
fn requested_legacy_nonce_does_not_discard_other_ocsp_evidence() {
    assess_legacy_nonce(ocsp::RequestNonce::new(&[0x61; 32]));
}

fn assess_legacy_nonce(nonce: Option<ocsp::RequestNonce<'_>>) {
    // Legacy responders sometimes wrote raw nonce bytes into extnValue. Both
    // responses have real signatures and bind to the selected certificate.
    let (root_key, leaf_key) = keys();
    let (root_der, leaf_der) = certificates(&root_key, &leaf_key);
    let account = memory(1 << 20);
    let parser = Parser::der(account.clone());
    let root = Certificate::read(&parser, &root_der, 1).unwrap();
    let leaf = Certificate::read(&parser, &leaf_der, 500).unwrap();
    let oracle = Oracle {
        calls: Cell::new(0),
    };
    let context = context(&account, &oracle);
    let path = checked(&root, &leaf, &context);
    let utc = LeapTable::new(at(1).seconds() - 1, at(11).seconds(), &[]).unwrap();
    let bad_bytes = signed_response_with_extension(
        &root_key,
        "Root",
        &root_key,
        &tlv(0x80, &[]),
        7,
        Some(ext(oid::OCSP_NONCE, false, &[0x7e; 16])),
    );
    let good_bytes = signed_response_with_extension(
        &root_key,
        "Root",
        &root_key,
        &tlv(0x80, &[]),
        7,
        Some(ext(oid::OCSP_NONCE, false, &tlv(4, &[0x61; 32]))),
    );
    let decoded = [basic(&parser, &bad_bytes), basic(&parser, &good_bytes)];
    let sources = decoded.each_ref().map(|response| Source::Ocsp {
        response,
        nonce,
        intended_signer: None,
        responders: &[],
    });
    let result =
        status::assess(&path, 0, &sources, &query(&utc), &context, &oracle, &Hash).unwrap();
    assert!(matches!(result.status(), Status::NotRevoked { .. }));
    assert!(matches!(
        result.statements()[1].finding,
        Finding::NotRevoked(_)
    ));
    if nonce.is_some() {
        assert!(matches!(
            result.statements()[0].finding,
            Finding::Unusable(Unusable::Nonce(_))
        ));
    } else {
        assert!(matches!(
            result.statements()[0].finding,
            Finding::NotRevoked(_)
        ));
    }
}

enum Policy {
    Both,
    RejectStart,
}
enum State {
    Legacy(Sha1),
    Strong(Sha256),
}
impl Digest<'_> for Policy {
    type Identity = Algorithm;
    type State = State;
    type Output = Vec<u8>;
    type Error = MemoryError;

    fn width(&self, id: &Algorithm) -> Option<usize> {
        Some(id.width())
    }
    fn compare<W: Work>(
        &self,
        a: &Algorithm,
        b: &Algorithm,
        work: &W,
    ) -> Result<Ordering, MemoryError> {
        work.charge_work(1)?;
        Ok(a.cmp(b))
    }
    fn start<W: Work>(&self, id: &Algorithm, work: &W) -> Result<Resolution<State>, MemoryError> {
        work.charge_work(1)?;
        if matches!(self, Self::RejectStart) {
            return Err(MemoryError::WorkExceeded);
        }
        Ok(Resolution::Supported(match id {
            Algorithm::Sha1 => State::Legacy(Sha1::new()),
            Algorithm::Sha256 => State::Strong(Sha256::new()),
            _ => unreachable!(),
        }))
    }
    fn update<W: Work>(
        &self,
        state: &mut State,
        bytes: &[u8],
        work: &W,
    ) -> Result<(), MemoryError> {
        work.charge_work(bytes.len() as u64)?;
        match state {
            State::Legacy(h) => h.update(bytes),
            State::Strong(h) => h.update(bytes),
        }
        Ok(())
    }
    fn finish<W: Work>(&self, state: State, work: &W) -> Result<Vec<u8>, MemoryError> {
        work.charge_work(1)?;
        Ok(match state {
            State::Legacy(h) => h.finalize().to_vec(),
            State::Strong(h) => h.finalize().to_vec(),
        })
    }
    fn matches<W: Work>(
        &self,
        _: &Algorithm,
        output: &Vec<u8>,
        expected: &[u8],
        work: &W,
    ) -> Result<bool, MemoryError> {
        work.charge_work(output.len() as u64)?;
        Ok(output == expected)
    }
}
impl AsnDigest<'_> for Policy {
    fn identity(&self, id: Algorithm) -> Option<Algorithm> {
        matches!(id, Algorithm::Sha1 | Algorithm::Sha256).then_some(id)
    }
}

#[test]
fn responder_and_certificate_hashes_have_independent_policies() {
    // A byKey SHA-1 grant must not authorize SHA-1 CertIDs. A byName
    // responder bypasses key hashing and a provider refusal stays terminal.
    let (key, leaf_key) = keys();
    let (root_der, leaf_der) = certificates(&key, &leaf_key);
    let account = memory(1 << 20);
    let parser = Parser::der(account.clone());
    let root = Certificate::read(&parser, &root_der, 1).unwrap();
    let leaf = Certificate::read(&parser, &leaf_der, 500).unwrap();
    let oracle = Oracle {
        calls: Cell::new(0),
    };
    let context = context(&account, &oracle);
    let path = checked(&root, &leaf, &context);
    let utc = LeapTable::new(at(1).seconds() - 1, at(11).seconds(), &[]).unwrap();
    let by_key = tlv(
        0xa2,
        &tlv(
            4,
            &Sha1::digest(key.verifying_key().to_sec1_point(false).as_bytes()),
        ),
    );
    let by_name = tlv(0xa1, &name("Root"));
    let strong = assertion(&key, &tlv(0x80, &[]), 7, Algorithm::Sha256);
    let legacy = assertion(&key, &tlv(0x82, &[]), 7, Algorithm::Sha1);
    let encoded = [
        sign_response(&key, by_key, &strong, None),
        sign_response(&key, by_name.clone(), &legacy, None),
        sign_response(
            &key,
            by_name.clone(),
            &[&strong[..], &legacy].concat(),
            None,
        ),
        sign_response(&key, by_name, &[&legacy[..], &strong].concat(), None),
    ];
    let decoded = encoded.each_ref().map(|der| basic(&parser, der));
    let sources = decoded.each_ref().map(|response| Source::Ocsp {
        response,
        nonce: None,
        intended_signer: None,
        responders: &[],
    });
    let result = status::assess_with_ocsp_digests(
        &path,
        0,
        &sources,
        &query(&utc),
        &context,
        &oracle,
        status::OcspDigests {
            responder_key: &Policy::Both,
            cert_id: &Hash,
        },
    )
    .unwrap();
    assert!(matches!(
        result.statements()[0].finding,
        Finding::NotRevoked(_)
    ));
    for statement in &result.statements()[1..] {
        assert!(matches!(
            statement.finding,
            Finding::Unusable(Unusable::Lookup(status::LookupFailure::UnsupportedHash))
        ));
    }
    let shared =
        status::assess(&path, 0, &sources, &query(&utc), &context, &oracle, &Hash).unwrap();
    assert!(matches!(
        shared.statements()[0].finding,
        Finding::Unusable(Unusable::UnsupportedResponderDigest)
    ));
    // Without a sent CertID both conflicting entries remain ambiguous.
    let mixed = status::assess_with_ocsp_digests(
        &path,
        0,
        &sources[2..],
        &query(&utc),
        &context,
        &oracle,
        status::OcspDigests {
            responder_key: &Policy::RejectStart,
            cert_id: &Policy::Both,
        },
    )
    .unwrap();
    for statement in mixed.statements() {
        assert!(matches!(
            statement.finding,
            Finding::Unusable(Unusable::Lookup(status::LookupFailure::Ambiguous))
        ));
    }
    for source in &sources[..2] {
        assert!(matches!(
            status::assess_with_ocsp_digests(
                &path,
                0,
                core::slice::from_ref(source),
                &query(&utc),
                &context,
                &oracle,
                status::OcspDigests {
                    responder_key: &Policy::RejectStart,
                    cert_id: &Policy::RejectStart
                }
            ),
            Err(status::Error::Digest(MemoryError::WorkExceeded))
        ));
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
    fn compare<W: Work>(&self, (): &(), (): &(), work: &W) -> Result<Ordering, MemoryError> {
        work.charge_work(1)?;
        Ok(Ordering::Equal)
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
        work.charge_work(u64::try_from(bytes.len()).unwrap())?;
        state.update(bytes);
        Ok(())
    }
    fn finish<W: Work>(&self, state: Sha256, work: &W) -> Result<[u8; 32], MemoryError> {
        work.charge_work(1)?;
        Ok(state.finalize().into())
    }
    fn matches<W: Work>(
        &self,
        (): &(),
        output: &[u8; 32],
        expected: &[u8],
        work: &W,
    ) -> Result<bool, MemoryError> {
        work.charge_work(32)?;
        Ok(output.as_slice() == expected)
    }
}

impl AsnDigest<'_> for Hash {
    fn identity(&self, algorithm: Algorithm) -> Option<()> {
        (algorithm == Algorithm::Sha256).then_some(())
    }
}

fn at(day: i64) -> Instant {
    Instant::new(1_735_689_600 + (day - 1) * 86_400, 0).unwrap()
}

fn query<'q>(utc: &'q LeapTable<'q>) -> Query<'q> {
    Query {
        interval: Interval {
            lower: Some(at(3)),
            upper: at(5),
        },
        now: at(10),
        utc,
        max_freshness_seconds: None,
    }
}

fn keys() -> (SigningKey, SigningKey) {
    (
        SigningKey::from_bytes((&[1; 32]).into()).unwrap(),
        SigningKey::from_bytes((&[2; 32]).into()).unwrap(),
    )
}

fn certificates(root: &SigningKey, leaf: &SigningKey) -> (Vec<u8>, Vec<u8>) {
    (
        certificate_with_extensions(
            "Root",
            "Root",
            root,
            root,
            &ext(oid::KEY_USAGE, true, &tlv(3, &[1, 0x82])),
        ),
        certificate("Leaf", "Root", leaf, root),
    )
}

fn context<'a, 'q, E: Work>(
    execution: &'q E,
    verifier: &'q Oracle,
) -> ValidationContext<'a, 'q, Oracle, (), (), E> {
    ValidationContext {
        execution,
        interval: path::Interval::at(at(5).seconds()),
        policy: path::Policy::default(),
        bounds: ValidationBounds::default(),
        verifier,
        watch: &(),
        recognizer: &(),
    }
}

fn checked<'a, E: Work>(
    root: &'a Certificate<'a>,
    leaf: &'a Certificate<'a>,
    context: &ValidationContext<'a, '_, Oracle, (), (), E>,
) -> pki::CheckedPath<'a> {
    let PathOutcome::Accepted(path) =
        pki::check_path(&[leaf], Anchor::from_certificate(root), context).unwrap()
    else {
        panic!("test path is statically valid")
    };
    path
}

fn crl<'a>(list: &'a CertificateList<'a>) -> Source<'a, 'a> {
    Source::Crl {
        list,
        authorities: &[CrlAuthority::Anchor],
    }
}

#[test]
fn complete_lists_produce_clear_revoked_hold_stale_and_partial() {
    // These are signed source facts on the selected original member, not
    // synthetic statements injected into the join.
    let (root_key, leaf_key) = keys();
    let (root_der, leaf_der) = certificates(&root_key, &leaf_key);
    let account = memory(1 << 20);
    let parser = Parser::der(account.clone());
    let root = Certificate::read(&parser, &root_der, 1).unwrap();
    let leaf = Certificate::read(&parser, &leaf_der, 500).unwrap();
    let oracle = Oracle {
        calls: Cell::new(0),
    };
    let context = context(&account, &oracle);
    let path = checked(&root, &leaf, &context);
    let utc = LeapTable::new(at(1).seconds() - 1, at(11).seconds(), &[]).unwrap();
    let query = query(&utc);
    let empty = List::empty();
    let lists = [
        empty,
        List {
            entry: Some(("250102000000Z", 1)),
            ..empty
        },
        List {
            entry: Some(("250104000000Z", 1)),
            ..empty
        },
        List {
            entry: Some(("250106000000Z", 1)),
            ..empty
        },
        List {
            entry: Some(("250104000000Z", 6)),
            ..empty
        },
        List {
            next: "250105000000Z",
            ..empty
        },
        List {
            partition: Some(true),
            ..empty
        },
    ];
    for (index, list) in lists.iter().enumerate() {
        let der = list.sign(&root_key);
        let list = CertificateList::read(&parser, &der, 1000).unwrap();
        let sources = [crl(&list)];
        let outcome = status::assess(&path, 0, &sources, &query, &context, &oracle, &Hash).unwrap();
        assert_eq!(outcome.member(), 0);
        assert_eq!(outcome.statements()[0].sources.primary, 0);
        match (index, outcome.status()) {
            (
                0,
                Status::NotRevoked {
                    basis: 0,
                    later: None,
                },
            )
            | (4, Status::OnHold { basis: 0 })
            | (5, Status::NotFresh { basis: 0 }) => {}
            (
                1,
                Status::Revoked {
                    basis: 0,
                    revoked,
                    when: When::Before,
                },
            ) => assert_eq!(revoked.at.instant(), at(2)),
            (
                2,
                Status::Revoked {
                    basis: 0,
                    revoked,
                    when: When::NotProvablyAfter,
                },
            ) => assert_eq!(revoked.reason, Some(Reason::KeyCompromise)),
            (
                3,
                Status::NotRevoked {
                    basis: 0,
                    later: Some(revoked),
                },
            ) => assert_eq!(revoked.at.instant(), at(6)),
            (6, Status::PartialReasons { basis: 0, covered }) => assert_eq!(covered.bits(), 2),
            mismatch => panic!("unexpected assessment: {mismatch:?}"),
        }
    }
    let narrow = LeapTable::new(at(4).seconds() + 1, at(11).seconds(), &[]).unwrap();
    let outside = Query {
        utc: &narrow,
        ..query
    };
    let der = empty.sign(&root_key);
    let list = CertificateList::read(&parser, &der, 2000).unwrap();
    let result =
        status::assess(&path, 0, &[crl(&list)], &outside, &context, &oracle, &Hash).unwrap();
    assert_eq!(
        result.status(),
        Status::Uncertain(Uncertainty::OutsideCoverage)
    );
}

#[test]
fn chain_uses_child_issuance_for_noncompromise_ca_revocation() {
    // Authentic revocation stays observable. Only the model's applicable
    // instant changes, and only for a CA with a known noncompromise reason.
    let (root_key, leaf_key) = keys();
    let issuer_key = SigningKey::from_bytes((&[3; 32]).into()).unwrap();
    let (root_der, _) = certificates(&root_key, &leaf_key);
    let issuer_der = certificate_with_extensions(
        "Issuer",
        "Root",
        &issuer_key,
        &root_key,
        &ext(oid::BASIC_CONSTRAINTS, true, &tlv(0x30, &tlv(1, &[0xff]))),
    );
    let leaf_der = certificate_with_extensions(
        "Leaf",
        "Issuer",
        &leaf_key,
        &issuer_key,
        &ext(oid::DATE_OF_CERT_GEN, false, &tlv(0x18, b"20250102000000Z")),
    );
    let account = memory(1 << 20);
    let parser = Parser::der(account.clone());
    let root = Certificate::read(&parser, &root_der, 1).unwrap();
    let issuer = Certificate::read(&parser, &issuer_der, 500).unwrap();
    let leaf = Certificate::read(&parser, &leaf_der, 1000).unwrap();
    let oracle = Oracle {
        calls: Cell::new(0),
    };
    let context = context(&account, &oracle);
    let utc = LeapTable::new(at(1).seconds() - 1, at(11).seconds(), &[]).unwrap();
    let query = query(&utc);
    for model in [path::ValidityModel::Shell, path::ValidityModel::Chain] {
        let PathOutcome::Accepted(checked) = pki::check_path_with_validity(
            &[&leaf, &issuer],
            Anchor::from_certificate(&root),
            &context,
            path::ValidityPolicy::ades(model),
        )
        .unwrap() else {
            panic!("test path must pass static validation")
        };
        for (date, reason, expect_clear) in [
            ("250103000000Z", 4, model == path::ValidityModel::Chain),
            ("250102000000Z", 4, false),
            ("250103000000Z", 1, false),
            ("250103000000Z", 0, false),
        ] {
            let der = List {
                entry: Some((date, reason)),
                ..List::empty()
            }
            .sign(&root_key);
            let list = CertificateList::read(&parser, &der, 1500).unwrap();
            let outcome =
                status::assess(&checked, 0, &[crl(&list)], &query, &context, &oracle, &Hash)
                    .unwrap();
            let Finding::Revoked(revoked) = outcome.statements()[0].finding else {
                panic!("authenticated CRL must retain the revocation")
            };
            if expect_clear {
                assert_eq!(
                    outcome.status(),
                    Status::NotRevoked {
                        basis: 0,
                        later: Some(revoked),
                    }
                );
            } else {
                assert!(matches!(outcome.status(), Status::Revoked { basis: 0, .. }));
            }
        }
    }
}

#[test]
fn mixed_sources_keep_conflict_never_issued_and_authentication_failures() {
    // Good and revoked answers with equal issuance conflict, an extended
    // never-issued answer remains distinct, and a forged signature cannot speak.
    let (root_key, leaf_key) = keys();
    let (root_der, leaf_der) = certificates(&root_key, &leaf_key);
    let account = memory(1 << 20);
    let parser = Parser::der(account.clone());
    let root = Certificate::read(&parser, &root_der, 1).unwrap();
    let leaf = Certificate::read(&parser, &leaf_der, 500).unwrap();
    let oracle = Oracle {
        calls: Cell::new(0),
    };
    let context = context(&account, &oracle);
    let path = checked(&root, &leaf, &context);
    let utc = LeapTable::new(at(1).seconds() - 1, at(11).seconds(), &[]).unwrap();
    let query = query(&utc);
    let good = signed_response(&root_key, "Root", &root_key, &tlv(0x80, &[]), 7, false);
    let unknown = signed_response(&root_key, "Root", &root_key, &tlv(0x82, &[]), 7, false);
    let revoked = signed_response(
        &root_key,
        "Root",
        &root_key,
        &tlv(
            0xa1,
            &[tlv(0x18, b"20250102000000Z"), tlv(0xa0, &tlv(10, &[1]))].concat(),
        ),
        7,
        false,
    );
    let never = signed_response(
        &root_key,
        "Root",
        &root_key,
        &tlv(
            0xa1,
            &[tlv(0x18, b"19700101000000Z"), tlv(0xa0, &tlv(10, &[6]))].concat(),
        ),
        7,
        true,
    );
    let forged = signed_response(&root_key, "Root", &leaf_key, &tlv(0x80, &[]), 7, false);
    let other = signed_response(&root_key, "Root", &root_key, &tlv(0x80, &[]), 9, false);
    let artifacts = [&good, &unknown, &revoked, &never, &forged, &other];
    let decoded = artifacts.map(|bytes| basic(&parser, bytes));
    let [good, unknown, revoked, never, forged, other] =
        decoded.each_ref().map(|response| Source::Ocsp {
            response,
            nonce: None,
            intended_signer: None,
            responders: &[],
        });
    let result = status::assess(
        &path,
        0,
        &[unknown, forged, other],
        &query,
        &context,
        &oracle,
        &Hash,
    )
    .unwrap();
    assert_eq!(result.status(), Status::Unknown { basis: 0 });
    assert!(matches!(
        result.statements()[1].finding,
        Finding::Unusable(Unusable::OcspAuthentication(
            ocsp::SignatureFailure::Signature
        ))
    ));
    assert!(matches!(
        result.statements()[2].finding,
        Finding::Unusable(Unusable::Lookup(status::LookupFailure::Missing))
    ));
    let result = status::assess(&path, 0, &[never], &query, &context, &oracle, &Hash).unwrap();
    assert_eq!(result.status(), Status::NotIssued { basis: 0 });
    let empty_der = List::empty().sign(&root_key);
    let empty = CertificateList::read(&parser, &empty_der, 4000).unwrap();
    let result = status::assess(
        &path,
        0,
        &[crl(&empty), good, revoked],
        &query,
        &context,
        &oracle,
        &Hash,
    )
    .unwrap();
    let Status::Conflict { first, second } = result.status() else {
        panic!("the OCSP assertions disagree");
    };
    assert_eq!(result.statements()[first].sources.primary, 1);
    assert_eq!(result.statements()[second].sources.primary, 2);
    assert_eq!(
        status::assess(&path, 0, &[], &query, &context, &oracle, &Hash)
            .unwrap()
            .status(),
        Status::NoEvidence
    );
}

#[test]
fn competing_evidence_preserves_status_time_revocation_dates_and_reason_defaults() {
    let (root_key, leaf_key) = keys();
    let (root_der, leaf_der) = certificates(&root_key, &leaf_key);
    let account = memory(1 << 20);
    let parser = Parser::der(account.clone());
    let root = Certificate::read(&parser, &root_der, 1).unwrap();
    let leaf = Certificate::read(&parser, &leaf_der, 500).unwrap();
    let oracle = Oracle {
        calls: Cell::new(0),
    };
    let context = context(&account, &oracle);
    let path = checked(&root, &leaf, &context);
    let utc = LeapTable::new(at(1).seconds() - 1, at(11).seconds(), &[]).unwrap();
    let query = Query {
        interval: Interval {
            lower: Some(at(5)),
            upper: at(6),
        },
        ..query(&utc)
    };

    let responses = [
        tlv(0x80, &[]),
        tlv(0xa1, &tlv(0x18, b"20250102000000Z")),
        tlv(
            0xa1,
            &[tlv(0x18, b"20250102000000Z"), tlv(0xa0, &tlv(10, &[0]))].concat(),
        ),
    ]
    .map(|result| signed_response(&root_key, "Root", &root_key, &result, 7, false));
    let responses = responses.each_ref().map(|bytes| basic(&parser, bytes));
    let [good, absent, unspecified] = responses.each_ref().map(|response| Source::Ocsp {
        response,
        nonce: None,
        intended_signer: None,
        responders: &[],
    });
    let lists = [
        List {
            issued: "250104003000Z",
            entry: Some(("250102000000Z", 6)),
            ..List::empty()
        },
        List {
            entry: Some(("250102000000Z", 1)),
            ..List::empty()
        },
        List {
            issued: "250108000000Z",
            entry: Some(("250107000000Z", 1)),
            ..List::empty()
        },
    ]
    .map(|list| list.sign(&root_key));
    let [hold, early, late] = lists
        .each_ref()
        .map(|bytes| CertificateList::read(&parser, bytes, 3000).unwrap());
    let assess = |sources: [_; 2]| {
        status::assess(&path, 0, &sources, &query, &context, &oracle, &Hash).unwrap()
    };

    // A later signature on the OCSP response does not advance its assertion.
    let mixed = assess([good, crl(&hold)]);
    // Two permanent revocations straddle the signature's latest possible time.
    let dates = assess([crl(&early), crl(&late)]);
    // Equivalent reasons must agree without losing the original encodings.
    let reasons = assess([absent, unspecified]);
    assert_eq!(
        [
            matches!(mixed.status(), Status::OnHold { .. }),
            matches!(dates.status(), Status::Conflict { .. }),
            matches!(reasons.status(), Status::Revoked { .. }),
        ],
        [true; 3],
        "held: {:?}, dates: {:?}, reasons: {:?}",
        mixed.status(),
        dates.status(),
        reasons.status(),
    );
    assert!(
        matches!(reasons.statements()[0].finding, Finding::Revoked(revoked) if revoked.reason.is_none())
    );
    assert!(
        matches!(reasons.statements()[1].finding, Finding::Revoked(revoked) if revoked.reason == Some(Reason::Unspecified))
    );
}

const CLEAR: List<'_> = List::empty();
const COMPROMISED: List<'_> = List {
    entry: Some(("250102000000Z", 1)),
    ..CLEAR
};
const OLDER: &str = "250103120000Z";
const NEWER: &str = "250105000000Z";

/// The status kind, and the original sources of the disagreeing statements.
fn joined(outcome: &status::Assessment<'_, '_>) -> (&'static str, Vec<usize>) {
    let kind = match outcome.status() {
        Status::Revoked { .. } => "revoked",
        Status::OnHold { .. } => "on hold",
        Status::Conflict { .. } => "conflict",
        Status::Uncertain(_) => "uncertain",
        Status::NoEvidence => "no evidence",
        status => panic!("unexpected assessment: {status:?}"),
    };
    let sources = outcome
        .disagreeing()
        .map(|index| outcome.statements()[index].sources.primary);
    (kind, sources.collect())
}

#[test]
fn disagreeing_lists_stay_listed_whatever_the_status_decides() {
    // A proven revocation hides a contradiction from the status, and the
    // comparison rules are not public: the assessment has to name the
    // contradicting sources itself, without listing evidence that only
    // updates, repeats or does not concern the deciding statement.
    let (root_key, leaf_key) = keys();
    let (root_der, leaf_der) = certificates(&root_key, &leaf_key);
    let account = memory(1 << 20);
    let parser = Parser::der(account.clone());
    let root = Certificate::read(&parser, &root_der, 1).unwrap();
    let leaf = Certificate::read(&parser, &leaf_der, 500).unwrap();
    let oracle = Oracle {
        calls: Cell::new(0),
    };
    let context = context(&account, &oracle);
    let path = checked(&root, &leaf, &context);
    let utc = LeapTable::new(at(1).seconds() - 1, at(11).seconds(), &[]).unwrap();
    let narrow = LeapTable::new(at(4).seconds() + 1, at(11).seconds(), &[]).unwrap();

    let values = [
        CLEAR,
        List {
            issued: OLDER,
            ..CLEAR
        },
        COMPROMISED,
        List {
            issued: OLDER,
            ..COMPROMISED
        },
        List {
            issued: OLDER,
            entry: Some(("250102000000Z", 6)),
            ..CLEAR
        },
        // keyCompromise only, and cACompromise only.
        List {
            issued: NEWER,
            partition: Some(true),
            ..COMPROMISED
        },
        List {
            issued: NEWER,
            partition: Some(true),
            some_reasons: CA_COMPROMISE,
            ..CLEAR
        },
        List {
            partition: Some(true),
            some_reasons: CA_COMPROMISE,
            entry: Some(("250106000000Z", 2)),
            ..CLEAR
        },
        List {
            number: 2,
            base: Some(1),
            ..COMPROMISED
        },
    ]
    .map(|list| list.sign(&root_key));
    let lists = values
        .each_ref()
        .map(|bytes| CertificateList::read(&parser, bytes, 3000).unwrap());
    let [
        good,
        old_good,
        revoked,
        old_revoked,
        old_hold,
        key_revoked,
        ca_good,
        ca_later,
        delta,
    ] = lists.each_ref().map(crl);

    let check = |sources: &[_], utc, kind, disagreeing: &[usize]| {
        let outcome =
            status::assess(&path, 0, sources, &query(utc), &context, &oracle, &Hash).unwrap();
        assert_eq!(joined(&outcome), (kind, disagreeing.to_vec()));
    };
    check(&[old_good, revoked], &utc, "revoked", &[0]);
    // A newer list that dropped a permanent revocation.
    check(&[good, old_revoked], &utc, "conflict", &[1]);
    // The full lists conflict about every other reason. The status is the
    // revocation alone, and only the clear list contradicts it.
    check(&[good, revoked, key_revoked], &utc, "revoked", &[0]);
    // Disjoint reasons do not contradict each other, while two answers for
    // the reasons outside the basis still do.
    check(&[key_revoked, ca_good], &utc, "revoked", &[]);
    check(&[key_revoked, ca_good, ca_later], &utc, "revoked", &[2]);
    // A hold that outlives a newer clear answer.
    check(&[old_hold, good], &utc, "on hold", &[1]);
    // The base is the delta's input, not a second opinion.
    check(&[good, delta], &utc, "revoked", &[]);
    // No statement is the basis, yet the two still contradict each other.
    check(&[old_good, revoked], &narrow, "uncertain", &[0]);
    check(&[], &utc, "no evidence", &[]);
}

#[test]
fn responses_that_repeat_or_know_nothing_do_not_disagree() {
    // An omitted reason is unspecified, an unknown answer leaves the question
    // to other sources (RFC 6960 §2.2) and a forged one states nothing.
    let (root_key, leaf_key) = keys();
    let (root_der, leaf_der) = certificates(&root_key, &leaf_key);
    let account = memory(1 << 20);
    let parser = Parser::der(account.clone());
    let root = Certificate::read(&parser, &root_der, 1).unwrap();
    let leaf = Certificate::read(&parser, &leaf_der, 500).unwrap();
    let oracle = Oracle {
        calls: Cell::new(0),
    };
    let context = context(&account, &oracle);
    let path = checked(&root, &leaf, &context);
    let utc = LeapTable::new(at(1).seconds() - 1, at(11).seconds(), &[]).unwrap();
    let list_der = COMPROMISED.sign(&root_key);
    let list = CertificateList::read(&parser, &list_der, 3000).unwrap();
    let responses = [
        (tlv(0xa1, &tlv(0x18, b"20250102000000Z")), &root_key),
        (
            tlv(
                0xa1,
                &[tlv(0x18, b"20250102000000Z"), tlv(0xa0, &tlv(10, &[0]))].concat(),
            ),
            &root_key,
        ),
        (tlv(0x82, &[]), &root_key),
        // Signed by a key that no authority vouches for.
        (tlv(0x80, &[]), &leaf_key),
    ]
    .map(|(result, signer)| signed_response(&root_key, "Root", signer, &result, 7, false));
    let responses = responses.each_ref().map(|bytes| basic(&parser, bytes));
    let [absent, unspecified, unknown, forged] =
        responses.each_ref().map(|response| Source::Ocsp {
            response,
            nonce: None,
            intended_signer: None,
            responders: &[],
        });

    for sources in [&[absent, unspecified][..], &[unknown, forged, crl(&list)]] {
        let outcome =
            status::assess(&path, 0, sources, &query(&utc), &context, &oracle, &Hash).unwrap();
        assert_eq!(joined(&outcome), ("revoked", vec![]));
    }
}

#[test]
fn delta_release_does_not_erase_an_overlapping_hold_or_claim_an_expired_serial() {
    // RFC 5280 §§5.2.4, 5.3.1: a removal bounds the release. An intermediate
    // entry removed after expiry can also have been a permanent revocation.
    let (root_key, leaf_key) = keys();
    let (root_der, _) = certificates(&root_key, &leaf_key);
    let target_der =
        certificate_with_expiry("Leaf", "Root", &leaf_key, &root_key, &[], b"250106000000Z");
    let account = memory(1 << 20);
    let parser = Parser::der(account.clone());
    let root = Certificate::read(&parser, &root_der, 1).unwrap();
    let target = Certificate::read(&parser, &target_der, 500).unwrap();
    let oracle = Oracle {
        calls: Cell::new(0),
    };
    let context = context(&account, &oracle);
    let path = checked(&root, &target, &context);
    let utc = LeapTable::new(at(1).seconds() - 1, at(11).seconds(), &[]).unwrap();
    let historical = query(&utc);
    let base = List::empty();
    let hold = List {
        entry: Some(("250102000000Z", 6)),
        ..base
    };
    let released = List {
        number: 2,
        base: Some(1),
        issued: "250105000000Z",
        entry: Some(("250105000000Z", 8)),
        ..base
    };
    let expired = List {
        issued: "250107000000Z",
        ..released
    };
    let same_time = List {
        issued: base.issued,
        entry: Some(("250102000000Z", 1)),
        ..released
    };
    let values = [base, hold, released, expired, same_time].map(|list| list.sign(&root_key));
    let [base, hold, released, expired, same_time] = values
        .each_ref()
        .map(|bytes| CertificateList::read(&parser, bytes, 2000).unwrap());
    let related = [crl(&released), crl(&hold)];
    let outcome =
        status::assess(&path, 0, &related, &historical, &context, &oracle, &Hash).unwrap();
    assert!(matches!(outcome.status(), Status::OnHold { .. }));
    assert!(
        outcome
            .statements()
            .iter()
            .any(|value| value.sources.primary == 0 && value.sources.base == Some(1))
    );

    let after = Query {
        interval: Interval {
            lower: Some(at(5)),
            upper: at(6),
        },
        ..historical
    };
    let outcome = status::assess(&path, 0, &related, &after, &context, &oracle, &Hash).unwrap();
    let Status::NotRevoked { basis, later: None } = outcome.status() else {
        panic!("hold released before this signature");
    };
    assert_eq!(outcome.statements()[basis].sources.primary, 0);

    let outcome = status::assess(
        &path,
        0,
        &[crl(&base), crl(&expired)],
        &historical,
        &context,
        &oracle,
        &Hash,
    )
    .unwrap();
    assert!(matches!(outcome.status(), Status::HeldOrRevoked { .. }));

    // A delta with the same timestamp and a strictly higher CRL number
    // updates its own base. That base's omission cannot conflict with it.
    let outcome = status::assess(
        &path,
        0,
        &[crl(&base), crl(&same_time)],
        &historical,
        &context,
        &oracle,
        &Hash,
    )
    .unwrap();
    assert!(matches!(outcome.status(), Status::Revoked { .. }));

    let outcome = status::assess(
        &path,
        0,
        &[crl(&expired)],
        &historical,
        &context,
        &oracle,
        &Hash,
    )
    .unwrap();
    assert_eq!(outcome.status(), Status::NoEvidence);
    assert!(matches!(
        outcome.statements()[0].finding,
        Finding::Unusable(Unusable::DeltaWithoutBase)
    ));
}

#[test]
fn malformed_crl_has_a_located_finding_and_cannot_hide_an_independent_source() {
    // RFC 5280 §5.2.5: noncritical IDP invalidates the source, including
    // as a delta, while other authenticated sources still speak.
    let (root_key, leaf_key) = keys();
    let (root_der, leaf_der) = certificates(&root_key, &leaf_key);
    let account = memory(1 << 20);
    let parser = Parser::der(account.clone());
    let root = Certificate::read(&parser, &root_der, 1).unwrap();
    let leaf = Certificate::read(&parser, &leaf_der, 500).unwrap();
    let oracle = Oracle {
        calls: Cell::new(0),
    };
    let context = context(&account, &oracle);
    let path = checked(&root, &leaf, &context);
    let utc = LeapTable::new(at(1).seconds() - 1, at(11).seconds(), &[]).unwrap();
    let query = query(&utc);
    let good_der = List::empty().sign(&root_key);
    let good = CertificateList::read(&parser, &good_der, 1000).unwrap();
    for base in [None, Some(1)] {
        let bad_der = List {
            number: 2,
            base,
            partition: Some(false),
            ..List::empty()
        }
        .sign(&root_key);
        let bad = CertificateList::read(&parser, &bad_der, 2000).unwrap();
        let span = bad
            .tbs()
            .extensions()
            .get(oid::ISSUING_DISTRIBUTION_POINT, &account)
            .unwrap()
            .unwrap()
            .span();
        let outcome = status::assess(
            &path,
            0,
            &[crl(&bad), crl(&good)],
            &query,
            &context,
            &oracle,
            &Hash,
        )
        .unwrap();
        assert_eq!(outcome.statements().len(), 2);
        assert_eq!(
            outcome.statements()[0].finding,
            Finding::Unusable(Unusable::NoncriticalIssuingDistributionPoint(span))
        );
        let Status::NotRevoked { basis, later: None } = outcome.status() else {
            panic!("independent complete CRL still decides");
        };
        assert_eq!(outcome.statements()[basis].sources.primary, 1);
        let only_bad =
            status::assess(&path, 0, &[crl(&bad)], &query, &context, &oracle, &Hash).unwrap();
        assert_eq!(only_bad.status(), Status::NoEvidence);
    }
}

#[test]
fn complementary_crls_require_both_proofs_at_the_historical_limit() {
    // The old first partition is superseded. The other seven reasons
    // still require the second list and its own proof.
    let (root_key, leaf_key) = keys();
    let (root_der, leaf_der) = certificates(&root_key, &leaf_key);
    let account = memory(1 << 20);
    let parser = Parser::der(account.clone());
    let root = Certificate::read(&parser, &root_der, 1).unwrap();
    let leaf = Certificate::read(&parser, &leaf_der, 500).unwrap();
    let oracle = Oracle {
        calls: Cell::new(0),
    };
    let context = context(&account, &oracle);
    let path = checked(&root, &leaf, &context);
    let utc = LeapTable::new(at(1).seconds() - 1, at(12).seconds(), &[]).unwrap();
    let part = List {
        partition: Some(true),
        next: "250111000000Z",
        ..List::empty()
    };
    let lists = [
        List {
            issued: "250103000000Z",
            ..part
        },
        part,
        List {
            some_reasons: &[7, 0x3f, 0x80],
            ..part
        },
    ]
    .map(|list| list.sign(&root_key));
    let lists = lists
        .each_ref()
        .map(|bytes| CertificateList::read(&parser, bytes, 2000).unwrap());
    let sources = lists.each_ref().map(crl);
    let outcome =
        status::assess(&path, 0, &sources, &query(&utc), &context, &oracle, &Hash).unwrap();
    assert!(
        matches!(outcome.status(), Status::NotRevoked { .. }),
        "{:?}",
        outcome.status()
    );
    assert!(outcome.deciding().eq([1, 2]));
    let replacement = status::assess(
        &path,
        0,
        &sources[..2],
        &query(&utc),
        &context,
        &oracle,
        &Hash,
    )
    .unwrap();
    assert!(replacement.deciding().eq([1]));
    assert!(historical_partition(replacement.statements(), &account, false).is_none());
    let statements = outcome.statements();
    assert!(historical_partition(statements, &account, false).is_none());
    assert_eq!(
        historical_partition(statements, &account, true),
        Some(at(4))
    );
}

// RFC 5280 §6.3.3(k) requires every reason, including in the historical
// selection under EN 319 102-1 §5.6.2.2.4 step 2(a).
fn historical_partition(
    statements: &[status::Statement<'_>],
    account: &impl Work,
    complete: bool,
) -> Option<Instant> {
    use structured_ltv::validation::{
        Chain, ETSI_TS_119_312_V2_1_1, Elements, Requirements, SubIndication, long_term::*,
    };
    let validity = Validity {
        not_before: at(1),
        not_after: at(9),
    };
    let records: Vec<_> = statements
        .iter()
        .enumerate()
        .map(|(index, statement)| RevocationData {
            object: Object(index + 2),
            base: None,
            issuer: Object(1),
            issuer_validity: validity,
            issued: statement.issued.instant(),
            fresh_before: Some(if index == 2 { at(9) } else { at(11) }),
            status: Revocation::Clear,
            reasons: statement.reasons,
            crypto: &[],
            delegated: None,
        })
        .collect();
    let members = [Member {
        object: Object(0),
        crypto: &[],
        revocations: RevocationCheck::Required(&records),
    }];
    let candidates = [Candidate {
        chain: Chain::Valid,
        recognized: true,
        anchor_sunset: None,
        validity,
        members: &members,
    }];
    let mut proofs = vec![
        Proof {
            object: Object(0),
            at: at(2),
        },
        Proof {
            object: Object(1),
            at: at(3),
        },
        Proof {
            object: Object(2),
            at: at(5),
        },
        Proof {
            object: Object(5),
            at: at(4),
        },
    ];
    if statements.len() > 1 {
        proofs.push(Proof {
            object: Object(3),
            at: at(5),
        });
    }
    if complete {
        proofs.push(Proof {
            object: Object(4),
            at: at(5),
        });
    }
    let requirements = Requirements {
        crypto: ETSI_TS_119_312_V2_1_1,
        elements: Elements::NONE,
        timestamp_delay: None,
    };
    let result = validate_past_signature(
        &PastInputs {
            object_count: 6,
            proofs: &proofs,
            now: at(10),
            current: Decision::Finding(SubIndication::OutOfBoundsNoPoe),
            current_path: Some(0),
            signature: Signature {
                value: Object(5),
                validity,
                candidates: &candidates,
                model: ValidityModel::Shell,
                current: &[],
                affected_crypto: &[],
            },
        },
        &requirements,
        account,
    )
    .unwrap();
    match result.certificate {
        Some(PastCertificate::Finding {
            sub: SubIndication::NoPoe,
            ..
        }) => None,
        Some(PastCertificate::Passed { horizon, .. }) => Some(horizon.time()),
        _ => panic!("unexpected certificate: {result:?}"),
    }
}

#[test]
fn expiry_evidence_needs_usable_post_expiry_status_for_every_reason() {
    // A positive pre-expiry CRL or a partial post-expiry partition is
    // insufficient for EN 319 102-1 §5.2.6.4 step 7 NOTE 8.
    let (root_key, leaf_key) = keys();
    let (root_der, _) = certificates(&root_key, &leaf_key);
    let leaf_der =
        certificate_with_expiry("Leaf", "Root", &leaf_key, &root_key, &[], b"250106000000Z");
    let account = memory(1 << 20);
    let parser = Parser::der(account.clone());
    let root = Certificate::read(&parser, &root_der, 1).unwrap();
    let leaf = Certificate::read(&parser, &leaf_der, 500).unwrap();
    let oracle = Oracle {
        calls: Cell::new(0),
    };
    let context = context(&account, &oracle);
    let path = checked(&root, &leaf, &context);
    let utc = LeapTable::new(at(1).seconds() - 1, at(11).seconds(), &[]).unwrap();
    let query = query(&utc);
    let late = List {
        issued: "250107000000Z",
        ..List::empty()
    };
    let values = [
        List::empty(),
        late,
        List {
            retains_expired: true,
            partition: Some(true),
            ..late
        },
        List {
            retains_expired: true,
            ..late
        },
    ]
    .map(|list| list.sign(&root_key));
    let [early, no_retention, partial, retained] = values
        .each_ref()
        .map(|bytes| CertificateList::read(&parser, bytes, 2000).unwrap());
    for (sources, expected) in [
        (&[crl(&early)][..], ExpiryEvidence::Unestablished),
        (&[crl(&no_retention)][..], ExpiryEvidence::Unestablished),
        (
            &[crl(&early), crl(&partial)][..],
            ExpiryEvidence::Unestablished,
        ),
        (&[crl(&retained)][..], ExpiryEvidence::RetainedStatus),
    ] {
        let outcome = status::assess(&path, 0, sources, &query, &context, &oracle, &Hash).unwrap();
        assert_eq!(outcome.expiry_evidence(), expected);
    }
}

#[test]
fn delegated_responder_needs_explicit_authority_and_responder_status() {
    // An authenticated response by another key may be authorized by local
    // configuration or by original direct delegation plus responder status.
    let (root_key, leaf_key) = keys();
    let (root_der, target_der) = certificates(&root_key, &leaf_key);
    let signer = SigningKey::from_bytes((&[3; 32]).into()).unwrap();
    let responder_der = certificate_with_extensions(
        "Responder",
        "Root",
        &signer,
        &root_key,
        &ext(
            oid::EXT_KEY_USAGE,
            false,
            &tlv(0x30, &tlv(6, oid::OCSP_SIGNING.as_bytes())),
        ),
    );
    let response_der = signed_response(&root_key, "Responder", &signer, &tlv(0x80, &[]), 7, false);
    let clear_der = List::empty().sign(&root_key);
    let account = memory(1 << 20);
    let parser = Parser::der(account.clone());
    let root = Certificate::read(&parser, &root_der, 1).unwrap();
    let target = Certificate::read(&parser, &target_der, 500).unwrap();
    let signer = Certificate::read(&parser, &responder_der, 1000).unwrap();
    let response = basic(&parser, &response_der);
    let list = CertificateList::read(&parser, &clear_der, 2000).unwrap();
    let oracle = Oracle {
        calls: Cell::new(0),
    };
    let context = context(&account, &oracle);
    let path = checked(&root, &target, &context);
    let production = response.produced_at().instant();
    let responder_context = ValidationContext {
        interval: path::Interval::at_instant(production),
        ..context
    };
    let responder_path = checked(&root, &signer, &responder_context);
    let utc = LeapTable::new(at(1).seconds() - 1, at(11).seconds(), &[]).unwrap();
    let query = query(&utc);
    let produced = Query {
        interval: Interval {
            lower: None,
            upper: production,
        },
        ..query
    };
    let assessment = status::assess(
        &responder_path,
        0,
        &[crl(&list)],
        &produced,
        &context,
        &oracle,
        &Hash,
    )
    .unwrap();
    assert!(matches!(assessment.status(), Status::NotRevoked { .. }));
    let assess = |responders| {
        status::assess(
            &path,
            0,
            &[Source::Ocsp {
                response: &response,
                nonce: None,
                intended_signer: Some(&signer),
                responders,
            }],
            &query,
            &context,
            &oracle,
            &Hash,
        )
        .unwrap()
    };
    assert_eq!(assess(&[]).status(), Status::NoEvidence);
    let unresolved = [status::Responder::Delegate {
        path: &responder_path,
        revocation: None,
    }];
    let outcome = assess(&unresolved);
    assert!(matches!(
        outcome.statements()[0].finding,
        Finding::Unusable(Unusable::ResponderRevocationUnchecked)
    ));
    let delegate = [status::Responder::Delegate {
        path: &responder_path,
        revocation: Some(&assessment),
    }];
    assert!(matches!(
        assess(&delegate).status(),
        Status::NotRevoked { .. }
    ));
    let local = [status::Responder::Configured {
        certificate: &signer,
        key: path::EffectiveKey::standing(signer.tbs().public_key()),
    }];
    assert!(matches!(assess(&local).status(), Status::NotRevoked { .. }));
}

#[test]
fn producing_work_is_enforced_before_the_signature_provider_runs() {
    // New current work cannot reset the original CRL parser's ceiling.
    let (root_key, leaf_key) = keys();
    let (root_der, leaf_der) = certificates(&root_key, &leaf_key);
    let der = List::empty().sign(&root_key);
    let account = memory(1 << 20);
    let parser = Parser::der(account.clone());
    let root = Certificate::read(&parser, &root_der, 1).unwrap();
    let leaf = Certificate::read(&parser, &leaf_der, 500).unwrap();
    let producing = Parser::der(memory(1 << 20));
    let list = CertificateList::read(&producing, &der, 1100).unwrap();
    let original = list.execution_in(producing.memory());
    original
        .charge_work(original.work_remaining() as u64)
        .unwrap();
    let oracle = Oracle {
        calls: Cell::new(0),
    };
    let context = context(&account, &oracle);
    let path = checked(&root, &leaf, &context);
    let calls = oracle.calls.get();
    let utc = LeapTable::new(at(1).seconds() - 1, at(11).seconds(), &[]).unwrap();
    let result = status::assess(
        &path,
        0,
        &[crl(&list)],
        &query(&utc),
        &context,
        &oracle,
        &Hash,
    );
    assert!(matches!(
        result,
        Err(status::Error::Resource(MemoryError::WorkExceeded))
    ));
    assert_eq!(oracle.calls.get(), calls);
}
