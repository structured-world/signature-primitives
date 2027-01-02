//! One content pass answers for every check that covers the content.
#[path = "../support/ranged.rs"]
mod file;
#[path = "../support/framing.rs"]
mod framing;

use super::*;
use core::num::NonZeroUsize;
use file::{File, finish, path};
use framing::Shape;
use std::sync::Arc;
use structured_asn1::{
    Reader,
    memory::{Memory, MemoryAccount, OwnedVec},
};
use structured_cades::timestamp::CheckTime;
use structured_cms::{
    evidence::verify::Decision,
    provider::SignatureAnswer,
    signed::{Metadata, ranged::Message},
    timestamp::ImprintAgreement,
    verify::{ContentAgreement, ContentDigests, DocumentChecks},
};
use structured_ltv::timestamp::Purpose;
use structured_pkix::{Certificate, temporal::Instant};

const CONTENT: &[u8] = b"sample";

struct Fixture {
    root: Vec<u8>,
    leaf: Vec<u8>,
    tsa: Vec<u8>,
    signed: Vec<Vec<u8>>,
    unsigned: Vec<Vec<u8>>,
    signer: SigningKey,
}
impl Fixture {
    /// A content timestamp, an archive timestamp and a proof of existence
    /// after both.
    fn new() -> Self {
        let root_key = SigningKey::from_bytes((&[1; 32]).into()).unwrap();
        let key = SigningKey::from_bytes((&[2; 32]).into()).unwrap();
        let authority = SigningKey::from_bytes((&[3; 32]).into()).unwrap();
        let root = certificate("Root", "Root", &root_key, &root_key, false);
        let leaf = certificate("Signer", "Root", &key, &root_key, false);
        let tsa = certificate("TSA", "Root", &authority, &root_key, true);
        let over_content = token(CONTENT, &tsa, &root, &authority, true, None);
        let signed = vec![attribute(oid::CONTENT_TIMESTAMP.as_bytes(), &over_content)];
        let plain = signer(
            Some(oid::DATA.as_bytes()),
            CONTENT,
            &leaf,
            &key,
            &signed,
            &[],
        );
        let mut fixture = Self {
            root,
            leaf,
            tsa,
            signed,
            unsigned: vec![attribute(&[42, 9], &tlv(4, b"untouched"))],
            signer: key,
        };
        // Neither input depends on the framing or on where the content is.
        let before = fixture.message(false, Shape::DER);
        let archive = archive_token(&before, &fixture.tsa, &fixture.root, &authority, false);
        let archive = attribute(oid::ARCHIVE_TIMESTAMP_V3.as_bytes(), &archive);
        fixture.unsigned.push(archive);
        let input = fixture.proof_input(&plain);
        let stamped = token(&input, &fixture.tsa, &fixture.root, &authority, true, None);
        let value = [
            tlv(24, b"20260101000200Z"),
            tlv(0xa0, &stamped),
            tlv(0xa0, &fixture.leaf),
        ]
        .concat();
        let proof = attribute(&[4, 0, 0x8d, 0x45, 2, 2], &tlv(0x30, &value));
        fixture.unsigned.push(proof);
        fixture
    }

    /// The eight hashes of ETSI TS 101 733 V2.2.1 6.5.1, the second over the
    /// content.
    fn proof_input(&self, plain: &[u8]) -> Vec<u8> {
        let tree = |values: &[&Vec<u8>]| {
            let mut hashes: Vec<_> = values.iter().map(Sha256::digest).collect();
            hashes.sort();
            hashes.concat()
        };
        let parser = Parser::ber(memory());
        let mut reader = parser.read(plain, 0).unwrap();
        let element = reader.next_element().unwrap().unwrap();
        let model = structured_cms::signer::SignerInfo::read(&reader, &element).unwrap();
        let attributes = model.signed_attributes().unwrap().signed_bytes().unwrap();
        let identity = [
            vec![2, 1, 1],
            tlv(0x30, &[support::name("Root"), vec![2, 1, 7]].concat()),
            tlv(0x30, &tlv(6, oid::SHA256.as_bytes())),
        ];
        let signature = [
            tlv(0x30, &tlv(6, support::ECDSA)),
            tlv(4, &signature_octets(plain)),
        ];
        [
            tlv(6, oid::DATA.as_bytes()),
            CONTENT.to_vec(),
            // The proof carries the leaf a second time.
            tree(&[&self.root, &self.leaf, &self.leaf]),
            Vec::new(),
            identity.concat(),
            attributes.concat(),
            signature.concat(),
            tree(&self.unsigned.iter().collect::<Vec<_>>()),
        ]
        .iter()
        .flat_map(Sha256::digest)
        .collect()
    }

    fn message(&self, detached: bool, shape: Shape) -> Vec<u8> {
        let signature = signer(
            Some(oid::DATA.as_bytes()),
            CONTENT,
            &self.leaf,
            &self.signer,
            &self.signed,
            &self.unsigned,
        );
        shape.apply(&message(
            oid::DATA.as_bytes(),
            (!detached).then_some(CONTENT),
            &[self.root.clone(), self.leaf.clone()],
            &[],
            &[signature],
        ))
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Signer {
    matches: bool,
    /// `None`: no arithmetic is attempted once the content differs.
    signature: Option<SignatureAnswer>,
}
impl Signer {
    fn of(checks: &DocumentChecks<'_>) -> Self {
        let checked = &checks.checks()[0];
        let matches = match checked.content() {
            ContentAgreement::Matches => true,
            ContentAgreement::Differs => false,
            other => panic!("signed attributes carry a digest: {other:?}"),
        };
        Self {
            matches,
            signature: checked.signature(),
        }
    }
}
/// Every conclusion about the content, or the refusal to give one.
#[derive(Debug, PartialEq, Eq)]
struct Facts {
    content: Result<ImprintAgreement, String>,
    archive: Result<ImprintAgreement, String>,
    proof: Result<bool, String>,
}
impl Facts {
    fn all(imprint: ImprintAgreement) -> Self {
        Self {
            content: Ok(imprint),
            archive: Ok(imprint),
            proof: Ok(imprint == ImprintAgreement::Matches),
        }
    }

    fn refusals(&self) -> [&str; 3] {
        [
            self.content.as_ref().unwrap_err(),
            self.archive.as_ref().unwrap_err(),
            self.proof.as_ref().unwrap_err(),
        ]
    }
}

fn prepared<'m, 'd, R>(
    metadata: &'m Metadata<'d>,
    operation: &Reader<'d>,
    visit: impl FnOnce(&Preparation<'_, 'd>) -> R,
) -> R {
    let document = Document::from_metadata(metadata, operation).unwrap();
    visit(&Preparation::read(&document, &metadata.signers()[0], Level::Basic, operation).unwrap())
}

fn batch<'o, 'a>(
    path: &'a pki::CheckedPath<'_>,
    metadata: &'a Metadata<'a>,
    operation: &'o Reader<'a>,
    oracle: &'a Oracle,
    asked: &[Algorithm],
    detached: bool,
) -> DocumentBatch<'o, 'a, Oracle> {
    let prepare::Preparation::Ready(plan) = prepare::resolve(
        oracle,
        &metadata.signers()[0],
        path.members().last().unwrap().key(),
        operation,
        Scope::Content(oid::DATA),
    )
    .unwrap() else {
        panic!("real CMS plan");
    };
    let mut requests = operation.execution().vector();
    requests.try_push(plan).unwrap();
    let mode = if detached {
        ContentMode::Detached
    } else {
        ContentMode::Carried
    };
    DocumentBatch::prepare(
        oracle,
        metadata,
        requests.into_owned(),
        asked,
        mode,
        operation,
    )
    .unwrap()
}

fn asked<'a>(metadata: &'a Metadata<'a>, operation: &Reader<'a>) -> OwnedVec<Algorithm> {
    prepared(metadata, operation, |prepared| {
        prepared.content_digests(operation).unwrap()
    })
}

fn checks<'a>(
    fixture: &'a Fixture,
    metadata: &'a Metadata<'a>,
    oracle: &'a Oracle,
    digests: Option<&ContentDigests<'_, Oracle>>,
    (parser, operation): (&'a Parser, &Reader<'a>),
) -> Facts {
    let tsa = Certificate::read(parser, &fixture.tsa, 50_000).unwrap();
    let root = Certificate::read(parser, &fixture.root, 60_000).unwrap();
    let (path, interval) = path(&tsa, &root, operation, oracle);
    let utc = LeapTable::new(interval.from(), interval.to(), &[]).unwrap();
    let reference = Instant::new(1_767_312_000, 0).unwrap();
    let time = CheckTime {
        utc: &utc,
        reference: Some(reference),
        policy_accuracy: None,
    };
    prepared(metadata, operation, |prepared| {
        let pool = material::Pool::read(prepared, operation).unwrap();
        let at = |purpose| {
            prepared
                .timestamps()
                .iter()
                .position(|entry| entry.purpose() == purpose)
                .unwrap()
        };
        let content = pool
            .with_token(at(Purpose::Content), operation, |selected| {
                selected
                    .check_content(oracle, &path, operation, &time, digests, |_, _| {
                        Ok::<_, Infallible>(true)
                    })
                    .map(|checked| checked.imprint)
                    .map_err(|cause| format!("{cause:?}"))
            })
            .map_err(|cause| format!("{cause:?}"));
        let archive = match digests {
            Some(digests) => pool
                .with_token(at(Purpose::Archive), operation, |selected| {
                    selected
                        .check_archive(oracle, &path, operation, &time, digests, |_, _| {
                            Ok::<_, Infallible>(true)
                        })
                        .map(|checked| checked.timestamp().imprint)
                        .map_err(|cause| format!("{cause:?}"))
                })
                .map_err(|cause| format!("{cause:?}")),
            None => Err("no digests to pass".into()),
        };
        let authority = RecordAuthority {
            path: &path,
            parent: operation,
        };
        let proof = prepared
            .evidence(0, operation)
            .unwrap()
            .unwrap()
            .check_poe(
                oracle,
                operation,
                &authority,
                &utc,
                reference,
                digests,
                |_, _, _| Ok::<_, Infallible>(true),
                |_, _| Ok::<_, Infallible>(Decision::Valid),
            )
            .map(|checked| checked.verified().is_some())
            .map_err(|cause| format!("{cause:?}"));
        Facts {
            content,
            archive,
            proof,
        }
    })
}

/// Signer and content conclusions from a message held in memory.
fn resident(fixture: &Fixture, bytes: &[u8], detached: Option<&[u8]>) -> (Signer, Facts) {
    let parser = Parser::ber(memory());
    let message = SignedData::read(&parser, bytes, 0).unwrap();
    let operation = parser.read(&[], 0).unwrap();
    let oracle = Oracle::new();
    let metadata = message.metadata();
    let asked = asked(metadata, &operation);
    assert_eq!(&asked[..], &[Algorithm::Sha256], "three checks, one digest");
    let leaf = Certificate::read(&parser, &fixture.leaf, 50_000).unwrap();
    let root = Certificate::read(&parser, &fixture.root, 60_000).unwrap();
    let (path, _) = path(&leaf, &root, &operation, &oracle);
    let batch = batch(
        &path,
        metadata,
        &operation,
        &oracle,
        &asked,
        detached.is_some(),
    );
    let (signers, digests) = match detached {
        Some(content) => batch.run_detached(&mut [content]).unwrap(),
        None => batch.run_carried(&message).unwrap(),
    };
    let session = (&parser, &operation);
    let facts = checks(fixture, metadata, &oracle, Some(&digests), session);
    (Signer::of(&signers), facts)
}

/// The same conclusions from a message that stays in its source, whose content
/// is acquired by the one pass and by nothing after it.
fn ranged(fixture: &Fixture, bytes: &[u8], detached: Option<&[u8]>) -> (Signer, Facts) {
    let file = File::new(bytes);
    let parser = Parser::ber(memory());
    finish(async {
        let message = Message::read_paged(&file, &parser, NonZeroUsize::new(16).unwrap())
            .await
            .unwrap();
        let metadata = message.metadata().unwrap();
        let operation = message.reader().unwrap();
        let oracle = Oracle::new();
        let asked = asked(&metadata, &operation);
        let leaf = Certificate::read(&parser, &fixture.leaf, 50_000).unwrap();
        let root = Certificate::read(&parser, &fixture.root, 60_000).unwrap();
        let (path, _) = path(&leaf, &root, &operation, &oracle);
        let batch = batch(
            &path,
            &metadata,
            &operation,
            &oracle,
            &asked,
            detached.is_some(),
        );
        let before = file.acquired.get();
        let (signers, digests) = match detached {
            Some(content) => batch
                .run_detached_async(&mut file::Suspending(content))
                .await
                .unwrap(),
            None => batch.run_ranged(&message).await.unwrap(),
        };
        let pass = file.acquired.get();
        assert_eq!(pass > before, detached.is_none());
        let session = (&parser, &operation);
        let facts = checks(fixture, &metadata, &oracle, Some(&digests), session);
        assert_eq!(
            file.acquired.get(),
            pass,
            "no second reading of the content"
        );
        (Signer::of(&signers), facts)
    })
}

#[test]
fn one_pass_serves_the_signer_and_every_check_over_the_content() {
    let fixture = Fixture::new();
    for shape in [Shape::DER, Shape::BER] {
        for detached in [false, true] {
            let bytes = fixture.message(detached, shape);
            let content = detached.then_some(CONTENT);
            let expected = (
                Signer {
                    matches: true,
                    signature: Some(SignatureAnswer::Valid),
                },
                Facts::all(ImprintAgreement::Matches),
            );
            assert_eq!(resident(&fixture, &bytes, content), expected, "{shape:?}");
            assert_eq!(ranged(&fixture, &bytes, content), expected, "{shape:?}");

            // One other octet is a negative answer to each, never a refusal.
            let mut changed = bytes.clone();
            let other = if detached {
                Some(b"sbmple".as_slice())
            } else {
                // "sa" stays together in both framings.
                let at = bytes.windows(2).position(|pair| pair == b"sa").unwrap();
                changed[at + 1] ^= 1;
                None
            };
            let expected = (
                Signer {
                    matches: false,
                    signature: None,
                },
                Facts::all(ImprintAgreement::Differs),
            );
            assert_eq!(resident(&fixture, &changed, other), expected, "{shape:?}");
            assert_eq!(ranged(&fixture, &changed, other), expected, "{shape:?}");
        }
    }
}

#[test]
fn cached_detached_file_serves_cades_content_checks() {
    // Hash each candidate before selecting the signer. Both the positive
    // and negative file must agree with the one-pass CAdES path.
    let fixture = Fixture::new();
    let bytes = fixture.message(true, Shape::DER);
    let oracle = Oracle::new();
    let parser = Parser::ber(memory());
    let operation = parser.read(&[], 0).unwrap();
    let work = operation.execution();
    let memos = [CONTENT, b"sbmple"].map(|file| {
        let mut ids = work.vector();
        ids.try_push(()).unwrap();
        let batch = structured_cms::digest::DigestBatch::prepare(
            &oracle,
            ids.into_owned(),
            &work,
            "file",
            0,
        )
        .unwrap();
        finish(batch.run_async(&mut file::Suspending(file), &work)).unwrap()
    });
    let message = SignedData::read(&parser, &bytes, 0).unwrap();
    let metadata = message.metadata();
    let leaf = Certificate::read(&parser, &fixture.leaf, 50_000).unwrap();
    for (memo, file) in memos.iter().zip([CONTENT, b"sbmple"]) {
        let content = ContentDigests::detached(metadata, memo, &operation).unwrap();
        let prepare::Preparation::Ready(plan) = prepare::resolve(
            &oracle,
            &metadata.signers()[0],
            structured_pkix::path::EffectiveKey::standing(leaf.tbs().public_key()),
            &operation,
            Scope::Content(oid::DATA),
        )
        .unwrap() else {
            panic!("real CMS plan")
        };
        let mut requests = work.vector();
        requests.try_push(plan).unwrap();
        let signers =
            DocumentBatch::check_digests(&content, requests.into_owned(), &operation).unwrap();
        let facts = checks(
            &fixture,
            metadata,
            &oracle,
            Some(&content),
            (&parser, &operation),
        );
        assert_eq!(
            (Signer::of(&signers), facts),
            resident(&fixture, &bytes, Some(file))
        );
    }
}

#[test]
fn absent_digests_are_not_a_mismatch_and_foreign_ones_are_refused() {
    let fixture = Fixture::new();
    let bytes = fixture.message(false, Shape::DER);
    let parser = Parser::ber(memory());
    let [message, twin] = [(); 2].map(|()| SignedData::read(&parser, &bytes, 0).unwrap());
    let operation = parser.read(&[], 0).unwrap();
    let [oracle, other] = [(); 2].map(|()| Oracle::new());
    let metadata = message.metadata();
    let digests = |message, provider, algorithms: &[Algorithm]| {
        let message: &SignedData<'_> = message;
        DocumentBatch::prepare(
            provider,
            message.metadata(),
            operation.execution().vector().into_owned(),
            algorithms,
            ContentMode::Carried,
            &operation,
        )
        .unwrap()
        .run_carried(message)
        .unwrap()
        .1
    };
    let run = |digests: Option<&ContentDigests<'_, Oracle>>| {
        checks(&fixture, metadata, &oracle, digests, (&parser, &operation))
    };

    let none = run(None);
    assert!(none.content.unwrap_err().contains("MissingContent"));
    assert!(none.proof.unwrap_err().contains("MissingContent"));
    // A completed pass that was never asked for SHA-256 knows nothing either.
    for refusal in run(Some(&digests(&message, &oracle, &[]))).refusals() {
        assert!(refusal.contains("MissingDigest(Sha256)"), "{refusal}");
    }
    // Equal octets do not make another reading or another provider the same.
    for refusal in run(Some(&digests(&twin, &oracle, &[Algorithm::Sha256]))).refusals() {
        assert!(refusal.contains("InvalidLocation"), "{refusal}");
    }
    for refusal in run(Some(&digests(&message, &other, &[Algorithm::Sha256]))).refusals() {
        assert!(refusal.contains("ProviderMismatch"), "{refusal}");
    }
}

#[test]
fn naming_the_digests_needs_its_own_reading_and_its_whole_budget() {
    let fixture = Fixture::new();
    let bytes = fixture.message(false, Shape::DER);
    let account = |work| Memory::new(Arc::new(MemoryAccount::new(8 << 20, work)));
    let run = |work: usize| {
        let parser = Parser::ber(account(work));
        let message = SignedData::read(&parser, &bytes, 0).ok()?;
        let operation = parser.read(&[], 0).ok()?;
        let document = Document::new(&message, &operation).ok()?;
        let prepared =
            Preparation::read(&document, &message.signers()[0], Level::Basic, &operation).ok()?;
        Some(
            prepared
                .content_digests(&operation)
                .map(|asked| asked.len()),
        )
    };
    let (mut low, mut high) = (0, 128 << 20);
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        if matches!(run(middle), Some(Ok(_))) {
            high = middle;
        } else {
            low = middle;
        }
    }
    assert_eq!(run(high).unwrap().unwrap(), 1);
    // A shorter budget is a refusal, never a shorter list.
    let refusal = run(low).expect("preparation itself is paid").unwrap_err();
    assert!(format!("{refusal:?}").contains("Work"), "{refusal:?}");

    let parser = Parser::ber(memory());
    let message = SignedData::read(&parser, &bytes, 0).unwrap();
    let operation = parser.read(&[], 0).unwrap();
    let foreign = Parser::ber(memory());
    let foreign = foreign.read(&[], 0).unwrap();
    prepared(message.metadata(), &operation, |prepared| {
        assert!(prepared.content_digests(&foreign).is_err());
    });
}
