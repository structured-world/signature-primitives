//! Whole-CMS evidence records over a message that stays in its source.
#[path = "../support/ranged.rs"]
mod file;

use super::*;
use core::num::NonZeroUsize;
use file::{File, Suspending, finish, path};
use std::sync::Arc;
use structured_asn1::memory::{Memory, MemoryAccount};
use structured_cades::{
    Level,
    evidence::{self, RecordChecked, View},
    prepare::Preparation,
    source::Document,
};
use structured_cms::{
    SignedData,
    signed::ranged::Message,
    stream::AsyncSource,
    timestamp::{ImprintAgreement, Token},
    verify::{ContentMode, DocumentBatch},
};
use structured_ltv::pki::CheckedPath;

struct Keys {
    signer: SigningKey,
    tsa: SigningKey,
}
struct Fixture {
    keys: Keys,
    root: Vec<u8>,
    leaf: Vec<u8>,
    tsa: Vec<u8>,
}

/// How the same message is framed: bits 0 to 2 give `ContentInfo`, its wrapper
/// and the `SignedData` indefinite lengths, bit 3 splits the content.
#[derive(Clone, Copy, Debug)]
struct Shape(u8);
impl Shape {
    const DER: Self = Self(0);
    const BER: Self = Self(15);

    fn frame(self, bit: u8, tag: u8, contents: &[u8]) -> Vec<u8> {
        if self.0 & (1 << bit) == 0 {
            return tlv(tag, contents);
        }
        [&[tag, 0x80], contents, &[0, 0]].concat()
    }

    fn apply(self, bytes: &[u8]) -> Vec<u8> {
        let parser = Parser::ber(memory());
        let message = SignedData::read(&parser, bytes, 0).unwrap();
        let encapsulated = message.metadata().content_span();
        let at = usize::try_from(encapsulated.start).unwrap();
        let end = usize::try_from(encapsulated.end()).unwrap();
        let explicit = &opened(bytes)[11..];
        let before = opened(opened(explicit));
        let before = &before[..before.len() - (bytes.len() - at)];
        let attached = &opened(&bytes[at..end])[11..];
        let middle = match attached {
            [_, ..] if self.0 & 8 != 0 => {
                let content = opened(opened(attached));
                let pieces = content
                    .chunks(content.len().div_ceil(3).max(1))
                    .flat_map(|piece| tlv(4, piece))
                    .collect::<Vec<_>>();
                let octets = [&[0x24, 0x80], &pieces[..], &[0, 0]].concat();
                tlv(
                    0x30,
                    &[tlv(6, oid::DATA.as_bytes()), tlv(0xa0, &octets)].concat(),
                )
            }
            _ => bytes[at..end].to_vec(),
        };
        let signed = self.frame(2, 0x30, &[before, &middle, &bytes[end..]].concat());
        let wrapper = self.frame(1, 0xa0, &signed);
        self.frame(
            0,
            0x30,
            &[tlv(6, oid::SIGNED_DATA.as_bytes()), wrapper].concat(),
        )
    }
}

/// The octets after one DER header, to the end of the input.
fn opened(bytes: &[u8]) -> &[u8] {
    &bytes[match bytes[1] {
        0..128 => 2,
        long => 2 + usize::from(long & 0x7f),
    }..]
}

impl Fixture {
    fn new() -> Self {
        let root = SigningKey::from_bytes((&[1; 32]).into()).unwrap();
        let keys = Keys {
            signer: SigningKey::from_bytes((&[2; 32]).into()).unwrap(),
            tsa: SigningKey::from_bytes((&[3; 32]).into()).unwrap(),
        };
        Self {
            root: certificate("Root", "Root", &root, &root, false),
            leaf: certificate("Leaf", "Root", &keys.signer, &root, false),
            tsa: certificate("TSA", "Root", &keys.tsa, &root, true),
            keys,
        }
    }

    fn message(&self, content: &[u8], detached: bool, unsigned: &[Vec<u8>]) -> Vec<u8> {
        let signed = signer(
            Some(oid::DATA.as_bytes()),
            content,
            &self.leaf,
            &self.keys.signer,
            &[],
            unsigned,
        );
        message(
            oid::DATA.as_bytes(),
            (!detached).then_some(content),
            &[self.root.clone(), self.leaf.clone()],
            &[],
            &[signed],
        )
    }

    /// The object before its record, and the message carrying that record.
    fn recorded(&self, content: &[u8], detached: bool, shape: Shape) -> (Vec<u8>, Vec<u8>) {
        let other = support::attribute(&[42, 9], &tlv(4, b"untouched"));
        let before = shape.apply(&self.message(content, detached, std::slice::from_ref(&other)));
        let time_stamp = |input: &[u8]| token(input, &self.tsa, &self.root, &self.keys.tsa, 0);
        // RFC 4998 Appendix A: an external record covers the CMS object and the
        // detached content as one group.
        let stamp = if detached {
            let mut members = [
                Sha256::digest(&before).to_vec(),
                Sha256::digest(content).to_vec(),
            ];
            members.sort();
            let hashes = members.iter().flat_map(|hash| tlv(4, hash));
            let tree = tlv(0xa2, &tlv(0x30, &hashes.collect::<Vec<_>>()));
            tlv(0x30, &[tree, time_stamp(&members.concat())].concat())
        } else {
            stamp(&time_stamp(&before))
        };
        let kind = if detached { 50 } else { 49 };
        let record = support::attribute(
            &[42, 134, 72, 134, 247, 13, 1, 9, 16, 2, kind],
            &record(&[tlv(0x30, &stamp)]),
        );
        let after = shape.apply(&self.message(content, detached, &[other, record]));
        (before, after)
    }
}

struct Paths<'p, 'd> {
    path: &'p CheckedPath<'d>,
    parent: &'p Reader<'d>,
}
impl<'d> evidence::Authorities<'d> for Paths<'_, 'd> {
    type Error = Infallible;
    fn select<'p, W: Work>(
        &'p self,
        _: usize,
        _: &Token<'d>,
        _: &W,
    ) -> Result<evidence::Authority<'p, 'd>, Infallible>
    where
        'd: 'p,
    {
        Ok(evidence::Authority {
            path: self.path,
            certificate_parent: self.parent,
            policy_accuracy: None,
        })
    }
}

/// What one check proves, in facts a reading cannot influence.
#[derive(Debug, PartialEq, Eq)]
struct Facts {
    verified: bool,
    imprints: Vec<ImprintAgreement>,
    proven: Vec<bool>,
}
impl Facts {
    fn of(checked: &RecordChecked<'_, '_, '_, '_>) -> Self {
        Self {
            verified: checked.verified().is_some(),
            imprints: checked.checks().map(|check| check.imprint).collect(),
            proven: checked
                .checks()
                .map(|check| check.actor().is_some())
                .collect(),
        }
    }
}
fn shown<E: core::fmt::Debug>(error: E) -> String {
    format!("{error:?}")
}
fn table<'d>() -> (LeapTable<'d>, Instant) {
    (
        LeapTable::new(1_735_689_600, 1_893_456_000, &[]).unwrap(),
        Instant::new(1_767_312_000, 0).unwrap(),
    )
}

fn resident(fixture: &Fixture, bytes: &[u8], detached: Option<&[u8]>) -> Result<Facts, String> {
    let parser = Parser::ber(memory());
    let message = SignedData::read(&parser, bytes, 0).unwrap();
    let mut operation = parser.read(bytes, 0).unwrap();
    let envelope = operation.next_element().unwrap().unwrap();
    let tsa = Certificate::read(&parser, &fixture.tsa, 50_000).unwrap();
    let root = Certificate::read(&parser, &fixture.root, 60_000).unwrap();
    let oracle = Oracle::new();
    let (path, _) = path(&tsa, &root, &operation, &oracle);
    let authorities = Paths {
        path: &path,
        parent: &operation,
    };
    let (utc, now) = table();
    let document = Document::new(&message, &operation).unwrap();
    let prepared =
        Preparation::read(&document, &message.signers()[0], Level::Basic, &operation).unwrap();
    let view = prepared.evidence(0, &operation).unwrap().unwrap();
    let Some(content) = detached else {
        return view
            .check_internal(
                envelope,
                &oracle,
                &operation,
                &authorities,
                &utc,
                now,
                |_, _, _| Ok::<_, Infallible>(true),
                |_, _| Ok::<_, Infallible>(Decision::Valid),
            )
            .map(|checked| Facts::of(&checked))
            .map_err(shown);
    };
    let digests = content_fixture::digests(
        &oracle,
        &message,
        &[Algorithm::Sha256],
        &operation,
        Some(content),
    );
    let mut source = Object {
        bytes: content,
        passes: Cell::new(0),
    };
    let at_once = view
        .check_external(
            envelope,
            &mut digests.reread(&mut source).unwrap(),
            &oracle,
            &operation,
            &authorities,
            &utc,
            now,
            |_, _, _| Ok::<_, Infallible>(true),
            |_, _| Ok::<_, Infallible>(Decision::Valid),
        )
        .map(|checked| Facts::of(&checked))
        .map_err(shown);
    // A suspending detached source changes when octets arrive, not the answer.
    let suspending = finish(view.check_external_async(
        envelope,
        None,
        &mut digests.reread(&mut Suspending(content)).unwrap(),
        &oracle,
        &operation,
        &authorities,
        &utc,
        now,
        |_, _, _| Ok::<_, Infallible>(true),
        |_, _| Ok::<_, Infallible>(Decision::Valid),
    ))
    .map(|checked| Facts::of(&checked))
    .map_err(shown);
    assert_eq!(suspending, at_once);
    at_once
}

/// Checks over `file`, with detached content as the first and the later pass
/// read it. `late` changes the file that many octets after the first reading.
async fn ranged(
    fixture: &Fixture,
    file: &File<'_>,
    detached: Option<(&[u8], &[u8])>,
    memory: &Memory,
    late: Option<u64>,
) -> Result<Facts, String> {
    let parser = Parser::ber(memory.clone());
    let message = Message::read_paged(file, &parser, NonZeroUsize::new(64).unwrap())
        .await
        .map_err(shown)?;
    let metadata = message.metadata().map_err(shown)?;
    let operation = message.reader().map_err(shown)?;
    let tsa = Certificate::read(&parser, &fixture.tsa, 50_000).map_err(shown)?;
    let root = Certificate::read(&parser, &fixture.root, 60_000).map_err(shown)?;
    let oracle = Oracle::new();
    // The path is not under test, so it does not use the limited account.
    let free = Parser::ber(support::memory());
    let free = free.read(&[], 0).unwrap();
    let (path, _) = path(&tsa, &root, &free, &oracle);
    let authorities = Paths {
        path: &path,
        parent: &operation,
    };
    let (utc, now) = table();
    let document = Document::from_metadata(&metadata, &operation).map_err(shown)?;
    let prepared = Preparation::read(&document, &metadata.signers()[0], Level::Basic, &operation)
        .map_err(shown)?;
    let view = prepared.evidence(0, &operation).map_err(shown)?.unwrap();
    if let Some(octets) = late {
        file.change_after.set(Some(file.acquired.get() + octets));
    }
    let Some((first, later)) = detached else {
        return view
            .check_internal_ranged(
                &message,
                &oracle,
                &operation,
                &authorities,
                &utc,
                now,
                |_, _, _| Ok::<_, Infallible>(true),
                |_, _| Ok::<_, Infallible>(Decision::Valid),
            )
            .await
            .map(|checked| Facts::of(&checked))
            .map_err(shown);
    };
    let (_, digests) = DocumentBatch::prepare(
        &oracle,
        &metadata,
        operation.execution().vector().into_owned(),
        &[Algorithm::Sha256],
        ContentMode::Detached,
        &operation,
    )
    .map_err(shown)?
    .run_detached(&mut [first])
    .map_err(shown)?;
    view.check_external_ranged(
        &message,
        &mut digests.reread(&mut Suspending(later)).unwrap(),
        &oracle,
        &operation,
        &authorities,
        &utc,
        now,
        |_, _, _| Ok::<_, Infallible>(true),
        |_, _| Ok::<_, Infallible>(Decision::Valid),
    )
    .await
    .map(|checked| Facts::of(&checked))
    .map_err(shown)
}

struct Capture(Vec<u8>);
impl Receiver for Capture {
    fn write(&mut self, bytes: &[u8]) -> Result<(), Refused> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

/// The reduced object as the resident and the ranged projection write it.
fn projections(bytes: &[u8]) -> [Vec<u8>; 2] {
    fn view<'a, 'm, 'd>(
        prepared: &'a Preparation<'m, 'd>,
        operation: &Reader<'d>,
    ) -> View<'a, 'm, 'd> {
        prepared.evidence(0, operation).unwrap().unwrap()
    }
    let parser = Parser::ber(memory());
    let whole = SignedData::read(&parser, bytes, 0).unwrap();
    let mut operation = parser.read(bytes, 0).unwrap();
    let envelope = operation.next_element().unwrap().unwrap();
    let document = Document::new(&whole, &operation).unwrap();
    let prepared =
        Preparation::read(&document, &whole.signers()[0], Level::Basic, &operation).unwrap();
    let mut resident = Capture(Vec::new());
    let mut object = view(&prepared, &operation)
        .cms_object(envelope, &operation)
        .unwrap();
    Source::stream(&mut object, &mut resident, &operation.execution()).unwrap();

    let file = File::new(bytes);
    let mut ranged = Capture(Vec::new());
    finish(async {
        let message = Message::read(&file, &parser).await.unwrap();
        let metadata = message.metadata().unwrap();
        let operation = message.reader().unwrap();
        let document = Document::from_metadata(&metadata, &operation).unwrap();
        let prepared =
            Preparation::read(&document, &metadata.signers()[0], Level::Basic, &operation).unwrap();
        let mut reduced = view(&prepared, &operation)
            .cms_object_ranged(&message, &operation)
            .unwrap();
        assert_eq!(reduced.occurrence(), object.occurrence());
        reduced
            .stream(&mut ranged, &operation.execution())
            .await
            .unwrap();
    });
    [resident.0, ranged.0]
}

#[test]
fn the_reduced_object_keeps_original_framing_and_changes_only_lengths() {
    // RFC 4998 Appendix A: the record covers the message as it was before the
    // record, so every definite length shrinks and every indefinite one stays.
    let fixture = Fixture::new();
    for shape in (0..16).map(Shape) {
        for detached in [false, true] {
            let (before, after) = fixture.recorded(b"payload", detached, shape);
            let [resident, ranged] = projections(&after);
            assert!(resident == before, "{shape:?} resident, {detached}");
            assert!(ranged == before, "{shape:?} ranged, {detached}");
        }
    }
    // Without the record the lengths also need one octet fewer.
    let (empty, _) = fixture.recorded(b"", false, Shape::DER);
    let content = vec![7; 65_400 - empty.len()];
    let (before, after) = fixture.recorded(&content, false, Shape::DER);
    assert_eq!((before[1], after[1]), (0x82, 0x83));
    let [resident, ranged] = projections(&after);
    assert!(resident == before && ranged == before);
}

#[test]
fn a_record_over_a_ranged_message_proves_what_a_resident_one_does() {
    let fixture = Fixture::new();
    let free = memory();
    for shape in [Shape::DER, Shape::BER] {
        for detached in [false, true] {
            let (_, bytes) = fixture.recorded(b"payload", detached, shape);
            let content = detached.then_some(b"payload".as_slice());
            let same = content.map(|content| (content, content));
            let facts = resident(&fixture, &bytes, content);
            assert_eq!(
                facts,
                Ok(Facts {
                    verified: true,
                    imprints: vec![ImprintAgreement::Matches],
                    proven: vec![true],
                })
            );
            let file = File::new(&bytes);
            let read = finish(ranged(&fixture, &file, same, &free, None));
            assert_eq!(read, facts, "{shape:?}, detached {detached}");

            // One changed octet of what the record covers is the same answer.
            let mut changed = bytes.clone();
            let at = bytes
                .windows(fixture.leaf.len())
                .position(|window| window == fixture.leaf)
                .unwrap();
            changed[at + fixture.leaf.len() - 1] ^= 1;
            let facts = resident(&fixture, &changed, content);
            assert!(!facts.as_ref().is_ok_and(|facts| facts.verified));
            let file = File::new(&changed);
            let read = finish(ranged(&fixture, &file, same, &free, None));
            assert_eq!(read, facts, "{shape:?}, detached {detached}");
        }
    }
}

#[test]
fn a_changed_source_is_refused_and_never_reported_as_a_mismatch() {
    let fixture = Fixture::new();
    let free = memory();
    for detached in [false, true] {
        let (_, bytes) = fixture.recorded(b"payload", detached, Shape::BER);
        let content = detached.then_some((b"payload".as_slice(), b"payload".as_slice()));
        for octets in [0, 1, 200] {
            let file = File::new(&bytes);
            let refusal =
                finish(ranged(&fixture, &file, content, &free, Some(octets))).unwrap_err();
            assert!(
                refusal.contains("Cms(Message(Source(Changed"),
                "{octets}: {refusal}"
            );
        }
    }
    // Detached content has no stamp: the first pass's digest holds it.
    let (_, bytes) = fixture.recorded(b"payload", true, Shape::DER);
    let content = Some((b"payload".as_slice(), b"pAyload".as_slice()));
    let file = File::new(&bytes);
    let refusal = finish(ranged(&fixture, &file, content, &free, None)).unwrap_err();
    assert!(refusal.contains("Detached(Changed"), "{refusal}");
}

#[test]
fn another_message_with_equal_octets_is_refused_before_it_is_read() {
    let fixture = Fixture::new();
    let (_, bytes) = fixture.recorded(b"payload", false, Shape::DER);
    let parser = Parser::ber(memory());
    let (own, other) = (File::new(&bytes), File::new(&bytes));
    finish(async {
        let message = Message::read(&own, &parser).await.unwrap();
        let foreign = Message::read(&other, &parser).await.unwrap();
        let metadata = message.metadata().unwrap();
        let operation = message.reader().unwrap();
        let document = Document::from_metadata(&metadata, &operation).unwrap();
        let prepared =
            Preparation::read(&document, &metadata.signers()[0], Level::Basic, &operation).unwrap();
        let view = prepared.evidence(0, &operation).unwrap().unwrap();
        let before = other.acquired.get();
        assert!(matches!(
            view.cms_object_ranged(&foreign, &operation),
            Err(structured_cades::Error::Foreign { .. })
        ));
        assert_eq!(other.acquired.get(), before);
    });
}

#[test]
fn no_work_budget_or_cancellation_leaves_a_partial_record() {
    let fixture = Fixture::new();
    let (_, bytes) = fixture.recorded(b"payload", false, Shape::BER);
    let run = |work: usize| {
        let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 22, work)));
        let file = File::new(&bytes);
        let result = finish(ranged(&fixture, &file, None, &memory, None));
        assert_eq!(memory.used(), 0, "a finished check holds nothing");
        result
    };
    let (mut low, mut high) = (0, 1 << 24);
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        if run(middle).is_ok() {
            high = middle;
        } else {
            low = middle;
        }
    }
    assert!(run(high).unwrap().verified);
    for work in (0..high).step_by(high / 40) {
        assert!(run(work).is_err(), "{work} of {high}");
    }

    // Dropped at any suspension, the check gives its storage back.
    let memory = memory();
    let suspensions = |most: usize| {
        let file = File::new(&bytes);
        let mut future = core::pin::pin!(ranged(&fixture, &file, None, &memory, None));
        let mut context = core::task::Context::from_waker(core::task::Waker::noop());
        (0..most)
            .take_while(|_| future.as_mut().poll(&mut context).is_pending())
            .count()
    };
    let all = suspensions(usize::MAX);
    for polls in 1..=all {
        assert_eq!(suspensions(polls), polls);
        assert_eq!(memory.used(), 0);
    }
}
