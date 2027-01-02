//! `SignedData` read by range against the same bytes read resident.

use super::*;
use core::future::Future;
use core::num::NonZeroUsize;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use structured_asn1::Limits;
use structured_asn1::range::{InputError, RangeSource, ReadError, Stamp};
use structured_asn1::source::Snapshot;
use structured_cms::signed::Metadata;
use structured_cms::signed::ranged::{Error, Message};
use structured_cms::stream::{AsyncSource, Receiver, Refused, StreamError};
use structured_cms::{ContentInfo, SignedData};

const KEY: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

#[path = "ranged/passes.rs"]
mod passes;

fn finish<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
    }
}

fn memory() -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(1 << 20, 1 << 30)))
}

/// A file whose reads can be short, suspend, or meet a new generation.
struct File<'a> {
    bytes: &'a [u8],
    // Octets around a run of zeros, for a file too large to hold.
    zeros: u64,
    most: usize,
    generation: Cell<u8>,
    change_at: Option<usize>,
    reads: Cell<usize>,
    longest: Cell<usize>,
}

impl<'a> File<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            zeros: 0,
            most: usize::MAX,
            generation: Cell::new(1),
            change_at: None,
            reads: Cell::new(0),
            longest: Cell::new(0),
        }
    }

    // The zeros sit before the last `TAIL` octets.
    fn byte(&self, at: u64) -> u8 {
        let head = (self.bytes.len() - TAIL) as u64;
        let index = if at < head {
            at
        } else if at < head + self.zeros {
            return 0;
        } else {
            at - self.zeros
        };
        self.bytes[usize::try_from(index).unwrap()]
    }
}

const TAIL: usize = 2;

impl RangeSource for File<'_> {
    type Document = u8;
    type Generation = u8;
    type Error = &'static str;

    fn stamp(&self) -> Stamp<u8, u8> {
        Stamp {
            snapshot: Snapshot {
                document: 1,
                generation: self.generation.get(),
            },
            length: self.bytes.len() as u64 + self.zeros,
        }
    }

    async fn read_at<'q, W: Work + 'q>(
        &'q self,
        offset: u64,
        output: &'q mut [u8],
        _work: &'q W,
    ) -> Result<usize, ReadError<&'static str>> {
        let count = output.len().min(self.most);
        if self.zeros == 0 {
            let start = usize::try_from(offset).unwrap();
            output[..count].copy_from_slice(&self.bytes[start..start + count]);
        } else {
            for (index, byte) in output[..count].iter_mut().enumerate() {
                *byte = self.byte(offset + index as u64);
            }
        }
        self.reads.set(self.reads.get() + 1);
        self.longest.set(self.longest.get().max(output.len()));
        if self.change_at == Some(self.reads.get()) {
            self.generation.set(self.generation.get() + 1);
        }
        let mut waited = false;
        core::future::poll_fn(|_| {
            if core::mem::replace(&mut waited, true) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        Ok(count)
    }
}

struct Bytes(Vec<u8>);
impl Receiver for Bytes {
    fn write(&mut self, bytes: &[u8]) -> Result<(), Refused> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Attached {
    Absent,
    Empty,
    Primitive,
    Nested,
}

struct Fixture {
    bytes: Vec<u8>,
    encoding: Encoding,
}

fn wrap(tag: u8, contents: &[u8], indefinite: bool) -> Vec<u8> {
    if !indefinite {
        return tlv(tag, contents);
    }
    let mut bytes = vec![tag, 0x80];
    bytes.extend_from_slice(contents);
    bytes.extend([0, 0]);
    bytes
}

/// One really signed message, spelled with either length form around it.
fn fixture(attached: Attached, indefinite: bool) -> Fixture {
    let signing = SigningKey::from_bytes(&hex(KEY));
    let (token, certificate) = timestamp_fixture(&signing, true, false);
    let parser = Parser::ber(memory());
    let token = SignedData::read(&parser, &token, 0).unwrap();
    let signed: Vec<u8> = token
        .content()
        .content()
        .unwrap()
        .pieces()
        .iter()
        .flat_map(|piece| piece.as_bytes().to_vec())
        .collect();
    let octets = match attached {
        Attached::Absent => None,
        Attached::Empty => Some(vec![4, 0]),
        Attached::Primitive => Some(tlv(4, &signed)),
        Attached::Nested => {
            // Zeros first: a primitive segment may look like end-of-contents.
            let mut inner = vec![4, 0];
            inner.extend(tlv(4, &signed[5..]));
            let mut outer = tlv(4, &signed[..5]);
            outer.extend(wrap(0x24, &inner, indefinite));
            Some(wrap(0x24, &outer, indefinite))
        }
    };
    let mut content = tlv(6, oid::TST_INFO.as_bytes());
    if let Some(octets) = octets {
        content.extend(wrap(0xa0, &octets, indefinite));
    }
    let mut fields = vec![2, 1, 3];
    fields.extend(wrap(0x31, &tlv(0x30, &tlv(6, SHA512)), indefinite));
    fields.extend(wrap(0x30, &content, indefinite));
    fields.extend(wrap(0xa0, &certificate, indefinite));
    // An opaque format asks for version 5, so the message has one fault.
    fields.extend(wrap(0xa1, &[0xa1, 5, 6, 1, 42, 5, 0], indefinite));
    fields.extend(token.signer_set_element().as_bytes());
    let mut envelope = tlv(6, oid::SIGNED_DATA.as_bytes());
    envelope.extend(wrap(0xa0, &wrap(0x30, &fields, indefinite), indefinite));
    Fixture {
        bytes: wrap(0x30, &envelope, indefinite),
        encoding: if indefinite || attached == Attached::Nested {
            Encoding::Ber
        } else {
            Encoding::Der
        },
    }
}

fn fixtures() -> Vec<Fixture> {
    let mut all = Vec::new();
    for attached in [
        Attached::Absent,
        Attached::Empty,
        Attached::Primitive,
        Attached::Nested,
    ] {
        for indefinite in [false, true] {
            all.push(fixture(attached, indefinite));
        }
    }
    all
}

fn assert_same(ranged: &Metadata<'_>, resident: &SignedData<'_>) {
    let expected = resident.metadata();
    assert_eq!(ranged.version(), expected.version());
    assert_eq!(ranged.required_version(), expected.required_version());
    assert_eq!(ranged.depth(), expected.depth());
    assert_eq!(ranged.span(), expected.span());
    assert_eq!(ranged.content_kind(), resident.content().kind());
    assert_eq!(
        ranged.content_kind_encoding(),
        resident.content().kind_encoding()
    );
    assert_eq!(ranged.is_detached(), resident.content().is_detached());
    assert_eq!(ranged.content_span(), resident.content().span());
    assert_eq!(ranged.certificate_field(), expected.certificate_field());
    assert_eq!(
        ranged.certificate_encoding(),
        expected.certificate_encoding()
    );
    assert_eq!(ranged.revocation_field(), expected.revocation_field());
    assert_eq!(ranged.revocation_encoding(), expected.revocation_encoding());
    assert_eq!(
        format!("{:?}", ranged.faults()),
        format!("{:?}", expected.faults())
    );
    // An element's Debug names its tag, index, range and octets.
    assert_eq!(
        format!("{:?}", ranged.signer_set_element()),
        format!("{:?}", expected.signer_set_element())
    );
    assert_eq!(
        format!("{:?}", ranged.revocations()),
        format!("{:?}", expected.revocations())
    );
    let certificates = |metadata: &Metadata<'_>| -> Vec<Vec<u8>> {
        metadata
            .certificates()
            .iter()
            .map(|one| one.as_bytes().to_vec())
            .collect()
    };
    assert_eq!(certificates(ranged), certificates(expected));
    assert_eq!(ranged.signers().len(), expected.signers().len());
    for (left, right) in ranged.signers().iter().zip(expected.signers()) {
        assert_eq!(
            format!("{:?}", left.element()),
            format!("{:?}", right.element())
        );
        assert_eq!(left.signed_fields(), right.signed_fields());
        assert_eq!(left.faults().len(), right.faults().len());
    }
}

/// Reads the bytes both ways and says how each refused, if it did.
fn both(bytes: &[u8], encoding: Encoding, limits: Limits) -> [Option<structured_cms::Error>; 2] {
    let resident_parser = Parser::new(encoding, limits, memory());
    let ranged_memory = memory();
    let ranged_parser = Parser::new(encoding, limits, ranged_memory.clone());
    let resident = SignedData::read(&resident_parser, bytes, 0);
    let file = File::new(bytes);
    let ranged = match finish(Message::read(&file, &ranged_parser)) {
        Ok(message) => match message.metadata() {
            Ok(metadata) => {
                if let Ok(resident) = &resident {
                    assert_same(&metadata, resident);
                }
                None
            }
            Err(error) => Some(error),
        },
        Err(Error::Message(error)) => Some(error),
        Err(other) => panic!("the source is sound: {other:?}"),
    };
    if ranged.is_none() {
        assert_eq!(ranged_memory.used(), 0, "a dropped message holds nothing");
    }
    [resident.err(), ranged]
}

#[test]
fn every_form_reads_as_the_resident_message_and_replays_its_content() {
    // Offsets, indices, faults and content must not depend on how the file was
    // acquired, down to reads of one octet that split every header.
    for Fixture { bytes, encoding } in fixtures() {
        let resident_parser = Parser::new(encoding, Limits::default(), memory());
        let resident = SignedData::read(&resident_parser, &bytes, 0).unwrap();
        assert_eq!(resident.faults().len(), 1);
        for most in [1, 3, usize::MAX] {
            let file = File {
                most,
                ..File::new(&bytes)
            };
            let account = memory();
            let parser = Parser::new(encoding, Limits::default(), account.clone());
            let message = finish(Message::read(&file, &parser)).unwrap();
            assert_same(&message.metadata().unwrap(), &resident);
            let Some(content) = resident.content().content() else {
                assert!(message.payload().is_none());
                continue;
            };
            let expected: Vec<u8> = content
                .pieces()
                .iter()
                .flat_map(|piece| piece.as_bytes().to_vec())
                .collect();
            for page in [1, 7, 4096] {
                let mut payload = message
                    .payload()
                    .unwrap()
                    .paged(NonZeroUsize::new(page).unwrap());
                assert_eq!(payload.span(), content.span());
                assert_eq!(payload.len(), expected.len() as u64);
                assert_eq!(payload.is_empty(), expected.is_empty());
                let mut output = Bytes(Vec::new());
                finish(payload.stream(&mut output, &account)).unwrap();
                assert_eq!(output.0, expected);
            }
            drop(message);
            assert_eq!(account.used(), 0);
        }
    }
}

#[test]
fn the_chosen_page_bounds_every_read_of_the_message_and_its_content() {
    // Where one read is expensive the caller picks the page once. It must not
    // change what is read, and must hold for the content as well.
    for Fixture { bytes, encoding } in fixtures() {
        let resident_parser = Parser::new(encoding, Limits::default(), memory());
        let resident = SignedData::read(&resident_parser, &bytes, 0).unwrap();
        let parser = Parser::new(encoding, Limits::default(), memory());
        let mut reads = Vec::new();
        for page in [1, 16, 256] {
            let file = File::new(&bytes);
            let size = NonZeroUsize::new(page).unwrap();
            let message = finish(Message::read_paged(&file, &parser, size)).unwrap();
            assert_same(&message.metadata().unwrap(), &resident);
            if let Some(mut payload) = message.payload() {
                finish(payload.stream(&mut Bytes(Vec::new()), &memory())).unwrap();
            }
            assert_eq!(file.longest.get(), page);
            reads.push(file.reads.get());
        }
        assert!(reads.is_sorted_by(|more, fewer| more > fewer), "{reads:?}");
    }
}

#[test]
fn the_message_reader_stands_where_the_resident_one_does() {
    // Nested checks take a reader of the producing session, and their errors
    // carry its depth and path.
    for Fixture { bytes, encoding } in fixtures() {
        let parser = Parser::new(encoding, Limits::default(), memory());
        let mut root = parser.read(&bytes, 0).unwrap();
        let (_, mut expected) = ContentInfo::read(&mut root).unwrap();
        let file = File::new(&bytes);
        let message = finish(Message::read(&file, &parser)).unwrap();
        let mut reader = message.reader().unwrap();
        assert_eq!(reader.depth(), expected.depth());
        assert_eq!(reader.offset(), expected.offset());
        assert!(reader.is_empty() && expected.is_empty());
        assert!(
            message
                .metadata()
                .unwrap()
                .require_session(&reader, "test")
                .is_ok()
        );
        assert_eq!(
            format!("{:?}", reader.read_oid().unwrap_err()),
            format!("{:?}", expected.read_oid().unwrap_err())
        );
    }
}

#[test]
fn every_truncation_is_refused_as_the_resident_message_is() {
    // A file cut anywhere is never a shorter valid message, and says where.
    for Fixture { bytes, encoding } in fixtures() {
        for length in 0..bytes.len() {
            let [resident, ranged] = both(&bytes[..length], encoding, Limits::default());
            assert_eq!(
                format!("{:?}", resident.unwrap()),
                format!("{:?}", ranged.unwrap()),
                "cut at {length}"
            );
        }
        let mut longer = bytes;
        longer.push(0);
        let [resident, ranged] = both(&longer, encoding, Limits::default());
        assert_eq!(
            format!("{:?}", resident.unwrap()),
            format!("{:?}", ranged.unwrap())
        );
    }
}

#[test]
fn damaged_detached_messages_are_judged_as_resident_ones() {
    assert_damage_is_judged_alike(Attached::Absent);
}

#[test]
fn damaged_messages_with_empty_content_are_judged_as_resident_ones() {
    assert_damage_is_judged_alike(Attached::Empty);
}

#[test]
fn damaged_messages_with_primitive_content_are_judged_as_resident_ones() {
    assert_damage_is_judged_alike(Attached::Primitive);
}

#[test]
fn damaged_messages_with_nested_content_are_judged_as_resident_ones() {
    assert_damage_is_judged_alike(Attached::Nested);
}

/// The two readings accept exactly the same files. Which of several faults is
/// named first may differ, since only one reading measures containers before
/// it enters them.
fn assert_damage_is_judged_alike(attached: Attached) {
    for Fixture { bytes, encoding } in [fixture(attached, false), fixture(attached, true)] {
        for at in 0..bytes.len() {
            for flip in [1, 0x20, 0x80, 0xff] {
                let mut damaged = bytes.clone();
                damaged[at] ^= flip;
                let [resident, ranged] = both(&damaged, encoding, Limits::default());
                assert_eq!(
                    resident.is_some(),
                    ranged.is_some(),
                    "octet {at} ^ {flip}: {resident:?} against {ranged:?}"
                );
            }
        }
    }
}

#[test]
fn structural_limits_admit_the_same_messages() {
    // A ceiling on elements, nesting or length means the same for a file read
    // by range. A refusal stays a resource refusal, not a malformed message.
    for Fixture { bytes, encoding } in fixtures() {
        for limit in 0..200_u32 {
            for limits in [
                Limits {
                    max_elements: limit.into(),
                    ..Limits::default()
                },
                Limits {
                    max_depth: limit,
                    ..Limits::default()
                },
                Limits {
                    max_element_length: u64::from(limit) * 8,
                    ..Limits::default()
                },
            ] {
                let [resident, ranged] = both(&bytes, encoding, limits);
                assert_eq!(resident.is_some(), ranged.is_some(), "{limits:?}");
                if let Some(error) = ranged {
                    assert!(error.is_resource(), "{limits:?}: {error:?}");
                }
            }
        }
    }
}

#[test]
fn short_memory_or_work_is_a_resource_refusal_that_releases_everything() {
    // Whatever step the budget ends at, there is no message, no other error
    // class, and nothing left held.
    let Fixture { bytes, encoding } = fixture(Attached::Nested, true);
    let mut read = [0; 2];
    for step in 0..400 {
        for (index, (capacity, work)) in [(step * 64, 1 << 30), (1 << 20, step * 64)]
            .into_iter()
            .enumerate()
        {
            let account = Memory::new(Arc::new(MemoryAccount::new(capacity, work)));
            let parser = Parser::new(encoding, Limits::default(), account.clone());
            let file = File::new(&bytes);
            let outcome = match finish(Message::read(&file, &parser)) {
                Ok(message) => message.metadata().map(|_| ()),
                Err(Error::Message(error)) => Err(error),
                Err(other) => panic!("the source is sound: {other:?}"),
            };
            match outcome {
                Ok(()) => read[index] += 1,
                Err(error) => assert!(error.is_resource(), "{error:?}"),
            }
            assert_eq!(account.used(), 0);
        }
    }
    assert!(read[0] > 0 && read[1] > 0, "the largest budgets suffice");
}

#[test]
fn a_changed_source_never_completes_a_read_or_a_replay() {
    // Whichever read the file changes during, neither pass may succeed on a
    // mixture of two generations.
    let Fixture { bytes, encoding } = fixture(Attached::Nested, true);
    let parser = Parser::new(encoding, Limits::default(), memory());
    let total = {
        let file = File {
            most: 64,
            ..File::new(&bytes)
        };
        finish(Message::read(&file, &parser)).unwrap();
        file.reads.get()
    };
    for change_at in 1..=total {
        let file = File {
            most: 64,
            change_at: Some(change_at),
            ..File::new(&bytes)
        };
        assert!(matches!(
            finish(Message::read(&file, &parser)),
            Err(Error::Source(InputError::Changed { .. }))
        ));
    }
    let file = File::new(&bytes);
    let message = finish(Message::read(&file, &parser)).unwrap();
    file.generation.set(2);
    let mut output = Bytes(Vec::new());
    assert!(matches!(
        finish(message.payload().unwrap().stream(&mut output, &memory())),
        Err(Error::Source(InputError::Changed { .. }))
    ));
    assert_eq!(output.0, []);
}

#[test]
fn content_that_reads_differently_under_one_stamp_is_a_broken_source() {
    // The stamp promised the same octets. A replay that finds other framing
    // must not end as a complete pass over shorter content.
    struct Swapped<'a> {
        files: [File<'a>; 2],
        second: Cell<bool>,
    }
    impl RangeSource for Swapped<'_> {
        type Document = u8;
        type Generation = u8;
        type Error = &'static str;
        fn stamp(&self) -> Stamp<u8, u8> {
            self.files[0].stamp()
        }
        fn read_at<'q, W: Work + 'q>(
            &'q self,
            offset: u64,
            output: &'q mut [u8],
            work: &'q W,
        ) -> impl Future<Output = Result<usize, ReadError<&'static str>>> + 'q {
            self.files[usize::from(self.second.get())].read_at(offset, output, work)
        }
    }
    let Fixture { bytes, encoding } = fixture(Attached::Primitive, false);
    let parser = Parser::new(encoding, Limits::default(), memory());
    let resident = SignedData::read(&parser, &bytes, 0).unwrap();
    let at = usize::try_from(resident.content().content().unwrap().span().start).unwrap();
    let mut shorter = bytes.clone();
    shorter[at + 1] -= 1;
    let source = Swapped {
        files: [File::new(&bytes), File::new(&shorter)],
        second: Cell::new(false),
    };
    let message = finish(Message::read(&source, &parser)).unwrap();
    source.second.set(true);
    assert!(matches!(
        finish(
            message
                .payload()
                .unwrap()
                .stream(&mut Bytes(Vec::new()), &memory())
        ),
        Err(Error::Source(InputError::Contract { .. }))
    ));
}

#[test]
fn a_dropped_read_releases_its_memory_and_can_be_repeated() {
    // Cancellation is dropping the future, wherever it is suspended.
    let Fixture { bytes, encoding } = fixture(Attached::Nested, true);
    let account = memory();
    let parser = Parser::new(encoding, Limits::default(), account.clone());
    let file = File {
        most: 16,
        ..File::new(&bytes)
    };
    for polls in 1..40 {
        let mut future = pin!(Message::read(&file, &parser));
        let mut context = Context::from_waker(Waker::noop());
        for _ in 0..polls {
            assert!(future.as_mut().poll(&mut context).is_pending());
        }
    }
    assert_eq!(account.used(), 0);
    assert!(finish(Message::read(&file, &parser)).is_ok());
}

#[test]
fn another_content_type_is_named_and_its_content_is_not_acquired() {
    // An encrypted or plain envelope is a different message, not a damaged one.
    let mut envelope = tlv(6, oid::DATA.as_bytes());
    envelope.extend(tlv(0xa0, &tlv(4, &[7; 10_000])));
    let bytes = tlv(0x30, &envelope);
    let parser = Parser::der(memory());
    let file = File::new(&bytes);
    let Err(Error::Message(error)) = finish(Message::read(&file, &parser)) else {
        panic!("data is not SignedData")
    };
    assert_eq!(
        error.code(),
        structured_cms::ErrorCode::UnexpectedContentType
    );
    assert_eq!(error.offset(), 0);
    assert_eq!(file.reads.get(), 1);
}

#[test]
fn five_hundred_mebibytes_stay_in_the_source() {
    // Reading the message costs two pages and a few hundred held octets,
    // however large the content is, and says where the content lies.
    const SIZE: u64 = 500 << 20;
    let length = |contents: u64| {
        let mut bytes = vec![0x84];
        bytes.extend(u32::try_from(contents).unwrap().to_be_bytes());
        bytes
    };
    let kind = tlv(6, oid::DATA.as_bytes());
    let signed = tlv(6, oid::SIGNED_DATA.as_bytes());
    let octets = SIZE + 6;
    let encapsulated = kind.len() as u64 + octets + 6;
    let fields = 5 + encapsulated + 6 + 2;
    let envelope = signed.len() as u64 + fields + 6 + 6;
    let mut bytes = vec![0x30];
    bytes.extend(length(envelope));
    bytes.extend(signed);
    bytes.push(0xa0);
    bytes.extend(length(fields + 6));
    bytes.push(0x30);
    bytes.extend(length(fields));
    bytes.extend([2, 1, 1, 0x31, 0, 0x30]);
    bytes.extend(length(encapsulated));
    bytes.extend(kind);
    bytes.push(0xa0);
    bytes.extend(length(octets));
    bytes.push(4);
    bytes.extend(length(SIZE));
    let start = bytes.len() as u64;
    bytes.extend([0x31, 0]);
    let file = File {
        zeros: SIZE,
        ..File::new(&bytes)
    };

    let account = Memory::new(Arc::new(MemoryAccount::new(8192, 100_000)));
    let parser = Parser::der(account.clone());
    let message = finish(Message::read(&file, &parser)).unwrap();
    assert!(message.metadata().unwrap().signers().is_empty());
    assert_eq!(file.reads.get(), 2);
    assert_eq!(file.longest.get(), 4096);
    let payload = message.payload().unwrap();
    assert_eq!(payload.len(), SIZE);
    assert_eq!(payload.span().end(), start + SIZE);
}

fn oracle() -> Oracle {
    Oracle {
        key: SigningKey::from_bytes(&hex(KEY)).verifying_key(),
        digest_resolutions: Cell::new(0),
        digest_starts: Cell::new(0),
        raw_starts: Cell::new(0),
        raw_finishes: Cell::new(0),
    }
}

/// The first signer, ready under the key of the first certificate.
fn first_signer<'a>(
    provider: &'a Oracle,
    metadata: &'a Metadata<'a>,
    parent: &Reader<'a>,
) -> Result<OwnedVec<prepare::ResolvedSigner<'a, Oracle>>, bool> {
    let prepare::Preparation::Ready(ready) = prepare::resolve(
        provider,
        &metadata.signers()[0],
        EffectiveKey::standing(metadata.certificates()[0].tbs().public_key()),
        parent,
        binding::Scope::Content(metadata.content_kind()),
    )
    .map_err(|_| false)?
    else {
        return Err(true);
    };
    let mut requests = parent.execution().vector();
    requests.try_push(ready).map_err(|_| false)?;
    Ok(requests.into_owned())
}

fn facts(checks: &verify::DocumentChecks<'_>) -> Vec<(bool, Option<SignatureAnswer>)> {
    checks
        .checks()
        .iter()
        .map(|one| {
            (
                matches!(one.content(), verify::ContentAgreement::Matches),
                one.signature(),
            )
        })
        .collect()
}

fn joined(message: &SignedData<'_>) -> Vec<u8> {
    let pieces = message.content().content().unwrap().pieces();
    pieces
        .iter()
        .flat_map(|piece| piece.as_bytes().to_vec())
        .collect()
}

#[test]
fn one_pass_over_a_ranged_document_gives_the_resident_facts_and_digests() {
    // Signers and every later content check share one reading of the content.
    // A changed octet has to give the same negative facts either way.
    for (attached, indefinite, damaged) in [
        (Attached::Primitive, false, false),
        (Attached::Primitive, true, true),
        (Attached::Nested, false, true),
        (Attached::Nested, true, false),
    ] {
        let Fixture {
            mut bytes,
            encoding,
        } = fixture(attached, indefinite);
        let parser = Parser::new(encoding, Limits::default(), memory());
        if damaged {
            let resident = SignedData::read(&parser, &bytes, 0).unwrap();
            let last = resident.content().content().unwrap().pieces().last();
            let at = usize::try_from(last.unwrap().span().end() - 1).unwrap();
            drop(resident);
            bytes[at] ^= 1;
        }
        let resident = SignedData::read(&parser, &bytes, 0).unwrap();
        let file = File {
            most: 50,
            ..File::new(&bytes)
        };
        let message = finish(Message::read(&file, &parser)).unwrap();
        let metadata = message.metadata().unwrap();
        let parent = message.reader().unwrap();
        let (here, there) = (oracle(), oracle());
        let again = message.metadata().unwrap();

        let batch = verify::DocumentBatch::prepare(
            &here,
            resident.metadata(),
            first_signer(&here, resident.metadata(), &parent).unwrap(),
            &[Algorithm::Sha512],
            verify::ContentMode::Carried,
            &parent,
        )
        .unwrap();
        let (expected, _) = batch.run_carried(&resident).unwrap();
        let batch = verify::DocumentBatch::prepare(
            &there,
            &metadata,
            first_signer(&there, &metadata, &parent).unwrap(),
            &[Algorithm::Sha512, Algorithm::Sha256],
            verify::ContentMode::Carried,
            &parent,
        )
        .unwrap();
        let (checks, digests) = finish(batch.run_ranged(&message)).unwrap();

        let signature = (!damaged).then_some(SignatureAnswer::Valid);
        assert_eq!(facts(&checks), [(!damaged, signature)]);
        assert_eq!(facts(&checks), facts(&expected));
        assert_eq!(here.digest_starts.get(), there.digest_starts.get());

        // Rechecking raw signed attributes must neither read the ranged
        // payload nor start another content hash, including on mismatch.
        let reads = file.reads.get();
        let repeated = verify::DocumentBatch::check_digests(
            &digests,
            first_signer(&there, &metadata, &parent).unwrap(),
            &parent,
        )
        .unwrap();
        assert_eq!(facts(&repeated), facts(&expected));
        assert_eq!(file.reads.get(), reads);
        assert_eq!(here.digest_starts.get(), there.digest_starts.get());

        let work = parent.execution();
        let found = digests
            .find(&metadata, &there, Algorithm::Sha512, &work)
            .unwrap()
            .unwrap();
        let content: [u8; 64] = Sha512::digest(joined(&resident)).into();
        assert_eq!(found.finished().output(), &content);
        // Not computed is not a mismatch.
        assert!(
            digests
                .find(&metadata, &there, Algorithm::Sha256, &work)
                .unwrap()
                .is_none()
        );
        // Equal octets in another reading, or an equal provider, are foreign.
        assert!(matches!(verify::DocumentBatch::check_digests(
            &digests, first_signer(&there, &again, &parent).unwrap(), &parent,
        ), Err(verify::ReuseError::Check(verify::CheckError::Processing(error)))
            if error.code() == structured_cms::ErrorCode::InvalidLocation));
        for (metadata, provider, code) in [
            (&again, &there, structured_cms::ErrorCode::InvalidLocation),
            (
                &metadata,
                &here,
                structured_cms::ErrorCode::ProviderMismatch,
            ),
        ] {
            let Err(verify::CheckError::Processing(error)) =
                digests.find(metadata, provider, Algorithm::Sha512, &work)
            else {
                panic!("a foreign receipt answers nothing")
            };
            assert_eq!(error.code(), code);
        }
    }
}

#[test]
fn a_digest_nobody_asked_for_is_missing_and_reads_nothing() {
    // With no signer and no digest wanted there is no reason to read.
    let Fixture { bytes, encoding } = fixture(Attached::Nested, true);
    let parser = Parser::new(encoding, Limits::default(), memory());
    let file = File::new(&bytes);
    let message = finish(Message::read(&file, &parser)).unwrap();
    let metadata = message.metadata().unwrap();
    let parent = message.reader().unwrap();
    let provider = oracle();
    let before = file.reads.get();
    let batch = verify::DocumentBatch::prepare(
        &provider,
        &metadata,
        parent.execution().vector().into_owned(),
        &[],
        verify::ContentMode::Carried,
        &parent,
    )
    .unwrap();
    let (checks, digests) = finish(batch.run_ranged(&message)).unwrap();
    assert!(checks.checks().is_empty());
    assert_eq!(file.reads.get(), before);
    assert!(
        digests
            .find(&metadata, &provider, Algorithm::Sha512, &parent.execution())
            .unwrap()
            .is_none()
    );
}

#[test]
fn content_of_another_message_is_refused_before_it_is_read() {
    // The same file read twice gives two messages. Neither stands in for the
    // other, and a resident reading does not stand in for a ranged one.
    let Fixture { bytes, encoding } = fixture(Attached::Primitive, false);
    let parser = Parser::new(encoding, Limits::default(), memory());
    let resident = SignedData::read(&parser, &bytes, 0).unwrap();
    let file = File::new(&bytes);
    let message = finish(Message::read(&file, &parser)).unwrap();
    let other = finish(Message::read(&file, &parser)).unwrap();
    let metadata = message.metadata().unwrap();
    let parent = message.reader().unwrap();
    let provider = oracle();
    let before = file.reads.get();
    let prepare = |mode| {
        verify::DocumentBatch::prepare(
            &provider,
            &metadata,
            first_signer(&provider, &metadata, &parent).unwrap(),
            &[],
            mode,
            &parent,
        )
    };
    let carried = || prepare(verify::ContentMode::Carried).unwrap();
    assert!(matches!(
        finish(carried().run_ranged(&other)),
        Err(StreamError::Processing(error))
            if error.code() == structured_cms::ErrorCode::InvalidLocation
    ));
    assert!(carried().run_carried(&resident).is_err());
    assert!(carried().run_detached(&mut [&b"other"[..]]).is_err());
    assert!(prepare(verify::ContentMode::Detached).is_err());
    assert_eq!(file.reads.get(), before);
}

#[test]
fn detached_content_is_checked_from_either_kind_of_source() {
    // The content of the attached twin is what the detached message signed.
    // Other octets are a completed negative fact, not a failure.
    let twin = fixture(Attached::Nested, true);
    let Fixture { bytes, encoding } = fixture(Attached::Absent, true);
    let parser = Parser::new(encoding, Limits::default(), memory());
    let twin_file = File::new(&twin.bytes);
    let twin_message = finish(Message::read(&twin_file, &parser)).unwrap();
    let content = joined(&SignedData::read(&parser, &twin.bytes, 0).unwrap());
    let file = File::new(&bytes);
    let message = finish(Message::read(&file, &parser)).unwrap();
    let metadata = message.metadata().unwrap();
    let parent = message.reader().unwrap();
    let provider = oracle();
    let prepare = || {
        verify::DocumentBatch::prepare(
            &provider,
            &metadata,
            first_signer(&provider, &metadata, &parent).unwrap(),
            &[],
            verify::ContentMode::Detached,
            &parent,
        )
        .unwrap()
    };
    let valid = [(true, Some(SignatureAnswer::Valid))];
    let (checks, _) = prepare().run_detached(&mut [&content[..]]).unwrap();
    assert_eq!(facts(&checks), valid);
    let mut payload = twin_message.payload().unwrap();
    let (checks, _) = finish(prepare().run_detached_async(&mut payload)).unwrap();
    assert_eq!(facts(&checks), valid);
    let (checks, _) = prepare().run_detached(&mut [&content[1..]]).unwrap();
    assert_eq!(facts(&checks), [(false, None)]);
    assert!(finish(prepare().run_ranged(&message)).is_err());
}

#[test]
fn direct_raw_signatures_require_content_even_with_a_digest() {
    // Pure Ed25519 over id-data cannot use SHA-512 as a substitute message.
    let key = SigningKey::from_bytes(&hex(KEY));
    let (_, certificate) = timestamp_fixture(&key, true, false);
    let algorithm = tlv(0x30, &tlv(6, SHA512));
    let mut signer = vec![2, 1, 3, 0x80, 1, 7];
    signer.extend(&algorithm);
    signer.extend(tlv(0x30, &tlv(6, ED25519)));
    signer.extend(tlv(4, &[0; 64]));
    let mut fields = vec![2, 1, 3];
    fields.extend(tlv(0x31, &algorithm));
    fields.extend(tlv(0x30, &tlv(6, oid::DATA.as_bytes())));
    fields.extend(tlv(0xa0, &certificate));
    fields.extend(tlv(0x31, &tlv(0x30, &signer)));
    let mut envelope = tlv(6, oid::SIGNED_DATA.as_bytes());
    envelope.extend(tlv(0xa0, &tlv(0x30, &fields)));
    let bytes = tlv(0x30, &envelope);
    let parser = Parser::der(memory());
    let data = SignedData::read(&parser, &bytes, 0).unwrap();
    let parent = parser.read(&[], 0).unwrap();
    let provider = oracle();
    let (_, content) = verify::DocumentBatch::prepare(
        &provider,
        data.metadata(),
        parent.execution().vector().into_owned(),
        &[Algorithm::Sha512],
        verify::ContentMode::Detached,
        &parent,
    )
    .unwrap()
    .run_detached(&mut [b"sample".as_slice()])
    .unwrap();
    assert_eq!(content.memo().len(), 1);
    assert!(matches!(
        verify::DocumentBatch::check_digests(
            &content,
            first_signer(&provider, data.metadata(), &parent).unwrap(),
            &parent
        ),
        Err(verify::ReuseError::RawPayload { .. })
    ));
    assert_eq!(provider.raw_starts.get(), 0);
}

#[test]
fn a_later_pass_over_detached_content_is_held_to_the_first_one() {
    // A historical recipe hashes the octets again. Anything but the octets the
    // signers were checked with is a changed source, never a recipe result.
    use structured_cms::stream::Source;
    use verify::{BoundContent, RereadError};

    let twin = fixture(Attached::Primitive, false);
    let Fixture { bytes, encoding } = fixture(Attached::Absent, false);
    let parser = Parser::new(encoding, Limits::default(), memory());
    let content = joined(&SignedData::read(&parser, &twin.bytes, 0).unwrap());
    let message = SignedData::read(&parser, &bytes, 0).unwrap();
    let again = SignedData::read(&parser, &bytes, 0).unwrap();
    let parent = parser.read(&[], 0).unwrap();
    let provider = oracle();
    let prepare = |requests| {
        verify::DocumentBatch::prepare(
            &provider,
            message.metadata(),
            requests,
            &[],
            verify::ContentMode::Detached,
            &parent,
        )
        .unwrap()
    };
    let signer = first_signer(&provider, message.metadata(), &parent).unwrap();
    let (_, digests) = prepare(signer).run_detached(&mut [&content[..]]).unwrap();
    let work = parent.execution();

    let mut changed = content.clone();
    *changed.last_mut().unwrap() ^= 1;
    for (octets, same) in [
        (&content[..], true),
        (&changed[..], false),
        (&content[1..], false),
        (&[][..], false),
    ] {
        let (first, rest) = octets.split_at(octets.len() / 2);
        let mut source = [first, rest];
        let mut pass = digests.reread(&mut source).unwrap();
        pass.require(message.metadata()).unwrap();
        assert_eq!(
            pass.require(again.metadata()).unwrap_err().code(),
            structured_cms::ErrorCode::InvalidLocation
        );
        let mut output = Bytes(Vec::new());
        let result = Source::stream(&mut pass, &mut output, &work);
        assert_eq!(output.0, octets);
        match result {
            Ok(()) => assert!(same),
            Err(RereadError::Changed) => assert!(!same),
            Err(other) => panic!("the source is sound: {other:?}"),
        }
    }

    // The same binding holds for a source that suspends and can fail.
    let file = File {
        most: 7,
        ..File::new(&twin.bytes)
    };
    let held = finish(Message::read(&file, &parser)).unwrap();
    let mut payload = held.payload().unwrap();
    let mut output = Bytes(Vec::new());
    finish(AsyncSource::stream(
        &mut digests.reread(&mut payload).unwrap(),
        &mut output,
        &work,
    ))
    .unwrap();
    assert_eq!(output.0, content);
    file.generation.set(2);
    assert!(matches!(
        finish(AsyncSource::stream(
            &mut digests.reread(&mut payload).unwrap(),
            &mut Bytes(Vec::new()),
            &work,
        )),
        Err(RereadError::Source(Error::Source(
            InputError::Changed { .. }
        )))
    ));

    // A first pass that hashed nothing cannot vouch for a later one.
    let nobody = parent.execution().vector().into_owned();
    let (_, none) = prepare(nobody).run_detached(&mut [&content[..]]).unwrap();
    assert!(none.reread(&mut [&content[..]]).is_none());
}

#[test]
fn an_unfinished_content_pass_leaves_no_receipt() {
    // A changed file, any exhausted budget and a dropped future all end
    // without signer facts and without digests.
    let Fixture { bytes, encoding } = fixture(Attached::Nested, true);
    let run = |account: &Memory, change: bool, polls: Option<usize>| {
        let parser = Parser::new(encoding, Limits::default(), account.clone());
        let file = File {
            most: 16,
            ..File::new(&bytes)
        };
        let Ok(message) = finish(Message::read(&file, &parser)) else {
            return false;
        };
        let (Ok(metadata), Ok(parent)) = (message.metadata(), message.reader()) else {
            return false;
        };
        let provider = oracle();
        let Ok(requests) = first_signer(&provider, &metadata, &parent) else {
            return false;
        };
        let Ok(batch) = verify::DocumentBatch::prepare(
            &provider,
            &metadata,
            requests,
            &[Algorithm::Sha512],
            verify::ContentMode::Carried,
            &parent,
        ) else {
            return false;
        };
        if change {
            file.generation.set(2);
        }
        let mut future = pin!(batch.run_ranged(&message));
        if let Some(polls) = polls {
            let mut context = Context::from_waker(Waker::noop());
            for _ in 0..polls {
                assert!(future.as_mut().poll(&mut context).is_pending());
            }
            return false;
        }
        match finish(future) {
            Ok((checks, _)) => {
                assert_eq!(facts(&checks), [(true, Some(SignatureAnswer::Valid))]);
                true
            }
            Err(_) => false,
        }
    };
    let account = memory();
    assert!(run(&account, false, None));
    assert!(!run(&account, true, None));
    for polls in 1..4 {
        assert!(!run(&account, false, Some(polls)));
    }
    assert_eq!(account.used(), 0);
    let mut complete = [0; 2];
    for step in 0..400 {
        for (index, (capacity, work)) in [(step * 64, 1 << 30), (1 << 20, step * 1024)]
            .into_iter()
            .enumerate()
        {
            let account = Memory::new(Arc::new(MemoryAccount::new(capacity, work)));
            complete[index] += usize::from(run(&account, false, None));
            assert_eq!(account.used(), 0);
        }
    }
    assert!(complete.iter().all(|&count| count > 0 && count < 400));
}

#[test]
fn original_ranges_replay_the_framing_as_it_was_written() {
    // Historical imprints and evidence records cover BER lengths and
    // end-of-contents octets, which a re-encoding would lose.
    for Fixture { bytes, encoding } in fixtures() {
        let parser = Parser::new(encoding, Limits::default(), memory());
        let resident = SignedData::read(&parser, &bytes, 0).unwrap();
        let file = File {
            most: 9,
            ..File::new(&bytes)
        };
        let message = finish(Message::read(&file, &parser)).unwrap();
        for (mut original, expected) in [
            (message.encapsulated(), resident.encap_content_encoding()),
            (message.document(), &bytes[..]),
        ] {
            assert_eq!(original.span().length, expected.len() as u64);
            let mut output = Bytes(Vec::new());
            finish(original.stream(&mut output, &memory())).unwrap();
            assert_eq!(output.0, expected);
        }
        file.generation.set(2);
        assert!(matches!(
            finish(
                message
                    .encapsulated()
                    .stream(&mut Bytes(Vec::new()), &memory())
            ),
            Err(Error::Source(InputError::Changed { .. }))
        ));
    }
}

#[test]
fn a_real_signature_is_checked_over_replayed_content() {
    // The same provider, signer and attributes as a resident check: only the
    // content arrives from the source. Changed content must not verify.
    let signing = SigningKey::from_bytes(&hex(KEY));
    for (indefinite, damaged) in [(false, false), (true, false), (true, true)] {
        let Fixture {
            mut bytes,
            encoding,
        } = fixture(Attached::Nested, indefinite);
        let account = memory();
        let parser = Parser::new(encoding, Limits::default(), account);
        if damaged {
            let last = {
                let resident = SignedData::read(&parser, &bytes, 0).unwrap();
                resident.content().content().unwrap().pieces()[2]
                    .span()
                    .end()
                    - 1
            };
            bytes[usize::try_from(last).unwrap()] ^= 1;
        }
        let provider = Oracle {
            key: signing.verifying_key(),
            digest_resolutions: Cell::new(0),
            digest_starts: Cell::new(0),
            raw_starts: Cell::new(0),
            raw_finishes: Cell::new(0),
        };
        let file = File {
            most: 50,
            ..File::new(&bytes)
        };
        let message = finish(Message::read(&file, &parser)).unwrap();
        let metadata = message.metadata().unwrap();
        let parent = message.reader().unwrap();
        let prepare::Preparation::Ready(ready) = prepare::resolve(
            &provider,
            &metadata.signers()[0],
            EffectiveKey::standing(metadata.certificates()[0].tbs().public_key()),
            &parent,
            binding::Scope::Content(metadata.content_kind()),
        )
        .unwrap() else {
            panic!("supported profile")
        };
        let mut requests = parent.execution().vector();
        requests.try_push(ready).unwrap();
        let batch = verify::Batch::prepare(
            &provider,
            requests.into_owned(),
            &parent.execution(),
            "signerInfos",
            metadata.span().start,
        )
        .unwrap();
        let mut payload = message.payload().unwrap();
        let report = finish(batch.run_async(&mut payload, &parent.execution())).unwrap();
        if damaged {
            assert!(matches!(
                report[0].content(),
                verify::ContentAgreement::Differs
            ));
            assert_eq!(report[0].signature(), None);
        } else {
            assert!(matches!(
                report[0].content(),
                verify::ContentAgreement::Matches
            ));
            assert_eq!(report[0].signature(), Some(SignatureAnswer::Valid));
        }
    }
}
