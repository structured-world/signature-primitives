//! Source identity across independent, completed passes.

use super::*;
use structured_cms::ErrorCode;
use structured_cms::digest::{DigestBatch, RangeDigest};
use structured_cms::verify::{ContentDigests, DocumentBatch, ReuseError};

fn batch(provider: &Oracle, hash: Hash) -> DigestBatch<'_, Oracle> {
    let account = memory();
    let mut ids = account.vector();
    ids.try_push(hash).unwrap();
    DigestBatch::prepare(provider, ids, &account, "file", 0).unwrap()
}

fn whole<'a>(provider: &'a Oracle, file: &File<'_>, hash: Hash) -> RangeDigest<'a, Oracle, u8, u8> {
    let parser = Parser::ber(memory());
    let reader = parser.read(&[], 0).unwrap();
    finish(batch(provider, hash).run_file(
        file,
        file.stamp(),
        NonZeroUsize::new(13).unwrap(),
        reader.execution(),
        &memory(),
    ))
    .unwrap()
}

fn check<'a>(
    provider: &'a Oracle,
    digests: &ContentDigests<'a, Oracle>,
    parent: &Reader<'a>,
    content: &[u8],
) {
    // Same width, different algorithms. The signer needs the second pass,
    // a separate content imprint needs the first. Neither may restart.
    let starts = provider.digest_starts.get();
    let message = digests.message();
    let work = parent.execution();
    let sha3: [u8; 64] = sha3::Sha3_512::digest(content).into();
    let sha512: [u8; 64] = Sha512::digest(content).into();
    for (algorithm, expected) in [(Algorithm::Sha3_512, sha3), (Algorithm::Sha512, sha512)] {
        let found = digests
            .find(message, provider, algorithm, &work)
            .unwrap()
            .unwrap();
        assert_eq!(found.finished().output(), &expected);
    }
    let requests = first_signer(provider, message, parent).unwrap();
    let checks = DocumentBatch::check_digests(digests, requests, parent).unwrap();
    assert_eq!(facts(&checks), [(true, Some(SignatureAnswer::Valid))]);
    assert_eq!(starts, provider.digest_starts.get());
}

#[test]
fn detached_passes_reuse_the_selected_file_only() {
    // The file passes outlive the metadata and use independent work accounts.
    let provider = oracle();
    let parser = Parser::ber(memory());
    let twin = fixture(Attached::Nested, true);
    let content = joined(&SignedData::read(&parser, &twin.bytes, 0).unwrap());
    let file = File {
        most: 5,
        ..File::new(&content)
    };
    let passes = [
        whole(&provider, &file, Hash::Sha3),
        whole(&provider, &file, Hash::Sha512),
    ];
    let reads = file.reads.get();
    let stamp = file.stamp();
    let detached = fixture(Attached::Absent, true);
    let signed = SignedData::read(&parser, &detached.bytes, 0).unwrap();
    let message = signed.metadata();
    let parent = parser.read(&[], 0).unwrap();
    let single = ContentDigests::detached_passes(message, stamp, &passes[..1], &parent).unwrap();
    assert!(matches!(
        DocumentBatch::check_digests(
            &single,
            first_signer(&provider, message, &parent).unwrap(),
            &parent
        ),
        Err(ReuseError::MissingDigest { .. })
    ));
    drop(single);
    let held = parent.execution().memory().used();
    let group = ContentDigests::detached_passes(message, stamp, &passes, &parent).unwrap();
    assert!(parent.execution().memory().used() > held);
    check(&provider, &group, &parent, &content);
    drop(group);
    assert_eq!(parent.execution().memory().used(), held);
    assert_eq!(file.reads.get(), reads);

    // Every component of the expected stamp matters, even with identical bytes.
    let [mut longer, mut different, mut newer] = [stamp; 3];
    longer.length += 1;
    different.snapshot.document += 1;
    newer.snapshot.generation += 1;
    for other in [longer, different, newer] {
        assert!(
            matches!(ContentDigests::detached_passes(message, other, &passes, &parent),
            Err(e) if e.code() == ErrorCode::InvalidLocation)
        );
    }
    let foreign = oracle();
    let mixed = [
        whole(&provider, &file, Hash::Sha3),
        whole(&foreign, &file, Hash::Sha512),
    ];
    assert!(
        matches!(ContentDigests::detached_passes(message, stamp, &mixed, &parent),
            Err(e) if e.code() == ErrorCode::ProviderMismatch)
    );
    file.generation.set(2);
    let mixed = [
        whole(&provider, &file, Hash::Sha512),
        passes.into_iter().next().unwrap(),
    ];
    assert!(
        matches!(ContentDigests::detached_passes(message, file.stamp(), &mixed, &parent),
        Err(e) if e.code() == ErrorCode::InvalidLocation)
    );
    let work = parent.execution();
    work.charge_work(work.work_remaining() as u64).unwrap();
    assert!(
        matches!(ContentDigests::detached_passes(message, file.stamp(), &mixed[..1], &parent), Err(e) if e.is_resource())
    );
}

#[test]
fn empty_passes_mean_missing_input() {
    // No algorithm was requested. This says nothing about the file's identity.
    let parser = Parser::ber(memory());
    let twin = fixture(Attached::Nested, true);
    let file = File::new(&twin.bytes);
    let signed = finish(Message::read(&file, &parser)).unwrap();
    let metadata = signed.metadata().unwrap();
    let parent = signed.reader().unwrap();
    let detached = fixture(Attached::Absent, true);
    let other = SignedData::read(&parser, &detached.bytes, 0).unwrap();
    let empty: &[RangeDigest<'_, Oracle, u8, u8>] = &[];
    let reads = file.reads.get();
    for result in [
        ContentDigests::detached_passes(other.metadata(), file.stamp(), empty, &parent),
        ContentDigests::ranged_passes(&metadata, &signed, empty, &parent),
    ] {
        let Err(error) = result else {
            panic!("no provider or digest")
        };
        assert_eq!(error.code(), ErrorCode::MissingField);
        assert!(error.is_missing_digest());
        assert!(error.is_terminal());
        assert!(!error.is_resource());
    }
    assert_eq!(reads, file.reads.get());
    assert!(
        matches!(ContentDigests::detached_passes(&metadata, file.stamp(), empty, &parent),
        Err(e) if e.code() == ErrorCode::InvalidLocation)
    );
    let work = parent.execution();
    work.charge_work(work.work_remaining() as u64).unwrap();
    assert!(
        matches!(ContentDigests::ranged_passes(&metadata, &signed, empty, &parent),
        Err(e) if e.is_resource())
    );
}

fn saved<'a>(provider: &'a Oracle, bytes: &[u8]) -> Vec<RangeDigest<'a, Oracle, u8, u8>> {
    let file = File::new(bytes);
    let parser = Parser::ber(memory());
    let signed = finish(Message::read(&file, &parser)).unwrap();
    [Hash::Sha3, Hash::Sha512]
        .into_iter()
        .map(|hash| {
            finish(batch(provider, hash).run_payload(signed.payload().unwrap(), &memory())).unwrap()
        })
        .collect()
}

#[test]
fn payload_receipts_survive_reopening_the_same_snapshot() {
    // Drop the original message, parser, work and file handle. A second
    // reading can append a repeated algorithm and use the earlier outputs.
    let provider = oracle();
    let twin = fixture(Attached::Nested, true);
    let mut passes = saved(&provider, &twin.bytes);
    let parser = Parser::ber(memory());
    let file = File::new(&twin.bytes);
    let signed = finish(Message::read(&file, &parser)).unwrap();
    let message = signed.metadata().unwrap();
    let reader = signed.reader().unwrap();
    let content = joined(&SignedData::read(&parser, &twin.bytes, 0).unwrap());
    let reads = file.reads.get();
    let group = ContentDigests::ranged_passes(&message, &signed, &passes, &reader).unwrap();
    check(&provider, &group, &reader, &content);
    drop(group);
    assert_eq!(file.reads.get(), reads);
    passes.push(
        finish(batch(&provider, Hash::Sha3).run_payload(signed.payload().unwrap(), &memory()))
            .unwrap(),
    );
    let reads = file.reads.get();
    let group = ContentDigests::ranged_passes(&message, &signed, &passes, &reader).unwrap();
    check(&provider, &group, &reader, &content);
    assert_eq!(file.reads.get(), reads);

    file.generation.set(2);
    let changed = finish(Message::read(&file, &parser)).unwrap();
    let metadata = changed.metadata().unwrap();
    assert!(
        matches!(ContentDigests::ranged_passes(&metadata, &changed, &passes, &changed.reader().unwrap()),
        Err(e) if e.code() == ErrorCode::InvalidLocation)
    );
}

#[test]
fn identical_stamp_does_not_replace_the_payload_span() {
    // Simulate a broken source reusing a stamp. Move two bytes of BER
    // framing from the empty segment to the outer OID length.
    let provider = oracle();
    let mut twin = fixture(Attached::Nested, true);
    let passes = saved(&provider, &twin.bytes);
    let empty = twin
        .bytes
        .windows(4)
        .position(|w| w == [0x24, 0x80, 4, 0])
        .unwrap()
        + 2;
    twin.bytes.drain(empty..empty + 2);
    assert_eq!(&twin.bytes[..4], &[0x30, 0x80, 6, 9]);
    twin.bytes.splice(3..4, [0x82, 0, 9]);
    let file = File::new(&twin.bytes);
    assert_eq!(file.stamp(), passes[0].stamp());
    let parser = Parser::ber(memory());
    let signed = finish(Message::read(&file, &parser)).unwrap();
    let metadata = signed.metadata().unwrap();
    assert!(
        matches!(ContentDigests::ranged_passes(&metadata, &signed, &passes, &signed.reader().unwrap()),
        Err(e) if e.code() == ErrorCode::InvalidLocation)
    );
}

#[test]
fn ranged_passes_keep_segments_separate_from_whole_file() {
    // A whole-file pass and a logical BER pass share the exact same stamp.
    let provider = oracle();
    let parser = Parser::ber(memory());
    let twin = fixture(Attached::Nested, true);
    let content = joined(&SignedData::read(&parser, &twin.bytes, 0).unwrap());
    let file = File::new(&twin.bytes);
    let signed = finish(Message::read(&file, &parser)).unwrap();
    let passes = [Hash::Sha3, Hash::Sha512].map(|hash| {
        finish(batch(&provider, hash).run_payload(signed.payload().unwrap(), &memory())).unwrap()
    });
    let message = signed.metadata().unwrap();
    let parent = signed.reader().unwrap();
    let reads = file.reads.get();
    let group = ContentDigests::ranged_passes(&message, &signed, &passes, &parent).unwrap();
    check(&provider, &group, &parent, &content);
    assert_eq!(file.reads.get(), reads);
    drop(group);
    let foreign = finish(Message::read(&file, &parser)).unwrap();
    assert!(ContentDigests::ranged_passes(&message, &foreign, &passes, &parent).is_err());
    let detached = fixture(Attached::Absent, true);
    let other = SignedData::read(&parser, &detached.bytes, 0).unwrap();
    assert!(
        ContentDigests::detached_passes(other.metadata(), file.stamp(), &passes, &parent).is_err()
    );
    let mixed = [
        passes.into_iter().next().unwrap(),
        whole(&provider, &file, Hash::Sha512),
    ];
    assert!(ContentDigests::ranged_passes(&message, &signed, &mixed, &parent).is_err());
}

#[test]
fn file_pass_preserves_the_original_cancellation() {
    // A caller stopping acquisition must not look like missing evidence
    // or an exhausted hash budget.
    struct Cancelled;
    impl RangeSource for Cancelled {
        type Document = u8;
        type Generation = u8;
        type Error = &'static str;

        fn stamp(&self) -> Stamp<u8, u8> {
            Stamp {
                snapshot: Snapshot {
                    document: 1,
                    generation: 1,
                },
                length: 1,
            }
        }

        fn read_at<'q, W: Work + 'q>(
            &'q self,
            _: u64,
            _: &'q mut [u8],
            _: &'q W,
        ) -> impl Future<Output = Result<usize, ReadError<Self::Error>>> + 'q {
            core::future::ready(Err(ReadError::Cause("cancelled")))
        }
    }
    let provider = oracle();
    let parser = Parser::ber(memory());
    let reader = parser.read(&[], 0).unwrap();
    let result = finish(batch(&provider, Hash::Sha512).run_file(
        &Cancelled,
        Cancelled.stamp(),
        NonZeroUsize::MIN,
        reader.execution(),
        &memory(),
    ));
    assert!(matches!(
        result,
        Err(StreamError::Source(Error::Source(InputError::Cause {
            cause: "cancelled",
            ..
        })))
    ));
}

#[test]
fn file_pass_refuses_incomplete_changed_and_unfunded_reads() {
    // No receipt after a short EOF, mutation on the final read or refused page.
    let provider = oracle();
    let file = File::new(b"abc");
    for file in [
        File {
            most: 0,
            ..File::new(b"abc")
        },
        File {
            change_at: Some(1),
            ..File::new(b"abc")
        },
    ] {
        let parser = Parser::ber(memory());
        let reader = parser.read(&[], 0).unwrap();
        let result = finish(batch(&provider, Hash::Sha512).run_file(
            &file,
            file.stamp(),
            NonZeroUsize::new(4).unwrap(),
            reader.execution(),
            &memory(),
        ));
        assert!(matches!(
            result,
            Err(StreamError::Source(Error::Source(
                InputError::Contract { .. } | InputError::Changed { .. }
            )))
        ));
    }
    let parser = Parser::ber(Memory::new(Arc::new(MemoryAccount::new(0, 100))));
    let reader = parser.read(&[], 0).unwrap();
    let result = finish(batch(&provider, Hash::Sha512).run_file(
        &file,
        file.stamp(),
        NonZeroUsize::new(4).unwrap(),
        reader.execution(),
        &memory(),
    ));
    assert!(matches!(result, Err(StreamError::Source(Error::Message(e))) if e.is_resource()));
    assert_eq!(file.reads.get(), 0);
    let empty = whole(&provider, &File::new(&[]), Hash::Sha512);
    let expected: [u8; 64] = Sha512::digest([]).into();
    assert_eq!(
        empty
            .memo()
            .find(&Hash::Sha512, &memory())
            .unwrap()
            .unwrap()
            .finished()
            .output(),
        &expected
    );
}
