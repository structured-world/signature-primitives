//! Earlier archive inputs over content that stays in its source.
#[path = "../support/ranged.rs"]
mod file;

use super::*;
use core::num::NonZeroUsize;
use file::{File, finish};
use std::sync::Arc;
use structured_asn1::{
    Reader,
    memory::{Memory, MemoryAccount},
};
use structured_cades::timestamp::historical::{HistoricalChecked, RangedHistoricalInput};
use structured_cms::{
    signed::ranged::Message,
    verify::{ContentMode, DocumentBatch},
};
use structured_ltv::pki::{self, CheckedPath, PathOutcome};
use structured_pkix::{
    Certificate,
    path::{Anchor, Interval, Policy, ValidationBounds, ValidationContext},
    temporal::LeapTable,
};

const EDITIONS: [Edition; 3] = [Edition::Rfc3126, Edition::Ts101733V151, Edition::Rfc5126];

/// The independent facts one completed check gives.
#[derive(Debug, PartialEq, Eq)]
struct Facts {
    imprint: ImprintAgreement,
    variant: Option<Variant>,
    proven: bool,
}
impl Facts {
    fn of(checked: &HistoricalChecked<'_, '_, '_>) -> Self {
        Self {
            imprint: checked.timestamp().imprint,
            variant: checked.matched_variant(),
            proven: checked.timestamp().actor().is_some(),
        }
    }
}

fn unsigned(fixture: &Fixture) -> Vec<Vec<u8>> {
    let property = |last| vec![42, 134, 72, 134, 247, 13, 1, 9, 16, 2, last];
    vec![
        attribute(&[42, 3], &tlv(4, b"opaque")),
        attribute(&property(23), &tlv(0x30, &fixture.certificate)),
        attribute(&property(24), &tlv(0x30, &[])),
    ]
}

/// The same message with indefinite envelopes and `content` in BER segments.
fn segmented(bytes: &[u8], content: &[&[u8]]) -> Vec<u8> {
    let parser = Parser::ber(memory());
    let original = SignedData::read(&parser, bytes, 0).unwrap();
    let span = original.metadata().span();
    let start = usize::try_from(span.start).unwrap();
    let end = usize::try_from(span.end()).unwrap();
    let header = match bytes[start + 1] {
        0..128 => 2,
        long => 2 + usize::from(long & 0x7f),
    };
    let encapsulated = original.encap_content_encoding();
    let at = bytes
        .windows(encapsulated.len())
        .position(|window| window == encapsulated)
        .unwrap();
    let pieces = content.iter().flat_map(|piece| tlv(4, piece)).collect();
    [
        vec![0x30, 0x80],
        tlv(6, oid::SIGNED_DATA.as_bytes()),
        vec![0xa0, 0x80, 0x30, 0x80],
        bytes[start + header..at].to_vec(),
        vec![0x30, 0x80],
        tlv(6, oid::DATA.as_bytes()),
        vec![0xa0, 0x80, 0x24, 0x80],
        pieces,
        vec![0; 6],
        bytes[at + encapsulated.len()..end].to_vec(),
        vec![0; 6],
    ]
    .concat()
}

/// A message with one genuine archive token over what `edition` covers.
fn archived(
    fixture: &Fixture,
    edition: Edition,
    detached: bool,
    shape: impl Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let mut unsigned = unsigned(fixture);
    let before = shape(&fixture.message(&unsigned, detached, false));
    let token = fixture.token(&expected(&before, edition, true));
    unsigned.push(attribute(
        if edition == Edition::Rfc5126 {
            ARCHIVE_V2
        } else {
            ARCHIVE_V1
        },
        &token,
    ));
    shape(&fixture.message(&unsigned, detached, false))
}

fn path<'d>(
    tsa: &'d Certificate<'d>,
    root: &'d Certificate<'d>,
    operation: &Reader<'d>,
    oracle: &Oracle,
) -> (CheckedPath<'d>, Interval) {
    let interval = Interval::between(
        tsa.tbs().validity().not_before().seconds(),
        tsa.tbs().validity().not_after().seconds(),
    );
    let context = ValidationContext {
        execution: &operation.execution(),
        interval,
        policy: Policy::default(),
        bounds: ValidationBounds::default(),
        verifier: oracle,
        watch: &(),
        recognizer: &(),
    };
    let PathOutcome::Accepted(path) =
        pki::check_path(&[tsa], Anchor::from_certificate(root), &context).unwrap()
    else {
        panic!("real TSA path");
    };
    (path, interval)
}

#[expect(
    clippy::result_large_err,
    reason = "the check's own refusal passes through its visitor"
)]
fn resident(fixture: &Fixture, bytes: &[u8], edition: Edition, detached: Option<&[u8]>) -> Facts {
    let parser = Parser::ber(memory());
    let message = SignedData::read(&parser, bytes, 0).unwrap();
    let operation = parser.read(&[], 0).unwrap();
    let tsa = Certificate::read(&parser, &fixture.tsa, 50_000).unwrap();
    let root = Certificate::read(&parser, &fixture.root, 60_000).unwrap();
    let oracle = Oracle::new();
    let (path, interval) = path(&tsa, &root, &operation, &oracle);
    let utc = LeapTable::new(interval.from(), interval.to(), &[]).unwrap();
    let time = timestamp::CheckTime {
        utc: &utc,
        reference: Some(interval.to_instant()),
        policy_accuracy: None,
    };
    let document = Document::new(&message, &operation).unwrap();
    let prepared =
        Preparation::read(&document, &message.signers()[0], Level::Basic, &operation).unwrap();
    let passes = Cell::new(0);
    let digests = content_fixture::digests(
        &oracle,
        &message,
        &[Algorithm::Sha256],
        &operation,
        detached,
    );
    let mut source = detached.map(|bytes| Bytes {
        bytes,
        passes: &passes,
    });
    let mut source = source
        .as_mut()
        .map(|source| digests.reread(source).unwrap());
    let mut input =
        HistoricalInput::project(&prepared, 0, edition, &[], &[], &operation, source.as_mut())
            .unwrap();
    let checked = timestamp::with_token(&prepared, 0, &operation, |context| {
        context.check_historical(&oracle, &path, &operation, &time, &mut input, |_, _| {
            Ok::<_, Infallible>(true)
        })
    })
    .unwrap();
    let facts = Facts::of(&checked);

    // A suspending detached source changes when octets arrive, not the answer.
    let mut source = detached.map(Suspending);
    let mut source = source
        .as_mut()
        .map(|source| digests.reread(source).unwrap());
    let mut input =
        HistoricalInput::project(&prepared, 0, edition, &[], &[], &operation, source.as_mut())
            .unwrap();
    let checked = finish(timestamp::with_token_async(
        &prepared,
        0,
        &operation,
        async |context| {
            context
                .check_historical_async(&oracle, &path, &operation, &time, &mut input, |_, _| {
                    Ok::<_, Infallible>(true)
                })
                .await
        },
    ))
    .unwrap();
    assert_eq!(Facts::of(&checked), facts);
    facts
}

/// Detached content as the first pass read it, and as the later one reads it.
type Detached<'a> = Option<(&'a [u8], &'a [u8])>;

/// Checks over `file`; a refusal is its debug form, never a fact.
fn ranged(
    fixture: &Fixture,
    file: &File<'_>,
    edition: Edition,
    detached: Detached<'_>,
    memory: &Memory,
    late: Option<u64>,
) -> Result<Facts, String> {
    fn shown<E: core::fmt::Debug>(error: E) -> String {
        format!("{error:?}")
    }
    let parser = Parser::ber(memory.clone());
    finish(async {
        let message = Message::read_paged(file, &parser, NonZeroUsize::new(64).unwrap())
            .await
            .map_err(shown)?;
        let metadata = message.metadata().map_err(shown)?;
        let operation = message.reader().map_err(shown)?;
        let tsa = Certificate::read(&parser, &fixture.tsa, 50_000).map_err(shown)?;
        let root = Certificate::read(&parser, &fixture.root, 60_000).map_err(shown)?;
        let oracle = Oracle::new();
        // The path is not under test, so it does not use the limited account.
        let free = Parser::ber(super::memory());
        let free = free.read(&[], 0).unwrap();
        let (path, interval) = path(&tsa, &root, &free, &oracle);
        let utc = LeapTable::new(interval.from(), interval.to(), &[]).unwrap();
        let time = timestamp::CheckTime {
            utc: &utc,
            reference: Some(interval.to_instant()),
            policy_accuracy: None,
        };
        let document = Document::from_metadata(&metadata, &operation).map_err(shown)?;
        let prepared =
            Preparation::read(&document, &metadata.signers()[0], Level::Basic, &operation)
                .map_err(shown)?;
        let batch = DocumentBatch::prepare(
            &oracle,
            &metadata,
            operation.execution().vector().into_owned(),
            &[Algorithm::Sha256],
            if detached.is_some() {
                ContentMode::Detached
            } else {
                ContentMode::Carried
            },
            &operation,
        )
        .map_err(shown)?;
        let digests = match detached {
            Some((first, _)) => batch.run_detached(&mut [first]).map_err(shown)?.1,
            None => batch.run_ranged(&message).await.map_err(shown)?.1,
        };
        if let Some(octets) = late {
            file.change_after.set(Some(file.acquired.get() + octets));
        }
        let mut source = detached.map(|(_, later)| Suspending(later));
        let mut source = source
            .as_mut()
            .map(|source| digests.reread(source).unwrap());
        let mut input = RangedHistoricalInput::project(
            &prepared,
            &message,
            0,
            edition,
            &[],
            &[],
            &operation,
            source.as_mut(),
        )
        .map_err(shown)?;
        let checked = timestamp::with_token_async(&prepared, 0, &operation, async |context| {
            context
                .check_historical_ranged(&oracle, &path, &operation, &time, &mut input, |_, _| {
                    Ok::<_, Infallible>(true)
                })
                .await
        })
        .await
        .map_err(shown)?;
        Ok(Facts::of(&checked))
    })
}

/// Detached content arriving in two parts with a suspension between them.
struct Suspending<'a>(&'a [u8]);
impl structured_cms::stream::AsyncSource for Suspending<'_> {
    type Error = &'static str;
    async fn stream<'q, W: Work + 'q, R: Receiver + 'q>(
        &'q mut self,
        receiver: &'q mut R,
        _: &'q W,
    ) -> Result<(), Self::Error> {
        let (head, tail) = self.0.split_at(self.0.len() / 2);
        receiver.write(head).map_err(|_| "receiver")?;
        core::future::ready(()).await;
        receiver.write(tail).map_err(|_| "receiver")
    }
}

#[test]
fn every_edition_covers_the_octets_a_resident_message_gives() {
    // The ranged recipe streams the original lengths and end-of-contents
    // octets. Re-encoding them, or hashing the content for an edition that
    // covers its enclosing field, would match none of these genuine tokens.
    let fixture = Fixture::new();
    let plain = |bytes: &[u8]| bytes.to_vec();
    let split = |bytes: &[u8]| segmented(bytes, &[b"pa", b"", b"yload"]);
    for edition in EDITIONS {
        let proven = Facts {
            imprint: ImprintAgreement::Matches,
            variant: Some(if edition == Edition::Rfc3126 {
                Variant::ListedContents
            } else {
                Variant::UnsignedField
            }),
            proven: true,
        };
        for bytes in [
            archived(&fixture, edition, false, plain),
            archived(&fixture, edition, false, split),
        ] {
            let read = ranged(&fixture, &File::new(&bytes), edition, None, &memory(), None);
            assert_eq!(read.as_ref(), Ok(&proven), "{edition:?}");
            assert_eq!(resident(&fixture, &bytes, edition, None), proven);

            // One content octet changes the fact, not the kind of answer.
            let mut changed = bytes.clone();
            let at = changed.windows(4).position(|window| window == b"load");
            changed[at.unwrap()] ^= 1;
            let read = ranged(
                &fixture,
                &File::new(&changed),
                edition,
                None,
                &memory(),
                None,
            );
            let facts = resident(&fixture, &changed, edition, None);
            assert_eq!(facts.imprint, ImprintAgreement::Differs);
            assert_eq!(read, Ok(facts), "{edition:?}");
        }
        let bytes = archived(&fixture, edition, true, plain);
        for content in [b"payload", b"pAyload"] {
            let read = ranged(
                &fixture,
                &File::new(&bytes),
                edition,
                Some((content, content)),
                &memory(),
                None,
            );
            let facts = resident(&fixture, &bytes, edition, Some(content));
            // Only RFC 5126 covers detached octets, so only it can differ.
            assert_eq!(
                facts.imprint == ImprintAgreement::Matches,
                edition != Edition::Rfc5126 || content == b"payload"
            );
            assert_eq!(read, Ok(facts), "{edition:?}");
        }
    }
}

#[test]
fn a_source_changed_after_the_first_pass_is_a_refusal_and_not_a_mismatch() {
    let fixture = Fixture::new();
    for edition in EDITIONS {
        let bytes = archived(&fixture, edition, false, <[u8]>::to_vec);
        for octets in [0, 1, 9] {
            let file = File::new(&bytes);
            let refusal =
                ranged(&fixture, &file, edition, None, &memory(), Some(octets)).unwrap_err();
            assert!(
                refusal.contains("Message(Source(Changed"),
                "{edition:?} after {octets}: {refusal}"
            );
        }
    }
    // Detached content has no stamp: the first pass's digest holds it.
    let bytes = archived(&fixture, Edition::Rfc5126, true, <[u8]>::to_vec);
    let refusal = ranged(
        &fixture,
        &File::new(&bytes),
        Edition::Rfc5126,
        Some((b"payload", b"pAyload")),
        &memory(),
        None,
    )
    .unwrap_err();
    assert!(refusal.contains("Detached(Changed"), "{refusal}");
}

#[test]
fn another_message_with_equal_octets_is_refused_before_it_is_read() {
    let fixture = Fixture::new();
    let bytes = archived(&fixture, Edition::Rfc5126, false, <[u8]>::to_vec);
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
        let before = other.acquired.get();
        assert!(matches!(
            RangedHistoricalInput::<_, NoContent>::project(
                &prepared,
                &foreign,
                0,
                Edition::Rfc5126,
                &[],
                &[],
                &operation,
                None,
            ),
            Err(SelectionError::Processing(
                structured_cades::Error::Foreign { .. }
            ))
        ));
        assert_eq!(other.acquired.get(), before);
        // The resident form cannot quietly stand in for content it lacks.
        assert!(matches!(
            HistoricalInput::<NoContent>::project(
                &prepared,
                0,
                Edition::Rfc5126,
                &[],
                &[],
                &operation,
                None,
            ),
            Err(SelectionError::Processing(
                structured_cades::Error::ContentNotResident { .. }
            ))
        ));
    });
}

#[test]
fn memory_follows_neither_the_segments_nor_the_length_of_the_content() {
    let fixture = Fixture::new();
    let edition = Edition::Ts101733V151;
    // The least storage under which the whole check completes.
    let account = |storage| Memory::new(Arc::new(MemoryAccount::new(storage, usize::MAX)));
    let check = |bytes: &[u8], memory: &Memory, late| {
        ranged(&fixture, &File::new(bytes), edition, None, memory, late)
    };
    let least = |bytes: &[u8]| {
        let completes = |storage| check(bytes, &account(storage), None).is_ok();
        let (mut low, mut high) = (0, 1 << 22);
        assert!(completes(high));
        while low + 1 < high {
            let middle = low + (high - low) / 2;
            if completes(middle) {
                high = middle;
            } else {
                low = middle;
            }
        }
        high
    };
    let few = archived(&fixture, edition, false, |bytes| {
        segmented(bytes, &[b"a".as_slice(); 100])
    });
    let many = archived(&fixture, edition, false, |bytes| {
        segmented(bytes, &vec![b"a".as_slice(); 5_000])
    });
    // The two genuine ECDSA tokens may differ by an octet in DER, and a token
    // is held: compare the storage beyond the octets around the segments.
    let needed = least(&many);
    assert_eq!(
        needed - (many.len() - 5_000 * 3),
        least(&few) - (few.len() - 100 * 3)
    );
    // A refused check returns all it held: the next one still fits exactly.
    let shared = account(needed);
    assert!(check(&many, &shared, Some(0)).is_err());
    assert!(check(&many, &shared, None).is_ok());
}
