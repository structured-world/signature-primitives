use super::*;
use alloc::{sync::Arc, vec::Vec};
use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};
use structured_asn1::{
    memory::{Memory, MemoryAccount},
    range::Slice,
    source::Snapshot,
};

fn finish<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
    }
}

struct Bytes(Vec<u8>);

struct Large {
    generation: core::cell::Cell<u8>,
    reads: core::cell::Cell<usize>,
}

const PREFIX: &[u8] = &[
    0x30, 0x80, 6, 9, 42, 134, 72, 134, 247, 13, 1, 7, 2, 0xa0, 0x80, 0x30, 0x80, 2, 1, 1, 0x31, 0,
    0x30, 0x80, 6, 9, 42, 134, 72, 134, 247, 13, 1, 7, 1, 0xa0, 0x80, 4, 0x84, 0x1f, 0x40, 0, 0,
];
const SIZE: u64 = 500 * 1024 * 1024;
const END: &[u8] = &[0, 0, 0, 0, 0x31, 0, 0, 0, 0, 0, 0, 0];

impl RangeSource for Large {
    type Document = u8;
    type Generation = u8;
    type Error = ();
    fn stamp(&self) -> Stamp<u8, u8> {
        Stamp {
            snapshot: Snapshot {
                document: 1,
                generation: self.generation.get(),
            },
            length: PREFIX.len() as u64 + SIZE + END.len() as u64,
        }
    }
    fn read_at<'q, W: Work + 'q>(
        &'q self,
        offset: u64,
        output: &'q mut [u8],
        work: &'q W,
    ) -> impl Future<Output = Result<usize, structured_asn1::range::ReadError<()>>> + 'q {
        assert!(output.len() <= 4096);
        self.reads.set(self.reads.get() + 1);
        if let Err(cause) = work.charge_work(output.len() as u64) {
            return core::future::ready(Err(structured_asn1::range::ReadError::Resource(cause)));
        }
        for (index, byte) in output.iter_mut().enumerate() {
            let at = offset + index as u64;
            *byte = if at < PREFIX.len() as u64 {
                PREFIX[usize::try_from(at).unwrap()]
            } else if at >= PREFIX.len() as u64 + SIZE {
                END[usize::try_from(at - PREFIX.len() as u64 - SIZE).unwrap()]
            } else {
                42
            };
        }
        core::future::ready(Ok(output.len()))
    }
}

// A 500 MiB attachment must not be acquired during metadata discovery.
// A later generation cannot reuse the original ranges.
#[test]
fn skip_large_attachment() {
    let source = Large {
        generation: core::cell::Cell::new(1),
        reads: core::cell::Cell::new(0),
    };
    let memory = Memory::new(Arc::new(MemoryAccount::new(8192, 100_000)));
    let parser = Parser::ber(memory.clone());
    let message = finish(Message::read(&source, &parser, &memory, Encoding::Ber)).unwrap();
    let metadata = message.metadata(&memory).unwrap();
    assert!(!metadata.detached);
    assert_eq!(source.reads.get(), 2);
    let mut payload = message.payload().unwrap();
    assert_eq!(payload.pieces()[0].length, SIZE);
    source.generation.set(2);
    let mut output = Bytes(Vec::new());
    assert!(matches!(
        finish(payload.stream(&mut output, &memory)),
        Err(Error::Input(InputError::Changed { .. }))
    ));
    assert_eq!(output.0, []);
}
impl Receiver for Bytes {
    fn write(&mut self, bytes: &[u8]) -> Result<(), Refused> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

// EOC inside a primitive payload is data. Nested containers close only
// at their own boundaries, without swallowing the following metadata.
#[test]
fn nested_ber() {
    let bytes = [0x24, 0x80, 0x24, 6, 4, 0, 4, 2, 0, 0, 4, 1, 7, 0, 0, 5, 0];
    let source = Slice::new(
        &bytes,
        Snapshot {
            document: 1,
            generation: 1,
        },
    );
    let memory = Memory::new(Arc::new(MemoryAccount::new(8192, 100_000)));
    let parser = Parser::ber(memory.clone());
    let read = |length, encoding| {
        finish(Payload::read(
            &source,
            &parser,
            &memory,
            Span { start: 0, length },
            encoding,
            0,
        ))
    };
    let payload = read(17, Encoding::Ber).unwrap();
    assert_eq!(payload.carrier().length, 15);
    assert_eq!(payload.pieces().len(), 3);
    let mut output = Bytes(Vec::new());
    finish((&payload).stream(&mut output, &memory)).unwrap();
    assert_eq!(output.0, [0, 0, 7]);
    assert!(read(14, Encoding::Ber).is_err());
    assert!(read(17, Encoding::Der).is_err());
    assert!(read(0, Encoding::Ber).is_err());
    drop(payload);
    assert_eq!(memory.used(), 0);
}

// Keep metadata alive across both passes. A version fault must point at
// the same original integer even after an indefinite attached payload.
#[test]
fn original_message() {
    let bytes = [
        0x30, 0x80, 6, 9, 42, 134, 72, 134, 247, 13, 1, 7, 2, 0xa0, 0x80, 0x30, 0x80, 2, 1, 3,
        0x31, 0, 0x30, 0x80, 6, 9, 42, 134, 72, 134, 247, 13, 1, 7, 1, 0xa0, 0x80, 0x24, 0x80, 4,
        1, 9, 0, 0, 0, 0, 0, 0, 0x31, 0, 0, 0, 0, 0, 0, 0,
    ];
    let source = Slice::new(
        &bytes,
        Snapshot {
            document: 1,
            generation: 1,
        },
    );
    let memory = Memory::new(Arc::new(MemoryAccount::new(8192, 100_000)));
    let parser = Parser::ber(memory.clone());
    let message = finish(Message::read(&source, &parser, &memory, Encoding::Ber)).unwrap();
    let metadata = message.metadata(&memory).unwrap();
    let original = crate::signed::SignedData::read(&parser, &bytes, 0).unwrap();
    assert_eq!(metadata.kind, original.content().kind());
    assert_eq!(message.content_span(), original.content().span());
    assert_eq!(metadata.faults[0].offset(), original.faults()[0].offset());
    for _ in 0..2 {
        let mut output = Bytes(Vec::new());
        finish(message.payload().unwrap().stream(&mut output, &memory)).unwrap();
        assert_eq!(output.0, [9]);
    }
    assert!(!metadata.detached);
}
