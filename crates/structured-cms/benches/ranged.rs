//! Run with cargo bench -p structured-cms --bench ranged.
//! Compares a resident message with the same message read by range, and times
//! the metadata apart from the content.

use std::future::Future;
use std::hint::black_box;
use std::num::NonZeroUsize;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Instant;
use structured_asn1::length::DerLength;
use structured_asn1::memory::{Memory, MemoryAccount};
use structured_asn1::range::Slice;
use structured_asn1::source::Snapshot;
use structured_asn1::{Encoding, Limits, Parser};
use structured_cms::signed::ranged::Message;
use structured_cms::stream::{AsyncSource, Receiver, Refused};
use structured_cms::{SignedData, oid};

fn finish<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
    }
}

fn measure<R>(label: &str, batch: usize, mut run: impl FnMut() -> R) {
    let mut samples = [0_u128; 101];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..batch {
            drop(black_box(run()));
        }
        *sample = start.elapsed().as_nanos() / batch as u128;
    }
    samples.sort_unstable();
    println!(
        "{label}: p50 {} ns, p99 {} ns (batch {batch})",
        samples[50], samples[99]
    );
}

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    bytes.extend_from_slice(DerLength::new(contents.len() as u64).as_bytes());
    bytes.extend_from_slice(contents);
    bytes
}

fn message(octets: &[u8]) -> Vec<u8> {
    let signer = [
        0x30, 19, 2, 1, 3, 0x80, 1, 7, 0x30, 3, 6, 1, 42, 0x30, 3, 6, 1, 43, 4, 1, 8,
    ];
    let mut content = tlv(6, oid::DATA.as_bytes());
    content.extend(tlv(0xa0, octets));
    let mut fields = vec![2, 1, 3, 0x31, 0];
    fields.extend(tlv(0x30, &content));
    fields.extend(tlv(0x31, &signer));
    let mut envelope = tlv(6, oid::SIGNED_DATA.as_bytes());
    envelope.extend(tlv(0xa0, &tlv(0x30, &fields)));
    tlv(0x30, &envelope)
}

struct Discard;
impl Receiver for Discard {
    fn write(&mut self, bytes: &[u8]) -> Result<(), Refused> {
        black_box(bytes);
        Ok(())
    }
}

fn main() {
    let work = Memory::new(Arc::new(MemoryAccount::new(64 << 20, usize::MAX)));
    // Every pass pays the same parser's cumulative budget.
    let limits = Limits {
        max_work: 1 << 50,
        max_elements: 1 << 40,
        ..Limits::default()
    };
    let parser = Parser::new(Encoding::Ber, limits, work.clone());
    let data = vec![42; 1 << 20];
    let segments: Vec<u8> = data.chunks(1000).flat_map(|part| tlv(4, part)).collect();
    for (name, octets) in [
        ("one primitive segment", tlv(4, &data)),
        ("1000-octet segments", tlv(0x24, &segments)),
    ] {
        println!("1 MiB in {name}");
        let bytes = message(&octets);
        let snapshot = Snapshot {
            document: 1,
            generation: 1,
        };
        let source = Slice::new(&bytes, snapshot);
        measure("resident SignedData::read", 64, || {
            SignedData::read(&parser, &bytes, 0).unwrap()
        });
        measure("Message::read", 64, || {
            finish(Message::read(&source, &parser)).unwrap()
        });
        let message = finish(Message::read(&source, &parser)).unwrap();
        measure("Message::metadata", 1024, || {
            message.metadata().unwrap().signers().len()
        });
        for page in [4096, 65_536, 1 << 20] {
            measure(&format!("content in {page}-octet pages"), 4, || {
                let page = NonZeroUsize::new(page).unwrap();
                let mut payload = message.payload().unwrap().paged(page);
                finish(payload.stream(&mut Discard, &work)).unwrap();
            });
        }
    }
}
