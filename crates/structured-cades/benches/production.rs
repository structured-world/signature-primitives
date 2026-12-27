//! Run with cargo bench -p structured-cades --bench production.
//! Each batch prepares its inputs outside the timer. Results include dropping
//! the output. The timestamp finish path includes real P-256 verification.
#[path = "../tests/support/crl.rs"]
mod crl_fixture;
#[path = "../tests/support/production.rs"]
mod fixtures;
#[path = "../tests/support/mod.rs"]
mod support;

use fixtures::Keys;
use p256::ecdsa::{Signature, signature::hazmat::PrehashSigner};
use sha2::{Digest, Sha256};
use std::{hint::black_box, sync::Arc, time::Instant};
use structured_asn1::{
    Encoding, Limits, Parser,
    memory::{Memory, MemoryAccount},
};
use structured_cades::{
    Level,
    prepare::Preparation,
    produce::{Content, Extension, Material, Signer, SigningTime},
    source::Document,
};
use structured_cms::{SignedData, timestamp::Response};
use structured_pkix::{
    Certificate,
    algorithm::{self, digest::Algorithm},
    crl::CertificateList,
    temporal::LeapTable,
};
use support::{Oracle, tlv};

fn measure<T, R>(
    label: &str,
    batch: usize,
    mut setup: impl FnMut() -> T,
    mut run: impl FnMut(T) -> R,
) {
    let mut samples = [0u128; 101];
    for sample in &mut samples {
        let inputs: Vec<_> = (0..batch).map(|_| setup()).collect();
        let start = Instant::now();
        for input in inputs {
            drop(black_box(run(black_box(input))));
        }
        *sample = start.elapsed().as_nanos() / batch as u128;
    }
    samples.sort_unstable();
    println!(
        "{label}: p50 {} ns, p99 {} ns (batch {batch})",
        samples[50], samples[99]
    );
}

fn main() {
    let keys = Keys::new();
    let oracle = Oracle::new();
    let work = Memory::new(Arc::new(MemoryAccount::new(64 << 20, usize::MAX)));
    // All batches intentionally reuse the same parsed inputs and pay their
    // cumulative source budget. Size it for the complete benchmark.
    let parser = Parser::new(
        Encoding::Der,
        Limits {
            max_work: 1 << 40,
            ..Limits::default()
        },
        work.clone(),
    );
    let cert = Certificate::read(&parser, &keys.leaf, 0).unwrap();
    let alg = tlv(48, &tlv(6, support::ECDSA));
    let mut reader = parser.read(&alg, 0).unwrap();
    let element = reader.next_element().unwrap().unwrap();
    let signature = algorithm::read(&reader, &element, "signature").unwrap();
    let time = tlv(23, b"260101000000Z");
    let mut reader = parser.read(&time, 0).unwrap();
    let element = reader.next_element().unwrap().unwrap();
    let signing_time = SigningTime::read(&reader, &element).unwrap();
    measure(
        "SigningTime::read",
        128,
        || (),
        |()| SigningTime::read(&reader, &element).unwrap(),
    );
    let signer = || Signer {
        certificate: &cert,
        digest: Algorithm::Sha256,
        signature,
        signing_time,
    };
    for size in [16, 65536] {
        let data = vec![42u8; size];
        let prepare = || {
            signer()
                .prepare(Content::Attached(&data), &oracle, &work)
                .unwrap()
        };
        let input = prepare();
        let sig: Signature = keys
            .key
            .sign_prehash(&Sha256::digest(input.signing_input()))
            .unwrap();
        let der = sig.to_der();
        let batch = if size == 16 { 128 } else { 16 };
        println!("Payload {size} bytes");
        measure("prepare attached", batch, || (), |()| prepare());
        measure(
            "prepare detached",
            batch,
            || (),
            |()| {
                signer()
                    .prepare_detached(&mut [&data[..size / 2], &data[size / 2..]], &oracle, &work)
                    .unwrap()
            },
        );
        measure(
            "signing_input",
            1024,
            || (),
            |()| black_box(&input).signing_input(),
        );
        measure("assemble", batch, prepare, |value| {
            value.assemble(der.as_bytes()).unwrap()
        });
        let envelope = input.assemble(der.as_bytes()).unwrap();
        let mut output = vec![0; envelope.len()];
        let template = prepare();
        measure(
            "assemble_into",
            batch,
            || (),
            |()| template.assemble_into(der.as_bytes(), &mut output).unwrap(),
        );
        assert_eq!(&output[..], &envelope[..]);
        let message = SignedData::read(&parser, &envelope, 0).unwrap();
        assert_eq!(
            support::signature_octets(message.signers()[0].as_bytes()),
            der.as_bytes()
        );
        extend(&keys, &parser, &oracle, &envelope, batch);
    }
}

fn extend(keys: &Keys, parser: &Parser, oracle: &Oracle, signed: &[u8], batch: usize) {
    let mut bytes = signed.to_vec();
    let utc = LeapTable::new(0, 2_000_000_000, &[]).unwrap();
    for level in [
        Level::Basic,
        Level::Timestamped,
        Level::LongTerm,
        Level::Archival,
    ] {
        let previous = bytes;
        let message = SignedData::read(parser, &previous, 0).unwrap();
        let parent = parser.read(&previous, 0).unwrap();
        let selected = &message.signers()[0];
        let doc = Document::new(&message, &parent).unwrap();
        let prepared = Preparation::read(&doc, selected, level, &parent).unwrap();
        let extension = Extension::new(&prepared, &parent).unwrap();
        let algorithm = selected.digest_algorithm().require_identifier().unwrap();
        println!("{level:?}");
        measure(
            "Extension::new",
            128,
            || (),
            |()| Extension::new(&prepared, &parent).unwrap(),
        );
        if level == Level::Timestamped {
            let material = Material {
                certificates: &[Certificate::read(parser, &keys.root, 0).unwrap()],
                crls: &[CertificateList::read(parser, &keys.crl, 0).unwrap()],
                ocsp: &[],
            };
            measure(
                "with_material",
                batch,
                || (),
                |()| extension.with_material(&material).unwrap(),
            );
            bytes = extension.with_material(&material).unwrap().to_vec();
            continue;
        }
        let nonce = [7];
        let request = || {
            if level == Level::Basic {
                extension
                    .signature_timestamp(oracle, algorithm, &nonce)
                    .unwrap()
            } else {
                extension
                    .archive_timestamp(oracle, algorithm, &nonce, None)
                    .unwrap()
            }
        };
        measure("prepare timestamp", batch, || (), |()| request());
        let stamp = request();
        measure("request", 1024, || (), |()| black_box(&stamp).request());
        let issued = keys.issue(stamp.request(), false, false);
        let response = Response::read(&mut parser.read(&issued, 0).unwrap()).unwrap();
        let tsa = keys.tsa_certificate(&response);
        measure("finish", 4, request, |value| {
            value.finish(&response, tsa, &utc).unwrap()
        });
        bytes = stamp.finish(&response, tsa, &utc).unwrap().to_vec();
    }
}
