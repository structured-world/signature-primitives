//! Native release measurements. Exclude fixture generation, external signing
//! and transport. One batch includes computation and dropping its output.
extern crate alloc;
#[path = "../tests/support/crl.rs"]
mod crl_fixture;
#[path = "../tests/support/crypto.rs"]
#[expect(
    dead_code,
    reason = "The native oracle also supplies a test-only signature extractor."
)]
mod crypto;
#[path = "../tests/support/producer_fixtures.rs"]
mod fixtures;
#[path = "../tests/support/mod.rs"]
#[expect(
    dead_code,
    reason = "The shared PDF fixture additionally supports test-only incremental edits."
)]
mod support;
use fixtures::{DATE, Keys, pdf};
use p256::ecdsa::{Signature, signature::hazmat::PrehashSigner};
use sha2::{Digest, Sha256};
use std::{hint::black_box, sync::Arc, time::Instant};
use structured_asn1::{
    Encoding, Parser,
    memory::{Memory, MemoryAccount},
};
use structured_cms::{
    produce,
    provider::ProviderSession,
    stream::{AsyncSource, RangesError, Receiver},
    timestamp::Response,
};
use structured_ltv::source::Snapshot;
use structured_pades::{
    Limits, Session,
    document::Document,
    produce::{Material, PdfSigner, SignatureOptions, TimestampOptions, Vri},
    range::Slice,
};
use structured_pkix::{
    Certificate,
    algorithm::{self, digest::Algorithm},
    crl::CertificateList,
    temporal::LeapTable,
};
use support::ready;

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

struct Content<'a>(&'a [u8]);
impl AsyncSource for Content<'_> {
    type Error = RangesError;
    fn stream<'q, W: structured_asn1::memory::Work + 'q, R: Receiver + 'q>(
        &'q mut self,
        receiver: &'q mut R,
        work: &'q W,
    ) -> impl Future<Output = Result<(), RangesError>> + 'q {
        core::future::ready(
            work.charge_work(1)
                .map_err(RangesError::Resource)
                .and_then(|()| receiver.write(self.0).map_err(RangesError::Receiver)),
        )
    }
}

fn main() {
    let keys = Keys::new();
    let oracle = crypto::Oracle::new();
    let memory = Memory::new(Arc::new(MemoryAccount::new(64 << 20, usize::MAX)));
    let processing = structured_asn1::Limits {
        max_work: 1 << 40,
        ..Default::default()
    };
    let parser = Parser::new(Encoding::Der, processing, memory.clone());
    let session = Session::new(
        Limits {
            processing,
            max_objects: 10_000_000,
            max_decoded: 1 << 34,
            ..Limits::default()
        },
        memory.clone(),
    );
    let work = session.execution();
    let cert = Certificate::read(&parser, &keys.leaf, 0).unwrap();
    let alg = crypto::tlv(48, &crypto::tlv(6, crypto::ECDSA));
    let mut parent = parser.read(&alg, 0).unwrap();
    let element = parent.next_element().unwrap().unwrap();
    let signature = algorithm::read(&parent, &element, "signature").unwrap();
    let signer = || PdfSigner {
        certificate: &cert,
        digest: Algorithm::Sha256,
        signature,
    };
    let bytes = pdf();
    let slice = |generation| Snapshot {
        document: 1u8,
        generation,
    };
    let source = Slice::new(&bytes, slice(0u8));
    let doc = ready(Document::read(&source, &session, &work)).unwrap();
    measure_cms(&signer, &bytes, &oracle, &work, &parent, &keys);
    let bytes = sign_pdf(&doc, &signer, &bytes, &oracle, &work, &parent, &keys);
    measure_renewal(&bytes, &session, &parser, &oracle, &keys);
}

fn measure_cms<'a>(
    signer: &impl Fn() -> PdfSigner<'a>,
    bytes: &[u8],
    oracle: &crypto::Oracle,
    work: &structured_asn1::memory::Execution<'_>,
    parent: &structured_asn1::Reader<'_>,
    keys: &Keys,
) {
    let cms = || {
        ready(produce::prepare_pdf(
            signer(),
            &mut Content(bytes),
            oracle,
            work,
        ))
        .unwrap()
    };
    measure("CMS prepare_pdf", 32, || (), |()| cms());
    let prepared = cms();
    let sig: Signature = keys
        .key
        .sign_prehash(&Sha256::digest(prepared.signing_input()))
        .unwrap();
    let sig = sig.to_der();
    let mut buffer = [0; 2048];
    measure(
        "CMS finish",
        4,
        || (),
        |()| prepared.finish(oracle, parent, sig.as_bytes()).unwrap(),
    );
    measure(
        "CMS finish_into",
        4,
        || (),
        |()| {
            prepared
                .finish_into(oracle, parent, sig.as_bytes(), &mut buffer)
                .unwrap()
        },
    );
}

fn sign_pdf<'a>(
    doc: &Document<'_, Slice<'_, u8, u8>>,
    signer: &impl Fn() -> PdfSigner<'a>,
    bytes: &[u8],
    oracle: &crypto::Oracle,
    work: &structured_asn1::memory::Execution<'_>,
    parent: &structured_asn1::Reader<'_>,
    keys: &Keys,
) -> Vec<u8> {
    let sign = |input: &[u8]| {
        let sig: Signature = keys.key.sign_prehash(&Sha256::digest(input)).unwrap();
        sig.to_der()
    };
    let prepare = || {
        ready(doc.prepare_signature(
            SignatureOptions {
                field: "Approval",
                claimed_time: DATE,
                reserve: 4096,
            },
            signer(),
            oracle,
            work,
        ))
        .unwrap()
    };
    measure("PDF prepare_signature", 8, || (), |()| prepare());
    let pending = prepare();
    measure(
        "signing_input",
        1024,
        || (),
        |()| black_box(&pending).signing_input(),
    );
    measure(
        "signature byte_range",
        1024,
        || (),
        |()| black_box(&pending).byte_range(),
    );
    let signature = sign(pending.signing_input());
    measure("PDF signature finish", 4, prepare, |value| {
        value.finish(oracle, parent, signature.as_bytes()).unwrap()
    });
    let increment = pending
        .finish(oracle, parent, signature.as_bytes())
        .unwrap();
    measure("base", 1024, || (), |()| black_box(&increment).base());
    measure(
        "as_bytes",
        1024,
        || (),
        |()| black_box(&increment).as_bytes(),
    );
    measure(
        "byte_range",
        1024,
        || (),
        |()| black_box(&increment).byte_range(),
    );
    measure("der_len", 1024, || (), |()| black_box(&increment).der_len());
    [bytes, increment.as_bytes()].concat()
}

fn measure_renewal(
    bytes: &[u8],
    session: &Session,
    parser: &Parser,
    oracle: &crypto::Oracle,
    keys: &Keys,
) {
    let work = session.execution();
    let slice = |generation| Snapshot {
        document: 1u8,
        generation,
    };
    let source = Slice::new(bytes, slice(1));
    let doc = ready(Document::read(&source, session, &work)).unwrap();
    let catalogue = ready(doc.catalogue(&work)).unwrap();
    let approval = catalogue.get(0).unwrap();
    let naming = ProviderSession::new(crypto::NameHash);
    let material = Material {
        certificates: &[Certificate::read(parser, &keys.root, 0).unwrap()],
        crls: &[CertificateList::read(parser, &keys.crl, 0).unwrap()],
        ocsp: &[],
    };
    let add = || {
        ready(doc.add_material(
            &material,
            Some(Vri {
                signature: approval,
                update: DATE,
            }),
            &naming,
            &work,
        ))
        .unwrap()
    };
    measure("PDF add_material", 8, || (), |()| add());
    let bytes = [bytes, add().as_bytes()].concat();
    let source = Slice::new(&bytes, slice(2));
    let doc = ready(Document::read(&source, session, &work)).unwrap();
    let catalogue = ready(doc.catalogue(&work)).unwrap();
    let container = ready(doc.container(catalogue.get(0).unwrap(), &work)).unwrap();
    let (message, parent) = container.read(&work).unwrap();
    let algorithm = message.signers()[0]
        .digest_algorithm()
        .require_identifier()
        .unwrap();
    let stamp = || {
        ready(doc.prepare_timestamp(
            TimestampOptions {
                field: "Time1",
                reserve: 4096,
                algorithm,
                nonce: &[1],
            },
            oracle,
            &parent,
        ))
        .unwrap()
    };
    measure("PDF prepare_timestamp", 8, || (), |()| stamp());
    let pending = stamp();
    measure("request", 1024, || (), |()| black_box(&pending).request());
    measure(
        "timestamp byte_range",
        1024,
        || (),
        |()| black_box(&pending).byte_range(),
    );
    let issued = keys.issue(pending.request(), false, false);
    let response = Response::read(&mut parser.read(&issued, 0).unwrap()).unwrap();
    let tsa = keys.tsa_certificate(&response);
    let utc = LeapTable::new(0, 2_000_000_000, &[]).unwrap();
    measure("PDF timestamp finish", 4, stamp, |value| {
        value.finish(&response, tsa, &utc).unwrap()
    });
    measure_timestamp(&bytes, &parent, algorithm, oracle, keys, parser);
}

fn measure_timestamp(
    bytes: &[u8],
    parent: &structured_asn1::Reader<'_>,
    algorithm: structured_pkix::AlgorithmIdentifier<'_>,
    oracle: &crypto::Oracle,
    keys: &Keys,
    parser: &Parser,
) {
    let work = parent.execution();
    let utc = LeapTable::new(0, 2_000_000_000, &[]).unwrap();
    let mut input = Content(bytes);
    measure(
        "CMS SingleDigest run_async",
        32,
        || {
            structured_cms::digest::SingleDigest::prepare(oracle, (), &work, "benchmark", 0)
                .unwrap()
        },
        |state| ready(state.run_async(&mut Content(bytes), &work)).unwrap(),
    );
    let request = || {
        ready(produce::Timestamp::prepare(
            parent,
            oracle,
            algorithm,
            &[1],
            &mut Content(bytes),
        ))
        .unwrap()
    };
    measure("CMS Timestamp prepare", 16, || (), |()| request());
    let challenge = ready(produce::Timestamp::prepare(
        parent,
        oracle,
        algorithm,
        &[1],
        &mut input,
    ))
    .unwrap();
    measure(
        "CMS Timestamp request",
        1024,
        || (),
        |()| black_box(&challenge).request(),
    );
    let issued = keys.issue(challenge.request(), false, false);
    let response = Response::read(&mut parser.read(&issued, 0).unwrap()).unwrap();
    let tsa = keys.tsa_certificate(&response);
    measure(
        "CMS Timestamp check",
        4,
        || (),
        |()| challenge.check(&response, tsa, &utc).unwrap(),
    );
}
