//! Independent P-256 signer and TSA round trips for each produced level.
#[path = "support/crl.rs"]
mod crl_fixture;
mod support;

use p256::ecdsa::{Signature, signature::hazmat::PrehashSigner};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use structured_asn1::{
    Parser,
    digest::Resolution,
    memory::{Memory, MemoryAccount, Work},
};
use structured_cades::{
    Level,
    prepare::Preparation,
    produce::{Content, Extension, Material, Signer, SigningTime, StampError},
    source::Document,
};
use structured_cms::{
    SignedData, archive,
    binding::Scope,
    oid, prepare,
    stream::{Receiver, Source, StreamError},
    timestamp::{Request, Response, Token},
    verify::{ContentMode, DocumentBatch},
};
use structured_pkix::{
    Certificate,
    algorithm::{self, digest::Algorithm},
    crl::CertificateList,
    path::EffectiveKey,
};
use support::{Oracle, tlv};

const DATA: &[u8] = b"original payload";

struct Interrupted;
impl Source for Interrupted {
    type Error = &'static str;
    fn stream<W: Work>(
        &mut self,
        receiver: &mut impl Receiver,
        work: &W,
    ) -> Result<(), Self::Error> {
        work.charge_work(1).map_err(|_| "work")?;
        receiver.write(&DATA[..3]).map_err(|_| "sink")?;
        Err("interrupted")
    }
}
#[path = "support/production.rs"]
mod fixtures;
use fixtures::Keys;

fn check_buffer(
    prepared: &structured_cades::produce::Prepared<'_, Memory>,
    sig: &Signature,
    output: &[u8],
) {
    let mut buffer = vec![0xab; output.len() + 1];
    assert!(
        matches!(prepared.assemble_into(sig.to_der().as_bytes(),&mut buffer[..output.len()-1]),
        Err(structured_cms::produce::AssemblyError::ShortBuffer{required}) if required==output.len())
    );
    assert!(buffer.iter().all(|v| *v == 0xab));
    let written = prepared
        .assemble_into(sig.to_der().as_bytes(), &mut buffer)
        .unwrap();
    assert_eq!(&buffer[..written], output);
    assert_eq!(buffer[written], 0xab);
}

fn check_stream<'a>(
    extension: &Extension<'_, 'a>,
    oracle: &Oracle,
    algorithm: structured_pkix::AlgorithmIdentifier<'a>,
    nonce: &[u8],
) {
    assert!(matches!(
        extension.archive_timestamp_detached(oracle, algorithm, nonce, &mut Interrupted),
        Err(StampError::Detached("interrupted"))
    ));
    let streamed = extension
        .archive_timestamp_detached(oracle, algorithm, nonce, &mut [&DATA[..3], &DATA[3..]])
        .unwrap();
    assert_eq!(
        streamed.request(),
        extension
            .archive_timestamp(oracle, algorithm, nonce, Some(DATA))
            .unwrap()
            .request()
    );
    assert!(matches!(
        extension.archive_timestamp(oracle, algorithm, nonce, Some(b"wrong")),
        Err(StampError::Input)
    ));
}

fn check_responses<'a>(
    prepared: &structured_cades::produce::Prepared<'_, Memory>,
    signer: impl Fn() -> Signer<'a>,
    input: Content<'_>,
    reader: &structured_asn1::Reader<'_>,
    key: &p256::ecdsa::SigningKey,
    sig: &Signature,
    oracle: &Oracle,
) -> Vec<u8> {
    let work = support::memory();
    // A valid key is insufficient when the response signed another SET.
    let foreign: Signature = key.sign_prehash(&Sha256::digest(b"other")).unwrap();
    let mut buffer = [0xab; 2048];
    assert!(matches!(
        prepared.finish_into(oracle, reader, foreign.to_der().as_bytes(), &mut buffer),
        Err(structured_cms::produce::FinishError::Mismatch)
    ));
    assert_eq!(buffer, [0xab; 2048]);
    let output = signer()
        .prepare(input, oracle, &work)
        .unwrap()
        .assemble(sig.to_der().as_bytes())
        .unwrap();
    check_buffer(prepared, sig, &output);
    let checked = prepared
        .finish(oracle, reader, sig.to_der().as_bytes())
        .unwrap();
    assert_eq!(&*checked, &*output);
    let len = prepared
        .finish_into(oracle, reader, sig.to_der().as_bytes(), &mut buffer)
        .unwrap();
    assert_eq!(&buffer[..len], &*output);
    // The raw route receives the universal SET directly. It must neither
    // restart the detached source nor run the provider's prehash path.
    let mut raw = Oracle::new();
    raw.raw = true;
    let raw_prepared = signer().prepare(input, &raw, &work).unwrap();
    let starts = raw.starts.get();
    assert!(matches!(
        raw_prepared.finish(&raw, reader, foreign.to_der().as_bytes()),
        Err(structured_cms::produce::FinishError::Mismatch)
    ));
    let checked = raw_prepared
        .finish(&raw, reader, sig.to_der().as_bytes())
        .unwrap();
    assert_eq!(&*checked, &*output);
    assert_eq!(starts, raw.starts.get());
    let foreign_reader = Parser::der(support::memory());
    assert!(matches!(
        prepared.finish(
            oracle,
            &foreign_reader.read(&[], 0).unwrap(),
            sig.to_der().as_bytes()
        ),
        Err(structured_cms::produce::FinishError::Foreign)
    ));
    work.charge_work(work.work_remaining() as u64).unwrap();
    assert!(matches!(
        raw_prepared.finish(&raw, reader, sig.to_der().as_bytes()),
        Err(structured_cms::produce::FinishError::Resource(_))
    ));
    output.to_vec()
}

fn produce(keys: &Keys, attached: bool) -> Vec<u8> {
    let work = support::memory();
    let parser = Parser::der(work.clone());
    let cert = Certificate::read(&parser, &keys.leaf, 0).unwrap();
    let alg = tlv(48, &tlv(6, support::ECDSA));
    let mut reader = parser.read(&alg, 0).unwrap();
    let element = reader.next_element().unwrap().unwrap();
    let signature = algorithm::read(&reader, &element, "signature").unwrap();
    let time = tlv(23, b"260101000000Z");
    let mut reader = parser.read(&time, 0).unwrap();
    let element = reader.next_element().unwrap().unwrap();
    let signing_time = SigningTime::read(&reader, &element).unwrap();
    let signer = || Signer {
        certificate: &cert,
        digest: Algorithm::Sha256,
        signature,
        signing_time,
    };
    let oracle = Oracle::new();
    let input = if attached {
        Content::Attached(DATA)
    } else {
        Content::Detached(DATA)
    };
    let prepared = signer().prepare(input, &oracle, &work).unwrap();
    assert!(matches!(
        signer().prepare_detached(&mut Interrupted, &oracle, &work),
        Err(structured_cms::produce::Error::Pass(StreamError::Source(
            "interrupted"
        )))
    ));
    let streamed = signer()
        .prepare_detached(&mut [&DATA[..3], &DATA[3..]], &oracle, &work)
        .unwrap();
    assert_eq!(streamed.signing_input(), prepared.signing_input());
    let bytes = prepared.signing_input().to_vec();
    let sig: Signature = keys.key.sign_prehash(&Sha256::digest(&bytes)).unwrap();
    let output = check_responses(&prepared, signer, input, &reader, &keys.key, &sig, &oracle);
    {
        let message = SignedData::read(&parser, &output, 0).unwrap();
        let parent = parser.read(&output, 0).unwrap();
        let selected = &message.signers()[0];
        assert_eq!(
            support::signature_octets(selected.as_bytes()),
            sig.to_der().as_bytes()
        );
        assert!(matches!(
            streamed.assemble(&[]),
            Err(structured_cms::produce::AssemblyError::EmptySignature)
        ));
        assert_eq!(
            selected
                .signed_attributes()
                .unwrap()
                .signed_bytes()
                .unwrap()
                .concat(),
            bytes
        );
        let prepare::Preparation::Ready(plan) = prepare::resolve(
            &oracle,
            selected,
            EffectiveKey::standing(cert.tbs().public_key()),
            &parent,
            Scope::Content(oid::DATA),
        )
        .unwrap() else {
            panic!("signature plan")
        };
        let mut plans = work.vector();
        plans.try_push(plan).unwrap();
        let mode = if attached {
            ContentMode::Carried
        } else {
            ContentMode::Detached
        };
        let batch =
            DocumentBatch::prepare(&oracle, message.metadata(), plans, &[], mode, &parent).unwrap();
        let (checks, _) = if attached {
            batch.run_carried(&message).unwrap()
        } else {
            batch.run_detached(&mut [DATA]).unwrap()
        };
        assert!(matches!(
            checks.checks()[0].signature(),
            Some(structured_cms::provider::SignatureAnswer::Valid)
        ));
        for limited in [
            MemoryAccount::new(0, 1 << 20),
            MemoryAccount::new(1 << 20, 0),
        ] {
            let work = Memory::new(Arc::new(limited));
            assert!(signer().prepare(input, &oracle, &work).is_err());
            assert_eq!(work.used(), 0);
        }
    }
    output
}

// A successful outer OCSP status cannot hide a malformed BasicOCSPResponse.
// Original repeated certificate occurrences remain available to prior indexes.
#[test]
fn malformed_material_and_original_multiplicity() {
    let keys = Keys::new();
    let encoded = produce(&keys, true);
    let parser = Parser::der(support::memory());
    let signed = SignedData::read(&parser, &encoded, 0).unwrap();
    let repeated = support::message(
        oid::DATA.as_bytes(),
        Some(DATA),
        &[keys.leaf.clone(), keys.leaf.clone()],
        &[],
        &[signed.signers()[0].as_bytes().to_vec()],
    );
    let message = SignedData::read(&parser, &repeated, 0).unwrap();
    let parent = parser.read(&repeated, 0).unwrap();
    let target =
        structured_cms::produce::Augmentation::new(&message, &message.signers()[0], &parent)
            .unwrap();
    let root = Certificate::read(&parser, &keys.root, 0).unwrap();
    let crl = CertificateList::read(&parser, &keys.crl, 0).unwrap();
    let augmented = target
        .with_material(&Material {
            certificates: &[root],
            crls: &[crl],
            ocsp: &[],
        })
        .unwrap();
    let checked = SignedData::read(&parser, &augmented, 0).unwrap();
    assert_eq!(checked.certificates().len(), 3);
    assert_eq!(
        checked.signers()[0].as_bytes(),
        signed.signers()[0].as_bytes()
    );
    let basic = tlv(
        48,
        &[
            tlv(6, structured_pkix::oid::OCSP_BASIC.as_bytes()),
            tlv(4, &[48, 0]),
        ]
        .concat(),
    );
    let bad = tlv(48, &[vec![10, 1, 0], tlv(0xa0, &basic)].concat());
    let structured_pkix::ocsp::Response::Successful(ocsp) =
        structured_pkix::ocsp::Response::read(&parser, &bad, 0).unwrap()
    else {
        panic!("OCSP envelope")
    };
    assert!(
        target
            .with_material(&Material {
                ocsp: &[ocsp],
                ..Material::default()
            })
            .is_err()
    );
}

// Each archive must cover the prior token, without modifying signed fields.
#[test]
fn attached_and_detached_through_two_renewals() {
    let keys = Keys::new();
    for attached in [true, false] {
        let mut bytes = produce(&keys, attached);
        let oracle = Oracle::new();
        let parser = Parser::der(support::memory());
        let initial = SignedData::read(&parser, &bytes, 0).unwrap().signers()[0]
            .signed_fields()
            .to_vec();
        for (stage, level) in [
            Level::Basic,
            Level::Timestamped,
            Level::LongTerm,
            Level::Archival,
        ]
        .into_iter()
        .enumerate()
        {
            let previous = bytes;
            let message = SignedData::read(&parser, &previous, 0).unwrap();
            let parent = parser.read(&previous, 0).unwrap();
            let selected = &message.signers()[0];
            assert_eq!(selected.signed_fields(), initial);
            let doc = Document::new(&message, &parent).unwrap();
            let prepared = Preparation::read(&doc, selected, level, &parent).unwrap();
            let extension = Extension::new(&prepared, &parent).unwrap();
            let algorithm = selected.digest_algorithm().require_identifier().unwrap();
            if stage == 1 {
                assert!(matches!(
                    extension.archive_timestamp(&oracle, algorithm, &[1], None),
                    Err(StampError::Input)
                ));
                let root = Certificate::read(&parser, &keys.root, 0).unwrap();
                let crl = CertificateList::read(&parser, &keys.crl, 0).unwrap();
                bytes = extension
                    .with_material(&Material {
                        certificates: &[root],
                        crls: &[crl],
                        ocsp: &[],
                    })
                    .unwrap()
                    .to_vec();
                continue;
            }
            let nonce = [u8::try_from(stage + 1).unwrap()];
            let stamp = if stage == 0 {
                assert!(extension.with_material(&Material::default()).is_err());
                extension
                    .signature_timestamp(&oracle, algorithm, &nonce)
                    .unwrap()
            } else {
                if !attached {
                    check_stream(&extension, &oracle, algorithm, &nonce);
                }
                extension
                    .archive_timestamp(&oracle, algorithm, &nonce, (!attached).then_some(DATA))
                    .unwrap()
            };
            let request = stamp.request();
            if stage == 0 {
                let mut reader = parser.read(request, 0).unwrap();
                let value = reader.next_element().unwrap().unwrap();
                let parsed = Request::read(&reader, &value).unwrap();
                assert_eq!(
                    parsed.imprint().hashed().as_one().unwrap(),
                    &Sha256::digest(support::signature_octets(selected.as_bytes()))[..]
                );
                reject_invalid_responses(&keys, &parser, request, || {
                    extension
                        .signature_timestamp(&oracle, algorithm, &nonce)
                        .unwrap()
                });
            }
            let issued = keys.issue(request, false, false);
            let response = Response::read(&mut parser.read(&issued, 0).unwrap()).unwrap();
            let tsa = keys.tsa_certificate(&response);
            let utc = structured_pkix::temporal::LeapTable::new(0, 2_000_000_000, &[]).unwrap();
            bytes = stamp.finish(&response, tsa, &utc).unwrap().to_vec();
        }
        check_renewals(&bytes, &parser, &oracle, &initial);
    }
}

// An independently signed wrong imprint/nonce and a tampered TSA signature
// each fail even when the remaining response inputs are correct.
fn reject_invalid_responses<'m, 'd: 'm, 'p>(
    keys: &Keys,
    parser: &Parser,
    request: &[u8],
    stamp: impl Fn() -> structured_cades::produce::Stamp<'m, 'd, 'p, Oracle>,
) {
    let utc = structured_pkix::temporal::LeapTable::new(0, 2_000_000_000, &[]).unwrap();
    for (bad_hash, bad_nonce, wrong_signature) in [
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let mut bad = keys.issue(request, bad_hash, bad_nonce);
        if wrong_signature {
            *bad.last_mut().unwrap() ^= 1;
        }
        let response = Response::read(&mut parser.read(&bad, 0).unwrap()).unwrap();
        let tsa = keys.tsa_certificate(&response);
        assert!(matches!(
            stamp().finish(&response, tsa, &utc),
            Err(StampError::Response)
        ));
    }
}

fn check_renewals(bytes: &[u8], parser: &Parser, oracle: &Oracle, initial: &[u8]) {
    let message = SignedData::read(parser, bytes, 0).unwrap();
    let parent = parser.read(bytes, 0).unwrap();
    let selected = &message.signers()[0];
    let doc = Document::new(&message, &parent).unwrap();
    let prepared = Preparation::read(&doc, selected, Level::Archival, &parent).unwrap();
    assert!(prepared.all_format_requirements_met());
    assert_eq!(message.certificates().len(), 2);
    assert_eq!(message.revocations().len(), 1);
    assert_eq!(selected.signed_fields(), initial);
    let mut counts = Vec::new();
    for attr in selected.unsigned_attributes().unwrap().items() {
        if attr.kind() != oid::ARCHIVE_TIMESTAMP_V3 {
            continue;
        }
        let mut reader = archive::token_reader(attr, &parent).unwrap();
        let token = Token::read_from(&mut reader).unwrap();
        let index = archive::HashIndex::of_token(&token, &reader).unwrap();
        let Resolution::Supported(coverage) =
            archive::check_index(&index, message.metadata(), selected, oracle, &parent).unwrap()
        else {
            panic!("index")
        };
        assert!(coverage.is_valid());
        counts.push(index.attribute_values().len());
        let hash = Sha256::digest(DATA);
        let input = archive::imprint_input(message.metadata(), selected, &index, &hash).unwrap();
        let expected = Sha256::digest(input.concat());
        token
            .with_info(&reader, |info, _, _| {
                assert_eq!(info.imprint().hashed().as_one().unwrap(), &expected[..]);
                Ok::<_, std::convert::Infallible>(())
            })
            .unwrap();
    }
    counts.sort_unstable();
    assert_eq!(counts, [1, 2]);
}
