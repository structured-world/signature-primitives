//! Public producer round trips against independently generated wire inputs.
use super::producer_fixtures::{DATE, Keys, pdf};
use super::{crypto, support::ready};
use crypto::tlv;
use p256::ecdsa::{Signature, signature::hazmat::PrehashSigner};
use sha2::{Digest, Sha256};
use structured_asn1::Parser;
use structured_asn1::Span;
use structured_cms::timestamp::{Request, Response};
use structured_ltv::source::Snapshot;
use structured_pades::permissions::Action;
use structured_pades::{
    Limits, Session,
    document::Document,
    produce::{Error, Material, PdfSigner, SignatureOptions, TimestampOptions, Vri},
    range::Slice,
};
use structured_pkix::Certificate;
use structured_pkix::{
    algorithm::{self, digest::Algorithm},
    crl::CertificateList,
    temporal::LeapTable,
};

fn hash(pdf: &[u8], ranges: [Span; 2]) -> Vec<u8> {
    let mut hash = Sha256::new();
    for span in ranges {
        let start = usize::try_from(span.start).unwrap();
        hash.update(&pdf[start..start + usize::try_from(span.length).unwrap()]);
    }
    hash.finalize().to_vec()
}

#[test]
fn signed_revisions_preserve_the_original_and_each_previous_seal() {
    // Check actual PDF coverage, the mandatory baseline profile and two
    // independent TSA imprints, including the first seal in the second.
    let keys = Keys::new();
    let parser = Parser::der(crypto::memory());
    let cert = Certificate::read(&parser, &keys.leaf, 0).unwrap();
    let alg = tlv(48, &tlv(6, crypto::ECDSA));
    let mut reader = parser.read(&alg, 0).unwrap();
    let element = reader.next_element().unwrap().unwrap();
    let signature = algorithm::read(&reader, &element, "signature").unwrap();
    let signer = || PdfSigner {
        certificate: &cert,
        digest: Algorithm::Sha256,
        signature,
    };
    let oracle = crypto::Oracle::new();
    let mut bytes = pdf();
    let session = Session::new(Limits::default(), crypto::memory());
    let work = session.execution();
    let source = Slice::new(
        &bytes,
        Snapshot {
            document: 1u8,
            generation: 0u8,
        },
    );
    let doc = ready(Document::read(&source, &session, &work)).unwrap();
    let prepare = |reserve| {
        ready(doc.prepare_signature(
            SignatureOptions {
                field: "Approval",
                claimed_time: DATE,
                reserve,
            },
            signer(),
            &oracle,
            &work,
        ))
        .unwrap()
    };
    let pending = prepare(2048);
    let sign = |input: &[u8]| {
        let sig: Signature = keys.key.sign_prehash(&Sha256::digest(input)).unwrap();
        sig.to_der()
    };
    let sig = sign(pending.signing_input());
    let short = prepare(64);
    assert!(matches!(
        short.finish(&oracle, &reader, sig.as_bytes()),
        Err(Error::Signature(
            structured_cms::produce::FinishError::Mismatch
        ))
    ));
    let short = prepare(64);
    let other = sign(short.signing_input());
    assert!(
        matches!(short.finish(&oracle, &reader, other.as_bytes()), Err(Error::ShortContents{reserved:64, required}) if required>64)
    );
    let ranges = pending.byte_range();
    let result = pending.finish(&oracle, &reader, sig.as_bytes()).unwrap();
    assert_eq!(result.byte_range(), Some(ranges));
    assert_eq!(result.base(), doc.stamp());
    assert!(result.der_len().unwrap() < 2048);
    bytes.extend_from_slice(result.as_bytes());
    let root = Certificate::read(&parser, &keys.root, 0).unwrap();
    renew(&keys, &parser, &root, &session, &oracle, &mut bytes);
    super::check_levels(
        &bytes,
        &keys.root,
        &keys.leaf,
        &keys.tsa,
        &keys.key,
        &super::Case {
            assertion: super::credentials::Case::Absent,
            counter: false,
            mode: 2,
            status: None,
        },
    );
    #[cfg(feature = "interop-tests")]
    super::oracle::verify(&bytes, &keys.root);
}

fn renew(
    keys: &Keys,
    parser: &Parser,
    root: &Certificate<'_>,
    session: &Session,
    oracle: &crypto::Oracle,
    bytes: &mut Vec<u8>,
) {
    let work = session.execution();
    let crl = CertificateList::read(parser, &keys.crl, 0).unwrap();
    for generation in 1..=4 {
        let next = {
            let source = Slice::new(
                bytes,
                Snapshot {
                    document: 1u8,
                    generation,
                },
            );
            let doc = ready(Document::read(&source, session, &work)).unwrap();
            let catalogue = ready(doc.catalogue(&work)).unwrap();
            assert!(catalogue.failures().is_empty());
            let signed = catalogue.get(0).unwrap();
            let container = ready(doc.container(signed, &work)).unwrap();
            let (message, parent) = container.read(&work).unwrap();
            let inner = structured_cades::source::Document::new(&message, &parent).unwrap();
            let common = structured_cades::prepare::Preparation::read(
                &inner,
                &message.signers()[0],
                structured_cades::Level::Basic,
                &parent,
            )
            .unwrap();
            let prepared = ready(structured_pades::prepare::Preparation::read(
                &doc,
                &container,
                &common,
                structured_pades::prepare::Level::Basic,
                &parent,
                &work,
            ))
            .unwrap();
            assert!(prepared.all_basic_format_requirements_met());
            let update = if generation % 2 == 1 {
                let selected = catalogue.get(catalogue.len() - 1).unwrap();
                let material = Material {
                    certificates: core::slice::from_ref(root),
                    crls: core::slice::from_ref(&crl),
                    ocsp: &[],
                };
                ready(doc.add_material(
                    &material,
                    Some(Vri {
                        signature: selected,
                        update: DATE,
                    }),
                    &structured_cms::provider::ProviderSession::new(crypto::NameHash),
                    &work,
                ))
                .unwrap()
            } else {
                timestamp(
                    &doc,
                    &parent,
                    message.signers()[0]
                        .digest_algorithm()
                        .require_identifier()
                        .unwrap(),
                    generation,
                    keys,
                    oracle,
                    bytes,
                )
            };
            [bytes.as_slice(), update.as_bytes()].concat()
        };
        *bytes = next;
    }
}

fn timestamp(
    doc: &Document<'_, Slice<'_, u8, u8>>,
    parent: &structured_asn1::Reader<'_>,
    algorithm: structured_pkix::AlgorithmIdentifier<'_>,
    generation: u8,
    keys: &Keys,
    oracle: &crypto::Oracle,
    bytes: &[u8],
) -> structured_pades::produce::Increment<u8, u8> {
    let parser = Parser::der(crypto::memory());
    let work = crypto::memory();
    let validation = ready(doc.validation(doc.revisions() - 1, &work)).unwrap();
    assert!(validation.all_vri_material_in_dss());
    assert_eq!(validation.vri().len(), usize::from(generation / 2));
    let nonce = [generation];
    let options = || TimestampOptions {
        field: if generation == 2 { "Time1" } else { "Time2" },
        reserve: 2048,
        algorithm,
        nonce: &nonce,
    };
    let pending = ready(doc.prepare_timestamp(options(), oracle, parent)).unwrap();
    let ranges = pending.byte_range();
    let request = pending.request();
    let mut r = parser.read(request, 0).unwrap();
    let value = r.next_element().unwrap().unwrap();
    let imprint = Request::read(&r, &value)
        .unwrap()
        .imprint()
        .hashed()
        .as_one()
        .unwrap()
        .to_vec();
    let utc = LeapTable::new(0, 2_000_000_000, &[]).unwrap();
    for (bad_hash, bad_nonce) in [(true, false), (false, true)] {
        let wrong = keys.issue(request, bad_hash, bad_nonce);
        let response = Response::read(&mut parser.read(&wrong, 0).unwrap()).unwrap();
        let again = ready(doc.prepare_timestamp(options(), oracle, parent)).unwrap();
        assert!(
            again
                .finish(&response, keys.tsa_certificate(&response), &utc)
                .is_err()
        );
    }
    let issued = keys.issue(request, false, false);
    let response = Response::read(&mut parser.read(&issued, 0).unwrap()).unwrap();
    let mut invalid = issued.clone();
    *invalid.last_mut().unwrap() ^= 1;
    let wrong = Response::read(&mut parser.read(&invalid, 0).unwrap()).unwrap();
    let again = ready(doc.prepare_timestamp(options(), oracle, parent)).unwrap();
    assert!(matches!(
        again.finish(&wrong, keys.tsa_certificate(&wrong), &utc),
        Err(Error::Response(_))
    ));
    let update = pending
        .finish(&response, keys.tsa_certificate(&response), &utc)
        .unwrap();
    assert_eq!(hash(&[bytes, update.as_bytes()].concat(), ranges), imprint);
    update
}

struct Changing<'a> {
    original: Slice<'a, u8, u8>,
    generation: core::cell::Cell<u8>,
    reads: core::cell::Cell<usize>,
}

impl structured_pades::range::RangeSource for Changing<'_> {
    type Document = u8;
    type Generation = u8;
    type Error = core::convert::Infallible;
    fn stamp(&self) -> structured_pades::range::Stamp<u8, u8> {
        let mut stamp = self.original.stamp();
        stamp.snapshot.generation = self.generation.get();
        stamp
    }
    async fn read_at<'q, W: structured_asn1::memory::Work + 'q>(
        &'q self,
        offset: u64,
        output: &'q mut [u8],
        work: &'q W,
    ) -> Result<usize, structured_pades::range::ReadError<Self::Error>> {
        self.reads.set(self.reads.get() + 1);
        self.original.read_at(offset, output, work).await
    }
}

#[test]
fn original_field_lock_becomes_a_signed_transform() {
    // ISO 32000-1 Tables 232, 233 and 256. Preserve the actual lock
    // selection in the signed revision, including indirect name strings.
    let keys = Keys::new();
    let parser = Parser::der(crypto::memory());
    let cert = Certificate::read(&parser, &keys.leaf, 0).unwrap();
    let alg = tlv(48, &tlv(6, crypto::ECDSA));
    let mut reader = parser.read(&alg, 0).unwrap();
    let element = reader.next_element().unwrap().unwrap();
    let signature = algorithm::read(&reader, &element, "signature").unwrap();
    let oracle = crypto::Oracle::new();
    let session = Session::new(Limits::default(), crypto::memory());
    let work = session.execution();
    for (lock, action) in [
        ("<< /Type /SigFieldLock /Action /All >>", Action::All),
        ("<< /Action /Include /Fields [(Second)] >>", Action::Include),
        ("<< /Action /Exclude /Fields [7 0 R] >>", Action::Exclude),
    ] {
        let bytes = super::support::Pdf::new(&[
            (1, b"<< /Type /Catalog /Pages 2 0 R /AcroForm 3 0 R >>"),
            (2, b"<< /Type /Pages /Count 0 /Kids [] >>"),
            (3, b"<< /Fields [4 0 R 5 0 R 8 0 R] /SigFlags 3 >>"),
            (4, b"<< /FT /Sig /T (Approval) /Lock 6 0 R >>"),
            (5, b"<< /FT /Sig /T (Second) >>"),
            (6, lock.as_bytes()),
            (7, b"(Second)"),
            (8, b"<< /FT /Sig /T (Seed) /SV 9 0 R >>"),
            (9, b"<< /Type /SV /Ff 1 /Filter /Other >>"),
        ])
        .bytes;
        let source = Slice::new(
            &bytes,
            Snapshot {
                document: 1u8,
                generation: 0u8,
            },
        );
        let doc = ready(Document::read(&source, &session, &work)).unwrap();
        let signer = || PdfSigner {
            certificate: &cert,
            digest: Algorithm::Sha256,
            signature,
        };
        let options = |field| SignatureOptions {
            field,
            claimed_time: DATE,
            reserve: 2048,
        };
        assert!(matches!(
            ready(doc.prepare_signature(options("Seed"), signer(), &oracle, &work)),
            Err(Error::Unsupported)
        ));
        let pending =
            ready(doc.prepare_signature(options("Approval"), signer(), &oracle, &work)).unwrap();
        let sig: Signature = keys
            .key
            .sign_prehash(&Sha256::digest(pending.signing_input()))
            .unwrap();
        let result = pending
            .finish(&oracle, &reader, sig.to_der().as_bytes())
            .unwrap();
        let updated = [bytes.as_slice(), result.as_bytes()].concat();
        let source = Slice::new(
            &updated,
            Snapshot {
                document: 1u8,
                generation: 1u8,
            },
        );
        let doc = ready(Document::read(&source, &session, &work)).unwrap();
        let catalogue = ready(doc.catalogue(&work)).unwrap();
        let graph = ready(doc.graph(1, &work)).unwrap();
        let transforms = ready(doc.transforms(catalogue.get(0).unwrap(), &graph, &work)).unwrap();
        assert_eq!(transforms.locks().len(), 1);
        assert_eq!(transforms.locks()[0].action(), action);
        if action != Action::All {
            assert_eq!(transforms.locks()[0].fields()[0].as_str(), "Second");
        }
        let next = ready(doc.prepare_signature(options("Second"), signer(), &oracle, &work));
        if action == Action::Exclude {
            assert!(next.is_ok());
        } else {
            assert!(matches!(next, Err(Error::Permission)));
        }
    }
}

#[test]
fn document_timestamps_obey_field_locks_even_under_the_docmdp_exception() {
    // EN 319 142-1 §5.4.3 exempts the validation update from DocMDP.
    // ISO 32000-1 §12.8.2 Table 256 still protects the selected field.
    let keys = Keys::new();
    let oracle = crypto::Oracle::new();
    let session = Session::new(Limits::default(), crypto::memory());
    let work = session.execution();
    let parser = Parser::der(crypto::memory());
    let utc = LeapTable::new(0, 2_000_000_000, &[]).unwrap();
    for (action, allowed) in [
        ("/Action /All", false),
        ("/Action /Exclude /Fields [(Other)]", false),
        ("/Action /Exclude /Fields [(Time1)]", true),
        ("/Action /Include /Fields [(Other)]", true),
    ] {
        let reference = format!(
            "/Reference [<< /TransformMethod /DocMDP /TransformParams << /Type /TransformParams /V /1.2 /P 1 >> >> << /TransformMethod /FieldMDP /Data 1 0 R /TransformParams << /Type /TransformParams /V /1.2 {action} >> >>] "
        );
        let pdf = super::signed_pdf_with_reference(
            &keys.root,
            &keys.leaf,
            &keys.key,
            false,
            &reference,
            super::credentials::Case::Absent,
        );
        let source = Slice::new(
            &pdf.bytes,
            Snapshot {
                document: 1u8,
                generation: 0u8,
            },
        );
        let doc = ready(Document::read(&source, &session, &work)).unwrap();
        let catalogue = ready(doc.catalogue(&work)).unwrap();
        let container = ready(doc.container(catalogue.get(0).unwrap(), &work)).unwrap();
        let (message, parent) = container.read(&work).unwrap();
        let algorithm = message.signers()[0]
            .digest_algorithm()
            .require_identifier()
            .unwrap();
        let pending = ready(doc.prepare_timestamp(
            TimestampOptions {
                field: "Time1",
                reserve: 2048,
                algorithm,
                nonce: &[1],
            },
            &oracle,
            &parent,
        ));
        if !allowed {
            assert!(matches!(pending, Err(Error::Permission)), "{action}");
            continue;
        }
        let pending = pending.unwrap();
        let issued = keys.issue(pending.request(), false, false);
        let response = Response::read(&mut parser.read(&issued, 0).unwrap()).unwrap();
        let result = pending
            .finish(&response, keys.tsa_certificate(&response), &utc)
            .unwrap();
        let bytes = [pdf.bytes.as_slice(), result.as_bytes()].concat();
        let source = Slice::new(
            &bytes,
            Snapshot {
                document: 1u8,
                generation: 1u8,
            },
        );
        let doc = ready(Document::read(&source, &session, &work)).unwrap();
        let catalogue = ready(doc.catalogue(&work)).unwrap();
        let original = ready(doc.graph(0, &work)).unwrap();
        let updated = ready(doc.graph(1, &work)).unwrap();
        let before = ready(doc.fields(&original, &work)).unwrap();
        let after = ready(doc.fields(&updated, &work)).unwrap();
        let outcome =
            ready(doc.inspect_permissions(catalogue.get(0).unwrap(), &before, &after, &work))
                .unwrap();
        assert_eq!(
            outcome.outcome(),
            structured_pades::permissions::Outcome::Permitted
        );
    }
}

#[test]
fn existing_signature_names_use_the_decoded_field_index() {
    // ISO 32000-1 §§7.9.2.2, 12.7.3.2. Existing text strings are
    // matched by name, while new literal strings must be safe to emit.
    let keys = Keys::new();
    let parser = Parser::der(crypto::memory());
    let cert = Certificate::read(&parser, &keys.leaf, 0).unwrap();
    let alg = tlv(48, &tlv(6, crypto::ECDSA));
    let mut reader = parser.read(&alg, 0).unwrap();
    let element = reader.next_element().unwrap().unwrap();
    let signature = algorithm::read(&reader, &element, "signature").unwrap();
    let signer = || PdfSigner {
        certificate: &cert,
        digest: Algorithm::Sha256,
        signature,
    };
    let oracle = crypto::Oracle::new();
    let session = Session::new(Limits::default(), crypto::memory());
    let work = session.execution();
    let bytes = super::support::Pdf::new(&[
        (1, b"<< /Type /Catalog /Pages 2 0 R /AcroForm 3 0 R >>"),
        (2, b"<< /Type /Pages /Count 0 /Kids [] >>"),
        (3, b"<< /Fields [4 0 R 5 0 R 6 0 R] /SigFlags 3 >>"),
        (4, b"<< /FT /Sig /T (Signature 1) /Kids [8 0 R] >>"),
        (5, b"<< /FT /Sig /T <FEFF7B7E540D> >>"),
        (6, b"<< /FT /Sig /T (Group) /Kids [7 0 R] >>"),
        (7, b"<< /Parent 6 0 R /T (Child) >>"),
        (
            8,
            b"<< /Type /Annot /Subtype /Widget /Parent 4 0 R /Rect [0 0 1 1] >>",
        ),
    ])
    .bytes;
    let source = Slice::new(
        &bytes,
        Snapshot {
            document: 1u8,
            generation: 0u8,
        },
    );
    let doc = ready(Document::read(&source, &session, &work)).unwrap();
    let options = |field| SignatureOptions {
        field,
        claimed_time: DATE,
        reserve: 2048,
    };
    for (field, object) in [
        ("Signature 1", b"4 0 obj".as_slice()),
        ("\u{7b7e}\u{540d}", b"5 0 obj"),
        ("Group.Child", b"7 0 obj"),
    ] {
        let pending =
            ready(doc.prepare_signature(options(field), signer(), &oracle, &work)).unwrap();
        let sig: Signature = keys
            .key
            .sign_prehash(&Sha256::digest(pending.signing_input()))
            .unwrap();
        let result = pending
            .finish(&oracle, &reader, sig.to_der().as_bytes())
            .unwrap();
        assert!(
            result
                .as_bytes()
                .starts_with(&[b"\n".as_slice(), object].concat())
        );
    }
    // A group would propagate its V to every child, including locked ones.
    // A pure widget is not another field and does not prevent signing.
    for field in ["Group", "New)", "Absent field", "New.Name", "\u{7b7e}"] {
        assert!(matches!(
            ready(doc.prepare_signature(options(field), signer(), &oracle, &work)),
            Err(Error::Placement)
        ));
    }
}

#[test]
fn original_source_and_permissions_gate_signing() {
    // Neither a changed generation nor an exhausted operation may return
    // an increment. A certification signature forbids ordinary approval.
    let keys = Keys::new();
    let parser = Parser::der(crypto::memory());
    let cert = Certificate::read(&parser, &keys.leaf, 0).unwrap();
    let alg = tlv(48, &tlv(6, crypto::ECDSA));
    let mut reader = parser.read(&alg, 0).unwrap();
    let element = reader.next_element().unwrap().unwrap();
    let signature = algorithm::read(&reader, &element, "signature").unwrap();
    let signer = || PdfSigner {
        certificate: &cert,
        digest: Algorithm::Sha256,
        signature,
    };
    let options = || SignatureOptions {
        field: "New",
        claimed_time: DATE,
        reserve: 2048,
    };
    let oracle = crypto::Oracle::new();
    let session = Session::new(Limits::default(), crypto::memory());
    let work = session.execution();
    let bytes = pdf();
    let snapshot = Snapshot {
        document: 1u8,
        generation: 0u8,
    };
    let source = Changing {
        original: Slice::new(&bytes, snapshot),
        generation: 0.into(),
        reads: 0.into(),
    };
    let doc = ready(Document::read(&source, &session, &work)).unwrap();
    let pending = ready(doc.prepare_signature(options(), signer(), &oracle, &work)).unwrap();
    let signature_value: Signature = keys
        .key
        .sign_prehash(&Sha256::digest(pending.signing_input()))
        .unwrap();
    let reads = source.reads.get();
    source.generation.set(1);
    assert!(matches!(
        pending.finish(&oracle, &reader, signature_value.to_der().as_bytes()),
        Err(Error::Pdf(_))
    ));
    assert_eq!(source.reads.get(), reads);
    assert_eq!(oracle.signatures.get(), 0);
    source.generation.set(0);
    let current = crypto::memory();
    let pending = ready(doc.prepare_signature(options(), signer(), &oracle, &current)).unwrap();
    current
        .charge_work(current.work_remaining() as u64)
        .unwrap();
    assert!(
        pending
            .finish(&oracle, &reader, signature_value.to_der().as_bytes())
            .is_err()
    );
    assert_eq!(oracle.signatures.get(), 0);
    let certified =
        super::signed_pdf_with_permission(&keys.root, &keys.leaf, &keys.key, false, Some("1"));
    let source = Slice::new(
        &certified.bytes,
        Snapshot {
            document: 2u8,
            generation: 0u8,
        },
    );
    let doc = ready(Document::read(&source, &session, &work)).unwrap();
    assert!(matches!(
        ready(doc.prepare_signature(options(), signer(), &oracle, &work)),
        Err(Error::Permission)
    ));
}
