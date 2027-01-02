//! RFC6979's public P-256 vector through the finalized-prehash CMS boundary.
//! Test-only fixed-curve adapter; no production backend or cost-model claim.

use core::{cell::Cell, cmp::Ordering, fmt};
use p256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use structured_asn1::digest::Resolution;
use structured_asn1::memory::{Memory, MemoryAccount, MemoryError, Work};
use structured_asn1::{Encoding, Parser, Reader};
use structured_cms::provider::{Prehash, SignatureAnswer, SignatureMode, SignatureProvider};
use structured_cms::{Octets, binding, oid, prepare, signer::SignerInfo, verify};
use structured_pkix::algorithm::digest::{Algorithm, AsnDigest};
use structured_pkix::{AlgorithmIdentifier, PublicKeyInfo, path::EffectiveKey};

const SHA256: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];
const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
const CURVE: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];

#[derive(Debug)]
enum Fault {
    Resource(MemoryError),
    Asn(structured_asn1::Error),
    Pkix(structured_pkix::Error),
    WrongMode,
}

impl fmt::Display for Fault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resource(error) => error.fmt(formatter),
            Self::Asn(error) => error.fmt(formatter),
            Self::Pkix(error) => error.fmt(formatter),
            Self::WrongMode => formatter.write_str("raw input is not selected"),
        }
    }
}

impl From<MemoryError> for Fault {
    fn from(error: MemoryError) -> Self {
        Self::Resource(error)
    }
}

struct Oracle {
    public: [u8; 65],
    key: VerifyingKey,
    starts: Cell<usize>,
    finishes: Cell<usize>,
    verifications: Cell<usize>,
    received: Cell<[u8; 32]>,
}

impl<'a> structured_asn1::digest::Digest<'a> for Oracle {
    // Only SHA256 is supported; the shared resolver reads its parameters.
    type Identity = ();
    type State = Sha256;
    type Output = [u8; 32];
    type Error = Fault;

    fn width(&self, (): &()) -> Option<usize> {
        Some(32)
    }
    fn compare<W: Work>(&self, (): &(), (): &(), work: &W) -> Result<Ordering, Fault> {
        work.charge_work(1)?;
        Ok(Ordering::Equal)
    }
    fn start<W: Work>(&'a self, (): &(), work: &W) -> Result<Resolution<Sha256>, Fault> {
        work.charge_work(64)?;
        self.starts.set(self.starts.get() + 1);
        Ok(Resolution::Supported(Sha256::new()))
    }
    fn update<W: Work>(&self, state: &mut Sha256, bytes: &[u8], work: &W) -> Result<(), Fault> {
        work.charge_work(bytes.len() as u64 + 64)?;
        state.update(bytes);
        Ok(())
    }
    fn finish<W: Work>(&self, state: Sha256, work: &W) -> Result<[u8; 32], Fault> {
        work.charge_work(128)?;
        self.finishes.set(self.finishes.get() + 1);
        Ok(state.finalize().into())
    }
    fn matches<W: Work>(
        &self,
        (): &(),
        output: &[u8; 32],
        expected: &[u8],
        work: &W,
    ) -> Result<bool, Fault> {
        work.charge_work(32)?;
        Ok(output.as_slice() == expected)
    }
}

impl AsnDigest<'_> for Oracle {
    fn identity(&self, algorithm: Algorithm) -> Option<()> {
        (algorithm == Algorithm::Sha256).then_some(())
    }
}

impl<'a> SignatureProvider<'a> for Oracle {
    type SignatureIdentity = ();
    type RawState = ();
    fn resolve_signature(
        &'a self,
        identifier: AlgorithmIdentifier<'a>,
        (): &(),
        key: EffectiveKey<'a>,
        _encoding: Encoding,
        parent: &Reader<'a>,
    ) -> Result<Resolution<SignatureMode<()>>, Fault> {
        parent.execution().charge_work(100)?;
        if identifier.algorithm().as_bytes() != ECDSA_SHA256
            || key.key().algorithm().algorithm().as_bytes() != EC
        {
            return Ok(Resolution::Unsupported);
        }
        // RFC5758 §3.2 requires absent ECDSA signature parameters; RFC5480
        // §2.1.1 requires the written named-curve parameters for this fixture.
        if identifier.parameters().is_some()
            || key.key().key_octets() != Some(self.public.as_slice())
        {
            return Ok(Resolution::Malformed);
        }
        let Some(mut reader) = key
            .key()
            .algorithm()
            .parameters_reader_in(parent, "key.parameters")
            .map_err(Fault::Pkix)?
        else {
            return Ok(Resolution::Malformed);
        };
        let curve = reader.read_oid().map_err(Fault::Asn)?;
        parent.execution().charge_work(CURVE.len() as u64)?;
        if curve.as_bytes() != CURVE {
            return Ok(Resolution::Unsupported);
        }
        Ok(Resolution::Supported(SignatureMode::Prehashed(())))
    }
    fn compare_signature<W: Work>(&self, (): &(), (): &(), work: &W) -> Result<Ordering, Fault> {
        work.charge_work(1)?;
        Ok(Ordering::Equal)
    }
    fn start_raw<W: Work>(
        &'a self,
        (): &(),
        _key: EffectiveKey<'a>,
        _signature: &'a Octets<'a>,
        _work: &W,
    ) -> Result<(), Fault> {
        Err(Fault::WrongMode)
    }
    fn update_raw<W: Work>(&self, (): &mut (), _bytes: &[u8], _work: &W) -> Result<(), Fault> {
        Err(Fault::WrongMode)
    }
    fn finish_raw<W: Work>(&self, (): (), _work: &W) -> Result<SignatureAnswer, Fault> {
        Err(Fault::WrongMode)
    }
    fn verify_prehashed<W: Work>(
        &'a self,
        (): &(),
        _key: EffectiveKey<'a>,
        signature: &Octets<'a>,
        digest: Prehash<'_, '_, Self, ()>,
        work: &W,
    ) -> Result<SignatureAnswer, Fault> {
        // Fixed-size DER parsing/curve arithmetic and the captured digest copy
        // are admitted before the test oracle. No hashing occurs in this method.
        work.charge_work(100_000 + signature.len() as u64 + 32)?;
        let Some(bytes) = signature.as_one() else {
            return Err(Fault::WrongMode);
        };
        self.received
            .set(digest.as_bytes().try_into().map_err(|_| Fault::WrongMode)?);
        self.verifications.set(self.verifications.get() + 1);
        let Ok(signature) = Signature::from_der(bytes) else {
            return Ok(SignatureAnswer::Invalid);
        };
        Ok(
            match self.key.verify_prehash(digest.as_bytes(), &signature) {
                Ok(()) => SignatureAnswer::Valid,
                Err(_) => SignatureAnswer::Invalid,
            },
        )
    }
}

fn hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2);
    let mut bytes = [0; N];
    for (target, pair) in bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        let digit = |value: u8| match value {
            b'0'..=b'9' => value - b'0',
            b'A'..=b'F' => value - b'A' + 10,
            _ => panic!("invalid public vector"),
        };
        *target = digit(pair[0]) * 16 + digit(pair[1]);
    }
    bytes
}

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut result = vec![tag];
    if contents.len() < 128 {
        result.push(u8::try_from(contents.len()).unwrap());
    } else {
        result.push(0x82);
        result.extend(u16::try_from(contents.len()).unwrap().to_be_bytes());
    }
    result.extend_from_slice(contents);
    result
}

fn document_fixture(content: Option<&[u8]>, signers: usize) -> (Vec<u8>, Vec<u8>, Oracle) {
    // Same published RFC6979 vector as the existing direct CMS test above.
    let mut public = [0; 65];
    public[0] = 4;
    public[1..33].copy_from_slice(&hex::<32>(
        "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
    ));
    public[33..].copy_from_slice(&hex::<32>(
        "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
    ));
    let signature = Signature::from_scalars(
        hex::<32>("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"),
        hex::<32>("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"),
    )
    .unwrap()
    .to_der();
    let mut signer = vec![2, 1, 3, 0x80, 1, 7];
    signer.extend(tlv(0x30, &tlv(6, SHA256)));
    signer.extend(tlv(0x30, &tlv(6, ECDSA_SHA256)));
    signer.extend(tlv(4, signature.as_bytes()));
    let signer = tlv(0x30, &signer);
    let mut content_info = tlv(6, oid::DATA.as_bytes());
    if let Some(content) = content {
        content_info.extend(tlv(0xa0, &tlv(4, content)));
    }
    let mut body = vec![2, 1, 3];
    body.extend(tlv(0x31, &tlv(0x30, &tlv(6, SHA256))));
    body.extend(tlv(0x30, &content_info));
    body.extend(tlv(0x31, &signer.repeat(signers)));
    let envelope = tlv(
        0x30,
        &[
            tlv(6, oid::SIGNED_DATA.as_bytes()),
            tlv(0xa0, &tlv(0x30, &body)),
        ]
        .concat(),
    );
    let algorithm = tlv(0x30, &[tlv(6, EC), tlv(6, CURVE)].concat());
    let key = tlv(
        0x30,
        &[algorithm, tlv(3, &[&[0][..], &public].concat())].concat(),
    );
    let oracle = Oracle {
        public,
        key: VerifyingKey::from_sec1_bytes(&public).unwrap(),
        starts: Cell::new(0),
        finishes: Cell::new(0),
        verifications: Cell::new(0),
        received: Cell::new([0; 32]),
    };
    (envelope, key, oracle)
}

#[test]
fn original_document_batch_keeps_one_payload_pass_and_actual_result_identity() {
    // Two original roots share one SHA256 input/output, while each P256
    // challenge executes once. Equal copies cannot borrow this receipt's source.
    let (encoded, key, oracle) = document_fixture(Some(b"sample"), 2);
    let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 20, 16 << 20)));
    let parser = Parser::ber(memory.clone());
    let data = structured_cms::SignedData::read(&parser, &encoded, 400).unwrap();
    let other = structured_cms::SignedData::read(&parser, &encoded, 400).unwrap();
    let parent = parser.read(&[], 0).unwrap();
    let mut key_reader = parser.read(&key, 900).unwrap();
    let element = key_reader.next_element().unwrap().unwrap();
    let key = PublicKeyInfo::read_element(&key_reader, &element, "key").unwrap();
    let held = memory.used();
    let mut requests = parent.execution().vector();
    for signer in data.signers() {
        let prepare::Preparation::Ready(request) = prepare::resolve(
            &oracle,
            signer,
            EffectiveKey::standing(key),
            &parent,
            binding::Scope::Content(oid::DATA),
        )
        .unwrap() else {
            panic!("vector must resolve")
        };
        requests.try_push(request).unwrap();
    }
    let batch = verify::DocumentBatch::prepare(
        &oracle,
        data.metadata(),
        requests.into_owned(),
        &[],
        verify::ContentMode::Carried,
        &parent,
    )
    .unwrap();
    let (checked, digests) = batch.run_carried(&data).unwrap();
    assert_eq!(checked.checks().len(), 2);
    assert!(core::ptr::eq(checked.message(), data.metadata()));
    for answer in checked.checks() {
        assert_eq!(answer.signature(), Some(SignatureAnswer::Valid));
        let work = parent.execution();
        checked.require(data.metadata(), answer, &work).unwrap();
        assert!(checked.require(other.metadata(), answer, &work).is_err());
    }
    assert_eq!(oracle.starts.get(), 1);
    assert_eq!(oracle.finishes.get(), 1);
    assert_eq!(oracle.verifications.get(), 2);
    drop((checked, digests));
    assert_eq!(memory.used(), held);
}

#[test]
fn document_mode_is_checked_before_states_and_detached_input_is_explicit() {
    // A caller cannot replace carried octets with a detached source, nor treat
    // absent content as a real empty carried string. The same vector passes
    // only after the explicit detached source is consumed completely.
    let (encoded, key, oracle) = document_fixture(None, 1);
    let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 20, 16 << 20)));
    let parser = Parser::ber(memory);
    let data = structured_cms::SignedData::read(&parser, &encoded, 400).unwrap();
    let parent = parser.read(&[], 0).unwrap();
    let mut key_reader = parser.read(&key, 900).unwrap();
    let element = key_reader.next_element().unwrap().unwrap();
    let key = PublicKeyInfo::read_element(&key_reader, &element, "key").unwrap();
    let requests = || {
        let prepare::Preparation::Ready(ready) = prepare::resolve(
            &oracle,
            &data.signers()[0],
            EffectiveKey::standing(key),
            &parent,
            binding::Scope::Content(oid::DATA),
        )
        .unwrap() else {
            panic!("vector must resolve")
        };
        let mut requests = parent.execution().vector();
        requests.try_push(ready).unwrap();
        requests.into_owned()
    };
    assert!(
        verify::DocumentBatch::prepare(
            &oracle,
            data.metadata(),
            requests(),
            &[],
            verify::ContentMode::Carried,
            &parent
        )
        .is_err()
    );
    assert_eq!(oracle.starts.get(), 0);
    let batch = verify::DocumentBatch::prepare(
        &oracle,
        data.metadata(),
        requests(),
        &[],
        verify::ContentMode::Detached,
        &parent,
    )
    .unwrap();
    let mut source = [&b"sam"[..], &b"ple"[..]];
    let (checked, _) = batch.run_detached(&mut source).unwrap();
    assert_eq!(
        checked.checks()[0].signature(),
        Some(SignatureAnswer::Valid)
    );
    assert_eq!(oracle.starts.get(), 1);
    assert_eq!(oracle.verifications.get(), 1);
}

#[test]
fn a_completed_file_serves_repeated_direct_prehash_checks() {
    // The RFC 6979 signature covers the file itself. No digest state may
    // start during selection or either later verification.
    use structured_cms::digest::DigestBatch;
    use verify::{ContentDigests, DocumentBatch, ReuseError};
    let (encoded, key, oracle) = document_fixture(None, 1);
    let (carried, _, other) = document_fixture(Some(b"sample"), 1);
    let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 20, 16 << 20)));
    let parser = Parser::ber(memory.clone());
    let data = structured_cms::SignedData::read(&parser, &encoded, 400).unwrap();
    let attached = structured_cms::SignedData::read(&parser, &carried, 400).unwrap();
    let parent = parser.read(&[], 0).unwrap();
    let mut reader = parser.read(&key, 900).unwrap();
    let element = reader.next_element().unwrap().unwrap();
    let key = PublicKeyInfo::read_element(&reader, &element, "key").unwrap();
    let work = parent.execution();
    let requests = || {
        let prepare::Preparation::Ready(ready) = prepare::resolve(
            &oracle,
            &data.signers()[0],
            EffectiveKey::standing(key),
            &parent,
            binding::Scope::Content(oid::DATA),
        )
        .unwrap() else {
            panic!("real P-256 signer")
        };
        let mut requests = work.vector();
        requests.try_push(ready).unwrap();
        requests.into_owned()
    };
    let mut identities = work.vector();
    identities.try_push(()).unwrap();
    let pass = DigestBatch::prepare(&oracle, identities.into_owned(), &work, "file", 0).unwrap();
    let memo = pass.run(&mut [b"sample".as_slice()], &work).unwrap();
    let empty = [&oracle, &other].map(|provider| {
        DigestBatch::prepare(provider, work.vector().into_owned(), &work, "file", 0)
            .unwrap()
            .run(&mut [b"sample".as_slice()], &work)
            .unwrap()
    });
    assert!(ContentDigests::detached(attached.metadata(), &memo, &parent).is_err());
    let content = ContentDigests::detached(data.metadata(), &memo, &parent).unwrap();
    assert!(core::ptr::eq(content.memo(), &raw const memo));
    let held = memory.used();
    for _ in 0..2 {
        let checks = DocumentBatch::check_digests(&content, requests(), &parent).unwrap();
        let checked = &checks.checks()[0];
        checks.require(data.metadata(), checked, &work).unwrap();
        assert_eq!(checked.signature(), Some(SignatureAnswer::Valid));
    }
    assert_eq!(memory.used(), held);
    assert_eq!(oracle.starts.get(), 1);
    assert_eq!(oracle.verifications.get(), 2);
    for (provider, pass) in [&oracle, &other].into_iter().zip(&empty) {
        let absent = ContentDigests::detached(data.metadata(), pass, &parent).unwrap();
        let result = DocumentBatch::check_digests(&absent, requests(), &parent);
        if core::ptr::eq(provider, &raw const oracle) {
            assert!(matches!(result, Err(ReuseError::MissingDigest { .. })));
        } else {
            assert!(
                matches!(result, Err(ReuseError::Check(verify::CheckError::Processing(error)))
                if error.code() == structured_cms::ErrorCode::ProviderMismatch)
            );
        }
    }
    let ready = requests();
    memory
        .charge_work(u64::try_from(memory.work_remaining()).unwrap())
        .unwrap();
    assert!(
        matches!(DocumentBatch::check_digests(&content, ready, &parent),
        Err(ReuseError::Check(verify::CheckError::Processing(error))) if error.is_resource())
    );
    assert_eq!(oracle.verifications.get(), 2);
}

#[test]
fn derived_inputs_are_not_a_detached_file() {
    // An algorithm-dependent preimage carries no common-stream guarantee.
    struct Derived;
    impl structured_cms::digest::RequestSource<'_, Oracle> for Derived {
        type Error = structured_cms::stream::Refused;
        fn stream_request<W: Work>(
            &mut self,
            _: usize,
            _: &Oracle,
            (): &(),
            out: &mut impl structured_cms::stream::Receiver,
            _: &W,
        ) -> Result<(), Self::Error> {
            out.write(b"sample")
        }
    }
    let (encoded, _, oracle) = document_fixture(None, 1);
    let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 20, 16 << 20)));
    let parser = Parser::ber(memory);
    let data = structured_cms::SignedData::read(&parser, &encoded, 400).unwrap();
    let parent = parser.read(&[], 0).unwrap();
    let work = parent.execution();
    let mut ids = work.vector();
    ids.try_push(()).unwrap();
    let memo = structured_cms::digest::DigestBatch::prepare(
        &oracle,
        ids.into_owned(),
        &work,
        "derived",
        0,
    )
    .unwrap()
    .run_requests(&mut Derived, &work)
    .unwrap();
    assert!(
        matches!(verify::ContentDigests::detached(data.metadata(), &memo, &parent),
        Err(error) if error.code() == structured_cms::ErrorCode::InvalidLocation)
    );
}

fn check(message: &[u8], null: bool) -> SignatureAnswer {
    // RFC6979 AppendixA.2.5 public key and SHA256("sample") signature.
    // https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.5
    let mut public = [0; 65];
    public[0] = 4;
    public[1..33].copy_from_slice(&hex::<32>(
        "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
    ));
    public[33..].copy_from_slice(&hex::<32>(
        "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
    ));
    let signature = Signature::from_scalars(
        hex::<32>("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"),
        hex::<32>("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"),
    )
    .unwrap()
    .to_der();
    let mut digest_algorithm = tlv(6, SHA256);
    if null {
        digest_algorithm.extend_from_slice(&[5, 0]);
    }
    let mut contents = vec![2, 1, 3, 0x80, 1, 7];
    contents.extend(tlv(0x30, &digest_algorithm));
    contents.extend(tlv(0x30, &tlv(6, ECDSA_SHA256)));
    contents.extend(tlv(4, signature.as_bytes()));
    let encoded = tlv(0x30, &contents);
    let mut key_algorithm = tlv(6, EC);
    key_algorithm.extend(tlv(6, CURVE));
    let mut key = tlv(0x30, &key_algorithm);
    let mut bits = vec![0];
    bits.extend_from_slice(&public);
    key.extend(tlv(3, &bits));
    let spki = tlv(0x30, &key);
    let memory = Memory::new(Arc::new(MemoryAccount::new(100_000, 1_000_000)));
    let parser = Parser::der(memory.clone());
    let mut reader = parser.read(&encoded, 400).unwrap();
    let element = reader.next_element().unwrap().unwrap();
    let signer = SignerInfo::read(&reader, &element).unwrap();
    let mut key_reader = parser.read(&spki, 900).unwrap();
    let element = key_reader.next_element().unwrap().unwrap();
    let key = PublicKeyInfo::read_element(&key_reader, &element, "key").unwrap();
    let provider = Oracle {
        public,
        key: VerifyingKey::from_sec1_bytes(&public).unwrap(),
        starts: Cell::new(0),
        finishes: Cell::new(0),
        verifications: Cell::new(0),
        received: Cell::new([0; 32]),
    };
    let held = memory.used();
    let prepare::Preparation::Ready(ready) = prepare::resolve(
        &provider,
        &signer,
        EffectiveKey::standing(key),
        &reader,
        binding::Scope::Content(oid::DATA),
    )
    .unwrap() else {
        panic!("vector mechanism must resolve");
    };
    let mut requests = reader.execution().vector();
    requests.try_push(ready).unwrap();
    let batch = verify::Batch::prepare(
        &provider,
        requests.into_owned(),
        &reader.execution(),
        "signerInfos",
        400,
    )
    .unwrap();
    let split = message.len() / 2;
    let mut source = [&message[..split], &message[split..]];
    let report = batch.run(&mut source, &reader.execution()).unwrap();
    assert_eq!(provider.starts.get(), 1);
    assert_eq!(provider.finishes.get(), 1);
    assert_eq!(provider.verifications.get(), 1);
    assert_eq!(
        provider.received.get(),
        <[u8; 32]>::from(Sha256::digest(message))
    );
    assert!(matches!(
        report[0].content(),
        verify::ContentAgreement::Direct
    ));
    assert!(report[0].signer().faults().is_empty());
    let answer = report[0].signature().unwrap();
    drop(report);
    assert_eq!(memory.used(), held);
    answer
}

#[test]
fn public_vector_receives_one_finalized_digest_without_rehash_or_state_rebuild() {
    // Absent/NULL SHA256 identity spellings verify the same full mechanism.
    // Different content must fail, even with the same width and signing key.
    assert_eq!(check(b"sample", false), SignatureAnswer::Valid);
    assert_eq!(check(b"sample", true), SignatureAnswer::Valid);
    assert_eq!(check(b"test", false), SignatureAnswer::Invalid);
}
