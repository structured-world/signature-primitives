//! Exercise both CMS input modes with the same `OpenSSL` RS256 signature.
use super::support::{Hashes, Unavailable, memory};
use core::cmp::Ordering;
use sha2::{Digest, Sha256};
use structured_asn1::{
    Encoding, Reader,
    digest::Resolution,
    memory::{MemoryError, Work},
};
use structured_cms::{
    Octets,
    provider::{Prehash, SignatureAnswer, SignatureMode, SignatureProvider},
};
use structured_jades::{Detached, Document, JwsProvider, Payload};
use structured_pkix::{
    algorithm::{AlgorithmIdentifier, digest::Algorithm},
    key,
    path::EffectiveKey,
    rsa,
};

fn verify(
    key: EffectiveKey<'_>,
    signature: &Octets<'_>,
    digest: &[u8],
    work: &impl Work,
) -> Result<SignatureAnswer, MemoryError> {
    let key = key::rsa::read(key.key(), work).unwrap();
    match rsa::verify_prehash(
        key,
        rsa::Scheme::Pkcs1v15(Algorithm::Sha256),
        digest,
        signature.as_one().unwrap(),
        work,
    ) {
        Ok(true) => Ok(SignatureAnswer::Valid),
        Ok(false) => Ok(SignatureAnswer::Invalid),
        Err(rsa::Error::Resource(e)) => Err(e),
        Err(e) => panic!("test key must be admissible: {e}"),
    }
}

impl<'a> SignatureProvider<'a> for Hashes {
    type SignatureIdentity = Algorithm;
    type RawState = (EffectiveKey<'a>, &'a Octets<'a>, Sha256);

    fn resolve_signature(
        &'a self,
        id: AlgorithmIdentifier<'a>,
        digest: &Algorithm,
        _: EffectiveKey<'a>,
        encoding: Encoding,
        parent: &Reader<'a>,
    ) -> Result<Resolution<SignatureMode<Algorithm>>, MemoryError> {
        parent.execution().charge_work(1)?;
        assert_eq!(encoding, Encoding::Der);
        assert_eq!(
            id.algorithm().as_bytes(),
            &[42, 134, 72, 134, 247, 13, 1, 1, 11]
        );
        assert_eq!(*digest, Algorithm::Sha256);
        Ok(Resolution::Supported(if self.raw {
            SignatureMode::Raw(*digest)
        } else {
            SignatureMode::Prehashed(*digest)
        }))
    }
    fn compare_signature<W: Work>(
        &self,
        a: &Algorithm,
        b: &Algorithm,
        w: &W,
    ) -> Result<Ordering, MemoryError> {
        w.charge_work(1)?;
        Ok(a.cmp(b))
    }
    fn start_raw<W: Work>(
        &'a self,
        _: &Algorithm,
        key: EffectiveKey<'a>,
        signature: &'a Octets<'a>,
        w: &W,
    ) -> Result<Self::RawState, MemoryError> {
        assert!(self.raw);
        w.charge_work(1)?;
        Ok((key, signature, Sha256::new()))
    }
    fn update_raw<W: Work>(
        &self,
        state: &mut Self::RawState,
        bytes: &[u8],
        w: &W,
    ) -> Result<(), MemoryError> {
        w.charge_work(bytes.len() as u64)?;
        state.2.update(bytes);
        Ok(())
    }
    fn finish_raw<W: Work>(
        &self,
        state: Self::RawState,
        w: &W,
    ) -> Result<SignatureAnswer, MemoryError> {
        verify(state.0, state.1, &state.2.finalize(), w)
    }
    fn verify_prehashed<W: Work>(
        &'a self,
        _: &Algorithm,
        key: EffectiveKey<'a>,
        signature: &Octets<'a>,
        digest: Prehash<'_, '_, Self, Algorithm>,
        w: &W,
    ) -> Result<SignatureAnswer, MemoryError> {
        assert!(!self.raw);
        assert!(digest.from_provider(self));
        assert_eq!(*digest.identity(), Algorithm::Sha256);
        verify(key, signature, digest.as_bytes(), w)
    }
}

#[test]
fn raw_and_prehash_bind_the_same_original_input() {
    // OpenSSL fixture from structured-world/xml-sec (Apache-2.0), RS256.input
    // and RS256.sig. Changing just the payload must invalidate both modes.
    let original = include_str!("../rs256.jws").trim();
    let altered = original.replace(".U2lnbmVkIHdpdGggUlMyNTYK.", ".eA.");
    for raw in [false, true] {
        let crypto = JwsProvider::new(Hashes {
            raw,
            ..Hashes::default()
        });
        assert_eq!(crypto.provider().raw, raw);
        let work = memory();
        for (text, valid) in [(original, true), (altered.as_str(), false)] {
            let doc = Document::read(text, Payload::Attached, &work).unwrap();
            let detached = Detached {
                bytes: None,
                resolver: &Unavailable,
                http: None,
            };
            let facts = doc
                .signature(0)
                .unwrap()
                .verify(None, &detached, &crypto)
                .unwrap();
            assert!(facts.certificate_bound());
            assert_eq!(facts.signature_valid(), valid);
        }
        assert_eq!(work.used(), 0);
    }
}
