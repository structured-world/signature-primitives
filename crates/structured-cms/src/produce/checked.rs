//! Check the actual external response before emitting any signed envelope.
use super::{AssemblyError, FIELD, Prepared, der::Field};
use crate::{
    Octets,
    provider::{
        Finalized, SignatureAnswer, SignatureDigestError, SignatureMode, SignatureProvider,
    },
};
use structured_asn1::{
    Encoding, Reader,
    digest::{OnceError, Resolution, hash_once},
    memory::{MemoryError, OwnedVec, Work},
};
use structured_pkix::{algorithm, path::EffectiveKey};

/// External signing refusal, keeping cryptographic disagreement distinct
/// from the original cause of any incomplete operation.
#[derive(Debug)]
pub enum FinishError<E> {
    /// The caller supplied a reader from another session.
    Foreign,
    /// The selected provider cannot verify this algorithm.
    Unsupported,
    /// Invalid identifier or parameter combination.
    Algorithm,
    /// The received signature does not verify over this signing input.
    Mismatch,
    /// Original resource refusal.
    Resource(MemoryError),
    /// Original CMS decoding refusal.
    Cms(crate::Error),
    /// Original algorithm decoding refusal.
    Pkix(structured_pkix::Error),
    /// Original effective digest resolution refusal.
    Resolve(SignatureDigestError<E>),
    /// Original digest operation failure.
    Digest(OnceError<E>),
    /// Original signature provider refusal.
    Provider(E),
    /// Output sizing, work or capacity failure.
    Assembly(AssemblyError),
}

impl<E> From<MemoryError> for FinishError<E> {
    fn from(error: MemoryError) -> Self {
        Self::Resource(error)
    }
}

impl<W: Work> Prepared<'_, W> {
    /// Check the exact response with the prepared certificate and algorithms,
    /// then assemble those same bytes. This consumes no detached content.
    /// The reader belongs to the signature identifier's original session.
    pub fn finish<P, E>(
        &self,
        provider: &P,
        parent: &Reader<'_>,
        signature: &[u8],
    ) -> Result<OwnedVec<u8, W>, FinishError<E>>
    where
        P: for<'scope> SignatureProvider<'scope, Error = E>,
    {
        self.verify_response(provider, parent, signature)?;
        self.plan(signature, |root| Ok(root.encode(&self.work)?))
            .map_err(FinishError::Assembly)
    }

    /// Check and write the response to caller-funded storage. Refusal leaves
    /// the buffer untouched, including a valid signature that does not fit.
    pub fn finish_into<P, E>(
        &self,
        provider: &P,
        parent: &Reader<'_>,
        signature: &[u8],
        output: &mut [u8],
    ) -> Result<usize, FinishError<E>>
    where
        P: for<'scope> SignatureProvider<'scope, Error = E>,
    {
        self.verify_response(provider, parent, signature)?;
        self.assemble_into(signature, output)
            .map_err(FinishError::Assembly)
    }

    fn verify_response<P, E>(
        &self,
        provider: &P,
        parent: &Reader<'_>,
        signature: &[u8],
    ) -> Result<(), FinishError<E>>
    where
        P: for<'scope> SignatureProvider<'scope, Error = E>,
    {
        let signer = self.signer;
        if !signer.signature.same_session(parent) {
            return Err(FinishError::Foreign);
        }
        if signature.is_empty() {
            return Err(FinishError::Assembly(AssemblyError::EmptySignature));
        }
        let work = &self.work;
        signer
            .signature
            .execution_origin()
            .charge_work_in(work, 1)?;
        crate::provider::require_instance(provider, FIELD, signer.signature.offset())
            .map_err(FinishError::Cms)?;
        let response = Octets::external(parent.parser(), signature, FIELD);
        let key = EffectiveKey::standing(signer.certificate.tbs().public_key());
        let oid = signer.digest.identifier().as_bytes();
        // Use the same DER framing as the envelope, on bounded stack storage.
        let mut encoded = [0u8; 16];
        let fields = [Field::bytes(6, oid)];
        let identifier = Field::fields(0x30, &fields)?;
        let len = identifier.total()?;
        if len > encoded.len() {
            return Err(FinishError::Algorithm);
        }
        work.charge_work(len as u64)?;
        let mut output = &mut encoded[..len];
        identifier.write(&mut output)?;
        let mut reader = work
            .read_source(parent.parser(), &encoded[..len], 0, Encoding::Der, 0)
            .map_err(|e| FinishError::Cms(crate::Error::encoding(e, FIELD)))?;
        let element = crate::signer::required(&mut reader, FIELD).map_err(FinishError::Cms)?;
        let id = algorithm::read(&reader, &element, FIELD).map_err(FinishError::Pkix)?;
        let digest = match provider
            .resolve_signature_digest(id, key, &reader)
            .map_err(FinishError::Resolve)?
        {
            Resolution::Supported(value) => value,
            Resolution::Unsupported => return Err(FinishError::Unsupported),
            Resolution::Malformed => return Err(FinishError::Algorithm),
        };
        let expected = provider
            .identity(signer.digest)
            .ok_or(FinishError::Unsupported)?;
        if provider
            .compare(&expected, &digest, work)
            .map_err(FinishError::Provider)?
            != core::cmp::Ordering::Equal
        {
            return Err(FinishError::Algorithm);
        }
        let mode = match provider
            .resolve_signature(signer.signature, &digest, key, Encoding::Der, &reader)
            .map_err(FinishError::Provider)?
        {
            Resolution::Supported(value) => value,
            Resolution::Unsupported => return Err(FinishError::Unsupported),
            Resolution::Malformed => return Err(FinishError::Algorithm),
        };
        let answer = match mode {
            SignatureMode::Raw(identity) => {
                let mut state = provider
                    .start_raw(&identity, key, &response, work)
                    .map_err(FinishError::Provider)?;
                provider
                    .update_raw(&mut state, self.signing_input(), work)
                    .map_err(FinishError::Provider)?;
                provider
                    .finish_raw(state, work)
                    .map_err(FinishError::Provider)?
            }
            SignatureMode::Prehashed(identity) => {
                let Resolution::Supported(output) =
                    hash_once(provider, &digest, self.signing_input(), work)
                        .map_err(FinishError::Digest)?
                else {
                    return Err(FinishError::Unsupported);
                };
                let finalized = Finalized::new(provider, digest, output);
                provider
                    .verify_prehashed(&identity, key, &response, finalized.prehash(), work)
                    .map_err(FinishError::Provider)?
            }
        };
        match answer {
            SignatureAnswer::Valid => Ok(()),
            SignatureAnswer::Invalid => Err(FinishError::Mismatch),
        }
    }
}
