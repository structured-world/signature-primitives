//! `CAdES` baseline production using the CMS signing and timestamp kernels.
//!
//! The caller supplies the signing key operation, a time label, TSA responses
//! and the complete validation set actually used. Trust, chronology and release
//! decisions require the corresponding validation results. A constructed
//! envelope alone is not evidence that the claimed level validates.

use crate::{Level, prepare::Preparation, preservation::Kind};
use structured_asn1::{
    Reader,
    memory::{OwnedVec, Work},
};
use structured_cms::{produce, stream::Source};
use structured_pkix::{
    AlgorithmIdentifier, Certificate,
    algorithm::digest::{Algorithm, AsnDigest},
};

pub use structured_cms::produce::{Content, Material, Prepared, SigningTime, Stamp, StampError};

/// The selected signing certificate and algorithms, with the signing time
/// required by EN 319 122-1 V1.3.1 §6.3 Table 1.
pub struct Signer<'a> {
    /// Original signing certificate, included in the output.
    pub certificate: &'a Certificate<'a>,
    /// Digest for the document and ESS binding.
    pub digest: Algorithm,
    /// Algorithm for signing the prepared input.
    pub signature: AlgorithmIdentifier<'a>,
    /// Claimed signing time, supplied by the caller.
    pub signing_time: SigningTime<'a>,
}

impl<'a> Signer<'a> {
    fn cms(self) -> produce::Signer<'a> {
        produce::Signer {
            certificate: self.certificate,
            digest: self.digest,
            signature: self.signature,
            signing_time: Some(self.signing_time),
        }
    }

    /// Prepare B-B signed attributes over the original id-data.
    pub fn prepare<'p, P: AsnDigest<'p>, W: Work>(
        self,
        content: Content<'a>,
        provider: &'p P,
        work: &W,
    ) -> Result<Prepared<'a, W>, produce::Error<P::Error>> {
        produce::prepare(self.cms(), content, provider, work)
    }

    /// Prepare B-B over a complete detached stream without retaining its bytes.
    pub fn prepare_detached<'p, P: AsnDigest<'p>, W: Work, S: Source>(
        self,
        content: &mut S,
        provider: &'p P,
        work: &W,
    ) -> Result<Prepared<'a, W>, produce::Error<P::Error, S::Error>> {
        produce::prepare_detached(self.cms(), content, provider, work)
    }
}

/// A selected original `CAdES` signer with its existing format findings checked.
pub struct Extension<'m, 'd> {
    target: produce::Augmentation<'m, 'd>,
    level: Level,
    frozen: bool,
}

/// An extension could not be constructed.
#[derive(Debug)]
pub enum Error {
    /// The original source or resource account refused processing.
    Cms(structured_cms::Error),
    /// An original/current work limit was exhausted.
    Resource(structured_asn1::memory::MemoryError),
    /// The message was read from a source that kept its content, and writing
    /// the extended envelope needs the original octets.
    ContentNotResident,
    /// The selected signer has unresolved mandatory format findings.
    Format,
    /// First establish a signature timestamp for the selected signer.
    MissingTimestamp,
    /// A legacy archive protects root material. Its historical placement
    /// rules prohibit changing these fields.
    FrozenRoot,
}

impl<'m, 'd> Extension<'m, 'd> {
    /// Select the signer already inspected at the current level.
    pub fn new(prepared: &Preparation<'m, 'd>, parent: &'m Reader<'d>) -> Result<Self, Error> {
        // The output is the whole envelope written again, content included.
        let message = prepared
            .document()
            .resident()
            .ok_or(Error::ContentNotResident)?;
        let target =
            produce::Augmentation::new(message, prepared.signer(), parent).map_err(Error::Cms)?;
        if !prepared.all_format_requirements_met() {
            return Err(Error::Format);
        }
        // EN 319 122-1 §5.5.3 freezes the root even when the older proof is
        // on a parallel signer. Never rewrite those protected fields.
        let mut frozen = false;
        for proof in prepared.preservation() {
            parent.execution().charge_work(1).map_err(Error::Resource)?;
            if matches!(
                proof.kind,
                Kind::ArchiveV1 | Kind::ArchiveV2 | Kind::LongTermValidation
            ) {
                frozen = true;
                break;
            }
        }
        Ok(Self {
            target,
            level: prepared.requested(),
            frozen,
        })
    }

    /// Prepare a B-T request over the selected signature value.
    #[expect(
        clippy::result_large_err,
        reason = "The CMS producer retains timestamp source maps and errors without allocating on refusal."
    )]
    pub fn signature_timestamp<'p, P: AsnDigest<'p>>(
        &self,
        provider: &'p P,
        algorithm: AlgorithmIdentifier<'d>,
        nonce: &[u8],
    ) -> Result<Stamp<'m, 'd, 'p, P>, StampError<P::Error>> {
        self.target.signature_timestamp(provider, algorithm, nonce)
    }

    /// Incorporate the complete validation set used for B-LT. The caller
    /// resolves the set from actual validation, including all TSA participants.
    pub fn with_material(&self, material: &Material<'_>) -> Result<OwnedVec<u8>, Error> {
        if self.level < Level::Timestamped {
            return Err(Error::MissingTimestamp);
        }
        if self.frozen {
            return Err(Error::FrozenRoot);
        }
        self.target.with_material(material).map_err(Error::Cms)
    }

    /// Prepare a B-LTA timestamp or renew the previous archive. Supply the
    /// detached payload only for a detached message. The selected long-term
    /// validation set must already be incorporated, including prior TSA data.
    #[expect(
        clippy::result_large_err,
        reason = "The CMS producer retains timestamp source maps and errors without allocating on refusal."
    )]
    pub fn archive_timestamp<'p, P: AsnDigest<'p>>(
        &self,
        provider: &'p P,
        algorithm: AlgorithmIdentifier<'d>,
        nonce: &[u8],
        detached: Option<&[u8]>,
    ) -> Result<Stamp<'m, 'd, 'p, P>, StampError<P::Error>> {
        if self.level < Level::LongTerm || self.frozen {
            return Err(StampError::Input);
        }
        self.target
            .archive_timestamp(provider, algorithm, nonce, detached)
    }

    /// Prepare a detached archive request without retaining payload bytes.
    #[expect(
        clippy::result_large_err,
        reason = "Retain source and provider causes without allocating on refusal."
    )]
    pub fn archive_timestamp_detached<'p, P: AsnDigest<'p>, S: Source>(
        &self,
        provider: &'p P,
        algorithm: AlgorithmIdentifier<'d>,
        nonce: &[u8],
        source: &mut S,
    ) -> Result<Stamp<'m, 'd, 'p, P>, StampError<P::Error, S::Error>> {
        if self.level < Level::LongTerm || self.frozen {
            return Err(StampError::Input);
        }
        self.target
            .archive_timestamp_detached(provider, algorithm, nonce, source)
    }
}
