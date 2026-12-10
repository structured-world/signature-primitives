//! `JAdES` baseline validation and evidence augmentation.

use crate::{Error, Input};
use structured_asn1::{
    Reader,
    memory::{OwnedVec, Work},
};
use structured_cms::timestamp::Token;

mod archive;
mod augment;
mod material;
mod properties;
mod report;

pub use augment::{Augment, Augmenter, Incorporation, MaterialInput, augment};
pub use material::{Material, MaterialKind};
pub use report::{Level, Report, TimestampFact};

/// The role determining a timestamp's exact preimage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    /// Time of existence of the detached or embedded data object.
    Content,
    /// Time of existence of the encoded JWS signature value.
    Signature,
    /// Time of existence of the payload, signature and preceding evidence.
    Archive,
}

/// Trust projected from the selected caller's policy for a particular actor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Trust {
    /// Caller established a trusted path.
    Trusted,
    /// Caller rejected the selected path.
    Untrusted,
    /// Trust was not decided.
    Unchecked,
}

impl From<&structured_ltv::pki::PathOutcome<'_>> for Trust {
    fn from(outcome: &structured_ltv::pki::PathOutcome<'_>) -> Self {
        use structured_ltv::pki::PathOutcome;
        match outcome {
            PathOutcome::Accepted(_) => Self::Trusted,
            PathOutcome::Rejected(_) => Self::Untrusted,
            PathOutcome::Incomplete(_) => Self::Unchecked,
        }
    }
}

/// Common timestamp results needed by the `JAdES` profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timestamp {
    /// Successful RFC 3161 imprint, signature and signer binding.
    pub integrity: bool,
    /// Whether a signature timestamp predates signing key expiry/revocation.
    /// This capability uses the signing path facts of this signature.
    pub in_signer_validity: bool,
    /// Trust in the selected timestamp signer, independent of the imprint.
    pub trust: Trust,
}

/// Whether relevant validation evidence is complete under the caller's
/// selected paths, separately from approval of their trust anchor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completeness {
    /// All applicable actors have the necessary validation material.
    Complete,
    /// Some required data are absent or did not match their actor.
    Missing,
    /// The caller did not run all applicable path/material checks.
    Unchecked,
}

/// Result of validating supplied certificate and status material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MaterialStatus {
    /// Completeness for the signature and its covered participants.
    pub completeness: Completeness,
    /// Trust in the signing path under the caller's policy.
    pub trust: Trust,
}

/// One parsed time-stamp token and the exact source and covered input.
pub struct TimestampInput<'a, 'd> {
    /// Type of preimage selected by the format.
    pub purpose: Purpose,
    /// Original complete DER token.
    pub der: &'d [u8],
    /// Parsed token retaining its producing domain.
    pub token: &'a Token<'d>,
    /// Reader from the same producing domain.
    pub parent: &'a Reader<'d>,
    /// Exact preimage, also a common CMS stream source.
    pub covered: &'a Input<'a>,
}

/// Caller-owned trust and evidence capabilities. RFC 3161 verification can
/// use `Token::check` directly: the covered ranges implement the CMS
/// `Source` contract and the token and reader share one producing domain.
pub trait Services {
    /// Original resource, provider or policy processing error.
    type Error;

    /// Check the parsed token against the exact `JAdES` timestamp input.
    /// Do not treat status-only conclusions as cryptographic matches.
    fn timestamp<W: Work>(
        &self,
        input: TimestampInput<'_, '_>,
        work: &W,
    ) -> Result<Timestamp, Self::Error>;

    /// Check the relevant path(s) using original carried material and known
    /// participant tokens. Prefix checks receive the items preceding the
    /// archive stamp. Final completeness also includes the new or last stamp.
    fn material<W: Work>(
        &self,
        signer: &[u8],
        catalogue: &[Material<W>],
        participants: &[TimestampFact],
        work: &W,
    ) -> Result<MaterialStatus, Self::Error>;

    /// Apply the named canonicalization algorithm for JSON-clear archives.
    /// Return `None` if it is unsupported. Base64url archives do not invoke
    /// this capability or re-encode previous elements.
    fn canonicalize<W: Work>(
        &self,
        algorithm: &str,
        value: &str,
        work: &W,
    ) -> Result<Option<OwnedVec<u8, W>>, Self::Error>;
}

/// Evidence validation failed before it could produce a report.
#[derive(Debug)]
pub enum CheckError<C, A, E> {
    /// JWS integrity could not be evaluated.
    Signature(crate::Failure<C, A>),
    /// Evidence framing, accounting or a shared parser refused the operation.
    Format(Error),
    /// Caller-owned evidence processing failed.
    Service(E),
}

/// Evidence operation result preserving all three callback error types.
pub type CheckResult<T, C, A, E> = Result<T, CheckError<C, A, E>>;

impl<C, A, E> From<Error> for CheckError<C, A, E> {
    fn from(error: Error) -> Self {
        Self::Format(error)
    }
}

impl<C, A, E> From<crate::Failure<C, A>> for CheckError<C, A, E> {
    fn from(error: crate::Failure<C, A>) -> Self {
        Self::Signature(error)
    }
}

impl<C, A, E> From<structured_asn1::memory::MemoryError> for CheckError<C, A, E> {
    fn from(error: structured_asn1::memory::MemoryError) -> Self {
        Error::from(error).into()
    }
}
