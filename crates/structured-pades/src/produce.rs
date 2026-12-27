//! Incremental `PAdES` production over a stable, caller-owned PDF snapshot.
//!
//! Only the new revision is returned. The original source stays external.
//! The caller owns acquisition, trust, time, validation-set selection and
//! atomic publication against the returned original snapshot.
#![expect(
    clippy::result_large_err,
    reason = "The shared production error preserves original TSA and source errors without allocating on resource refusal."
)]

mod layout;
mod material;
mod signing;
pub use material::Vri;
pub use signing::{PendingSignature, PendingTimestamp, SignatureOptions, TimestampOptions};
pub use structured_cms::produce::{Material, PdfSigner};

type Output<S, P> = Result<
    Increment<<S as RangeSource>::Document, <S as RangeSource>::Generation>,
    Error<<S as RangeSource>::Error, P>,
>;

use crate::{
    document::Document,
    error::ReadFailure,
    range::{RangeSource, Stamp},
    source::{Location, Source},
};
use structured_asn1::{
    Span,
    memory::{MemoryError, OwnedVec, Work},
};

/// Refusals during revision planning, checking or assembly.
#[derive(Debug)]
pub enum Error<S, P> {
    /// Original PDF grammar, source or execution refusal.
    Pdf(ReadFailure<S>),
    /// Original storage or work refusal.
    Resource(MemoryError),
    /// The original signature permissions prohibit the selected change.
    Permission,
    /// Original permission assessment failed during historical inspection.
    Assessment(crate::permissions::AssessmentError<S>),
    /// The original document or requested placement is inconsistent.
    Placement,
    /// Unsupported source structure or incremental representation.
    Unsupported,
    /// Invalid or conflicting validation material.
    Material,
    /// Original PKIX material failure.
    Pkix(structured_pkix::Error),
    /// Original source reader refusal.
    Encoding(structured_asn1::Error),
    /// Original CMS preparation failure.
    Cms(structured_cms::produce::Error<P, crate::signature::CoveredError<S>>),
    /// Original response validation failure.
    Signature(structured_cms::produce::FinishError<P>),
    /// Original request or response failure.
    Timestamp(structured_cms::produce::StampError<P, crate::signature::CoveredError<S>>),
    /// Original timestamp processing failure after acquisition.
    Response(structured_cms::produce::StampError<P>),
    /// Original VRI name computation failure.
    Name(crate::material::vri::NameError<P>),
    /// Original signature container refusal.
    Container(crate::container::ErrorOf<S>),
    /// The completed DER does not fit the signed reservation.
    ShortContents {
        /// Reserved octets, before hexadecimal expansion.
        reserved: usize,
        /// Actual DER length.
        required: usize,
    },
}
impl<S, P> From<MemoryError> for Error<S, P> {
    fn from(error: MemoryError) -> Self {
        Self::Resource(error)
    }
}
impl<S, P> From<ReadFailure<S>> for Error<S, P> {
    fn from(error: ReadFailure<S>) -> Self {
        Self::Pdf(error)
    }
}
impl<S, P> From<crate::Error> for Error<S, P> {
    fn from(error: crate::Error) -> Self {
        Self::Pdf(error.into())
    }
}
impl<S, P> From<crate::range::InputError<S>> for Error<S, P> {
    fn from(error: crate::range::InputError<S>) -> Self {
        Self::Pdf(error.into())
    }
}

/// One complete incremental update, tied to the immutable original source.
pub struct Increment<D, G> {
    stamp: Stamp<D, G>,
    bytes: OwnedVec<u8>,
    ranges: Option<[Span; 2]>,
    length: Option<usize>,
}
impl<D: Copy, G: Copy> Increment<D, G> {
    /// The exact base snapshot that must still be current at commit.
    #[must_use]
    pub fn base(&self) -> Stamp<D, G> {
        self.stamp
    }
    /// Append exactly these bytes at the original file length.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Original file coordinates of the two covered ranges, when signed.
    #[must_use]
    pub fn byte_range(&self) -> Option<[Span; 2]> {
        self.ranges
    }
    /// Exact DER size before hexadecimal expansion and padding.
    #[must_use]
    pub fn der_len(&self) -> Option<usize> {
        self.length
    }
}

fn point<S: RangeSource>(doc: &Document<'_, S>) -> Location {
    Location::new(Source::File, doc.stamp.length, 0).expect("original EOF")
}

fn check<S: RangeSource, P>(
    doc: &Document<'_, S>,
    work: &impl Work,
) -> Result<(), Error<S::Error, P>> {
    doc.check(work, point(doc))?;
    Ok(())
}
