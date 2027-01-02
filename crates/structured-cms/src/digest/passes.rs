//! Source-bound, independently funded digest passes.

use super::{DigestBatch, DigestMemo, PassResult};
use crate::signed::ranged::{Error, OriginalBytes, Payload};
use crate::stream::StreamError;
use core::num::NonZeroUsize;
use structured_asn1::Span;
use structured_asn1::digest::Digest;
use structured_asn1::memory::{Execution, Work};
use structured_asn1::range::{RangeSource, Stamp, Window};

/// A complete pass over one immutable file or its logical CMS payload.
/// Source owners must give different files distinct document identities
/// and change the generation whenever their bytes change.
pub struct RangeDigest<
    'a,
    P: Digest<'a>,
    D,
    G,
    I = <P as Digest<'a>>::Identity,
    O = <P as Digest<'a>>::Output,
> {
    stamp: Stamp<D, G>,
    pub(crate) payload: Option<Span>,
    memo: DigestMemo<'a, P, I, O>,
}

impl<'a, P: Digest<'a>, D: Copy, G: Copy> RangeDigest<'a, P, D, G> {
    /// Original source identity, generation and length.
    #[must_use]
    pub fn stamp(&self) -> Stamp<D, G> {
        self.stamp
    }

    /// Outputs and request ordinals of this individual pass.
    #[must_use]
    pub fn memo(&self) -> &DigestMemo<'a, P> {
        &self.memo
    }
}

/// A range pass preserves acquisition, processing and provider failures.
pub type RangeResult<'a, P, S> = PassResult<
    RangeDigest<'a, P, <S as RangeSource>::Document, <S as RangeSource>::Generation>,
    Error<<S as RangeSource>::Error>,
    <P as Digest<'a>>::Error,
>;

impl<'a, P: Digest<'a>> DigestBatch<'a, P> {
    /// Hashes the whole file under its expected stamp, including empty files.
    /// The window charges reads and one page to `acquisition`. Dispatch,
    /// hashing and retained outputs use `execution`. Pass the same execution
    /// for both to enforce one aggregate limit.
    ///
    /// # Errors
    /// Refuses a changed or incomplete file and propagates resource and provider failures.
    pub async fn run_file<S: RangeSource, W: Work>(
        self,
        source: &S,
        stamp: Stamp<S::Document, S::Generation>,
        page: NonZeroUsize,
        acquisition: Execution<'_>,
        execution: &W,
    ) -> RangeResult<'a, P, S> {
        let span = Span {
            start: 0,
            length: stamp.length,
        };
        let window = Window::paged(source, stamp, span, acquisition, page)
            .map_err(|error| StreamError::Source(Error::acquisition(error, self.field)))?;
        let memo = self
            .run_async(&mut OriginalBytes(window), execution)
            .await?;
        Ok(RangeDigest {
            stamp,
            payload: None,
            memo,
        })
    }

    /// Hashes just the logical eContent octets under the original message stamp.
    ///
    /// # Errors
    /// Refuses changed or incomplete content and propagates resource and provider failures.
    pub async fn run_payload<S: RangeSource, W: Work>(
        self,
        mut content: Payload<'_, S>,
        execution: &W,
    ) -> RangeResult<'a, P, S> {
        let stamp = content.stamp();
        let payload = Some(content.span());
        let memo = self.run_async(&mut content, execution).await?;
        Ok(RangeDigest {
            stamp,
            payload,
            memo,
        })
    }
}
