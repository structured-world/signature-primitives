//! A later pass over content whose digests are already held.

use super::ContentDigests;
use crate::Error;
use crate::digest::{DigestError, DigestOutput, finish_single, started};
use crate::provider::SignatureProvider;
use crate::signed::Metadata;
use crate::stream::{AsyncSource, Receiver, Refused, Source};
use structured_asn1::digest::Digest;
use structured_asn1::memory::Work;

/// Content read again for a recipe that hashes the octets themselves, such as
/// a historical archive time-stamp or an external evidence record.
///
/// The pass computes one digest the receipt already holds beside the recipe's
/// own. Octets other than those the signers were checked with end the pass as
/// [`RereadError::Changed`], so they never become a result of the recipe.
pub struct Reread<'s, 'a, P: SignatureProvider<'a>, S> {
    source: &'s mut S,
    held: &'s DigestOutput<'a, P>,
    digests: &'s ContentDigests<'a, P>,
}

/// Why a later pass over the content did not complete.
#[derive(Debug)]
pub enum RereadError<SE, PE> {
    /// The source failed on its own.
    Source(SE),
    /// The comparison digest was refused.
    Digest(DigestError<PE>),
    /// The source gave other octets than the first pass read.
    Changed,
}

impl<'a, P: SignatureProvider<'a>> ContentDigests<'a, P> {
    /// Binds another pass over the detached content to the first one.
    ///
    /// `None` when the first pass completed no digest, so that nothing could
    /// show that the octets are the same.
    pub fn reread<'s, S>(&'s self, source: &'s mut S) -> Option<Reread<'s, 'a, P, S>> {
        Some(Reread {
            source,
            held: self.memo().first()?,
            digests: self,
        })
    }
}

/// A later pass over detached content, bound to the first one.
///
/// Recipes that hash detached content again accept nothing else, so octets the
/// signers were not checked with cannot reach them unnoticed. [`Reread`] is the
/// one real pass; [`NoContent`] names the absence of any.
pub trait BoundContent: bound::Bound {
    /// Refuses the content of another message instance.
    ///
    /// # Errors
    /// A foreign message, even one with equal octets.
    fn require(&self, message: &Metadata<'_>) -> crate::Result<()>;
}

mod bound {
    pub trait Bound {}
}

impl<'a, P: SignatureProvider<'a>, S> bound::Bound for Reread<'_, 'a, P, S> {}
impl<'a, P: SignatureProvider<'a>, S> BoundContent for Reread<'_, 'a, P, S> {
    fn require(&self, message: &Metadata<'_>) -> crate::Result<()> {
        self.digests.require(message, self.digests.provider())
    }
}

/// The type of a pass that is not supplied. It has no values, so it can never
/// stand for empty content.
#[derive(Debug)]
pub enum NoContent {}

impl bound::Bound for NoContent {}
impl BoundContent for NoContent {
    fn require(&self, _: &Metadata<'_>) -> crate::Result<()> {
        match *self {}
    }
}

impl Source for NoContent {
    type Error = core::convert::Infallible;

    fn stream<W: Work>(&mut self, _: &mut impl Receiver, _: &W) -> Result<(), Self::Error> {
        match *self {}
    }
}

impl AsyncSource for NoContent {
    type Error = core::convert::Infallible;

    async fn stream<'q, W: Work + 'q, R: Receiver + 'q>(
        &'q mut self,
        _: &'q mut R,
        _: &'q W,
    ) -> Result<(), Self::Error> {
        match *self {}
    }
}

/// Hands every chunk to the recipe and to the comparison digest.
struct Tee<'r, 'a, P: Digest<'a>, R, W> {
    provider: &'a P,
    state: P::State,
    receiver: &'r mut R,
    work: &'r W,
    failure: Option<P::Error>,
}

impl<'a, P: Digest<'a>, R: Receiver, W: Work> Receiver for Tee<'_, 'a, P, R, W> {
    fn write(&mut self, bytes: &[u8]) -> Result<(), Refused> {
        if self.failure.is_some() {
            return Err(Refused);
        }
        self.receiver.write(bytes)?;
        self.provider
            .update(&mut self.state, bytes, self.work)
            .map_err(|cause| {
                self.failure = Some(cause);
                Refused
            })
    }
}

impl<'a, P: SignatureProvider<'a>, S> Reread<'_, 'a, P, S> {
    fn begin<'r, R, W: Work, E>(
        &self,
        receiver: &'r mut R,
        work: &'r W,
    ) -> Result<Tee<'r, 'a, P, R, W>, RereadError<E, P::Error>> {
        let provider = self.digests.provider();
        work.charge_work(1).map_err(|cause| {
            let at = self.digests.message().content_span().start;
            RereadError::Digest(DigestError::Processing(Error::resource(
                cause,
                super::document::CONTENT,
                at,
            )))
        })?;
        Ok(Tee {
            provider,
            state: started(provider.start(self.held.identity(), work))
                .map_err(RereadError::Digest)?,
            receiver,
            work,
            failure: None,
        })
    }

    fn complete<R, W: Work, E>(
        held: &DigestOutput<'a, P>,
        tee: Tee<'_, 'a, P, R, W>,
        acquired: Result<(), E>,
    ) -> Result<(), RereadError<E, P::Error>> {
        if let Some(cause) = tee.failure {
            return Err(RereadError::Digest(DigestError::Callback(cause)));
        }
        acquired.map_err(RereadError::Source)?;
        let output = finish_single(tee.provider, held.identity(), tee.state, tee.work)
            .map_err(RereadError::Digest)?;
        let same = Digest::matches(
            tee.provider,
            held.identity(),
            &output,
            held.as_bytes(),
            tee.work,
        )
        .map_err(|cause| RereadError::Digest(DigestError::Callback(cause)))?;
        if same {
            Ok(())
        } else {
            Err(RereadError::Changed)
        }
    }
}

impl<'a, P: SignatureProvider<'a>, S: Source> Source for Reread<'_, 'a, P, S> {
    type Error = RereadError<S::Error, P::Error>;

    fn stream<W: Work>(
        &mut self,
        receiver: &mut impl Receiver,
        execution: &W,
    ) -> Result<(), Self::Error> {
        let mut tee = self.begin(receiver, execution)?;
        let acquired = self.source.stream(&mut tee, execution);
        Self::complete(self.held, tee, acquired)
    }
}

impl<'a, P: SignatureProvider<'a>, S: AsyncSource> AsyncSource for Reread<'_, 'a, P, S> {
    type Error = RereadError<S::Error, P::Error>;

    async fn stream<'q, W: Work + 'q, R: Receiver + 'q>(
        &'q mut self,
        receiver: &'q mut R,
        execution: &'q W,
    ) -> Result<(), Self::Error> {
        let mut tee = self.begin(receiver, execution)?;
        let acquired = self.source.stream(&mut tee, execution).await;
        Self::complete(self.held, tee, acquired)
    }
}
