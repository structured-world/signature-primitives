//! Earlier archive inputs whose content is read while the check is suspended.

use super::{
    Carried, Edition, HistoricalChecked, HistoricalInput, Later, Payload, Recipe, SelectionError,
    StreamError,
};
use crate::{Error, prepare::Preparation};
use core::marker::PhantomData;
use structured_asn1::{
    Reader,
    memory::{Execution, Work},
    range::RangeSource,
};
use structured_cms::{
    provider::SignatureProvider,
    signed::ranged::{self, Message},
    stream::{AsyncSource, Receiver},
    timestamp::{self as tsp, AsyncComputedInput, ImprintContext, ImprintProof, InputFailure},
    verify::BoundContent,
};
use structured_pkix::algorithm::digest::AsnDigest;

/// Failure of either source an archive input over a ranged message reads.
#[derive(Debug)]
pub enum RangedSourceError<M, D> {
    /// The message itself: it failed, changed since it was read, or ended early.
    Message(ranged::Error<M>),
    /// The detached content the caller supplied.
    Detached(D),
}

/// Input of one earlier archive time-stamp over a message whose content stays
/// in its source.
///
/// The covered octets are the ones a message in memory gives: the content, or
/// the whole `encapContentInfo` with its original lengths and end-of-contents
/// octets, is read from the source once, under the stamp of the first reading.
/// Neither the content nor its number of segments is held.
pub struct RangedHistoricalInput<'input, 'model, 'document, 'source, F: RangeSource, S> {
    recipe: Recipe<'input, 'model, 'document>,
    message: &'input Message<'source, F>,
    detached: Option<&'input mut S>,
}

impl<'s, 'm, 'd, 'f, F: RangeSource, S: BoundContent> RangedHistoricalInput<'s, 'm, 'd, 'f, F, S> {
    /// Selects the covered octets as [`HistoricalInput::project`] does.
    ///
    /// `message` must be the one `prepared` was read from. An earlier message
    /// snapshot is compared octet for octet, which needs both in memory: use
    /// [`HistoricalInput::from_snapshot`].
    ///
    /// # Errors
    ///
    /// What [`HistoricalInput::project`] refuses, and another ranged message,
    /// even one with equal octets.
    #[expect(
        clippy::too_many_arguments,
        reason = "the projection's own selectors plus the two sources its octets come from"
    )]
    pub fn project(
        prepared: &'s Preparation<'m, 'd>,
        message: &'s Message<'f, F>,
        ordinal: usize,
        edition: Edition,
        previous: &[usize],
        later: &[Later<'_, 'm, 'd>],
        operation: &'s Reader<'d>,
        detached: Option<&'s mut S>,
    ) -> Result<Self, SelectionError> {
        let metadata = prepared.document().message();
        if !message.produced(metadata) {
            return Err(SelectionError::Processing(Error::Foreign {
                at: metadata.span().start,
            }));
        }
        if let Some(source) = &detached {
            source.require(metadata).map_err(Error::Cms)?;
        }
        let recipe = Recipe::select(prepared, ordinal, edition, previous, later, operation)?;
        // RFC 5126 6.4.1 adds the detached octets; the earlier editions do not.
        let needed = edition == Edition::Rfc5126 && metadata.is_detached();
        if needed && detached.is_none() {
            return Err(SelectionError::MissingDetached);
        }
        Ok(Self {
            recipe,
            message,
            detached: detached.filter(|_| needed),
        })
    }
}

impl<F: RangeSource, S> RangedHistoricalInput<'_, '_, '_, '_, F, S> {
    /// Whether this input retained original or generated unsigned framing.
    #[must_use]
    pub fn framing(&self) -> super::Framing {
        self.recipe.framing
    }

    /// Last fully completed matching variant, or no matching computation.
    #[must_use]
    pub fn matched_variant(&self) -> Option<super::Variant> {
        self.recipe.matched.get()
    }
}

/// A source whose failure is renamed to the one its operation retains.
struct Renamed<S, E, M> {
    source: S,
    rename: M,
    error: PhantomData<E>,
}
impl<S, E, M> Renamed<S, E, M> {
    fn new(source: S, rename: M) -> Self {
        Self {
            source,
            rename,
            error: PhantomData,
        }
    }
}
impl<S: AsyncSource, E, M: Fn(S::Error) -> E> AsyncSource for Renamed<S, E, M> {
    type Error = E;
    async fn stream<'q, W: Work + 'q, R: Receiver + 'q>(
        &'q mut self,
        receiver: &'q mut R,
        execution: &'q W,
    ) -> Result<(), Self::Error> {
        self.source
            .stream(receiver, execution)
            .await
            .map_err(&self.rename)
    }
}
struct Borrowed<'s, S>(&'s mut S);
impl<S: AsyncSource> AsyncSource for Borrowed<'_, S> {
    type Error = S::Error;
    async fn stream<'q, W: Work + 'q, R: Receiver + 'q>(
        &'q mut self,
        receiver: &'q mut R,
        execution: &'q W,
    ) -> Result<(), Self::Error> {
        self.0.stream(receiver, execution).await
    }
}

impl<P, PE, S: AsyncSource> AsyncComputedInput<P, PE> for HistoricalInput<'_, '_, '_, S> {
    type Error = StreamError<S::Error>;
    async fn compute<'context: 'scope, 'reader, 'document, 'scope>(
        &'scope mut self,
        context: &'context ImprintContext<'reader, 'document, P, Self::Error>,
    ) -> Result<ImprintProof<'context>, InputFailure<Self::Error>>
    where
        P: AsnDigest<'document, Error = PE>,
    {
        let recipe = &self.recipe;
        let mut states = recipe.start(context)?;
        if let Some(whole) = self.encapsulated {
            states.write(whole, recipe.operation)?;
        }
        match &mut self.payload {
            Payload::Absent => {}
            Payload::Carried(octets) => {
                states.stream(context, &mut Carried::new(octets), recipe.operation)?;
            }
            Payload::Detached(source) => {
                let mut source = Renamed::new(Borrowed(*source), StreamError::Source);
                states
                    .stream_async(context, &mut source, recipe.operation)
                    .await?;
            }
        }
        recipe.finish(context, states)
    }
}

impl<P, PE, F: RangeSource, S: AsyncSource> AsyncComputedInput<P, PE>
    for RangedHistoricalInput<'_, '_, '_, '_, F, S>
{
    type Error = StreamError<RangedSourceError<F::Error, S::Error>>;
    async fn compute<'context: 'scope, 'reader, 'document, 'scope>(
        &'scope mut self,
        context: &'context ImprintContext<'reader, 'document, P, Self::Error>,
    ) -> Result<ImprintProof<'context>, InputFailure<Self::Error>>
    where
        P: AsnDigest<'document, Error = PE>,
    {
        let recipe = &self.recipe;
        let mut states = recipe.start(context)?;
        let carried = |cause| StreamError::Source(RangedSourceError::Message(cause));
        if recipe.edition == Edition::Rfc3126 {
            // RFC 3126 4.4.1 covers the content octets without their framing.
            if let Some(payload) = self.message.payload() {
                let mut source = Renamed::new(payload, carried);
                states
                    .stream_async(context, &mut source, recipe.operation)
                    .await?;
            }
        } else {
            let mut source = Renamed::new(self.message.encapsulated(), carried);
            states
                .stream_async(context, &mut source, recipe.operation)
                .await?;
        }
        if let Some(detached) = &mut self.detached {
            let mut source = Renamed::new(Borrowed(*detached), |cause| {
                StreamError::Source(RangedSourceError::Detached(cause))
            });
            states
                .stream_async(context, &mut source, recipe.operation)
                .await?;
        }
        recipe.finish(context, states)
    }
}

impl<'m, 'd> crate::timestamp::Context<'_, 'm, 'd> {
    /// Checks as [`Self::check_historical`] does, over a message whose content
    /// stays in its source.
    ///
    /// # Errors
    ///
    /// What [`Self::check_historical`] refuses, and a source that failed or
    /// changed since the message was read. Dropping the future issues no
    /// receipt, and `input` can be used again.
    #[expect(
        clippy::result_large_err,
        reason = "original profile causes stay unboxed on refusal"
    )]
    pub async fn check_historical_ranged<'a, 'p, P, F: RangeSource, S: AsyncSource, PE, RE>(
        &'a self,
        provider: &'a P,
        path: &'p structured_ltv::pki::CheckedPath<'d>,
        certificate_parent: &Reader<'d>,
        time: &crate::timestamp::CheckTime<'_, 'd>,
        input: &mut RangedHistoricalInput<'_, 'm, 'd, '_, F, S>,
        recognizes: impl FnMut(&tsp::TokenExtension<'_>, &Execution<'_>) -> Result<bool, RE>,
    ) -> Result<
        HistoricalChecked<'m, 'd, 'p>,
        crate::timestamp::CheckError<StreamError<RangedSourceError<F::Error, S::Error>>, PE, RE>,
    >
    where
        P: for<'scope> SignatureProvider<'scope, Error = PE>,
    {
        self.require_recipe(&input.recipe)
            .map_err(crate::timestamp::CheckError::Selection)?;
        let timestamp = self
            .check_computed_async(provider, path, certificate_parent, time, input, recognizes)
            .await?;
        self.complete(timestamp, &mut input.recipe)
            .map_err(crate::timestamp::CheckError::Selection)
    }
}
