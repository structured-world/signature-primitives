//! One-pass digest fan-out with one final output per resolved semantic identity.

use crate::Error;
use crate::provider::{Finalized, Finished, Prehash};
use crate::stream::{self, Sink, Source, StreamError};
use core::cmp::Ordering;
use structured_asn1::digest::{Digest, Resolution};
use structured_asn1::memory::{OwnedVec, SortError, Work};

mod passes;
pub use passes::{RangeDigest, RangeResult};

/// A complete pass preserves source, common-processing and provider causes.
pub type PassError<SE, PE> = StreamError<SE, DigestError<PE>>;
/// A finalized output with the selected provider's full identity and storage type.
pub type DigestOutput<'a, P> =
    Finalized<'a, P, <P as Digest<'a>>::Identity, <P as Digest<'a>>::Output>;
/// Fallible digest processing, without reducing provider refusal to absence.
pub type DigestResult<T, E> = Result<T, DigestError<E>>;
/// A complete source pass, preserving acquisition and processing causes.
pub type PassResult<T, SE, PE> = Result<T, PassError<SE, PE>>;

/// Failure of common digest processing or the selected provider.
#[derive(Debug)]
pub enum DigestError<E> {
    /// Common storage, dispatch, sorting or lookup refusal before work.
    Processing(Error),
    /// Original callback error, including any opaque backend resource refusal.
    Callback(E),
    /// A callback returned a width inconsistent with its resolved identity.
    /// This is a provider contract failure, not malformed document data.
    OutputWidth {
        /// Fixed width promised by the selected resolved identity.
        expected: usize,
        /// Actual returned output width.
        actual: usize,
    },
    /// The provider resolved this identity but cannot stream it, which CMS
    /// content and attribute digests require. A capability answer of the
    /// provider, not a document fault.
    Unstreamable,
}

pub(crate) fn started<S, E>(start: Result<Resolution<S>, E>) -> Result<S, DigestError<E>> {
    match start.map_err(DigestError::Callback)? {
        Resolution::Supported(state) => Ok(state),
        Resolution::Unsupported | Resolution::Malformed => Err(DigestError::Unstreamable),
    }
}

/// One resolved digest without allocating state or output catalogues.
/// Provider-owned allocations remain subject to the operation's Work.
pub struct SingleDigest<'a, P: Digest<'a>> {
    provider: &'a P,
    identity: P::Identity,
    state: P::State,
    location: (&'static str, u64),
}

impl<'a, P: Digest<'a>> SingleDigest<'a, P> {
    /// Prepare one identity from this selected provider.
    pub fn prepare<W: Work>(
        provider: &'a P,
        identity: P::Identity,
        execution: &W,
        field: &'static str,
        at: u64,
    ) -> DigestResult<Self, P::Error> {
        crate::provider::require_instance(provider, field, at).map_err(DigestError::Processing)?;
        execution
            .charge_work(core::mem::size_of::<P::Identity>() as u64 + 1)
            .map_err(|cause| DigestError::Processing(Error::resource(cause, field, at)))?;
        let state = started(provider.start(&identity, execution))?;
        Ok(Self {
            provider,
            identity,
            state,
            location: (field, at),
        })
    }

    /// Complete the original source once and retain its provider-bound result.
    pub fn run<S: Source, W: Work>(
        self,
        source: &mut S,
        execution: &W,
    ) -> PassResult<DigestOutput<'a, P>, S::Error, P::Error> {
        let output = run_single(
            self.provider,
            &self.identity,
            self.state,
            source,
            execution,
            self.location,
        )?;
        Ok(Finalized::new(self.provider, self.identity, output))
    }

    /// Consume an asynchronous source without a digest catalogue or joining
    /// its chunks. A suspended pass owns the state until completion or drop.
    pub async fn run_async<S: stream::AsyncSource, W: Work>(
        mut self,
        source: &mut S,
        execution: &W,
    ) -> PassResult<DigestOutput<'a, P>, S::Error, P::Error> {
        let (field, at) = self.location;
        stream::run_async(
            source,
            &mut RelatedSink {
                provider: self.provider,
                state: &mut self.state,
            },
            execution,
            field,
            at,
        )
        .await?;
        let output = finish_single(self.provider, &self.identity, self.state, execution)
            .map_err(StreamError::Callback)?;
        Ok(Finalized::new(self.provider, self.identity, output))
    }
}

struct Pending<I, S> {
    ordinal: usize,
    identity: I,
    state: S,
}

struct Request<I> {
    ordinal: usize,
    identity: I,
}

/// Prepared states from one selected provider; no state cloning or source replay.
pub struct DigestBatch<'a, P: Digest<'a>> {
    provider: &'a P,
    pending: OwnedVec<Pending<P::Identity, P::State>>,
    mapping: Option<OwnedVec<usize>>,
    field: &'static str,
    at: u64,
}

impl<'a, P: Digest<'a>> DigestBatch<'a, P> {
    /// Moves resolved identities into the current operation and initializes each once.
    ///
    /// Identities must come from this selected provider's resolver. They are
    /// sorted and deduplicated through its fallible semantic comparison, not
    /// OID/width equality. Admission precedes every callback, move and allocation.
    /// `field`/`at` identify the caller's enclosing original source structure.
    pub fn prepare<W: Work>(
        provider: &'a P,
        identities: OwnedVec<P::Identity>,
        execution: &W,
        field: &'static str,
        at: u64,
    ) -> Result<Self, DigestError<P::Error>> {
        crate::provider::require_instance(provider, field, at).map_err(DigestError::Processing)?;
        let refusal = |reason| DigestError::Processing(Error::resource(reason, field, at));
        execution.charge_work(1).map_err(refusal)?;
        let count = identities.len();
        if count <= 1 {
            // A singleton is already sorted and unique. Move it directly
            // into the reserved provider state instead of building requests.
            let mut pending = execution.vector();
            if count == 1 {
                execution
                    .charge_work(core::mem::size_of::<P::Identity>() as u64 + 1)
                    .map_err(refusal)?;
            }
            if let Some(identity) = identities.into_iter().next() {
                pending.try_reserve_exact(1).map_err(refusal)?;
                let state = started(provider.start(&identity, execution))?;
                pending
                    .try_push(Pending {
                        ordinal: 0,
                        identity,
                        state,
                    })
                    .map_err(refusal)?;
            }
            return Ok(Self {
                provider,
                pending: pending.into_owned(),
                mapping: None,
                field,
                at,
            });
        }
        let mut ordered = execution.vector();
        ordered
            .try_reserve_exact(identities.len())
            .map_err(refusal)?;
        execution
            .charge_work(core::mem::size_of_val(&*identities) as u64)
            .map_err(refusal)?;
        for (ordinal, identity) in identities.into_iter().enumerate() {
            ordered
                .try_push(Request { ordinal, identity })
                .map_err(refusal)?;
        }
        ordered
            .try_sort_unstable_by(|left, right| {
                let order = provider.compare(&left.identity, &right.identity, execution)?;
                // A distinct identity's derived preimage belongs to its first
                // original request. An unstable equal run must not choose a
                // different representative and silently change that source.
                if order == Ordering::Equal {
                    Ok(left.ordinal.cmp(&right.ordinal))
                } else {
                    Ok(order)
                }
            })
            .map_err(|error| match error {
                SortError::Resource(reason) => refusal(reason),
                SortError::Comparison(error) => DigestError::Callback(error),
            })?;
        let mut pending: OwnedVec<Pending<P::Identity, P::State>, _> = execution.vector();
        let mut mapping = execution.vector();
        mapping.try_reserve_exact(count).map_err(refusal)?;
        // The sorted request records are a permutation of ordinals 0..count.
        // Every slot is assigned exactly once before this mapping is exposed.
        for _ in 0..count {
            mapping.try_push(0).map_err(refusal)?;
        }
        execution
            .charge_work(core::mem::size_of_val(&*ordered) as u64)
            .map_err(refusal)?;
        for Request { ordinal, identity } in ordered.into_owned() {
            execution.charge_work(1).map_err(refusal)?;
            if let Some(previous) = pending.last()
                && provider
                    .compare(&previous.identity, &identity, execution)
                    .map_err(DigestError::Callback)?
                    == Ordering::Equal
            {
                mapping[ordinal] = pending.len() - 1;
                continue;
            }
            pending.try_reserve(1).map_err(refusal)?;
            let state = started(provider.start(&identity, execution))?;
            pending
                .try_push(Pending {
                    ordinal,
                    identity,
                    state,
                })
                .map_err(refusal)?;
            mapping[ordinal] = pending.len() - 1;
        }
        Ok(Self {
            provider,
            pending: pending.into_owned(),
            mapping: Some(mapping.into_owned()),
            field,
            at,
        })
    }

    /// Number of unique resolved digest states, without rescanning identities.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }
    /// Whether no digest was requested.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Feeds the source once; outputs are finalized only after complete successful EOF.
    ///
    /// A source or callback error drops every unfinished state and partial
    /// output. No partial digest is returned, and a source ignoring a refused
    /// write cannot make subsequent callbacks run or turn refusal into success.
    pub fn run<S: Source, W: Work>(
        mut self,
        source: &mut S,
        execution: &W,
    ) -> Result<DigestMemo<'a, P>, PassError<S::Error, P::Error>> {
        let field = self.field;
        let at = self.at;
        let mut outputs = execution.vector();
        outputs
            .try_reserve_exact(self.pending.len())
            .map_err(|reason| StreamError::Processing(Error::resource(reason, field, at)))?;
        stream::run(source, &mut BatchSink(&mut self), execution, field, at)?;
        self.finish(outputs, execution)
            .map_err(StreamError::Callback)
    }

    /// Completes an asynchronous bounded source through the same digest
    /// states, request mapping, width checks and consuming finalization.
    pub async fn run_async<S: stream::AsyncSource, W: Work>(
        mut self,
        source: &mut S,
        execution: &W,
    ) -> Result<DigestMemo<'a, P>, PassError<S::Error, P::Error>> {
        let field = self.field;
        let at = self.at;
        let mut outputs = execution.vector();
        outputs
            .try_reserve_exact(self.pending.len())
            .map_err(|cause| StreamError::Processing(Error::resource(cause, field, at)))?;
        stream::run_async(source, &mut BatchSink(&mut self), execution, field, at).await?;
        self.finish(outputs, execution)
            .map_err(StreamError::Callback)
    }

    /// Completes algorithm-dependent derived inputs, once per distinct full
    /// identity. The callback receives the first ORIGINAL request ordinal,
    /// preserving the prepare mapping after identity sorting/deduplication.
    ///
    /// TS101733 §6.5.1's `PoE` preimage is eight hashes under the selected
    /// algorithm, so different algorithms cannot share one literal byte stream.
    /// All states, sticky stream errors, output widths and finalization use
    /// exactly the same kernels as [`Self::run`]. No raw-output constructor or
    /// unchecked digest/identity pair is exposed.
    pub fn run_requests<S: RequestSource<'a, P>, W: Work>(
        mut self,
        source: &mut S,
        execution: &W,
    ) -> PassResult<DigestMemo<'a, P>, S::Error, P::Error> {
        let mut outputs = execution.vector();
        outputs
            .try_reserve_exact(self.pending.len())
            .map_err(|cause| {
                StreamError::Processing(Error::resource(cause, self.field, self.at))
            })?;
        for pending in &mut self.pending {
            execution.charge_work(1).map_err(|cause| {
                StreamError::Processing(Error::resource(cause, self.field, self.at))
            })?;
            let mut selected = SelectedSource {
                source,
                ordinal: pending.ordinal,
                provider: self.provider,
                identity: &pending.identity,
            };
            stream::run(
                &mut selected,
                &mut RelatedSink {
                    provider: self.provider,
                    state: &mut pending.state,
                },
                execution,
                self.field,
                self.at,
            )?;
        }
        let mut memo = self
            .finish(outputs, execution)
            .map_err(StreamError::Callback)?;
        memo.per_request = true;
        Ok(memo)
    }

    pub(crate) fn feed<W: Work>(
        &mut self,
        bytes: &[u8],
        execution: &W,
    ) -> Result<(), DigestError<P::Error>> {
        for pending in &mut self.pending {
            execution.charge_work(1).map_err(|reason| {
                DigestError::Processing(Error::resource(reason, self.field, self.at))
            })?;
            self.provider
                .update(&mut pending.state, bytes, execution)
                .map_err(DigestError::Callback)?;
        }
        Ok(())
    }

    pub(crate) fn finish<W: Work>(
        self,
        mut outputs: OwnedVec<DigestOutput<'a, P>, W>,
        execution: &W,
    ) -> Result<DigestMemo<'a, P>, DigestError<P::Error>> {
        let refusal =
            |reason| DigestError::Processing(Error::resource(reason, self.field, self.at));
        execution
            .charge_work(core::mem::size_of_val(&*self.pending) as u64)
            .map_err(refusal)?;
        for pending in self.pending {
            execution.charge_work(1).map_err(refusal)?;
            let output = self
                .provider
                .finish(pending.state, execution)
                .map_err(DigestError::Callback)?;
            if let Some(expected) = self.provider.width(&pending.identity) {
                let actual = output.as_ref().len();
                if actual != expected {
                    return Err(DigestError::OutputWidth { expected, actual });
                }
            }
            outputs
                .try_push(Finalized::new(self.provider, pending.identity, output))
                .map_err(refusal)?;
        }
        Ok(DigestMemo {
            per_request: false,
            provider: self.provider,
            outputs: outputs.into_owned(),
            mapping: self.mapping,
            field: self.field,
            at: self.at,
        })
    }

    pub(crate) fn provider(&self) -> &'a P {
        self.provider
    }

    pub(crate) fn location(&self) -> (&'static str, u64) {
        (self.field, self.at)
    }
}

/// A derived byte stream indexed by the original resolved-digest request.
/// Source errors remain independent of provider/stream-driver refusals.
pub trait RequestSource<'provider, P: Digest<'provider>> {
    /// Original derivation/acquisition refusal.
    type Error;
    /// Supplies the complete algorithm-dependent preimage, with current
    /// transitive work/storage admission before processing each component.
    fn stream_request<W: Work>(
        &mut self,
        ordinal: usize,
        provider: &'provider P,
        identity: &P::Identity,
        receiver: &mut impl crate::stream::Receiver,
        execution: &W,
    ) -> Result<(), Self::Error>;
}
struct SelectedSource<'s, 'p, P: Digest<'p>, S> {
    source: &'s mut S,
    ordinal: usize,
    provider: &'p P,
    identity: &'s P::Identity,
}
impl<'p, P: Digest<'p>, S: RequestSource<'p, P>> Source for SelectedSource<'_, 'p, P, S> {
    type Error = S::Error;
    fn stream<W: Work>(
        &mut self,
        receiver: &mut impl crate::stream::Receiver,
        execution: &W,
    ) -> Result<(), Self::Error> {
        self.source.stream_request(
            self.ordinal,
            self.provider,
            self.identity,
            receiver,
            execution,
        )
    }
}

struct BatchSink<'s, 'a, P: Digest<'a>>(&'s mut DigestBatch<'a, P>);

impl<'a, P: Digest<'a>> Sink for BatchSink<'_, 'a, P> {
    type Error = DigestError<P::Error>;
    fn write<W: Work>(&mut self, bytes: &[u8], execution: &W) -> Result<(), Self::Error> {
        self.0.feed(bytes, execution)
    }
}

/// Immutable completed outputs, sorted by the selected provider's full identity.
///
/// The stored types are explicit so a session's provider borrow can shorten
/// to a document borrow when both use the same identity and output types.
pub struct DigestMemo<
    'a,
    P: Digest<'a>,
    I = <P as Digest<'a>>::Identity,
    O = <P as Digest<'a>>::Output,
> {
    // run_requests can provide a different preimage for each identity.
    pub(crate) per_request: bool,
    provider: &'a P,
    outputs: OwnedVec<Finalized<'a, P, I, O>>,
    mapping: Option<OwnedVec<usize>>,
    field: &'static str,
    at: u64,
}

/// A separately completed input under an existing memo's resolved identity.
///
/// Signed attributes need their own digest output, while sharing the payload's
/// already resolved identity. This result borrows that identity and owns its
/// output; it cannot outlive the memo or become a fabricated digest identity.
pub struct RelatedDigest<'m, 'a, P: Digest<'a>> {
    provider: &'a P,
    identity: &'m P::Identity,
    output: P::Output,
}

impl<'a, P: Digest<'a>> RelatedDigest<'_, 'a, P> {
    /// Typed finalized input with short borrows, without identity/output clones.
    #[must_use]
    pub fn prehash(&self) -> Prehash<'_, '_, P, P::Identity> {
        Prehash::new(self.provider, self.identity, self.output.as_ref())
    }

    /// Borrows the provider's own output for its comparison, with provenance.
    #[must_use]
    pub fn finished(&self) -> Finished<'_, P, P::Identity, P::Output> {
        Finished::new(self.provider, self.identity, &self.output)
    }
}

struct RelatedSink<'s, 'a, P: Digest<'a>> {
    provider: &'a P,
    state: &'s mut P::State,
}

impl<'a, P: Digest<'a>> Sink for RelatedSink<'_, 'a, P> {
    type Error = DigestError<P::Error>;

    fn write<W: Work>(&mut self, bytes: &[u8], execution: &W) -> Result<(), Self::Error> {
        self.provider
            .update(self.state, bytes, execution)
            .map_err(DigestError::Callback)
    }
}

fn run_single<'a, P: Digest<'a>, S: Source, W: Work>(
    provider: &'a P,
    identity: &P::Identity,
    mut state: P::State,
    source: &mut S,
    execution: &W,
    (field, at): (&'static str, u64),
) -> PassResult<P::Output, S::Error, P::Error> {
    stream::run(
        source,
        &mut RelatedSink {
            provider,
            state: &mut state,
        },
        execution,
        field,
        at,
    )?;
    finish_single(provider, identity, state, execution).map_err(StreamError::Callback)
}

pub(crate) fn finish_single<'a, P: Digest<'a>, W: Work>(
    provider: &'a P,
    identity: &P::Identity,
    state: P::State,
    execution: &W,
) -> DigestResult<P::Output, P::Error> {
    let output = provider
        .finish(state, execution)
        .map_err(DigestError::Callback)?;
    if let Some(expected) = provider.width(identity) {
        let actual = output.as_ref().len();
        if actual != expected {
            return Err(DigestError::OutputWidth { expected, actual });
        }
    }
    Ok(output)
}

impl<'a, P: Digest<'a>> DigestMemo<'a, P> {
    /// Completes another input with the original request's resolved identity.
    ///
    /// For CMS signed attributes, feed their original retagged ranges here;
    /// their output is distinct from the payload output used by message-digest.
    /// No resolver, Identity clone, state reconstruction or payload replay is
    /// performed. An absent ordinal does not call the source or provider.
    /// `field`/`at` locate the caller's enclosing original input structure.
    pub fn digest_related<'m, S: Source, W: Work>(
        &'m self,
        ordinal: usize,
        source: &mut S,
        execution: &W,
        field: &'static str,
        at: u64,
    ) -> PassResult<Option<RelatedDigest<'m, 'a, P>>, S::Error, P::Error> {
        let Some(existing) = self
            .for_request(ordinal, execution)
            .map_err(StreamError::Callback)?
        else {
            return Ok(None);
        };
        self.related(existing, source, execution, field, at)
            .map(Some)
    }

    pub(crate) fn related<'m, S: Source, W: Work>(
        &'m self,
        existing: &'m DigestOutput<'a, P>,
        source: &mut S,
        execution: &W,
        field: &'static str,
        at: u64,
    ) -> PassResult<RelatedDigest<'m, 'a, P>, S::Error, P::Error> {
        let identity = existing.identity();
        let state =
            started(self.provider.start(identity, execution)).map_err(StreamError::Callback)?;
        let output = run_single(
            self.provider,
            identity,
            state,
            source,
            execution,
            (field, at),
        )?;
        Ok(RelatedDigest {
            provider: self.provider,
            identity,
            output,
        })
    }

    pub(crate) fn provider(&self) -> &'a P {
        self.provider
    }

    pub(crate) fn first(&self) -> Option<&DigestOutput<'a, P>> {
        self.outputs.first()
    }

    /// Number of unique finalized outputs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.outputs.len()
    }
    /// Whether no completed output is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.outputs.is_empty()
    }

    /// Number of original requests, including identities that shared a state.
    #[must_use]
    pub fn request_count(&self) -> usize {
        match &self.mapping {
            Some(mapping) => mapping.len(),
            None => self.outputs.len(),
        }
    }

    /// The already finalized output for an original request ordinal.
    ///
    /// This constant-work link avoids resolving an algorithm again or cloning
    /// its identity/state merely to find a shared output. Out-of-range ordinals
    /// mean absence only after current-operation admission.
    pub fn for_request<W: Work>(
        &self,
        ordinal: usize,
        execution: &W,
    ) -> DigestResult<Option<&DigestOutput<'a, P>>, P::Error> {
        execution.charge_work(1).map_err(|reason| {
            DigestError::Processing(Error::resource(reason, self.field, self.at))
        })?;
        let Some(mapping) = &self.mapping else {
            return Ok(self.outputs.get(ordinal));
        };
        let Some(index) = mapping.get(ordinal) else {
            return Ok(None);
        };
        // Preparation assigned every ordinal to a pending state; successful
        // finalization produced exactly one output for every such state.
        debug_assert!(*index < self.outputs.len());
        Ok(Some(&self.outputs[*index]))
    }

    /// Looks up a full resolved identity in the current execution account.
    ///
    /// Storage remains on its original account. No state/output clone, new hash
    /// or finalization is performed. A resource refusal cannot become absence.
    pub fn find<W: Work>(
        &self,
        identity: &P::Identity,
        execution: &W,
    ) -> DigestResult<Option<&DigestOutput<'a, P>>, P::Error> {
        let refusal =
            |reason| DigestError::Processing(Error::resource(reason, self.field, self.at));
        execution.charge_work(1).map_err(refusal)?;
        let mut from = 0;
        let mut to = self.outputs.len();
        while from < to {
            execution.charge_work(1).map_err(refusal)?;
            let middle = from + (to - from) / 2;
            let held = &self.outputs[middle];
            match self
                .provider
                .compare(held.identity(), identity, execution)
                .map_err(DigestError::Callback)?
            {
                Ordering::Equal => return Ok(Some(held)),
                Ordering::Less => from = middle + 1,
                Ordering::Greater => to = middle,
            }
        }
        Ok(None)
    }
}
