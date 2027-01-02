//! A CMS batch whose input is bound to one original `SignedData` container.

use super::{Batch, CheckError, Checked, Outcome, PassError, digest_error};
use crate::digest::{DigestMemo, DigestOutput, RangeDigest};
use crate::prepare::{ResolvedBinding, ResolvedSigner};
use crate::provider::{SignatureMode, SignatureProvider};
use crate::signed::{Metadata, ranged};
use crate::stream::{AsyncSource, Source, StreamError};
use crate::{Error, ErrorCode, SignedData};
use structured_asn1::Reader;
use structured_asn1::memory::{Execution, OwnedVec, Work};
use structured_asn1::range::{RangeSource, Stamp};
use structured_pkix::algorithm::digest::{Algorithm, AsnDigest};

pub(super) const CONTENT: &str = "signedData.encapContentInfo";

/// Explicit original content selection before provider initialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentMode {
    /// Original eContent octets carried by this `SignedData`.
    Carried,
    /// An explicit caller source for a `SignedData` WITHOUT eContent.
    Detached,
}

/// Why a completed pass could not serve the selected signers.
#[derive(Debug)]
pub enum ReuseError<E> {
    /// The pass lacks this signer's full digest identity.
    MissingDigest {
        /// Original signer location.
        signer: u64,
    },
    /// The provider needs the original payload, not a prehash.
    RawPayload {
        /// Original signer location.
        signer: u64,
    },
    /// A processing, provenance or provider refusal.
    Check(CheckError<E>),
}

/// Existing verification driver plus the exact original source association.
/// The selected root signers share one payload pass and one digest memo.
pub struct DocumentBatch<'operation, 'a, P: SignatureProvider<'a>> {
    message: &'a Metadata<'a>,
    batch: Batch<'a, P>,
    mode: ContentMode,
    execution: Execution<'operation>,
}

impl<'operation, 'a, P: SignatureProvider<'a>> DocumentBatch<'operation, 'a, P> {
    /// Checks container/signer provenance and explicit input mode BEFORE any
    /// provider initialization, then delegates to the one existing batch core.
    /// Detached source acquisition remains caller-owned; it is never a fallback
    /// for a carried document. No candidate selection or trust is performed.
    ///
    /// `digests` names the content digests that later checks of this document
    /// need: content time-stamps, archive time-stamps and evidence records.
    /// The same pass computes them, and [`ContentDigests`] hands them out. An
    /// algorithm the provider does not implement is left out: the check that
    /// wanted it reports its own unsupported algorithm.
    pub fn prepare(
        provider: &'a P,
        message: &'a Metadata<'a>,
        requests: OwnedVec<ResolvedSigner<'a, P>>,
        digests: &[Algorithm],
        mode: ContentMode,
        parent: &'operation Reader<'a>,
    ) -> Result<Self, CheckError<P::Error>> {
        let execution = Self::admit(message, &requests, mode, parent)?;
        let refusal = |cause| {
            CheckError::Processing(Error::resource(
                cause,
                CONTENT,
                message.content_span().start,
            ))
        };
        let mut others = execution.vector();
        for algorithm in digests {
            execution.charge_work(1).map_err(refusal)?;
            if let Some(identity) = provider.identity(*algorithm) {
                others.try_push(identity).map_err(refusal)?;
            }
        }
        let batch = Batch::prepare_with(
            provider,
            requests,
            others.into_owned(),
            &execution,
            CONTENT,
            message.span().start,
        )?;
        Ok(Self {
            message,
            batch,
            mode,
            execution,
        })
    }

    fn admit(
        message: &'a Metadata<'a>,
        requests: &[ResolvedSigner<'a, P>],
        mode: ContentMode,
        parent: &'operation Reader<'a>,
    ) -> Result<Execution<'operation>, CheckError<P::Error>> {
        message
            .require_session(parent, CONTENT)
            .map_err(CheckError::Processing)?;
        let execution = parent.execution();
        execution.charge_work(1).map_err(|cause| {
            CheckError::Processing(Error::resource(
                cause,
                CONTENT,
                message.content_span().start,
            ))
        })?;
        if (mode == ContentMode::Detached) != message.is_detached() {
            return Err(CheckError::Processing(foreign(message)));
        }
        for request in requests {
            execution.charge_work(1).map_err(|cause| {
                CheckError::Processing(Error::resource(
                    cause,
                    CONTENT,
                    request.signer().span().start,
                ))
            })?;
            message
                .require_signer(request.signer(), "signedData.signerInfos")
                .map_err(CheckError::Processing)?;
        }
        Ok(execution)
    }

    /// Verify fresh signer requests without acquiring or hashing the payload.
    ///
    /// Use [`ContentDigests::detached`] for a selected external file. For
    /// carried data retain the receipt from [`Self::run_carried`] or
    /// [`Self::run_ranged`], optionally prepared with just the wanted digests.
    /// Signed attributes still use their original, independent signature input.
    ///
    /// # Errors
    /// Missing inputs and raw direct signatures require a payload pass.
    /// Foreign requests, resource refusals and provider errors return no checks.
    pub fn check_digests(
        digests: &ContentDigests<'a, P>,
        requests: OwnedVec<ResolvedSigner<'a, P>>,
        parent: &'operation Reader<'a>,
    ) -> Result<DocumentChecks<'a>, ReuseError<P::Error>> {
        let message = digests.message;
        let mode = if message.is_detached() {
            ContentMode::Detached
        } else {
            ContentMode::Carried
        };
        let execution = Self::admit(message, &requests, mode, parent).map_err(ReuseError::Check)?;
        let provider = digests.provider();
        let memo = digests.memo();
        let refusal = |cause| {
            ReuseError::Check(CheckError::Processing(Error::resource(
                cause,
                CONTENT,
                message.content_span().start,
            )))
        };
        for request in &requests {
            execution.charge_work(1).map_err(refusal)?;
            let signer = request.signer().span().start;
            if !core::ptr::eq(provider, request.provider()) {
                return Err(ReuseError::Check(CheckError::Processing(Error::schema(
                    ErrorCode::ProviderMismatch,
                    CONTENT,
                    signer,
                ))));
            }
            if matches!(request.signature(), SignatureMode::Raw(_))
                && matches!(request.binding(), ResolvedBinding::Direct)
            {
                return Err(ReuseError::RawPayload { signer });
            }
        }
        let mut checks = execution.vector();
        checks.try_reserve_exact(requests.len()).map_err(refusal)?;
        execution
            .charge_work(core::mem::size_of_val(&*requests) as u64)
            .map_err(refusal)?;
        for request in requests {
            execution.charge_work(1).map_err(refusal)?;
            let parts = request.into_parts();
            let payload = digests
                .lookup(&parts.digest, &execution)
                .map_err(ReuseError::Check)?
                .ok_or(ReuseError::MissingDigest {
                    signer: parts.signer.span().start,
                })?;
            let verification = match parts.signature {
                SignatureMode::Raw(identity) => super::Verification::RawAttributes(
                    provider
                        .start_raw(&identity, parts.key, parts.signer.signature(), &execution)
                        .map_err(|error| ReuseError::Check(CheckError::Callback(error)))?,
                ),
                SignatureMode::Prehashed(identity) => super::Verification::Prehashed(identity),
            };
            let (content, signature) = super::check_digest(
                parts.signer,
                parts.key,
                &parts.binding,
                verification,
                memo,
                payload,
                &execution,
            )
            .map_err(ReuseError::Check)?;
            checks
                .try_push(Checked {
                    signer: parts.signer,
                    key: parts.key,
                    content,
                    signature,
                })
                .map_err(refusal)?;
        }
        Ok(DocumentChecks {
            message,
            checks: checks.into_owned(),
        })
    }

    /// Consumes the ORIGINAL carried content through the same streaming batch.
    ///
    /// `signed` must be the reading this batch was prepared from, so the
    /// content cannot be replaced with that of another message. Empty carried
    /// content remains a real empty input, distinct from absence.
    pub fn run_carried(
        self,
        signed: &SignedData<'a>,
    ) -> Result<Receipts<'a, P>, PassError<crate::octets::SourceError, P::Error>> {
        if self.mode == ContentMode::Carried
            && core::ptr::eq(signed.metadata(), self.message)
            && let Some(mut content) = signed.content().content()
        {
            let outcome = self.batch.run_digests(&mut content, &self.execution)?;
            return Ok(receipts(self.message, outcome));
        }
        Err(StreamError::Processing(foreign(self.message)))
    }

    /// Consumes the original carried content out of the source `signed` was
    /// read from, under the stamp of that first reading.
    ///
    /// `signed` must be the message whose metadata this batch was prepared
    /// from; another one is refused before its source is read. A changed or
    /// failed source, or a dropped future, returns no receipt.
    pub async fn run_ranged<S: RangeSource>(
        self,
        signed: &ranged::Message<'_, S>,
    ) -> Result<Receipts<'a, P>, PassError<ranged::Error<S::Error>, P::Error>> {
        if self.mode == ContentMode::Carried
            && signed.produced(self.message)
            && let Some(mut content) = signed.payload()
        {
            let outcome = self
                .batch
                .run_digests_async(&mut content, &self.execution)
                .await?;
            return Ok(receipts(self.message, outcome));
        }
        Err(StreamError::Processing(foreign(self.message)))
    }

    /// Consumes the explicit caller input of the original detached `SignedData`.
    /// This establishes that input's mathematical agreement with the signed
    /// message-digest, not an application claim about where bytes were acquired.
    pub fn run_detached<S: Source>(
        self,
        source: &mut S,
    ) -> Result<Receipts<'a, P>, PassError<S::Error, P::Error>> {
        if self.mode != ContentMode::Detached {
            return Err(StreamError::Processing(foreign(self.message)));
        }
        let outcome = self.batch.run_digests(source, &self.execution)?;
        Ok(receipts(self.message, outcome))
    }

    /// Detached verification with asynchronous acquisition. The original
    /// container and checked-member association are identical to the resident
    /// path; a changed, failed or incomplete source returns no receipt.
    pub async fn run_detached_async<S: AsyncSource>(
        self,
        source: &mut S,
    ) -> Result<Receipts<'a, P>, PassError<S::Error, P::Error>> {
        if self.mode != ContentMode::Detached {
            return Err(StreamError::Processing(foreign(self.message)));
        }
        let outcome = self
            .batch
            .run_digests_async(source, &self.execution)
            .await?;
        Ok(receipts(self.message, outcome))
    }
}

fn foreign(message: &Metadata<'_>) -> Error {
    Error::schema(
        ErrorCode::InvalidLocation,
        CONTENT,
        message.content_span().start,
    )
}

/// What one complete content pass leaves: the signer facts and the digests.
pub type Receipts<'a, P> = (DocumentChecks<'a>, ContentDigests<'a, P>);

fn receipts<'a, P: SignatureProvider<'a>>(
    message: &'a Metadata<'a>,
    (checks, memo): Outcome<'a, P>,
) -> Receipts<'a, P> {
    (
        DocumentChecks { message, checks },
        ContentDigests {
            message,
            memo: Memo::Pass(memo),
        },
    )
}

/// Digests of one document's whole content, completed by one provider.
///
/// It exists only after the content was read to its end, and answers only for
/// the metadata instance and the provider instance it was computed with. Equal
/// octets read as another message do not make it that message's receipt.
pub struct ContentDigests<'a, P: SignatureProvider<'a>> {
    message: &'a Metadata<'a>,
    memo: Memo<'a, P>,
}

enum Memo<'a, P: SignatureProvider<'a>> {
    Pass(DigestMemo<'a, P>),
    Borrowed(&'a DigestMemo<'a, P>),
    Group(OwnedVec<&'a DigestMemo<'a, P>>),
}

impl<'a, P: SignatureProvider<'a>> ContentDigests<'a, P> {
    /// Select one completed external file pass as this detached message's input.
    ///
    /// The caller selects the file. All outputs must come from one common
    /// stream. The original account retains storage and the provider is fixed
    /// by the memo. No bytes are copied or provider operations performed.
    ///
    /// # Errors
    /// Carried messages and algorithm-dependent `run_requests` passes cannot
    /// be attached. A foreign reader or exhausted account is refused.
    pub fn detached(
        message: &'a Metadata<'a>,
        memo: &'a DigestMemo<'a, P>,
        parent: &Reader<'a>,
    ) -> crate::Result<Self> {
        message.require_session(parent, CONTENT)?;
        parent
            .execution()
            .charge_work(1)
            .map_err(|cause| Error::resource(cause, CONTENT, message.content_span().start))?;
        if !message.is_detached() || memo.per_request {
            return Err(foreign(message));
        }
        Ok(Self {
            message,
            memo: Memo::Borrowed(memo),
        })
    }

    /// Binds complete file passes to one detached message. The caller selects
    /// the expected file stamp. No acquisition or provider callback occurs.
    ///
    /// # Errors
    /// An empty list returns [`Error::is_missing_digest`]. Refuses carried
    /// content, foreign stamps, providers or readers, and insufficient resources.
    pub fn detached_passes<D: Copy + Eq, G: Copy + Eq>(
        message: &'a Metadata<'a>,
        stamp: Stamp<D, G>,
        passes: &'a [RangeDigest<'a, P, D, G>],
        parent: &Reader<'a>,
    ) -> crate::Result<Self> {
        Self::bind_passes(message, stamp, None, passes, parent)
    }

    /// Binds logical payload passes to the message that produced this metadata.
    /// The original stamp and carrying OCTET STRING span must both agree.
    ///
    /// # Errors
    /// An empty list returns [`Error::is_missing_digest`]. Refuses whole files,
    /// detached or foreign inputs, mixed providers, and insufficient resources.
    pub fn ranged_passes<S: RangeSource>(
        message: &'a Metadata<'a>,
        signed: &ranged::Message<'_, S>,
        passes: &'a [RangeDigest<'a, P, S::Document, S::Generation>],
        parent: &Reader<'a>,
    ) -> crate::Result<Self> {
        if !signed.produced(message) {
            return Err(foreign(message));
        }
        let payload = signed.payload().ok_or_else(|| foreign(message))?;
        Self::bind_passes(
            message,
            payload.stamp(),
            Some(payload.span()),
            passes,
            parent,
        )
    }

    fn bind_passes<D: Copy + Eq, G: Copy + Eq>(
        message: &'a Metadata<'a>,
        stamp: Stamp<D, G>,
        payload: Option<structured_asn1::Span>,
        passes: &'a [RangeDigest<'a, P, D, G>],
        parent: &Reader<'a>,
    ) -> crate::Result<Self> {
        message.require_session(parent, CONTENT)?;
        let work = parent.execution();
        let at = message.content_span().start;
        let refused = |cause| Error::resource(cause, CONTENT, at);
        work.charge_work(1).map_err(refused)?;
        if message.is_detached() != payload.is_none() {
            return Err(foreign(message));
        }
        let first = passes
            .first()
            .ok_or_else(|| Error::missing_digest(at))?
            .memo();
        let mut count = 0;
        let mut selected = first;
        for pass in passes {
            work.charge_work(1).map_err(refused)?;
            if pass.stamp() != stamp || pass.payload != payload {
                return Err(foreign(message));
            }
            if !core::ptr::eq(first.provider(), pass.memo().provider()) {
                return Err(Error::schema(ErrorCode::ProviderMismatch, CONTENT, at));
            }
            if !pass.memo().is_empty() {
                count += 1;
                selected = pass.memo();
            }
        }
        // Empty passes cannot supply a comparison digest for a later reread.
        let memo = if count <= 1 {
            Memo::Borrowed(selected)
        } else {
            let mut group = work.vector();
            group.try_reserve_exact(count).map_err(refused)?;
            work.charge_work(passes.len() as u64).map_err(refused)?;
            for pass in passes {
                if !pass.memo().is_empty() {
                    group.try_push(pass.memo()).map_err(refused)?;
                }
            }
            Memo::Group(group.into_owned())
        };
        Ok(Self { message, memo })
    }

    /// The first nonempty pass (first if all are empty), with its own request
    /// ordinals. Use [`Self::find`] for identity lookup across every pass.
    #[must_use]
    pub fn memo(&self) -> &DigestMemo<'a, P> {
        match &self.memo {
            Memo::Pass(memo) => memo,
            Memo::Borrowed(memo) => memo,
            Memo::Group(group) => group[0],
        }
    }

    /// The document whose content this pass consumed.
    #[must_use]
    pub fn message(&self) -> &'a Metadata<'a> {
        self.message
    }

    /// Refuses another message instance or another provider instance.
    ///
    /// # Errors
    /// A foreign message or provider, even one with equal contents.
    pub fn require(&self, message: &Metadata<'_>, provider: &P) -> crate::Result<()> {
        // Compared by address alone: the two readings may borrow for
        // different lifetimes.
        if !core::ptr::addr_eq(message, self.message) {
            return Err(foreign(message));
        }
        if !core::ptr::eq(provider, self.memo().provider()) {
            return Err(Error::schema(
                ErrorCode::ProviderMismatch,
                CONTENT,
                message.content_span().start,
            ));
        }
        Ok(())
    }

    /// The content digest of `message` under `algorithm`, or `None` when the
    /// pass was not asked for it. That is missing input, never a mismatch.
    ///
    /// # Errors
    /// What [`Self::require`] refuses, a refused comparison, or refused work.
    pub fn find<W: Work>(
        &self,
        message: &Metadata<'_>,
        provider: &P,
        algorithm: Algorithm,
        execution: &W,
    ) -> Result<Option<&DigestOutput<'a, P>>, CheckError<P::Error>> {
        self.require(message, provider)
            .map_err(CheckError::Processing)?;
        let Some(identity) = AsnDigest::<'a>::identity(self.memo().provider(), algorithm) else {
            return Ok(None);
        };
        self.lookup(&identity, execution)
    }

    fn lookup<W: Work>(
        &self,
        identity: &P::Identity,
        execution: &W,
    ) -> Result<Option<&DigestOutput<'a, P>>, CheckError<P::Error>> {
        if let Memo::Group(group) = &self.memo {
            for memo in group {
                if let Some(output) = memo.find(identity, execution).map_err(digest_error)? {
                    return Ok(Some(output));
                }
            }
            return Ok(None);
        }
        self.memo().find(identity, execution).map_err(digest_error)
    }

    pub(crate) fn provider(&self) -> &'a P {
        self.memo().provider()
    }
}

/// Original-container-bound mathematical facts for every selected root signer.
/// A successful partial source pass never creates this receipt. Per-signer
/// negative/unsupported results remain independent of application acceptance.
pub struct DocumentChecks<'a> {
    message: &'a Metadata<'a>,
    checks: OwnedVec<Checked<'a>>,
}

impl<'a> DocumentChecks<'a> {
    /// Same original document whose logical content this complete pass consumed.
    #[must_use]
    pub fn message(&self) -> &'a Metadata<'a> {
        self.message
    }
    /// Every prepared selected root result in request order, without copying.
    #[must_use]
    pub fn checks(&self) -> &[Checked<'a>] {
        &self.checks
    }

    /// Requires THIS actual batch result and original document in constant
    /// metadata work. Equal bytes, equivalent signer values or another check
    /// under the same account cannot supply its input-source association.
    pub fn require<W: Work>(
        &self,
        message: &Metadata<'_>,
        checked: &Checked<'_>,
        execution: &W,
    ) -> crate::Result<()> {
        let at = checked.signer().span().start;
        execution
            .charge_work(1)
            .map_err(|cause| Error::resource(cause, "signedData.signerInfos", at))?;
        let address = core::ptr::from_ref(checked).cast::<Checked<'a>>();
        if !core::ptr::eq(message, self.message) || !self.checks.as_ptr_range().contains(&address) {
            return Err(Error::schema(
                ErrorCode::InvalidLocation,
                "signedData.signerInfos",
                at,
            ));
        }
        Ok(())
    }
}
