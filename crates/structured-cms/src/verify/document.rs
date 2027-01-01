//! A CMS batch whose input is bound to one original `SignedData` container.

use super::{Batch, CheckError, Checked, Outcome, PassError, digest_error};
use crate::digest::{DigestMemo, DigestOutput};
use crate::prepare::ResolvedSigner;
use crate::provider::SignatureProvider;
use crate::signed::{Metadata, ranged};
use crate::stream::{AsyncSource, Source, StreamError};
use crate::{Error, ErrorCode, SignedData};
use structured_asn1::Reader;
use structured_asn1::memory::{Execution, OwnedVec, Work};
use structured_asn1::range::RangeSource;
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
        for request in &requests {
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
        ContentDigests { message, memo },
    )
}

/// Digests of one document's whole content, completed by one provider.
///
/// It exists only after the content was read to its end, and answers only for
/// the metadata instance and the provider instance it was computed with. Equal
/// octets read as another message do not make it that message's receipt.
pub struct ContentDigests<'a, P: SignatureProvider<'a>> {
    message: &'a Metadata<'a>,
    pub(super) memo: DigestMemo<'a, P>,
}

impl<'a, P: SignatureProvider<'a>> ContentDigests<'a, P> {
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
        if !core::ptr::eq(provider, self.memo.provider()) {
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
        let Some(identity) = AsnDigest::<'a>::identity(self.memo.provider(), algorithm) else {
            return Ok(None);
        };
        self.memo.find(&identity, execution).map_err(digest_error)
    }

    pub(crate) fn provider(&self) -> &'a P {
        self.memo.provider()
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
