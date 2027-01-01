//! Which digests of the signed content the document's own evidence asks for.

use super::{FIELD, Preparation, proofs::Body};
use crate::{Error, Result, source::Node};
use structured_asn1::{
    Reader,
    memory::{OwnedVec, Work},
};
use structured_cms::{
    content_source::ContentError,
    evidence::verify::{self as ers, AlgorithmError, PlanError},
    timestamp::InfoError,
};
use structured_ltv::timestamp::Purpose;
use structured_pkix::algorithm::digest::Algorithm;

impl<'d> Preparation<'_, 'd> {
    /// Digest algorithms the signed content is needed under, once each, by the
    /// content timestamps of the selected signer, its `ATSv3` and every
    /// `LongTermValidation` of a root signature. Ask the one content pass for
    /// these beside the signers' own digests.
    ///
    /// An item that cannot be read, or names an unknown algorithm, adds nothing:
    /// its own check reports that. Earlier archive forms and RFC 4998 Appendix A
    /// records cover the original encoding and read it in their own pass.
    ///
    /// # Errors
    ///
    /// Another reading session, or work and storage the caller's account
    /// refuses. No partial list is returned.
    pub fn content_digests(&self, operation: &Reader<'d>) -> Result<OwnedVec<Algorithm>> {
        self.document.message().require_session(operation, FIELD)?;
        let work = operation.execution();
        let mut algorithms = work.vector();
        for (ordinal, entry) in self.timestamps.iter().enumerate() {
            let at = entry.property.span().start;
            work.charge_work(1)
                .map_err(|cause| Error::resource(cause, FIELD, at))?;
            let covers_content = match entry.purpose {
                // ETSI EN 319 122-1 V1.3.1 5.2.8: on a countersignature it
                // covers the parent signature, not the content.
                Purpose::Content => self.counter_parent(entry.owner, operation)?.is_none(),
                // ETSI EN 319 122-1 V1.3.1 5.5.3 hashes the content first.
                Purpose::Archive => {
                    entry.preservation_kind.is_none() && entry.owner == Node::of(self.signer.span())
                }
                _ => false,
            };
            if !covers_content {
                continue;
            }
            let (Some(view), Some(source)) = (self.parsed.token(ordinal), entry.value) else {
                continue;
            };
            match ers::token_algorithm(view.token, &source.reader_in(operation)?) {
                Ok(algorithm) => insert(&mut algorithms, algorithm, &work, at)?,
                Err(cause) => skip_unreadable(information_cause(cause))?,
            }
        }
        for entry in &self.parsed.proofs.entries {
            let required = entry.required;
            let at = required.property.span().start;
            work.charge_work(1)
                .map_err(|cause| Error::resource(cause, FIELD, at))?;
            // ETSI TS 101 733 V2.2.1 6.5.1: at a countersignature Hm covers the
            // parent signature.
            if !matches!(entry.body, Body::Poe(_))
                || self
                    .counter_parent(required.signature, operation)?
                    .is_some()
            {
                continue;
            }
            if let Some(record) = entry.record() {
                match record.input_plan(operation) {
                    Ok(plan) => {
                        for algorithm in plan.algorithms() {
                            insert(&mut algorithms, *algorithm, &work, at)?;
                        }
                    }
                    Err(cause) => skip_unreadable(plan_cause(cause))?,
                }
            } else if let (Some(token), Some(source)) = (entry.token(0), entry.source()) {
                match ers::token_algorithm(token, &source.reader_in(operation)?) {
                    Ok(algorithm) => insert(&mut algorithms, algorithm, &work, at)?,
                    Err(cause) => skip_unreadable(information_cause(cause))?,
                }
            }
        }
        Ok(algorithms.into_owned())
    }
}

fn insert<W: Work>(
    algorithms: &mut OwnedVec<Algorithm, W>,
    algorithm: Algorithm,
    work: &W,
    at: u64,
) -> Result<()> {
    for known in algorithms.iter() {
        work.charge_work(1)
            .map_err(|cause| Error::resource(cause, FIELD, at))?;
        if *known == algorithm {
            return Ok(());
        }
    }
    algorithms
        .try_push(algorithm)
        .map_err(|cause| Error::resource(cause, FIELD, at))
}

/// A spent account or a foreign reader ends the query; a broken item does not.
fn skip_unreadable(cause: Option<structured_cms::Error>) -> Result<()> {
    match cause {
        Some(cause) if cause.is_terminal() => Err(Error::Cms(cause)),
        _ => Ok(()),
    }
}

fn information_cause(
    cause: ContentError<InfoError<AlgorithmError>>,
) -> Option<structured_cms::Error> {
    match cause {
        ContentError::Processing(cause)
        | ContentError::Decoding { source: cause, .. }
        | ContentError::Callback {
            source:
                InfoError::Processing(cause) | InfoError::Callback(AlgorithmError::Processing(cause)),
            ..
        } => Some(cause),
        ContentError::Callback {
            source: InfoError::Callback(AlgorithmError::Unsupported { .. }),
            ..
        } => None,
    }
}

fn plan_cause(cause: PlanError) -> Option<structured_cms::Error> {
    match cause {
        PlanError::Processing(cause) => Some(cause),
        PlanError::Information(cause) => information_cause(cause),
        PlanError::Nonconforming { .. }
        | PlanError::UnsupportedTimestamp { .. }
        | PlanError::UnsupportedAlgorithm { .. } => None,
    }
}
