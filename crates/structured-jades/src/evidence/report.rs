use crate::{Crypto, Detached, Error, Input, Resolver, Signature, Verification};
use structured_asn1::memory::{OwnedVec, Work};

use super::{
    CheckError, CheckResult, Completeness, MaterialStatus, Purpose, Services, Timestamp, archive,
    material,
    properties::{self, KindOf},
};

/// Highest baseline level supported by the checked evidence.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Level {
    /// Original signature and data/certificate binding.
    B,
    /// B with a checked signature timestamp.
    T,
    /// T with complete applicable validation data.
    Lt,
    /// LT with checked archive protection and its preceding evidence.
    Lta,
}

/// One original timestamp result, independently of other occurrences.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimestampFact {
    /// Original unsigned ordinal, or None for the protected adoTst.
    pub property: Option<usize>,
    /// Token ordinal within the container.
    pub token: usize,
    /// Which input was checked.
    pub purpose: Purpose,
    /// Integrity and trust facts, or a malformed/unsupported occurrence.
    pub result: Result<Timestamp, Error>,
}

/// Validation facts for one JWS signature in its original slot.
pub struct Report<W: Work> {
    /// Which original signature this report covers.
    pub index: usize,
    /// Signed data and selected signer binding, separately from trust.
    pub verification: Verification,
    /// The highest checked baseline level, if the original signature is valid.
    pub level: Option<Level>,
    /// Caller-provided trust and completeness under selected paths.
    pub material: MaterialStatus,
    /// All timestamp results in the order encountered.
    pub timestamps: OwnedVec<TimestampFact, W>,
    /// Malformed or unsupported material properties, with original ordinals.
    pub faults: OwnedVec<(usize, Error), W>,
}

pub(super) struct Facts<W: Work> {
    pub catalogue: OwnedVec<super::Material<W>, W>,
    pub timestamps: OwnedVec<TimestampFact, W>,
    pub faults: OwnedVec<(usize, Error), W>,
    pub signature_time: bool,
    pub archives_present: bool,
    pub archives_ready: bool,
}

impl<W: Work> Facts<W> {
    pub(super) fn record_timestamp(
        &mut self,
        purpose: Purpose,
        property: Option<usize>,
        token: usize,
        timestamp: Timestamp,
        der: OwnedVec<u8, W>,
    ) -> Result<(), Error> {
        self.catalogue
            .try_push(material::token(property, token, der))?;
        self.timestamps.try_push(TimestampFact {
            property,
            token,
            purpose,
            result: Ok(timestamp),
        })?;
        Ok(())
    }
}

impl<W: Work> Signature<'_, '_, W> {
    /// Check integrity, timestamp inputs and long-term evidence for this
    /// signature. The supplied signer and detached data have the same meaning
    /// as in the basic verification method.
    pub fn validate<'p, C: Crypto<'p>, R: Resolver, S: Services>(
        &self,
        certificate: Option<&[u8]>,
        detached: &Detached<'_, R>,
        crypto: &'p C,
        services: &S,
    ) -> CheckResult<Report<W>, C::Error, R::Error, S::Error> {
        self.with_verified(certificate, detached, crypto, |verification, checked| {
            let work = &self.document.work;
            let recipe = archive::Recipe {
                coverage: checked.coverage,
                protected: checked.protected,
                signature: checked.signature,
            };
            let entries = properties::read(self.entry().unsigned, work)?;
            let facts = collect(&checked, &entries, &recipe, services, work)?;
            let material = services
                .material(
                    checked.certificate,
                    &facts.catalogue,
                    &facts.timestamps,
                    work,
                )
                .map_err(CheckError::Service)?;
            let mut level = verification.valid().then_some(Level::B);
            if level.is_some() && facts.signature_time {
                level = Some(Level::T);
                if facts.faults.is_empty() && material.completeness == Completeness::Complete {
                    level = Some(Level::Lt);
                    if facts.archives_present && facts.archives_ready {
                        level = Some(Level::Lta);
                    }
                }
            }
            Ok(Report {
                index: self.index,
                verification,
                level,
                material,
                timestamps: facts.timestamps,
                faults: facts.faults,
            })
        })
    }
}

pub(super) fn collect<C, A, S: Services, W: Work>(
    checked: &crate::verify::CheckedInput<'_, '_, W>,
    entries: &[properties::Item<'_, W>],
    recipe: &archive::Recipe<'_, '_, W>,
    services: &S,
    work: &W,
) -> Result<Facts<W>, CheckError<C, A, S::Error>> {
    let mut facts = Facts {
        catalogue: material::carried(checked.header, work)?,
        timestamps: work.vector(),
        faults: work.vector(),
        signature_time: false,
        archives_present: false,
        archives_ready: true,
    };
    if let Some(content) = checked.header.member("adoTst", work)? {
        recipe.coverage.with_input(true, &[], &[], |input| {
            scan(
                content,
                Purpose::Content,
                None,
                services,
                input,
                &mut facts,
                work,
            )
        })?;
    }
    let mut singletons = 0u8;
    for (ordinal, item) in entries.iter().enumerate() {
        work.charge_work(1)?;
        let bit = singleton(item.kind);
        if bit & singletons != 0 {
            facts
                .faults
                .try_push((ordinal, Error::Invalid("etsiU cardinality")))?;
        }
        singletons |= bit;
        if item.kind == KindOf::TimestampMaterial {
            let valid_position = if let Some(previous) = ordinal.checked_sub(1) {
                matches!(entries[previous].kind, KindOf::Signature | KindOf::Archive)
            } else {
                checked.header.member("adoTst", work)?.is_some()
            };
            if !valid_position {
                facts
                    .faults
                    .try_push((ordinal, Error::Invalid("tstVD placement")))?;
            }
        }
        let prefix = &entries[..ordinal];
        process(
            item,
            prefix,
            checked.certificate,
            recipe,
            services,
            &mut facts,
            work,
        )?;
    }
    Ok(facts)
}

fn singleton(kind: KindOf) -> u8 {
    match kind {
        KindOf::Certificates => 1,
        KindOf::Revocations => 2,
        KindOf::AttributeCertificates => 4,
        KindOf::AttributeRevocations => 8,
        _ => 0,
    }
}

fn process<C, A, S: Services, W: Work>(
    item: &properties::Item<'_, W>,
    prefix: &[properties::Item<'_, W>],
    signer: &[u8],
    recipe: &archive::Recipe<'_, '_, W>,
    services: &S,
    facts: &mut Facts<W>,
    work: &W,
) -> Result<(), CheckError<C, A, S::Error>> {
    let ordinal = prefix.len();
    match item.kind {
        KindOf::Signature => {
            let first = [recipe.signature];
            let input = Input::ranges(&first, &[], false, &[]);
            let result = item.with_value(work, |value| {
                scan(
                    value,
                    Purpose::Signature,
                    Some(ordinal),
                    services,
                    &input,
                    facts,
                    work,
                )
            });
            facts.signature_time |= record_attempt(result, Purpose::Signature, ordinal, facts)?;
        }
        KindOf::Archive => {
            facts.archives_present = true;
            let prior = services
                .material(signer, &facts.catalogue, &facts.timestamps, work)
                .map_err(CheckError::Service)?;
            let result = item.with_value(work, |value| {
                let canon = archive::canon(value, !item.encoded(), work)?;
                let tail = archive::Recipe::tail(
                    prefix,
                    &[],
                    canon.as_ref().map(crate::json::Text::str),
                    services,
                    work,
                )?;
                recipe.with_archive(&tail, work, |input| {
                    scan(
                        value,
                        Purpose::Archive,
                        Some(ordinal),
                        services,
                        input,
                        facts,
                        work,
                    )
                })
            });
            let verified = record_attempt(result, Purpose::Archive, ordinal, facts)?;
            facts.archives_ready &= verified && prior.completeness == Completeness::Complete;
        }
        KindOf::Extended => facts
            .faults
            .try_push((ordinal, Error::Unsupported("extended JAdES property")))?,
        KindOf::Countersignature => facts
            .faults
            .try_push((ordinal, Error::Unsupported("countersignature evidence")))?,
        _ => {
            if let Err(cause) = material::add(item, ordinal, &mut facts.catalogue, work) {
                if cause.is_resource() {
                    return Err(cause.into());
                }
                facts.faults.try_push((ordinal, cause))?;
            }
        }
    }
    Ok(())
}

fn scan<C, A, S: Services, W: Work>(
    value: crate::json::Value<'_, '_>,
    purpose: Purpose,
    property: Option<usize>,
    services: &S,
    input: &Input<'_>,
    facts: &mut Facts<W>,
    work: &W,
) -> Result<bool, CheckError<C, A, S::Error>> {
    let mut valid = false;
    for (token, value) in archive::tokens(value, purpose, work)?.enumerate() {
        match archive::check(value, purpose, input, services, work) {
            Ok((fact, der)) => {
                facts.record_timestamp(purpose, property, token, fact, der)?;
                valid |=
                    fact.integrity && (purpose != Purpose::Signature || fact.in_signer_validity);
            }
            Err(CheckError::Format(cause)) if !cause.is_resource() => {
                facts.timestamps.try_push(TimestampFact {
                    property,
                    token,
                    purpose,
                    result: Err(cause),
                })?;
            }
            Err(cause) => return Err(cause),
        }
    }
    Ok(valid)
}

fn record_attempt<C, A, E, W: Work>(
    result: Result<bool, CheckError<C, A, E>>,
    purpose: Purpose,
    property: usize,
    facts: &mut Facts<W>,
) -> Result<bool, CheckError<C, A, E>> {
    match result {
        Err(CheckError::Format(cause)) if !cause.is_resource() => {
            facts.timestamps.try_push(TimestampFact {
                property: Some(property),
                token: 0,
                purpose,
                result: Err(cause),
            })?;
            Ok(false)
        }
        other => other,
    }
}
