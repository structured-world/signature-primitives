//! TS 119 615 V1.3.1 §§4.4.4 and 4.5.4. Preserve separate checks for
//! each purpose and apply the device rules only to the qualifying set.

use super::{
    Applicable, Basis, CA_QC, CertificatePurpose, Check, Device, Evaluation, Facts, Failure,
    Issuer, List, Match, Object, Process, State, applies, equal, region, services,
};
use structured_asn1::{
    Oid,
    memory::{MemoryError, Work},
};
use structured_pkix::{qualified::QualifiedType, temporal::Instant};

#[cfg(test)]
mod tests;

const CHANGE: Instant = match Instant::new(1_467_324_000, 0) {
    Some(time) => time,
    None => panic!("invalid transition"),
};
const QCP_PLUS: Oid<'_> = Oid::from_bytes(&[4, 0, 0x8b, 0x30, 1, 1]);
const QCP: Oid<'_> = Oid::from_bytes(&[4, 0, 0x8b, 0x30, 1, 2]);
const GRANTED: &str = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted";
const WITHDRAWN: &str = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn";

const STATEMENT: u16 = 1 << 3;
const NOT_QUALIFIED: u16 = 1 << 4;
const LEGAL_PERSON: u16 = 1 << 5;
const WITH_SSCD: u16 = 1 << 6;
const NO_SSCD: u16 = 1 << 7;
const SSCD_IN_CERT: u16 = 1 << 8;
const WITH_QSCD: u16 = 1 << 9;
const NO_QSCD: u16 = 1 << 10;
const QSCD_IN_CERT: u16 = 1 << 11;
const MANAGED: u16 = 1 << 12;

#[derive(Clone, Copy, Default)]
pub(super) struct Qualifiers {
    bits: u16,
    unknown: Option<Object>,
    critical: Option<Object>,
}

fn qualifier(uri: &str) -> Option<u16> {
    let name = uri.strip_prefix("http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/")?;
    Some(match name {
        "QCForESig" => 1,
        "QCForESeal" => 2,
        "QCForWSA" => 4,
        "QCStatement" => STATEMENT,
        "NotQualified" => NOT_QUALIFIED,
        "QCForLegalPerson" => LEGAL_PERSON,
        "QCWithSSCD" => WITH_SSCD,
        "QCNoSSCD" => NO_SSCD,
        "QCSSCDStatusAsInCert" => SSCD_IN_CERT,
        "QCWithQSCD" => WITH_QSCD,
        "QCNoQSCD" => NO_QSCD,
        "QCQSCDStatusAsInCert" => QSCD_IN_CERT,
        "QCQSCDManagedOnBehalf" => MANAGED,
        _ => return None,
    })
}

fn policy(facts: &Facts<'_>, wanted: Oid<'_>, work: &impl Work) -> Result<bool, MemoryError> {
    for &oid in facts.policies {
        work.charge_work(1 + wanted.as_bytes().len().max(oid.as_bytes().len()) as u64)?;
        if oid == wanted {
            return Ok(true);
        }
    }
    Ok(false)
}

fn types(facts: &Facts<'_>, work: &impl Work) -> Result<u8, MemoryError> {
    let mut result = if facts.unrecognized_types == 0 { 0 } else { 8 };
    for kind in facts.types {
        work.charge_work(1)?;
        result |= match kind {
            QualifiedType::ElectronicSignature => 1,
            QualifiedType::ElectronicSeal => 2,
            QualifiedType::WebsiteAuthentication => 4,
            _ => 8,
        };
    }
    Ok(result)
}

// Tables 1–3 have the same columns. A matching explicit purpose
// overrides the certificate type only with compliance or QCStatement.
// QcCompliance alone means type 1, whereas QCStatement alone with neither
// compliance nor a type is indeterminate (row 8, column 3).
fn table(compliance: bool, types: u8, purpose: u8, flags: u16) -> Check {
    if flags & NOT_QUALIFIED != 0 {
        return Check::NotQualified;
    }
    let statement = flags & STATEMENT != 0;
    if !compliance && !statement {
        return Check::NotQualified;
    }
    if flags & u16::from(purpose) != 0 {
        return Check::Qualified;
    }
    // Tables 1–3 have no row for an unrecognized identifier. It cannot
    // satisfy the no-QcType default or establish an exclusive purpose.
    if types & 8 != 0 {
        return Check::Indeterminate;
    }
    if types == 0 {
        if !compliance {
            return Check::Indeterminate;
        }
        return if purpose == 1 {
            Check::Qualified
        } else {
            Check::NotQualified
        };
    }
    if types & purpose == 0 {
        return Check::NotQualified;
    }
    if types == purpose {
        Check::Qualified
    } else {
        Check::Indeterminate
    }
}

fn collect<W: Work>(
    evaluation: &mut Evaluation<'_, W>,
    state: &State<'_>,
    mask: u8,
    facts: &Facts<'_>,
    work: &W,
) -> Result<(), MemoryError> {
    for rule in state.qualifications {
        work.charge_work(1)?;
        match applies(rule.conditions, facts, work)? {
            Match::No => continue,
            Match::Unknown => {
                evaluation.failure = Some(Failure::UnknownCondition(rule.source));
                return Ok(());
            }
            Match::Yes => {}
        }
        evaluation.applicable.try_push(Applicable {
            state: state.source,
            element: rule.source,
            purposes: mask,
        })?;
        for uri in rule.qualifiers {
            work.charge_work(1 + uri.len() as u64)?;
            let flag = qualifier(uri);
            for (i, set) in evaluation.qualifiers.iter_mut().enumerate() {
                if mask & (1 << i) == 0 {
                    continue;
                }
                if let Some(flag) = flag {
                    set.bits |= flag;
                } else if rule.critical {
                    set.critical = Some(rule.source);
                } else {
                    set.unknown = Some(rule.source);
                }
            }
        }
    }
    Ok(())
}

fn directive<W: Work>(
    evaluation: &mut Evaluation<'_, W>,
    facts: &Facts<'_>,
    work: &W,
) -> Result<(), MemoryError> {
    let mut previous = None;
    let mut active = false;
    let mut withdrawn = false;
    for index in 0..evaluation.services.matches.len() {
        work.charge_work(1)?;
        let matched = &evaluation.services.matches[index];
        let Some(state) = matched.state else {
            continue;
        };
        // PRO-4.4.4-33(c,d,f.1) specifically names the previous status
        // field (§5.6.4), which is absent from current service information.
        let historical = state.start < matched.entry.current.start;
        if historical {
            if let Some(status) = previous {
                if !equal(status, state.status, work)? {
                    evaluation.failure = Some(Failure::StatusConflict);
                    return Ok(());
                }
                evaluation.repeated_status = true;
            }
            previous = Some(state.status);
        }
        if evaluation.services.time < CHANGE {
            work.charge_work(state.status.len() as u64)?;
            withdrawn |= historical
                && matches!(
                    state.status,
                    "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/supervisionceased"
                        | "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/supervisionrevoked"
                        | "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/accreditationceased"
                        | "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/accreditationrevoked"
                );
            active = true;
        } else if matched.purposes & 1 != 0 {
            active = true;
            withdrawn |= equal(state.status, WITHDRAWN, work)?;
        }
    }
    if !active || withdrawn {
        evaluation.basis = Basis::InactiveDirective;
        return Ok(());
    }
    for index in 0..evaluation.services.matches.len() {
        work.charge_work(1)?;
        if let Some(state) = evaluation.services.matches[index].state {
            collect(evaluation, state, 1, facts, work)?;
            if evaluation.failure.is_some() {
                return Ok(());
            }
        }
    }
    let flags = evaluation.qualifiers[0].bits;
    if flags & 6 != 0 || flags & (STATEMENT | NOT_QUALIFIED) == STATEMENT | NOT_QUALIFIED {
        evaluation.inconsistent = 1;
        evaluation.checks[0] = Check::Indeterminate;
        evaluation.failure = Some(Failure::PurposeConflict);
    } else if flags & NOT_QUALIFIED == 0
        && (flags & STATEMENT != 0
            || facts.compliance
            || policy(facts, QCP, work)?
            || policy(facts, QCP_PLUS, work)?)
    {
        evaluation.checks[0] = Check::Qualified;
    }
    Ok(())
}

fn regulation<W: Work>(
    evaluation: &mut Evaluation<'_, W>,
    facts: &Facts<'_>,
    work: &W,
) -> Result<(), MemoryError> {
    let mut active = 0;
    let mut withdrawn = 0;
    for matched in &*evaluation.services.matches {
        work.charge_work(1)?;
        let Some(state) = matched.state else {
            continue;
        };
        active |= matched.purposes;
        if equal(state.status, WITHDRAWN, work)? {
            withdrawn |= matched.purposes;
        } else if !equal(state.status, GRANTED, work)? {
            evaluation.invalid_status |= matched.purposes;
        }
    }
    let errors = evaluation.services.duplicates.errors;
    // PRO-4.4.4-18A and -26A name CHECK_1 but give seal and website
    // values. Keep the indication on its own axis, as in Tables 2–4.
    // https://www.etsi.org/deliver/etsi_ts/119600_119699/119615/01.03.01_60/ts_119615v010301p.pdf#page=25
    evaluation.invalid_status &= !(withdrawn | errors);
    let enabled = active & !(withdrawn | errors | evaluation.invalid_status);
    for index in 0..evaluation.services.matches.len() {
        work.charge_work(1)?;
        let matched = &evaluation.services.matches[index];
        let mask = matched.purposes & enabled;
        if mask == 0 {
            continue;
        }
        if let Some(state) = matched.state {
            collect(evaluation, state, mask, facts, work)?;
            if evaluation.failure.is_some() {
                return Ok(());
            }
        }
    }
    let types = types(facts, work)?;
    let mut positives = 0;
    for (i, check) in evaluation.checks.iter_mut().enumerate() {
        let bit = 1 << i;
        if (errors | evaluation.invalid_status) & bit != 0 {
            *check = Check::Indeterminate;
            continue;
        }
        if enabled & bit == 0 {
            continue;
        }
        let flags = evaluation.qualifiers[i].bits;
        if flags & (7 ^ u16::from(bit)) != 0
            || flags & (NOT_QUALIFIED | STATEMENT) == NOT_QUALIFIED | STATEMENT
            || (i == 0 && flags & LEGAL_PERSON != 0)
        {
            evaluation.inconsistent |= bit;
            *check = Check::Indeterminate;
            continue;
        }
        evaluation.multiple_types |= facts.types.len() > 1
            || facts.unrecognized_types > 1
            || (facts.unrecognized_types != 0 && !facts.types.is_empty());
        *check = table(facts.compliance, types, bit, flags);
        if *check == Check::Indeterminate && types == 0 {
            evaluation.missing_type |= bit;
        }
        if *check == Check::Qualified {
            positives += 1;
        }
    }
    // Table 4: two positive purposes conflict. An indeterminate purpose
    // gives a warning even when the remaining two are negative.
    if positives > 1 {
        evaluation.failure = Some(Failure::PurposeConflict);
    }
    Ok(())
}

pub(super) fn evaluate<'a, W: Work>(
    list: &'a List<'a>,
    facts: &Facts<'_>,
    time: Instant,
    work: &W,
) -> Result<Evaluation<'a, W>, MemoryError> {
    let matches = services(list, facts.certificate, CA_QC, time, work)?;
    let mut evaluation = Evaluation {
        failure: matches.failure,
        services: matches,
        checks: [Check::NotQualified; 3],
        applicable: work.vector(),
        multiple_types: false,
        inconsistent: 0,
        missing_type: 0,
        invalid_status: 0,
        repeated_status: false,
        basis: Basis::Tables,
        qualifiers: [Qualifiers::default(); 3],
    };
    work.charge_work(1 + facts.country.len() as u64)?;
    if region(facts.country) != region(list.country) {
        evaluation.failure = Some(Failure::Country);
    }
    if evaluation.failure.is_some() {
        return Ok(evaluation);
    }
    if evaluation.services.matches.is_empty() {
        evaluation.basis = Basis::NoConfirmation;
        return Ok(evaluation);
    }
    for matched in &*evaluation.services.matches {
        work.charge_work(1)?;
        if let Some(source) = matched.state.and_then(|state| state.unknown_critical) {
            evaluation.failure = Some(Failure::Critical(source));
            return Ok(evaluation);
        }
        if facts.organization && matched.entry.issuer != Issuer::Confirmed {
            evaluation.failure = Some(match matched.entry.issuer {
                Issuer::Mismatch => Failure::IssuerMismatch,
                _ => Failure::MissingEvidence(matched.entry.provider),
            });
            return Ok(evaluation);
        }
    }
    if time < CHANGE || facts.not_before < CHANGE {
        directive(&mut evaluation, facts, work)?;
    } else {
        regulation(&mut evaluation, facts, work)?;
    }
    Ok(evaluation)
}

pub(super) fn purpose(checks: [Check; 3]) -> CertificatePurpose {
    if checks[0] == Check::Qualified {
        CertificatePurpose::Signature
    } else if checks[1] == Check::Qualified {
        CertificatePurpose::Seal
    } else if checks[2] == Check::Qualified {
        CertificatePurpose::Website
    } else if checks.contains(&Check::Indeterminate) {
        CertificatePurpose::Indeterminate
    } else {
        CertificatePurpose::NotQualified
    }
}

pub(super) fn device(
    evaluation: &Evaluation<'_, impl Work>,
    facts: &Facts<'_>,
    unknown: &mut Option<Object>,
    work: &impl Work,
) -> Result<Process<Device>, MemoryError> {
    let index = match purpose(evaluation.checks) {
        CertificatePurpose::Signature => 0,
        CertificatePurpose::Seal => 1,
        _ => return Ok(Process::Passed(Device::Indeterminate)),
    };
    let qualifiers = evaluation.qualifiers[index];
    let bits = qualifiers.bits;
    let legacy = evaluation.services.time < CHANGE;
    let (yes, no, as_in_cert, certificate) = if legacy {
        (
            bits & WITH_SSCD != 0,
            bits & NO_SSCD != 0,
            bits & SSCD_IN_CERT != 0,
            facts.device || policy(facts, QCP_PLUS, work)?,
        )
    } else {
        if let Some(source) = qualifiers.critical {
            *unknown = Some(source);
            return Ok(Process::Failed);
        }
        *unknown = qualifiers.unknown;
        let old_without_new = (bits & WITH_SSCD != 0 && bits & WITH_QSCD == 0)
            || (bits & NO_SSCD != 0 && bits & NO_QSCD == 0);
        if old_without_new {
            return Ok(Process::PassedWithWarning(Device::Indeterminate));
        }
        (
            bits & (WITH_QSCD | MANAGED) != 0,
            bits & NO_QSCD != 0,
            bits & QSCD_IN_CERT != 0,
            facts.device,
        )
    };
    if (yes && no) || (as_in_cert && (yes || no)) {
        return Ok(Process::PassedWithWarning(Device::Indeterminate));
    }
    let value = if yes || (!no && certificate) {
        Device::Qualified
    } else {
        Device::NotQualified
    };
    if unknown.is_some() {
        Ok(Process::PassedWithWarning(value))
    } else {
        Ok(Process::Passed(value))
    }
}
