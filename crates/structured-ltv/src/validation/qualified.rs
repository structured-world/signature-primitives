//! Technical applicability of EU qualified electronic signatures and seals.
//!
//! ETSI TS 119 172-4 V1.2.1 clause 4 and Annex A:
//! <https://www.etsi.org/deliver/etsi_ts/119100_119199/11917204/01.02.01_60/ts_11917204v010201p.pdf>.
//! The caller supplies established TS 119 615 results, including the original
//! service, certificate and device answers from [`super::trusted_list::determine`]
//! or equivalent evidence. This module
//! neither acquires trust lists nor infers recognition from certificate claims.

use super::{
    Chain, Element, Indication, Requirements, Value,
    long_term::{self, Inputs, Object, PastCertificate},
};
use structured_asn1::{
    Oid,
    memory::{MemoryError, Work},
};
use structured_pkix::temporal::{Instant, LeapTable};

/// Scope statement for the human-readable report (REQ-4.5-01 a).
pub const SCOPE: &str = concat!(
    "Signature applicability rules checking (validation rules) for European qualified electronic ",
    "signatures/seals using trusted lists\n",
    "validation of digital signature to identify whether it can be considered technically suitable to implement a ",
    "European qualified electronic signature/seal using EUMS trusted lists in the sense of the applicable European ",
    "legislation at the time of signing, i.e. either Directive 1999/93/EC or Regulation (EU) No 910/2014.",
);

/// The relying party selects the rules before acquiring status information.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Real-time response, including basic signatures.
    RealTimeRequired,
    /// Deferred response or a signature with time.
    RealTimeNotRequired,
}

impl Profile {
    /// The Annex A policy identifier. Selection alone does not assert compliance.
    #[must_use]
    pub const fn oid(self) -> Oid<'static> {
        match self {
            Self::RealTimeRequired => const { Oid::from_bytes(&[4, 0, 0x8b, 0xd9, 0x6c, 1, 1, 1]) },
            Self::RealTimeNotRequired => {
                const { Oid::from_bytes(&[4, 0, 0x8b, 0xd9, 0x6c, 1, 1, 2]) }
            }
        }
    }

    /// Maximum signer revocation age in seconds, for the status query.
    /// A zero window requires issuance strictly after the reference time.
    #[must_use]
    pub const fn max_freshness_seconds(self) -> u64 {
        match self {
            Self::RealTimeRequired => 86_400,
            Self::RealTimeNotRequired => 0,
        }
    }

    /// Apply the mandatory signed certificate reference or copy to the
    /// caller's selected suite and additional element constraints.
    #[must_use]
    pub const fn requirements(self, mut policy: Requirements<'_>) -> Requirements<'_> {
        policy.elements = policy.elements.with(Element::SigningCertificate);
        policy
    }
}

/// A successful technical classification, distinct from a legal decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qualified {
    /// EU qualified electronic signature.
    Signature,
    /// EU qualified electronic seal.
    Seal,
}

impl Qualified {
    /// The corresponding type identifier from Annex A.
    #[must_use]
    pub const fn oid(self) -> Oid<'static> {
        match self {
            Self::Signature => const { Oid::from_bytes(&[4, 0, 0x8b, 0xd9, 0x6c, 1, 2, 1]) },
            Self::Seal => const { Oid::from_bytes(&[4, 0, 0x8b, 0xd9, 0x6c, 1, 2, 4]) },
        }
    }
}

/// The applicable legislation is selected by the caller for the signing time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Legislation {
    /// Directive 1999/93/EC.
    Directive,
    /// Regulation (EU) No 910/2014.
    Eidas,
}

/// Source of the selected cryptographic constraints (REQ-4.2-03 e).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rules<'a> {
    /// The specified edition of ETSI TS 119 312.
    Etsi(&'a str),
    /// The identified national rules and edition.
    National(&'a str),
}

/// An established result of a TS 119 615 procedure. Only an unqualified
/// `PROCESS_PASSED` satisfies the two positive tests in clause 4.4.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Process<T> {
    /// `PROCESS_PASSED` and its actual result.
    Passed(T),
    /// `PROCESS_PASSED_WITH_WARNING`, retaining its result and diagnostics.
    PassedWithWarning(T),
    /// The procedure failed.
    Failed,
    /// The procedure could not determine the result.
    Indeterminate,
    /// No authenticated evidence was supplied.
    Missing,
    /// Historical coverage is incomplete.
    IncompleteHistory,
    /// The sources disagree.
    ConflictingHistory,
    /// The applicable qualifier or condition could not be evaluated.
    Unsupported,
    /// The procedure was not executed.
    NotEvaluated,
}

/// One procedure's output on one original certificate at one instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct At<T> {
    /// Signing certificate in the same original object catalogue as the validation.
    pub certificate: Object,
    /// Exact time used by the trusted-list procedure.
    pub time: Instant,
    /// Procedure status and result.
    pub result: Process<T>,
}

/// The identified CA/QC service and its binding to the validation path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Service {
    /// Original service digital identity, from the CA/QC service at `NotBefore`.
    pub identity: Object,
    /// Index of the selected path, in the current or historical catalogue.
    pub path: usize,
    /// Which catalogue contains the path.
    pub origin: PathOrigin,
}

/// Path index domain. Historical candidates are independent of current paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathOrigin {
    /// Current certification paths.
    Current,
    /// Historical prospective paths.
    Historical,
}

/// TS 119 615 clause 4.4 result, including negative and ambiguous answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificatePurpose {
    /// `QC_For_eSig`.
    Signature,
    /// `QC_For_eSeal`.
    Seal,
    /// Qualified website authentication only.
    Website,
    /// Neither qualified signature nor seal certificate.
    NotQualified,
    /// No conclusive purpose.
    Indeterminate,
    /// Contradictory qualified purposes.
    Conflicting,
}

/// TS 119 615 clause 4.5 result for the same certificate and time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Device {
    /// `QSCD_YES`.
    Qualified,
    /// `QSCD_NO`.
    NotQualified,
    /// `QSCD_INDETERMINATE`.
    Indeterminate,
}

/// The authenticated, applicable status information used for the signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusSource {
    /// Complete CRL or effective delta CRL.
    Crl,
    /// OCSP response for this certificate.
    Ocsp,
}

/// Signer status evidence, preserving issuance and next update separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// Original status object in the validation catalogue.
    pub object: Object,
    /// Original certificate the statement covers.
    pub certificate: Object,
    /// Source selected by eitherCheck.
    pub source: StatusSource,
    /// Issuance time of the status information (thisUpdate).
    pub issued: Instant,
    /// Next update, if advertised.
    pub next_update: Option<Instant>,
}

/// The profile's independent freshness decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// Directly trusted end entity, exempt from the constraint.
    TrustAnchor,
    /// No applicable status information was supplied.
    Missing,
    /// Issued after the exclusive freshness threshold.
    Fresh,
    /// Issued at or before the threshold.
    Stale,
    /// Issued after validation time.
    Future,
    /// The caller could not establish the necessary UTC interval.
    Uncertain,
    /// The statement refers to a different certificate or catalogue.
    Foreign,
}

/// Reporting facts from the format and trust owners, in original order.
#[derive(Debug, Clone, Copy)]
pub struct Evidence<'a> {
    /// Original signing certificate ordinal, if identified.
    pub certificate: Option<Object>,
    /// CA/QC service selection, TS 119 615 clause 4.3.
    pub service: Option<At<Service>>,
    /// Qualified certificate determination, clause 4.4.
    pub qc: Option<At<CertificatePurpose>>,
    /// Device determination, clause 4.5.
    pub qscd: Option<At<Device>>,
    /// Applicable authenticated status information, if any.
    pub status: Option<Status>,
    /// Clock corrections covering the validation and issuance instants.
    pub utc: Option<&'a LeapTable<'a>>,
    /// Applicable legislation at signing time.
    pub legislation: Legislation,
    /// Selected suite rules, including the jurisdiction or edition.
    pub rules: Rules<'a>,
    /// Original signer identity, including Subject and any SAN.
    pub identity: Option<&'a structured_pkix::Certificate<'a>>,
    /// Pseudonym use, if determined.
    pub pseudonym: Option<bool>,
    /// Original signed data objects.
    pub signed_data: &'a [Object],
    /// Original signed attributes.
    pub signed_attributes: &'a [Object],
    /// Original unsigned attributes.
    pub unsigned_attributes: &'a [Object],
    /// Timing facts and their evidential relevance, including timestamps.
    pub times: &'a [TimeEvidence<'a>],
    /// Profile conformance issues, including the actual reasons.
    pub format_warnings: &'a [Diagnostic<'a>],
    /// Unsupported cryptographic suites with their source and reason.
    pub unsupported_suites: &'a [Diagnostic<'a>],
    /// Security findings under the selected rules.
    pub security_warnings: &'a [Diagnostic<'a>],
    /// Additional inputs and requirements applied by the validation service.
    pub additional: &'a [Diagnostic<'a>],
}

/// An original reporting item and its caller-provided explanation.
#[derive(Debug, Clone, Copy)]
pub struct Diagnostic<'a> {
    /// Source object, if applicable.
    pub object: Option<Object>,
    /// Original information or explanation.
    pub detail: &'a str,
}

/// Timing categories distinguished by REQ-4.5-01 d).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeKind {
    /// Claimed signing time.
    Claimed,
    /// Document timestamp or assertion.
    Document,
    /// Signature timestamp or assertion.
    Signature,
    /// Revocation.
    Revoked,
    /// Suspension.
    Suspended,
    /// OCSP response.
    Ocsp,
    /// CRL issuance.
    Crl,
    /// Next update.
    NextUpdate,
}

/// One original time assertion, with its independent assurance facts.
#[derive(Debug, Clone, Copy)]
pub struct TimeEvidence<'a> {
    /// Event being described.
    pub kind: TimeKind,
    /// Original object.
    pub object: Object,
    /// Reported time.
    pub at: Instant,
    /// What this evidence establishes.
    pub relevance: &'a str,
    /// Assurance level established by the caller.
    pub assurance: &'a str,
    /// Timestamp policy, when applicable.
    pub policy: Option<Oid<'a>>,
    /// Stated timestamp accuracy.
    pub accuracy: Option<core::time::Duration>,
    /// Whether qualified timestamp status was established.
    pub qualified: Option<bool>,
    /// Whether the TSA anchor was found in the Member State list.
    pub listed_tsa: Option<bool>,
}

/// Why the applicability process stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// No signing certificate could be identified.
    SigningCertificate,
    /// No matching CA/QC service for the selected path at `NotBefore`.
    Service,
    /// The signer status does not meet the selected freshness constraint.
    Revocation,
    /// No conclusive qualified signature or seal certificate at the best time.
    Certificate,
    /// No conclusive qualified device result at the best time.
    Device,
    /// The final EN 319 102-1 indication was not TOTAL-PASSED.
    Validation,
    /// The application could not check a suite.
    UnsupportedSuite,
    /// The evidence belonged to another certificate or time.
    ForeignEvidence,
}

/// Overall technical applicability under the selected rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// All applicable checks passed.
    Suitable(Qualified),
    /// A definitive validation failure precludes qualification.
    NotSuitable(Reason),
    /// The procedure cannot establish qualification.
    Indeterminate(Reason),
    /// A prerequisite prevented evaluation.
    NotEvaluated(Reason),
}

/// Which determination was actually reached. Unreached evidence is retained
/// separately and is never reported as a successful intermediate check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step<T> {
    /// A previous step stopped the process.
    NotReached,
    /// The selected evidence was insufficient.
    Stopped(Reason),
    /// A positive determination.
    Passed(T),
}

/// A borrowed applicability report. The format and trust owners retain all
/// source bytes. The long-term report owns its accounted timestamp answers.
pub struct Report<'a, W: Work> {
    /// Selected rule set.
    pub profile: Profile,
    /// Original validation inputs, including the exact suite and path facts.
    pub inputs: &'a Inputs<'a>,
    /// Requirements used, including the mandatory signed certificate binding.
    pub requirements: Requirements<'a>,
    /// The complete original reporting evidence.
    pub evidence: &'a Evidence<'a>,
    /// EN 319 102-1 validation, with independent intermediate results.
    pub validation: long_term::Report<W>,
    /// The selected signer status freshness.
    pub freshness: Freshness,
    /// Elapsed nanoseconds from status issuance to best-signature-time.
    /// Negative when the status was issued later. Absent without usable UTC
    /// evidence or when the signer is a trust anchor (REQ-4.5-01 i).
    pub age_nanos: Option<i128>,
    /// REQ-4.2-03 f) warning, independent of which step stopped the process.
    /// Suite details are retained in the inputs and unsupported diagnostics.
    pub unsupported_suite: bool,
    /// QC determination, if reached.
    pub certificate: Step<Qualified>,
    /// QSCD determination, if reached.
    pub device: Step<Device>,
    /// Technical suitability under the selected profile.
    pub outcome: Outcome,
}

/// Check the established facts once under the selected profile. The original
/// and current work ceilings must both be represented by `work`.
///
/// The service evidence comes from TS 119 615 §4.3 for CA/QC. Certificate
/// and device determinations use §§4.4 and 4.5 at the final best-signature-time,
/// including a time established by historical validation. The caller retains
/// trust, regional policy, acquisition and presentation responsibility.
///
/// # Errors
/// Returns the original validation or resource refusal. No partial result is
/// issued on processing failure.
pub fn assess<'a, W: Work>(
    profile: Profile,
    inputs: &'a Inputs<'a>,
    evidence: &'a Evidence<'a>,
    policy: Requirements<'a>,
    work: &W,
) -> Result<Report<'a, W>, long_term::Error> {
    prepare(profile, inputs, evidence.certificate, policy, work)?.finish(evidence)
}

/// Coordinates for a lookup in the caller's pinned history. The path index
/// is meaningful only in the indicated catalogue of the original inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lookup {
    /// Original signing certificate.
    pub certificate: Object,
    /// Time for the CA/QC service query.
    pub not_before: Instant,
    /// Final time for the QC and QSCD queries, including historical recovery.
    pub best_signature_time: Instant,
    /// Selected certification path, if established.
    pub path: Option<(PathOrigin, usize)>,
}

/// One completed validation awaiting qualification evidence. The original
/// work domain remains borrowed through completion, without cloning it.
pub struct Prepared<'a, 'w, W: Work> {
    profile: Profile,
    inputs: &'a Inputs<'a>,
    requirements: Requirements<'a>,
    validation: long_term::Report<W>,
    certificate: Option<Object>,
    path: Option<(PathOrigin, usize, Chain)>,
    work: &'w W,
}

/// Validate once before looking up historical evidence. Supply the original
/// signing certificate ordinal, or `None` if it could not be identified.
/// Use the same authenticated history for the lookup and the final evidence.
///
/// # Errors
/// Propagates validation and resource failures before any lookup.
#[inline]
pub fn prepare<'a, 'w, W: Work>(
    profile: Profile,
    inputs: &'a Inputs<'a>,
    certificate: Option<Object>,
    policy: Requirements<'a>,
    work: &'w W,
) -> Result<Prepared<'a, 'w, W>, long_term::Error> {
    work.charge_work(64)?;
    let requirements = profile.requirements(policy);
    let validation = long_term::validate(inputs, &requirements, work)?;
    let path = certificate.and_then(|id| selected_path(inputs, &validation, id));
    Ok(Prepared {
        profile,
        inputs,
        requirements,
        validation,
        certificate,
        path,
        work,
    })
}

impl<'a, W: Work> Prepared<'a, '_, W> {
    /// Copy the coordinates without holding a borrow across the lookup.
    /// No history query is needed for an unidentified signer.
    #[must_use]
    #[inline]
    pub fn lookup(&self) -> Option<Lookup> {
        let signer = self.inputs.current.signer?;
        let certificate = self.certificate?;
        if certificate.0 >= self.inputs.object_count {
            return None;
        }
        Some(Lookup {
            certificate,
            not_before: signer.not_before,
            best_signature_time: self.validation.best_signature_time,
            path: self.path.map(|(origin, index, _)| (origin, index)),
        })
    }

    /// Consume the prepared validation. Evidence can be created after
    /// preparation and need only outlive the returned report.
    ///
    /// # Errors
    /// Propagates resource refusal from the original work domain.
    #[inline]
    pub fn finish<'b>(self, evidence: &'b Evidence<'b>) -> Result<Report<'b, W>, long_term::Error>
    where
        'a: 'b,
    {
        let mut report = Report {
            profile: self.profile,
            inputs: self.inputs,
            evidence,
            requirements: self.requirements,
            validation: self.validation,
            freshness: Freshness::Missing,
            age_nanos: None,
            unsupported_suite: self.inputs.current.value == Value::Unsupported
                || !evidence.unsupported_suites.is_empty(),
            certificate: Step::NotReached,
            device: Step::NotReached,
            outcome: Outcome::NotEvaluated(Reason::SigningCertificate),
        };
        if evidence.certificate != self.certificate {
            report.outcome = Outcome::Indeterminate(Reason::ForeignEvidence);
        } else if let Some(signer) = self.inputs.current.signer
            && let Some(certificate) = self.certificate
            && certificate.0 < self.inputs.object_count
        {
            report.freshness = freshness(&mut report, certificate, self.path, self.work)?;
            report.outcome = evaluate(&mut report, certificate, signer.not_before, self.path);
        } else if report.validation.decision.indication() == Indication::TotalFailed {
            report.outcome = Outcome::NotSuitable(Reason::Validation);
        }
        Ok(report)
    }
}

fn selected_path<W: Work>(
    inputs: &Inputs<'_>,
    validation: &long_term::Report<W>,
    certificate: Object,
) -> Option<(PathOrigin, usize, Chain)> {
    if let Some(PastCertificate::Passed { path, .. }) = validation.past.and_then(|p| p.certificate)
    {
        return inputs
            .signature
            .candidates
            .get(path)
            .filter(|p| p.members.last().is_some_and(|m| m.object == certificate))
            .map(|p| (PathOrigin::Historical, path, p.chain));
    }
    let path = validation.current.path?;
    let selected = inputs.current.paths.get(path)?;
    Some((PathOrigin::Current, path, selected.chain))
}

fn freshness<W: Work>(
    report: &mut Report<'_, W>,
    certificate: Object,
    path: Option<(PathOrigin, usize, Chain)>,
    work: &W,
) -> Result<Freshness, MemoryError> {
    if matches!(path, Some((_, _, Chain::DirectTrust))) {
        return Ok(Freshness::TrustAnchor);
    }
    let Some(status) = report.evidence.status else {
        return Ok(Freshness::Missing);
    };
    if status.certificate != certificate || status.object.0 >= report.inputs.object_count {
        return Ok(Freshness::Foreign);
    }
    let Some(utc) = report.evidence.utc else {
        return Ok(Freshness::Uncertain);
    };
    // EN 319 102-1 §5.2.5.4 step 2: strictly after, even for zero.
    // https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf#page=48
    let limit = i128::from(report.profile.max_freshness_seconds()) * 1_000_000_000;
    work.charge_work(2 * u64::from(usize::BITS - utc.transitions().len().leading_zeros()) + 8)?;
    let Ok(age) = utc.elapsed_nanos(status.issued, report.validation.best_signature_time) else {
        return Ok(Freshness::Uncertain);
    };
    report.age_nanos = Some(age);
    Ok(if status.issued > report.inputs.current.now {
        Freshness::Future
    } else if age < limit {
        Freshness::Fresh
    } else {
        Freshness::Stale
    })
}

fn at<T: Copy>(
    fact: Option<At<T>>,
    certificate: Object,
    time: Instant,
    failure: Reason,
) -> Result<T, Reason> {
    let Some(fact) = fact else {
        return Err(failure);
    };
    if fact.certificate != certificate || fact.time != time {
        return Err(Reason::ForeignEvidence);
    }
    match fact.result {
        Process::Passed(result) => Ok(result),
        _ => Err(failure),
    }
}

fn evaluate<W: Work>(
    report: &mut Report<'_, W>,
    certificate: Object,
    not_before: Instant,
    path: Option<(PathOrigin, usize, Chain)>,
) -> Outcome {
    let evidence = report.evidence;
    let best = report.validation.best_signature_time;
    // REQ-4.4.2-01/02. A QC claim, a website certificate or a procedure
    // warning cannot substitute for the required positive procedure result.
    let purpose =
        at(evidence.qc, certificate, best, Reason::Certificate).and_then(|result| match result {
            CertificatePurpose::Signature => Ok(Qualified::Signature),
            CertificatePurpose::Seal => Ok(Qualified::Seal),
            _ => Err(Reason::Certificate),
        });
    let kind = match purpose {
        Ok(kind) => kind,
        Err(reason) => {
            report.certificate = Step::Stopped(reason);
            return Outcome::Indeterminate(reason);
        }
    };
    report.certificate = Step::Passed(kind);
    // REQ-4.4.2-04/05. No device determination is reached after a QC stop.
    match at(evidence.qscd, certificate, best, Reason::Device) {
        Ok(Device::Qualified) => report.device = Step::Passed(Device::Qualified),
        Ok(_) => {
            report.device = Step::Stopped(Reason::Device);
            return Outcome::Indeterminate(Reason::Device);
        }
        Err(reason) => {
            report.device = Step::Stopped(reason);
            return Outcome::Indeterminate(reason);
        }
    }
    // REQ-4.4.2-06. Preserve the final long-term indication, including
    // failures and recovery, rather than testing only the preliminary pass.
    match report.validation.decision.indication() {
        Indication::TotalFailed => return Outcome::NotSuitable(Reason::Validation),
        Indication::Indeterminate => {
            if report.unsupported_suite {
                return Outcome::Indeterminate(Reason::UnsupportedSuite);
            }
            return Outcome::Indeterminate(Reason::Validation);
        }
        Indication::TotalPassed => {}
    }
    // REQ-4.2-03 a) concerns issuance, not the later best-signature-time.
    let service = match at(evidence.service, certificate, not_before, Reason::Service) {
        Ok(service) => service,
        Err(reason) => return Outcome::Indeterminate(reason),
    };
    if service.identity.0 >= report.inputs.object_count
        || !matches!(path,Some((origin,index,_)) if origin==service.origin && index==service.path)
    {
        return Outcome::Indeterminate(Reason::ForeignEvidence);
    }
    if !matches!(report.freshness, Freshness::Fresh | Freshness::TrustAnchor) {
        return Outcome::Indeterminate(Reason::Revocation);
    }
    if report.unsupported_suite {
        return Outcome::Indeterminate(Reason::UnsupportedSuite);
    }
    Outcome::Suitable(kind)
}
