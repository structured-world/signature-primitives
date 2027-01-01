//! EU service, qualified certificate and device determination over an
//! authenticated national list, ETSI TS 119 615 V1.3.1 §§4.3–4.5.
//! <https://www.etsi.org/deliver/etsi_ts/119600_119699/119615/01.03.01_60/ts_119615v010301p.pdf#page=16>
//!
//! The caller supplies one pinned publication, its original service entries,
//! and evidence of the §4.3.4-03 path or direct key and subject comparison.
//! The caller owns authentication, path building, name comparison under
//! RFC 5280 §7.1 and the issuer identity strategy in §4.4.4-06. The same
//! original certificate and execution domain must cover all these inputs.

mod certificate;
mod criteria;
mod decision;
use super::{
    long_term::Object,
    qualified::{At, CertificatePurpose, Device, Lookup, PathOrigin, Process, Service},
};
pub use certificate::{CertificateFacts, Facts};
pub use criteria::{Condition, Match, Rule, applies};
use structured_asn1::memory::{MemoryError, OwnedVec, Work};
use structured_pkix::temporal::Instant;

/// The service type used in §4.4.4-02.
pub const CA_QC: &str = "http://uri.etsi.org/TrstSvc/Svctype/CA/QC";
const SIGNATURES: &str = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures";
const SEALS: &str = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSeals";
const WEBSITES: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForWebSiteAuthentication";

/// One original current or historical service state.
#[derive(Clone, Copy)]
pub struct State<'a> {
    /// Original service information or history instance.
    pub source: Object,
    /// Inclusive UTC start.
    pub start: Instant,
    /// Service status URI.
    pub status: &'a str,
    /// Additional service information URIs in this state.
    pub services: &'a [&'a str],
    /// Original qualification elements for this state only.
    pub qualifications: &'a [Rule<'a>],
    /// Uninterpreted critical extension, if any.
    pub unknown_critical: Option<Object>,
}

/// An established direct or certification path comparison for the service
/// digital identity, including its associated subject name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    /// Both key and subject match the certificate itself.
    Direct,
    /// RFC 5280 §6.1 path validated at the requested instant, with
    /// the Common PKI defaults specified by PRO-4.3.4-03.
    Validated,
    /// No matching path or direct identity.
    Rejected,
    /// The comparison could not be completed.
    Unchecked,
}

/// One original certification path or direct identity comparison.
#[derive(Debug, Clone, Copy)]
pub struct Binding {
    /// Original certificate.
    pub certificate: Object,
    /// Original service digital identity.
    pub identity: Object,
    /// Validation instant used for this comparison.
    pub time: Instant,
    /// Current or historical path catalogue, independent of list history.
    pub origin: PathOrigin,
    /// Path within that catalogue.
    pub path: usize,
    /// Established comparison.
    pub comparison: Comparison,
}

/// RFC 5280 §7.1 issuer organization and the selected issuer identity
/// strategy, with separate answers when the organization was absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issuer {
    /// No organizationName was present.
    Absent,
    /// A provider name or trade name matched and the identity was confirmed.
    Confirmed,
    /// Neither the name nor the selected identity strategy established a match.
    Mismatch,
    /// Required name or identity evidence was unavailable.
    Unchecked,
}

/// Full service entry in one authenticated national publication.
pub struct Entry<'a> {
    /// Original provider node.
    pub provider: Object,
    /// Provider names in original order.
    pub names: &'a [&'a str],
    /// Original trade names.
    pub trade_names: &'a [&'a str],
    /// Issuer association established for this provider.
    pub issuer: Issuer,
    /// Service type of the full entry.
    pub service_type: &'a str,
    /// Current service information.
    pub current: State<'a>,
    /// Previous states, newest first.
    pub history: &'a [State<'a>],
    /// Comparisons of the full entry's digital identities with the target.
    pub bindings: &'a [Binding],
}

/// Original authenticated publication. Country is the list territory.
pub struct List<'a> {
    /// Uppercase country code.
    pub country: &'a str,
    /// Territories for which the caller runs the procedure, as country codes.
    /// PRO-4.3.4-01 names the EU Member States, GB and UK. Membership changes
    /// over time, so the caller states it; an empty set admits no publication.
    pub territories: &'a [&'a str],
    /// Complete service entries.
    pub entries: &'a [Entry<'a>],
}

/// An original matching entry and its applicable state (§4.3.3).
pub struct Matched<'a> {
    /// Full entry, including the provider names and trade names.
    pub entry: &'a Entry<'a>,
    /// Selected current or historical state, if covered.
    pub state: Option<&'a State<'a>>,
    /// Bit set of the three applicable service purposes, in signature,
    /// seal, website order.
    purposes: u8,
}

/// SI diagnostics. Each bit corresponds to a purpose in signature,
/// seal, website order. The originating tuples remain available.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Duplicates {
    /// Identical service statuses.
    pub warnings: u8,
    /// Differing service statuses.
    pub errors: u8,
}

/// Why the procedure stopped, distinct from a work or storage refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Malformed territory, one the caller did not admit, or a mismatch with
    /// the certificate's country.
    Country,
    /// Missing comparison or issuer identity evidence.
    MissingEvidence(Object),
    /// History had no state covering the requested instant.
    IncompleteHistory(Object),
    /// Duplicate or out-of-order historical starts.
    HistoryOrder(Object),
    /// Different provider names among matching entries.
    ProviderConflict,
    /// Issuer name or person mismatch.
    IssuerMismatch,
    /// An uninterpreted critical extension or qualifier.
    Critical(Object),
    /// A condition cannot be determined.
    UnknownCondition(Object),
    /// Different historic service statuses.
    StatusConflict,
    /// Conflicting certificate purposes.
    PurposeConflict,
    /// Different QC results at issuance and the requested time.
    ChangedResults,
    /// The chosen path is missing or ambiguous.
    Path,
}

/// Service matching result, retaining all original matches.
pub struct Services<'a, W: Work> {
    /// Original certificate.
    pub certificate: Object,
    /// Requested instant.
    pub time: Instant,
    /// All matching entries, with the original history still available.
    pub matches: OwnedVec<Matched<'a>, W>,
    /// Duplicate checks in PRO-4.3.4-05 through -10.
    pub duplicates: Duplicates,
    /// Failure, if the procedure could not finish.
    pub failure: Option<Failure>,
}

fn equal(a: &str, b: &str, work: &impl Work) -> Result<bool, MemoryError> {
    work.charge_work(1 + a.len().max(b.len()) as u64)?;
    Ok(a == b)
}

fn same_names(a: &[&str], b: &[&str], work: &impl Work) -> Result<bool, MemoryError> {
    if a.len() != b.len() {
        return Ok(false);
    }
    for (a, b) in a.iter().zip(b) {
        if !equal(a, b, work)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// PRO-4.3.4-01: the procedure runs only for an admitted territory. The
/// inputs table of §4.3.2 requires the list's code in capital letters.
/// <https://www.etsi.org/deliver/etsi_ts/119600_119699/119615/01.03.01_60/ts_119615v010301p.pdf#page=17>
fn admitted(list: &List<'_>, work: &impl Work) -> Result<bool, MemoryError> {
    if !list.country.bytes().all(|byte| byte.is_ascii_uppercase()) {
        return Ok(false);
    }
    let Some(code) = region(list.country) else {
        return Ok(false);
    };
    for territory in list.territories {
        work.charge_work(1)?;
        if region(territory) == Some(code) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The code used by the lists: PRO-4.4.4-01 writes GB as UK and GR as EL.
fn region(country: &str) -> Option<[u8; 2]> {
    let &[a, b] = country.as_bytes() else {
        return None;
    };
    match [a.to_ascii_uppercase(), b.to_ascii_uppercase()] {
        [b'G', b'B'] => Some(*b"UK"),
        [b'G', b'R'] => Some(*b"EL"),
        code => Some(code),
    }
}

fn applicable<'a>(
    entry: &'a Entry<'a>,
    at: Instant,
    work: &impl Work,
) -> Result<Result<&'a State<'a>, Failure>, MemoryError> {
    // PRO-4.3.4-03(b) includes the current start. Only history instances
    // can duplicate a previous start under -03A(b). Check the full order.
    // https://www.etsi.org/deliver/etsi_ts/119600_119699/119615/01.03.01_60/ts_119615v010301p.pdf#page=18
    let mut previous = None;
    let mut selected = (at >= entry.current.start).then_some(&entry.current);
    for state in entry.history {
        work.charge_work(1)?;
        if state.start > entry.current.start || previous.is_some_and(|start| state.start >= start) {
            return Ok(Err(Failure::HistoryOrder(state.source)));
        }
        previous = Some(state.start);
        if selected.is_none() && at >= state.start {
            selected = Some(state);
        }
    }
    Ok(selected.ok_or(Failure::IncompleteHistory(entry.current.source)))
}

fn purposes(state: &State<'_>, work: &impl Work) -> Result<u8, MemoryError> {
    let mut mask = 0;
    for uri in state.services {
        work.charge_work(1 + uri.len() as u64)?;
        mask |= match *uri {
            SIGNATURES => 1,
            SEALS => 2,
            WEBSITES => 4,
            _ => 0,
        };
    }
    Ok(mask)
}

/// Match all service entries for a certificate, service type and time.
/// A successful empty set is distinct from incomplete evidence.
///
/// # Errors
/// Returns the original resource refusal before unfunded work or growth.
pub fn services<'a, W: Work>(
    list: &'a List<'a>,
    certificate: Object,
    service_type: &str,
    time: Instant,
    work: &W,
) -> Result<Services<'a, W>, MemoryError> {
    let mut result = Services {
        certificate,
        time,
        matches: work.vector(),
        duplicates: Duplicates::default(),
        failure: None,
    };
    work.charge_work(1 + list.country.len() as u64)?;
    if !admitted(list, work)? {
        result.failure = Some(Failure::Country);
        return Ok(result);
    }
    let mut first: [Option<&str>; 3] = [None; 3];
    for entry in list.entries {
        if !equal(entry.service_type, service_type, work)? {
            continue;
        }
        let mut matched = false;
        let mut unchecked = false;
        let mut compared = false;
        for binding in entry.bindings {
            work.charge_work(1)?;
            if binding.certificate != certificate || binding.time != time {
                continue;
            }
            compared = true;
            match binding.comparison {
                Comparison::Direct | Comparison::Validated => matched = true,
                Comparison::Rejected => {}
                Comparison::Unchecked => unchecked = true,
            }
        }
        if !matched {
            if unchecked || !compared {
                result.failure = Some(Failure::MissingEvidence(entry.current.source));
                return Ok(result);
            }
            continue;
        }
        let state = match applicable(entry, time, work)? {
            Ok(state) => state,
            Err(error) => {
                result.matches.try_push(Matched {
                    entry,
                    state: None,
                    purposes: 0,
                })?;
                result.failure = Some(error);
                return Ok(result);
            }
        };
        let mask = purposes(state, work)?;
        if let Some(previous) = result.matches.first()
            && !same_names(previous.entry.names, entry.names, work)?
        {
            result.failure = Some(Failure::ProviderConflict);
        }
        for (i, previous) in first.iter_mut().enumerate() {
            let bit = 1 << i;
            if mask & bit == 0 {
                continue;
            }
            if let Some(name) = *previous {
                if equal(name, state.status, work)? {
                    result.duplicates.warnings |= bit;
                } else {
                    result.duplicates.errors |= bit;
                }
            } else {
                *previous = Some(state.status);
            }
        }
        result.matches.try_push(Matched {
            entry,
            state: Some(state),
            purposes: mask,
        })?;
    }
    Ok(result)
}

impl<W: Work> Services<'_, W> {
    /// Resolve a candidate in its own path catalogue. A missing path or
    /// multiple service identities cannot select an arbitrary first entry.
    ///
    /// # Errors
    /// Returns a resource refusal while traversing the original bindings.
    pub fn select(
        &self,
        path: Option<(PathOrigin, usize)>,
        work: &impl Work,
    ) -> Result<At<Service>, MemoryError> {
        let mut result = At {
            certificate: self.certificate,
            time: self.time,
            result: Process::Missing,
        };
        if let Some(failure) = self.failure {
            result.result = match failure {
                Failure::IncompleteHistory(_) => Process::IncompleteHistory,
                Failure::HistoryOrder(_) | Failure::ProviderConflict => Process::ConflictingHistory,
                Failure::MissingEvidence(_) => Process::Missing,
                _ => Process::Failed,
            };
            return Ok(result);
        }
        let Some((origin, path)) = path else {
            return Ok(result);
        };
        for matched in &*self.matches {
            work.charge_work(1)?;
            for binding in matched.entry.bindings {
                work.charge_work(1)?;
                if binding.certificate != self.certificate
                    || binding.time != self.time
                    || binding.origin != origin
                    || binding.path != path
                    || !matches!(
                        binding.comparison,
                        Comparison::Validated | Comparison::Direct
                    )
                {
                    continue;
                }
                let service = Service {
                    identity: binding.identity,
                    origin,
                    path,
                };
                if let Process::Passed(previous) = result.result
                    && previous != service
                {
                    result.result = Process::ConflictingHistory;
                    return Ok(result);
                }
                result.result = Process::Passed(service);
            }
        }
        Ok(result)
    }
}

/// One component of QC-Results. The three positions correspond to
/// electronic signatures, electronic seals and website authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Qualified for this purpose.
    Qualified,
    /// Not qualified for this purpose.
    NotQualified,
    /// The evidence cannot confirm this purpose.
    Indeterminate,
}

/// Original applicable qualification element, per purpose.
#[derive(Debug, Clone, Copy)]
pub struct Applicable {
    /// Source service state.
    pub state: Object,
    /// Qualification element.
    pub element: Object,
    /// Purpose mask, in signature, seal, website order.
    pub purposes: u8,
}

/// The branch that supplied the certificate result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// The purpose tables, including the Directive table.
    Tables,
    /// The §4.4.4-05 negative result, distinct from three negative checks.
    NoConfirmation,
    /// The Directive service was inactive under §4.4.4-33(f).
    InactiveDirective,
}

/// Independent result of one pass through §4.4.4-01 through -33.
pub struct Evaluation<'a, W: Work> {
    /// Matching service tuples and diagnostics.
    pub services: Services<'a, W>,
    /// Per-purpose results. An empty SI set yields the separate
    /// `Not_Qualified` result, represented by three negative checks.
    pub checks: [Check; 3],
    /// Original applicable elements for the three checks.
    pub applicable: OwnedVec<Applicable, W>,
    /// Multiple `QcType` identifiers.
    pub multiple_types: bool,
    /// Purpose bits for inconsistent qualifiers.
    pub inconsistent: u8,
    /// Purpose bits for missing type information.
    pub missing_type: u8,
    /// Purpose bits for unrecognized service statuses.
    pub invalid_status: u8,
    /// Repeated identical service statuses in the Directive regime.
    pub repeated_status: bool,
    /// Whether the procedure reached the purpose tables.
    pub basis: Basis,
    /// Error from service matching or the qualification procedure.
    pub failure: Option<Failure>,
    qualifiers: [decision::Qualifiers; 3],
}

/// The service, QC and QSCD inputs for the existing applicability process.
/// Both independent histories remain available to the reporting layer.
pub struct Determination<'a, W: Work> {
    /// Evaluation for the final best-signature-time.
    pub requested: Evaluation<'a, W>,
    /// Evaluation at `NotBefore`, if a second pass was necessary.
    pub issuance: Option<Evaluation<'a, W>>,
    /// Selected original service identity at issuance.
    pub service: At<Service>,
    /// QC result for the queried certificate and time.
    pub qc: At<CertificatePurpose>,
    /// Device result for that same certificate and time.
    pub qscd: At<Device>,
    /// Failure of the comparison between the two runs or the path binding.
    pub failure: Option<Failure>,
    /// Unknown applicable device qualifier, when encountered.
    pub unknown_qualifier: Option<Object>,
}

/// Determine QC and QSCD for the final lookup returned by
/// [`super::qualified::Prepared::lookup`]. The list and certificate
/// facts must belong to the same pinned operation as the selected path.
/// Equal instants share a single evaluation. No signature validation is
/// repeated and neither path catalogue is used as a fallback for the other.
///
/// # Errors
/// Returns resource refusal. Procedure failures remain in the result.
pub fn determine<'a, W: Work>(
    list: &'a List<'a>,
    facts: &Facts<'_>,
    lookup: Lookup,
    work: &W,
) -> Result<Determination<'a, W>, MemoryError> {
    let time = lookup.best_signature_time;
    let certificate = facts.certificate;
    let requested = decision::evaluate(list, facts, time, work)?;
    let issuance = if time == facts.not_before
        || requested.failure.is_some()
        || requested.basis != Basis::Tables
    {
        None
    } else {
        Some(decision::evaluate(list, facts, facts.not_before, work)?)
    };
    let previous = issuance.as_ref().unwrap_or(&requested);
    let mut service = if previous.services.time == facts.not_before {
        previous.services.select(lookup.path, work)?
    } else {
        At {
            certificate,
            time: facts.not_before,
            result: if requested.basis == Basis::NoConfirmation {
                Process::Missing
            } else {
                Process::NotEvaluated
            },
        }
    };
    let mut failure = requested.failure.or(previous.failure);
    if lookup.certificate != certificate || lookup.not_before != facts.not_before {
        failure = failure.or(Some(Failure::Path));
        service.result = Process::Missing;
    } else if requested.checks != previous.checks
        || previous.basis == Basis::NoConfirmation && requested.basis != Basis::NoConfirmation
    {
        failure = failure.or(Some(Failure::ChangedResults));
    } else if failure.is_none() && requested.basis == Basis::Tables {
        let selected = if issuance.is_some() {
            requested.services.select(lookup.path, work)?.result
        } else {
            service.result
        };
        if !matches!(service.result, Process::Passed(_)) || selected != service.result {
            failure = Some(Failure::Path);
            if selected != service.result {
                service.result = Process::ConflictingHistory;
            }
        }
    }
    let qc = if failure.is_some() {
        Process::Failed
    } else {
        let purpose = decision::purpose(requested.checks);
        if requested.checks.contains(&Check::Indeterminate) || previous.warns() {
            Process::PassedWithWarning(purpose)
        } else {
            Process::Passed(purpose)
        }
    };
    let mut unknown_qualifier = None;
    let qscd = if failure.is_some() {
        Process::Failed
    } else {
        decision::device(&requested, facts, &mut unknown_qualifier, work)?
    };
    Ok(Determination {
        requested,
        issuance,
        service,
        failure,
        unknown_qualifier,
        qc: At {
            certificate,
            time,
            result: qc,
        },
        qscd: At {
            certificate,
            time,
            result: qscd,
        },
    })
}

impl<W: Work> Evaluation<'_, W> {
    fn warns(&self) -> bool {
        self.multiple_types
            || self.inconsistent != 0
            || self.missing_type != 0
            || self.repeated_status
            || self.checks.contains(&Check::Indeterminate)
    }
}
