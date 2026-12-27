//! Binding an authenticated delta to an authenticated complete CRL.

use super::{
    Authenticated, CertificateList, EntryLookup, EntryScan, Reason, RevocationTarget,
    RevokedCertificate,
};
use crate::error::{Error, ErrorCode, Located, Result};
use crate::extension::Extension;
use crate::identifier::AuthorityKeyIdentifier;
use core::cmp::Ordering;
use structured_asn1::memory::Work;
use structured_asn1::{Integer, Oid, Span};

/// Borrowed, lazily validated fields for repeatedly pairing one original CRL.
/// A reuse with another CRL discards the cached fields. Pair-specific checks
/// still run with the current operation and original producing ceilings.
#[derive(Debug, Default)]
pub struct DeltaMetadata<'r, 'a> {
    original: Option<&'r CertificateList<'a>>,
    minimum: Option<Integer<'a>>,
    number: Option<Integer<'a>>,
    authority_checked: bool,
}

impl<'r, 'a> DeltaMetadata<'r, 'a> {
    fn bind_source(&mut self, source: &'r CertificateList<'a>) {
        if self
            .original
            .is_none_or(|original| !core::ptr::eq(original, source))
        {
            *self = Self {
                original: Some(source),
                ..Self::default()
            };
        }
    }

    fn number(
        cached: &mut Option<Integer<'a>>,
        extension: &Extension<'a>,
        execution: &impl Work,
    ) -> Result<Integer<'a>> {
        if let Some(value) = *cached {
            execution
                .charge_work_from([extension.parser(); 2], 1)
                .map_err(|cause| {
                    Error::resource(cause, "extensions.cRLNumber", extension.span().start)
                })?;
            return Ok(value);
        }
        let value = number(extension, execution)?;
        *cached = Some(value);
        Ok(value)
    }

    fn authority(&mut self, extension: &Extension<'a>, execution: &impl Work) -> Result<()> {
        const FIELD: &str = "extensions.authorityKeyIdentifier.keyIdentifier";
        if self.authority_checked {
            return execution
                .charge_work_from([extension.parser(); 2], 1)
                .map_err(|cause| Error::resource(cause, FIELD, extension.span().start));
        }
        // RFC 5280 §5.2.1 requires the keyIdentifier method for CRLs.
        if AuthorityKeyIdentifier::read(extension, execution)?
            .key_id()
            .is_none()
        {
            return Err(Error::new(
                ErrorCode::MissingField,
                FIELD,
                extension.span().start,
            ));
        }
        self.authority_checked = true;
        Ok(())
    }
}

/// Required metadata that was absent, rather than a mismatched value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingDeltaField {
    /// Complete CRL does not carry a CRL number.
    BaseNumber,
    /// Delta does not carry a CRL number.
    DeltaNumber,
    /// Candidate delta does not carry a deltaCRLIndicator.
    Indicator,
    /// Complete CRL omits the authority key identifier required by its profile.
    BaseAuthorityIdentifier,
    /// Delta omits the authority key identifier required by its profile.
    DeltaAuthorityIdentifier,
}

/// Why two authenticated lists cannot form a complete-plus-delta pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaFailure {
    /// The proposed base is itself a delta.
    BaseIsDelta,
    /// The CRLs name different issuing authorities.
    Issuer,
    /// Original public keys or their effective parameters differ.
    SigningKey,
    /// Issuing distribution point encodings differ, including presence.
    Scope,
    /// Base number precedes the delta's minimum base.
    BaseTooOld,
    /// Delta number is not strictly greater than the complete CRL number.
    NumberOrder,
    /// An extension's criticality contradicts its specified role.
    Criticality,
    /// Complete validated AKI payloads differ, including optional fields.
    AuthorityIdentifier,
}

/// Authenticated source pair bound according to RFC 5280 §§5.2.4/6.3.3(c). Entries,
/// freshness and critical demands still require interpretation before status.
#[derive(Debug, Clone, Copy)]
pub struct BoundDelta<'b, 'r, 'a> {
    base: &'b Authenticated<'r, 'a>,
    delta: &'b Authenticated<'r, 'a>,
    delta_number: Integer<'a>,
    minimum: Integer<'a>,
}

/// Source of an entry in combined evidence; original ranges remain untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryOrigin {
    /// The authenticated complete CRL.
    Complete,
    /// The authenticated delta CRL.
    Delta,
}

/// Delta-first entry interpretation, without freshness or coverage claims.
#[derive(Debug)]
pub enum CombinedEntry<'r, 'a> {
    /// Neither source lists this issuer/serial. This alone is not non-revocation.
    Absent,
    /// The selected original entry states revocation.
    Revoked {
        /// Source whose entry takes effect.
        origin: EntryOrigin,
        /// Original entry, including date and deferred metadata.
        entry: &'r RevokedCertificate<'a>,
        /// Encoded reason or the normative unspecified default.
        reason: Reason,
    },
    /// Delta removes the entry. Full reason coverage is still required.
    Removed {
        /// Original delta removal entry.
        entry: &'r RevokedCertificate<'a>,
    },
    /// One source contains ambiguous repeated identity.
    Conflict {
        /// Source containing both entries.
        origin: EntryOrigin,
        /// Earlier original entry.
        first: &'r RevokedCertificate<'a>,
        /// Later original entry.
        second: &'r RevokedCertificate<'a>,
    },
    /// A critical demand anywhere prevents using this source pair.
    Unsupported {
        /// Source whose critical demand is not understood.
        origin: EntryOrigin,
        /// Demand identifier, preserved as borrowed source bytes.
        kind: Oid<'a>,
        /// Original demand location.
        span: Span,
    },
}

impl<'b, 'r, 'a> BoundDelta<'b, 'r, 'a> {
    /// The validated `BaseCRLNumber` from the delta indicator, without rereading
    /// the extension. The selected complete CRL may have a larger number.
    #[must_use]
    pub fn base_number(self) -> Integer<'a> {
        self.minimum
    }

    /// Compare the already validated delta CRL numbers without rereading them.
    /// Numeric order establishes supersession only within the same issuer and
    /// scope (RFC 5280 §5.2.3); applicability and selection remain with the caller.
    /// <https://www.rfc-editor.org/rfc/rfc5280#section-5.2.3>
    ///
    /// Both delta producers and all current work ceilings fund the comparison,
    /// with one aggregate bill and no allocation. A resource refusal is located
    /// at this delta CRL's original start. Binding performs no extra comparison.
    pub fn compare_delta_number<W: Work>(
        self,
        other: BoundDelta<'_, '_, '_>,
        execution: &W,
    ) -> Result<Ordering> {
        const FIELD: &str = "certificateList.deltaNumberOrder";
        let at = self.delta.crl().span().start;
        let left = self.delta_number.as_bytes();
        let right = other.delta_number.as_bytes();
        // Pay for sign-octet inspection as well as magnitude comparison before
        // examining either number. A current foreign source must not be replaced.
        let work = comparison_work(left.len().max(right.len()), FIELD, at)?;
        self.delta
            .crl()
            .signature_algorithm()
            .execution_origin()
            .charge_work_with(
                other.delta.crl().signature_algorithm().execution_origin(),
                execution,
                work,
            )
            .map_err(|reason| Error::resource(reason, FIELD, at))?;
        Ok(compare_magnitudes(magnitude(left), magnitude(right)))
    }

    /// Apply RFC5280 §6.3.3(i)–(k) over original authenticated sources.
    /// Each source is scanned independently so indirect issuer state never
    /// leaks between lists. Critical demands and conflicting duplicates are
    /// checked in both sources before selecting a delta override.
    /// <https://www.rfc-editor.org/rfc/rfc5280#section-6.3.3>
    pub fn entry<'t, T: RevocationTarget<'t>, W: Work>(
        self,
        target: &T,
        execution: &W,
    ) -> Result<CombinedEntry<'r, 'a>> {
        let base = match usable(self.base.entry(target, execution)?, EntryOrigin::Complete) {
            Ok(entry) => entry,
            Err(refusal) => return Ok(refusal),
        };
        Self::combine(base, self.delta.entry(target, execution)?, execution)
    }

    /// Applies the pair to one immutable certificate while reusing completed
    /// searches for these exact lists and target. Foreign scans are ignored.
    /// An unusable base can decide the pair before the delta is searched.
    pub fn entry_reusing<'t, W: Work>(
        self,
        target: &'t crate::Certificate<'a>,
        base: &mut Option<EntryScan<'t, 'r, 'a>>,
        delta: &mut Option<EntryScan<'t, 'r, 'a>>,
        execution: &W,
    ) -> Result<CombinedEntry<'r, 'a>> {
        let base = match usable(
            self.base.reuse_scan(target, base, execution)?,
            EntryOrigin::Complete,
        ) {
            Ok(entry) => entry,
            Err(refusal) => return Ok(refusal),
        };
        Self::combine(
            base,
            self.delta.reuse_scan(target, delta, execution)?,
            execution,
        )
    }

    fn combine<W: Work>(
        base: Option<&'r RevokedCertificate<'a>>,
        delta: EntryLookup<'r, 'a>,
        execution: &W,
    ) -> Result<CombinedEntry<'r, 'a>> {
        let delta = match usable(delta, EntryOrigin::Delta) {
            Ok(entry) => entry,
            Err(refusal) => return Ok(refusal),
        };
        let (origin, entry) = match (base, delta) {
            (_, Some(entry)) => (EntryOrigin::Delta, entry),
            (Some(entry), None) => (EntryOrigin::Complete, entry),
            (None, None) => return Ok(CombinedEntry::Absent),
        };
        let reason = entry.reason(execution)?.unwrap_or(Reason::Unspecified);
        // RFC5280 §5.2.4 permits removal even when this base lacked a hold
        // entry (intervening hold changes or expiration). Do not invent a
        // certificateHold prerequisite or reuse the base entry after removal.
        Ok(if reason == Reason::RemoveFromCrl {
            CombinedEntry::Removed { entry }
        } else {
            CombinedEntry::Revoked {
                origin,
                entry,
                reason,
            }
        })
    }
    /// Complete source CRL, not a serialized reconstructed list.
    #[must_use]
    pub fn base(self) -> &'b Authenticated<'r, 'a> {
        self.base
    }
    /// Delta source CRL, whose update times govern the combined list.
    #[must_use]
    pub fn delta(self) -> &'b Authenticated<'r, 'a> {
        self.delta
    }
}

fn usable<'r, 'a>(
    lookup: EntryLookup<'r, 'a>,
    origin: EntryOrigin,
) -> core::result::Result<Option<&'r RevokedCertificate<'a>>, CombinedEntry<'r, 'a>> {
    match lookup {
        EntryLookup::Conflict { first, second } => Err(CombinedEntry::Conflict {
            origin,
            first,
            second,
        }),
        EntryLookup::Unsupported { kind, span } => {
            Err(CombinedEntry::Unsupported { origin, kind, span })
        }
        EntryLookup::Absent => Ok(None),
        EntryLookup::Found(entry) => Ok(Some(entry)),
    }
}

/// Binding outcome, independent of processing/resource failures.
#[derive(Debug)]
pub enum DeltaBinding<'b, 'r, 'a> {
    /// Issuer, effective signing key, scope and numbers are bound.
    Bound(BoundDelta<'b, 'r, 'a>),
    /// Required metadata is missing.
    Missing(MissingDeltaField),
    /// Metadata establishes that this pair cannot be combined.
    Rejected(DeltaFailure),
}

impl<'r, 'a> Authenticated<'r, 'a> {
    /// Bind a candidate delta to this complete CRL without copying entries.
    /// The caller supplies both issuer paths' same-anchor trust provenance.
    /// Each comparison and lazy read uses the current execution account.
    pub fn bind_delta<'b, W: Work>(
        &'b self,
        delta: &'b Self,
        execution: &W,
    ) -> Result<DeltaBinding<'b, 'r, 'a>> {
        self.bind_delta_reusing(
            delta,
            &mut DeltaMetadata::default(),
            &mut DeltaMetadata::default(),
            execution,
        )
    }

    /// Bind a pair while reusing lazily decoded metadata from prior pairs.
    /// Each cache stays tied to its exact original CRL. Cached lookups still
    /// charge the producing and current ceilings. Pair failures and their
    /// ordering follow [`Self::bind_delta`].
    pub fn bind_delta_reusing<'b, W: Work>(
        &'b self,
        delta: &'b Self,
        base_metadata: &mut DeltaMetadata<'r, 'a>,
        delta_metadata: &mut DeltaMetadata<'r, 'a>,
        execution: &W,
    ) -> Result<DeltaBinding<'b, 'r, 'a>> {
        const FIELD: &str = "certificateList.deltaBinding";
        let at = delta.crl().span().start;
        let base = self.crl().tbs();
        let update = delta.crl().tbs();
        base_metadata.bind_source(self.crl());
        delta_metadata.bind_source(delta.crl());
        if base.delta_indicator(execution)?.is_some() {
            return Ok(DeltaBinding::Rejected(DeltaFailure::BaseIsDelta));
        }
        let Some(indicator) = update.delta_indicator(execution)? else {
            return Ok(DeltaBinding::Missing(MissingDeltaField::Indicator));
        };
        if !indicator.is_critical() {
            return Ok(DeltaBinding::Rejected(DeltaFailure::Criticality));
        }
        let minimum = DeltaMetadata::number(&mut delta_metadata.minimum, indicator, execution)?;
        let Some(base_number) = base.crl_number(execution)? else {
            return Ok(DeltaBinding::Missing(MissingDeltaField::BaseNumber));
        };
        let Some(delta_number) = update.crl_number(execution)? else {
            return Ok(DeltaBinding::Missing(MissingDeltaField::DeltaNumber));
        };
        if base_number.is_critical() || delta_number.is_critical() {
            return Ok(DeltaBinding::Rejected(DeltaFailure::Criticality));
        }
        let base_number = DeltaMetadata::number(&mut base_metadata.number, base_number, execution)?;
        let delta_number =
            DeltaMetadata::number(&mut delta_metadata.number, delta_number, execution)?;
        match authority_pair(
            (base, base_metadata),
            (update, delta_metadata),
            execution,
            at,
        )? {
            AuthorityMatch::Matched => (),
            AuthorityMatch::Missing(field) => return Ok(DeltaBinding::Missing(field)),
            AuthorityMatch::Rejected(reason) => return Ok(DeltaBinding::Rejected(reason)),
        }
        // RFC 5280 §5.2.4 conditions (a)-(d): same issuer, same signing key,
        // same scope, baseNumber >= BaseCRLNumber and < delta's CRL number.
        // https://www.rfc-editor.org/rfc/rfc5280#section-5.2.4
        if !self
            .crl()
            .tbs()
            .issuer()
            .matches(delta.crl().tbs().issuer(), execution)?
        {
            return Ok(DeltaBinding::Rejected(DeltaFailure::Issuer));
        }
        if !equal(
            self.key().key().as_bytes(),
            delta.key().key().as_bytes(),
            execution,
            FIELD,
            at,
        )? || !optional_equal(
            self.key().parameters(),
            delta.key().parameters(),
            execution,
            FIELD,
            at,
        )? {
            return Ok(DeltaBinding::Rejected(DeltaFailure::SigningKey));
        }
        let base_scope = base.distribution_point(execution)?;
        let delta_scope = update.distribution_point(execution)?;
        if base_scope.is_some_and(|extension| !extension.is_critical())
            || delta_scope.is_some_and(|extension| !extension.is_critical())
        {
            return Ok(DeltaBinding::Rejected(DeltaFailure::Criticality));
        }
        if !optional_equal(
            base_scope.map(|extension| extension.value()),
            delta_scope.map(|extension| extension.value()),
            execution,
            FIELD,
            at,
        )? {
            return Ok(DeltaBinding::Rejected(DeltaFailure::Scope));
        }
        if compare(base_number, minimum, execution, FIELD, at)? == Ordering::Less {
            return Ok(DeltaBinding::Rejected(DeltaFailure::BaseTooOld));
        }
        if compare(base_number, delta_number, execution, FIELD, at)? != Ordering::Less {
            return Ok(DeltaBinding::Rejected(DeltaFailure::NumberOrder));
        }
        Ok(DeltaBinding::Bound(BoundDelta {
            base: self,
            delta,
            delta_number,
            minimum,
        }))
    }
}

enum AuthorityMatch {
    Matched,
    Missing(MissingDeltaField),
    Rejected(DeltaFailure),
}

fn authority_pair<'a, W: Work>(
    (base, base_metadata): (&super::TbsCertList<'a>, &mut DeltaMetadata<'_, 'a>),
    (delta, delta_metadata): (&super::TbsCertList<'a>, &mut DeltaMetadata<'_, 'a>),
    execution: &W,
    at: u64,
) -> Result<AuthorityMatch> {
    let Some(base) = base.authority_identifier(execution)? else {
        return Ok(AuthorityMatch::Missing(
            MissingDeltaField::BaseAuthorityIdentifier,
        ));
    };
    let Some(delta) = delta.authority_identifier(execution)? else {
        return Ok(AuthorityMatch::Missing(
            MissingDeltaField::DeltaAuthorityIdentifier,
        ));
    };
    if base.is_critical() || delta.is_critical() {
        return Ok(AuthorityMatch::Rejected(DeltaFailure::Criticality));
    }
    base_metadata.authority(base, execution)?;
    delta_metadata.authority(delta, execution)?;
    // RFC5280 §6.3.3(c)(3) requires matching extensions. It does not define
    // additional DN/set equivalence here. Full validated DER-value equality
    // follows OpenSSL check_delta_base and Bouncy Castle PKIXCRLValidator;
    // optional field presence and order remain significant. Outer Extension
    // headers are not compared; criticality is checked independently above.
    // https://www.rfc-editor.org/rfc/rfc5280#section-6.3.3
    // https://github.com/openssl/openssl/blob/2506f1fc323b567b0e48a13b6069c7778077e55e/crypto/x509/x509_vfy.c#L1482
    Ok(
        if equal(
            base.value(),
            delta.value(),
            execution,
            "certificateList.deltaBinding",
            at,
        )? {
            AuthorityMatch::Matched
        } else {
            AuthorityMatch::Rejected(DeltaFailure::AuthorityIdentifier)
        },
    )
}

pub(super) fn number<'a, W: Work>(extension: &Extension<'a>, execution: &W) -> Result<Integer<'a>> {
    const FIELD: &str = "extensions.cRLNumber";
    let mut reader = extension.reader_scoped(execution).field(FIELD)?;
    let value = reader.read_integer().field(FIELD)?;
    super::end(&reader, FIELD, extension.span().start)?;
    if value.is_negative() {
        return Err(Error::new(
            ErrorCode::MalformedValue,
            FIELD,
            extension.span().start,
        ));
    }
    Ok(value)
}

fn compare(
    left: Integer<'_>,
    right: Integer<'_>,
    execution: &impl Work,
    field: &'static str,
    at: u64,
) -> Result<Ordering> {
    let left = magnitude(left.as_bytes());
    let right = magnitude(right.as_bytes());
    // DER INTEGER is minimal; a possible zero sign octet has no magnitude.
    admit(left.len().max(right.len()), execution, field, at)?;
    Ok(compare_magnitudes(left, right))
}

fn compare_magnitudes(left: &[u8], right: &[u8]) -> Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn magnitude(bytes: &[u8]) -> &[u8] {
    match bytes {
        [0, rest @ ..] => rest,
        all => all,
    }
}

fn optional_equal(
    left: Option<&[u8]>,
    right: Option<&[u8]>,
    execution: &impl Work,
    field: &'static str,
    at: u64,
) -> Result<bool> {
    execution
        .charge_work(1)
        .map_err(|reason| Error::resource(reason, field, at))?;
    match (left, right) {
        (Some(left), Some(right)) => equal(left, right, execution, field, at),
        (None, None) => Ok(true),
        _ => Ok(false),
    }
}

fn equal(
    left: &[u8],
    right: &[u8],
    execution: &impl Work,
    field: &'static str,
    at: u64,
) -> Result<bool> {
    admit(left.len().max(right.len()), execution, field, at)?;
    Ok(left == right)
}

fn admit(width: usize, execution: &impl Work, field: &'static str, at: u64) -> Result<()> {
    let work = comparison_work(width, field, at)?;
    execution
        .charge_work(work)
        .map_err(|reason| Error::resource(reason, field, at))
}

fn comparison_work(width: usize, field: &'static str, at: u64) -> Result<u64> {
    (width as u64)
        .checked_mul(2)
        .and_then(|n| n.checked_add(1))
        .ok_or_else(|| {
            Error::resource(
                structured_asn1::memory::MemoryError::WorkExceeded,
                field,
                at,
            )
        })
}
