//! Validation object identity and reference mapping for ETSI TS 119 102-2
//! V1.4.1 clause 4. The caller supplies established validation facts from
//! one immutable operation, including the objects used by nested reports.
//! <https://www.etsi.org/deliver/etsi_ts/119100_119199/11910202/01.04.01_60/ts_11910202v010401p.pdf>
//!
//! Identifiers are local to one report. Equal original bytes of the same
//! type share an object, but every source remains addressable. This is a
//! catalogue policy, not a prescribed ID spelling or a digest-based match.
//! XML, acquisition, cryptographic verification and disclosure are external.

mod mapping;
pub use mapping::{Status, revocation_reason, status, sub_indication};

use crate::{source::Location, validation::long_term::Decision};
use core::fmt;
use structured_asn1::memory::{HashWork, MemoryError, OwnedMap, OwnedVec, Work};
use structured_pkix::{crl::Reason, temporal::Instant};

/// Original occurrence. The caller assigns a distinct document identity
/// to each source and pins its generation and original node ordinal.
pub type Source = Location<usize, usize, usize>;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key(usize, usize, usize);

impl From<Source> for Key {
    fn from(source: Source) -> Self {
        Self(
            source.snapshot.document,
            source.snapshot.generation,
            source.node,
        )
    }
}

impl HashWork for Key {
    fn hash_work(&self) -> Result<u64, MemoryError> {
        Ok(3)
    }
}

/// One report-local identifier. Its display form is a valid XML ID and
/// can also be used verbatim in an IDREF or an ordered IDREFS list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Id {
    index: usize,
    signature: bool,
}

impl fmt::Display for Id {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(if self.signature { "sig" } else { "vo" })?;
        fmt::Display::fmt(&self.index, out)
    }
}

/// Recommended object types (§4.4.2) or an explicitly identified extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind<'a> {
    /// X.509 certificate.
    Certificate,
    /// Certificate revocation list.
    Crl,
    /// OCSP response.
    Ocsp,
    /// Timestamp.
    Timestamp,
    /// Evidence record.
    EvidenceRecord,
    /// Public key.
    PublicKey,
    /// Signed data.
    SignedData,
    /// Other validation material.
    Other,
    /// An additional caller-established type URI.
    Extension(&'a str),
}

impl<'a> Kind<'a> {
    /// Exact `ObjectType` URI, including the case of the registered names.
    #[must_use]
    pub const fn uri(self) -> &'a str {
        match self {
            Self::Certificate => "urn:etsi:019102:validationObject:certificate",
            Self::Crl => "urn:etsi:019102:validationObject:CRL",
            Self::Ocsp => "urn:etsi:019102:validationObject:OCSPResponse",
            Self::Timestamp => "urn:etsi:019102:validationObject:timestamp",
            Self::EvidenceRecord => "urn:etsi:019102:validationObject:evidencerecord",
            Self::PublicKey => "urn:etsi:019102:validationObject:publicKey",
            Self::SignedData => "urn:etsi:019102:validationObject:signedData",
            Self::Other => "urn:etsi:019102:validationObject:other",
            Self::Extension(uri) => uri,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Content<'a> {
    kind: Kind<'a>,
    bytes: &'a [u8],
}

impl HashWork for Content<'_> {
    fn hash_work(&self) -> Result<u64, MemoryError> {
        self.bytes
            .hash_work()?
            .checked_add(self.kind.uri().hash_work()?)
            .ok_or(MemoryError::WorkExceeded)
    }
}

/// A digest actually calculated during validation, with its algorithm URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digest<'a> {
    /// Algorithm URI.
    pub algorithm: &'a str,
    /// Original calculated digest, before base64 encoding.
    pub value: &'a [u8],
}

/// A representation of the exact same object (§4.4.5). The caller
/// establishes the relationship between the object, computed hashes
/// and retrieval URIs. The catalogue never fetches or recomputes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Representation<'a> {
    /// Original object bytes for direct inclusion.
    Direct(&'a [u8]),
    /// Original bytes to encode as base64 during presentation.
    Base64(&'a [u8]),
    /// A digest used in validation.
    Digest(Digest<'a>),
    /// An established retrieval URI.
    Uri(&'a str),
}

/// Origin of a proof of existence (§4.4.6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Derived during validation.
    Validation,
    /// Provided as input.
    Provided,
    /// Derived by policy.
    Policy,
}

impl Origin {
    /// The `TypeOfProof` URI.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Validation => "urn:etsi:019102:poetype:validation",
            Self::Provided => "urn:etsi:019102:poetype:provided",
            Self::Policy => "urn:etsi:019102:poetype:policy",
        }
    }
}

/// Original proof information, with an optional essential object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proof {
    /// UTC instant of the proof.
    pub time: Instant,
    /// How the proof was established.
    pub origin: Origin,
    /// Object essential to the proof, if identified.
    pub essential: Option<Source>,
}

/// A validation object occurrence, with all representations and proofs.
#[derive(Debug, Clone, Copy)]
pub struct Object<'a> {
    /// Original occurrence.
    pub source: Source,
    /// Object type.
    pub kind: Kind<'a>,
    /// The object is signed, allowing an embedded report or an algorithm
    /// association. This is an established fact, independent of validation.
    pub signed: bool,
    /// Nonempty sequence of representations.
    pub representations: &'a [Representation<'a>],
    /// Established proofs of existence in original order.
    pub proofs: &'a [Proof],
}

/// The identification element (§4.3.3), present as one unit.
#[derive(Debug, Clone, Copy)]
pub struct Identification<'a> {
    /// Digest of the data to be signed.
    pub dtbsr: Digest<'a>,
    /// Only the DTBSR was processed.
    pub hash_only: bool,
    /// Only the signer's document representation was processed.
    pub doc_hash_only: bool,
    /// Signature value, when available.
    pub value: Option<&'a [u8]>,
    /// Identifier supplied by the driving application.
    pub application_id: Option<&'a str>,
}

/// A signature and its completed validation (§4.3.3–4).
#[derive(Debug, Clone, Copy)]
pub struct Signature<'a> {
    /// Original signature identity, independent of the signature value.
    pub source: Source,
    /// Absent only for an unprocessable signature or a nested object report.
    pub identification: Option<Identification<'a>>,
    /// Final decision, with its reason and retry condition.
    pub decision: Decision,
    /// Additional sub-indications in report order.
    pub additional: &'a [crate::validation::SubIndication],
    /// Best-signature-time proof, when established.
    pub best: Option<Proof>,
    /// For an embedded validation report, the signed object being validated.
    pub nested_object: Option<Source>,
}

/// Role of an ordered reference group in clause 4.
#[derive(Debug, Clone, Copy)]
pub enum Role<'a> {
    /// Formal validation policy (§4.3.5).
    FormalPolicy,
    /// Signer's document (§4.3.7).
    Document,
    /// Signer's document representation (§4.3.7).
    DocumentRepresentation,
    /// Signature attribute object (§4.3.8).
    Attribute,
    /// Signer's certificate (§4.3.9).
    Signer,
    /// Trust anchor certificate or public key (§4.3.12.3).
    TrustAnchor,
    /// Signing certificate followed by intermediates and the anchor.
    Chain,
    /// Objects supporting a finding, including timestamps (§4.3.12.5).
    Related,
    /// Revoked certificate followed by the optional CRL or OCSP response.
    Revocation {
        /// Revocation instant in UTC.
        time: Instant,
        /// Stated reason, without inventing a default.
        reason: Option<Reason>,
    },
    /// Algorithm information for a signed object or signature (§4.3.12.7).
    Crypto {
        /// Algorithm URI selected by the validation process.
        algorithm: &'a str,
        /// Whether the algorithm and parameters were secure.
        secure: bool,
        /// End of the secure period, if established.
        not_after: Option<Instant>,
    },
    /// `XAdES` pointer document (§4.1.1.5).
    WhichDocument,
    /// `XAdES` pointer schema objects (§4.1.1.5).
    Schema,
    /// Objects and/or signatures covered by a proof (§4.4.7).
    Provision {
        /// UTC proof time.
        time: Instant,
    },
}

/// Original reference group, including the source of the association.
#[derive(Debug, Clone, Copy)]
pub struct Reference<'a> {
    /// Original signature or object providing the association.
    pub from: Source,
    /// The report field being mapped.
    pub role: Role<'a>,
    /// Ordered, nonempty original targets.
    pub targets: &'a [Source],
}

/// Resolved proof with a report-local essential object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedProof {
    /// UTC instant.
    pub time: Instant,
    /// Source of the proof.
    pub origin: Origin,
    /// Optional essential object ID.
    pub essential: Option<Id>,
}

/// One distinct validation object, in first occurrence order.
pub struct Entry<'a> {
    /// Report identifier.
    pub id: Id,
    /// First source and its representations.
    pub object: &'a Object<'a>,
    /// Earliest proof over all occurrences. Ties preserve input order.
    pub earliest: Option<MappedProof>,
}

/// A signature and its associated report evidence.
pub struct Signed<'a> {
    /// Unique report identifier. Only emit it as a `SignatureIdentifier`
    /// attribute if identification is present.
    pub id: Id,
    /// Original signature facts.
    pub signature: &'a Signature<'a>,
    /// Main and primary sub-indication mapping.
    pub status: Status,
    /// Mapped best-signature-time proof.
    pub best: Option<MappedProof>,
    /// Signed object for a nested report.
    pub nested_object: Option<Id>,
    has_revocation: bool,
    has_crypto: bool,
}

/// A resolved association. The targets retain order and multiplicity.
pub struct Link<'a> {
    /// Source identifier.
    pub from: Id,
    /// Original reference and its role.
    pub reference: &'a Reference<'a>,
    /// Slice of the report's flat target array.
    range: core::ops::Range<usize>,
}

/// A failed mapping produces no partially addressable report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A report must contain at least one top-level signature.
    MissingSignature,
    /// The same source was declared more than once.
    Duplicate(Source),
    /// Missing, empty or conflicting representation.
    Representation(Source),
    /// Missing or invalid signature identification data.
    Identification(Source),
    /// Reference to an unknown original source.
    Missing(Source),
    /// Reference to the wrong class of source.
    WrongType(Source),
    /// Empty or inconsistent reference group.
    InvalidReference(Source),
    /// Missing required revocation or cryptographic data.
    MissingEvidence(Source),
    /// Work or storage refusal.
    Resource(MemoryError),
}

impl From<MemoryError> for Error {
    fn from(cause: MemoryError) -> Self {
        Self::Resource(cause)
    }
}

/// Immutable catalogue. All arrays and the source index keep their storage
/// charges until drop. Input bytes and original evidence are borrowed.
pub struct Report<'a, W: Work> {
    objects: OwnedVec<Entry<'a>, W>,
    signatures: OwnedVec<Signed<'a>, W>,
    occurrences: OwnedVec<(&'a Object<'a>, Id), W>,
    links: OwnedVec<Link<'a>, W>,
    targets: OwnedVec<Id, W>,
    sources: OwnedMap<Key, Id, W>,
}

/// Build one report over a frozen set of original facts. The supplied work
/// covers the producing and current domains. No visible state changes on
/// failure. Nested reports use the same object catalogue as the main report.
///
/// # Errors
/// Rejects duplicate source declarations, missing or contradictory
/// representations, dangling or ill-typed references, missing mandatory
/// evidence and resource refusal.
pub fn build<'a, W: Work>(
    objects: &'a [Object<'a>],
    signatures: &'a [Signature<'a>],
    references: &'a [Reference<'a>],
    work: &W,
) -> Result<Report<'a, W>, Error> {
    let mut report = Report {
        objects: work.vector(),
        signatures: work.vector(),
        occurrences: work.vector(),
        links: work.vector(),
        targets: work.vector(),
        sources: work.map(),
    };
    report.occurrences.try_reserve_exact(objects.len())?;
    report.signatures.try_reserve_exact(signatures.len())?;
    report.links.try_reserve_exact(references.len())?;
    report.index_objects(objects, work)?;
    report.index_signatures(signatures, work)?;
    for &(object, id) in &*report.occurrences {
        work.charge_work(1)?;
        for &proof in object.proofs {
            let mapped = report.proof(proof, work)?;
            let entry = &mut report.objects[id.index];
            if entry.earliest.is_none_or(|old| mapped.time < old.time) {
                entry.earliest = Some(mapped);
            }
        }
    }
    report.resolve(references, work)?;
    Ok(report)
}

fn content<'a>(object: &Object<'a>, work: &impl Work) -> Result<Option<Content<'a>>, Error> {
    let invalid = Error::Representation(object.source);
    if object.kind.uri().is_empty() || object.representations.is_empty() {
        return Err(invalid);
    }
    let mut bytes: Option<&[u8]> = None;
    for &representation in object.representations {
        work.charge_work(1)?;
        match representation {
            Representation::Direct(value) | Representation::Base64(value) => {
                if let Some(first) = bytes {
                    work.charge_work(value.len() as u64)?;
                    if first != value {
                        return Err(invalid);
                    }
                } else {
                    bytes = Some(value);
                }
            }
            Representation::Digest(digest)
                if digest.algorithm.is_empty() || digest.value.is_empty() =>
            {
                return Err(invalid);
            }
            Representation::Uri("") => return Err(invalid),
            _ => {}
        }
    }
    Ok(bytes.map(|bytes| Content {
        kind: object.kind,
        bytes,
    }))
}

impl<'a, W: Work> Report<'a, W> {
    fn register(&mut self, source: Source, id: Id) -> Result<(), Error> {
        if self.sources.try_insert(source.into(), id)?.is_some() {
            return Err(Error::Duplicate(source));
        }
        Ok(())
    }

    fn index_objects(&mut self, objects: &'a [Object<'a>], work: &W) -> Result<(), Error> {
        let mut exact = work.map::<Content<'a>, Id>();
        for object in objects {
            work.charge_work(1)?;
            let key = content(object, work)?;
            let existing = match key {
                Some(key) => exact.get(&key, work)?.copied(),
                None => None,
            };
            let id = if let Some(id) = existing {
                if self.objects[id.index].object.signed != object.signed {
                    return Err(Error::Representation(object.source));
                }
                id
            } else {
                let id = Id {
                    index: self.objects.len(),
                    signature: false,
                };
                self.objects.try_push(Entry {
                    id,
                    object,
                    earliest: None,
                })?;
                if let Some(key) = key {
                    exact.try_insert(key, id)?;
                }
                id
            };
            self.register(object.source, id)?;
            self.occurrences.try_push((object, id))?;
        }
        Ok(())
    }

    fn index_signatures(&mut self, signatures: &'a [Signature<'a>], work: &W) -> Result<(), Error> {
        let mut top_level = false;
        for signature in signatures {
            work.charge_work(1)?;
            // §4.3.3.1 permits omission for FORMAT_FAILURE and for a
            // validation object report, but a present element needs DTBSR.
            // https://www.etsi.org/deliver/etsi_ts/119100_119199/11910202/01.04.01_60/ts_11910202v010401p.pdf#page=19
            let identified = match signature.identification {
                Some(identification) => {
                    !identification.dtbsr.algorithm.is_empty()
                        && !identification.dtbsr.value.is_empty()
                }
                None => {
                    signature.nested_object.is_some()
                        || signature.decision
                            == Decision::Finding(crate::validation::SubIndication::FormatFailure)
                }
            };
            if !identified {
                return Err(Error::Identification(signature.source));
            }
            let id = Id {
                index: self.signatures.len(),
                signature: true,
            };
            self.register(signature.source, id)?;
            let nested_object = signature
                .nested_object
                .map(|source| self.object_id(source, work))
                .transpose()?;
            if let Some(id) = nested_object
                && !self.objects[id.index].object.signed
            {
                return Err(Error::WrongType(signature.source));
            }
            top_level |= nested_object.is_none();
            let best = signature
                .best
                .map(|proof| self.proof(proof, work))
                .transpose()?;
            self.signatures.try_push(Signed {
                id,
                signature,
                best,
                nested_object,
                status: status(signature.decision, nested_object.is_some()),
                has_revocation: false,
                has_crypto: false,
            })?;
        }
        if !top_level {
            return Err(Error::MissingSignature);
        }
        Ok(())
    }

    fn require(&self, source: Source, work: &W) -> Result<Id, Error> {
        self.id(source, work)?.ok_or(Error::Missing(source))
    }

    fn object_id(&self, source: Source, work: &W) -> Result<Id, Error> {
        let id = self.require(source, work)?;
        if id.signature {
            return Err(Error::WrongType(source));
        }
        Ok(id)
    }

    fn proof(&self, proof: Proof, work: &W) -> Result<MappedProof, Error> {
        work.charge_work(1)?;
        Ok(MappedProof {
            time: proof.time,
            origin: proof.origin,
            essential: proof
                .essential
                .map(|source| self.object_id(source, work))
                .transpose()?,
        })
    }

    fn resolve(&mut self, references: &'a [Reference<'a>], work: &W) -> Result<(), Error> {
        for reference in references {
            work.charge_work(1)?;
            let from = self.require(reference.from, work)?;
            let count = reference.targets.len();
            let valid = match reference.role {
                Role::Provision { .. } => !from.signature && count > 0,
                Role::Chain => from.signature && count >= 2,
                Role::Revocation { .. } => from.signature && (1..=2).contains(&count),
                Role::Related | Role::Schema | Role::Attribute => from.signature && count > 0,
                Role::Crypto { algorithm, .. } => {
                    from.signature && count == 1 && !algorithm.is_empty()
                }
                _ => from.signature && count == 1,
            };
            if !valid {
                return Err(Error::InvalidReference(reference.from));
            }
            let start = self.targets.len();
            for (position, &source) in reference.targets.iter().enumerate() {
                let id = self.require(source, work)?;
                if !self.matches(reference.role, id, position, count) {
                    return Err(Error::WrongType(source));
                }
                self.targets.try_push(id)?;
            }
            match reference.role {
                Role::Revocation { .. } => self.signatures[from.index].has_revocation = true,
                Role::Crypto { secure: false, .. } => self.signatures[from.index].has_crypto = true,
                _ => {}
            }
            self.links.try_push(Link {
                from,
                reference,
                range: start..self.targets.len(),
            })?;
        }
        for signed in &*self.signatures {
            work.charge_work(1)?;
            if let Decision::Finding(sub) = signed.signature.decision {
                signed.require_evidence(sub)?;
            }
            for &sub in signed.signature.additional {
                work.charge_work(1)?;
                signed.require_evidence(sub)?;
            }
        }
        Ok(())
    }

    fn matches(&self, role: Role<'_>, id: Id, position: usize, count: usize) -> bool {
        if id.signature {
            return matches!(role, Role::Provision { .. })
                || (matches!(role, Role::Crypto { .. })
                    && self.signatures[id.index].signature.identification.is_some());
        }
        let object = self.objects[id.index].object;
        match role {
            Role::Signer => object.kind == Kind::Certificate,
            Role::TrustAnchor => matches!(object.kind, Kind::Certificate | Kind::PublicKey),
            Role::Chain => {
                object.kind == Kind::Certificate
                    || (position + 1 == count && object.kind == Kind::PublicKey)
            }
            Role::Revocation { .. } if position == 0 => object.kind == Kind::Certificate,
            Role::Revocation { .. } => matches!(object.kind, Kind::Crl | Kind::Ocsp),
            Role::Crypto { .. } => object.signed,
            Role::Document | Role::DocumentRepresentation | Role::WhichDocument => matches!(
                object.kind,
                Kind::SignedData | Kind::Other | Kind::Extension(_)
            ),
            Role::Related
            | Role::Attribute
            | Role::FormalPolicy
            | Role::Schema
            | Role::Provision { .. } => true,
        }
    }
}

impl Signed<'_> {
    fn require_evidence(&self, sub: crate::validation::SubIndication) -> Result<(), Error> {
        use crate::validation::SubIndication as Sub;
        // §4.3.12.6 and §4.3.12.7 require the relevant data when a
        // certificate was revoked or the algorithm constraints failed.
        // https://www.etsi.org/deliver/etsi_ts/119100_119199/11910202/01.04.01_60/ts_11910202v010401p.pdf#page=31
        let missing = match sub {
            Sub::Revoked | Sub::RevokedNoPoe | Sub::RevokedCaNoPoe => !self.has_revocation,
            Sub::CryptoConstraintsFailure => !self.has_crypto,
            _ => false,
        };
        if missing {
            return Err(Error::MissingEvidence(self.signature.source));
        }
        Ok(())
    }
}

impl<'a, W: Work> Report<'a, W> {
    /// Distinct objects in first occurrence order.
    #[must_use]
    pub fn objects(&self) -> &[Entry<'a>] {
        &self.objects
    }

    /// Every source, including repeated objects, with its mapped ID.
    #[must_use]
    pub fn occurrences(&self) -> &[(&'a Object<'a>, Id)] {
        &self.occurrences
    }

    /// Signatures in input order, including nested reports.
    #[must_use]
    pub fn signatures(&self) -> &[Signed<'a>] {
        &self.signatures
    }

    /// Reference groups in input order.
    #[must_use]
    pub fn links(&self) -> &[Link<'a>] {
        &self.links
    }

    /// Resolve a link by its ordinal in this report.
    #[must_use]
    pub fn targets(&self, link: usize) -> Option<&[Id]> {
        self.links
            .get(link)
            .map(|item| &self.targets[item.range.clone()])
    }

    /// Resolve a source under the current operation's work budget.
    pub fn id(&self, source: Source, work: &impl Work) -> Result<Option<Id>, MemoryError> {
        Ok(self.sources.get(&source.into(), work)?.copied())
    }
}
