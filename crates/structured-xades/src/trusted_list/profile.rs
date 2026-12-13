//! ETSI TS 119 612 V2.4.1 clauses B.1.0 and B.1.1 over original XML evidence.
//!
//! The caller selects the signature and the XML owner supplies its completed
//! verification facts. Operator trust, cryptographic policy and Annex B.1.2
//! algorithm support are separate inputs to trusted-list acceptance.

use super::Element;
use crate::binding::{SignatureXml, Status};
use crate::certificate::Checked;
use crate::container::{DS, XADES};
use crate::xml::{Access, AccessError, ChildError, Name, Snapshot, Xml};
use structured_asn1::memory::Work;
use structured_ltv::source::Location;
use structured_pkix::Certificate;

const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const DS11: &str = "http://www.w3.org/2009/xmldsig11#";

/// Original document node and its root element, under one XML snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DocumentRoot<N> {
    /// The document node identified by a resolved empty URI.
    pub document: N,
    /// The document's actual root element, even if the selected TSL is nested.
    pub element: N,
}

/// XML-owner result for one original child of `X509Data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyInfoValue {
    /// No public-key or SKI value here, for example an issuer/serial hint.
    Unrelated,
    /// The original certificate, SKI or key material agrees with the candidate.
    Matches,
    /// The original value was read and contradicts the candidate.
    Mismatch,
    /// The original value could not be verified against the candidate.
    Unchecked,
}

/// Additional facts from the same verifier and original document as [`SignatureXml`].
///
/// The owner rejects foreign or stale identities before access and spends the
/// current execution under source constraints. It must not infer coverage from
/// transform names, select a different signature, or rerun verification.
pub trait ProfileXml: SignatureXml {
    /// Return the original document's root identities without reparsing.
    fn document_root<W: Work>(
        &self,
        snapshot: Snapshot<Self::Document, Self::Generation>,
        execution: &W,
    ) -> Result<DocumentRoot<Self::Id>, Self::Error>;

    /// Report existing expanded-element coverage except for the exact owning
    /// signature and comments. Return false for arbitrary transformed bytes,
    /// an unchecked reference, or otherwise unavailable coverage.
    ///
    /// The reference must be the same direct `SignedInfo` occurrence returned
    /// from `reference` for this signature. Its digest outcome is checked separately.
    fn enveloped_coverage<W: Work>(
        &self,
        snapshot: Snapshot<Self::Document, Self::Generation>,
        signature: Self::Id,
        reference: Self::Id,
        execution: &W,
    ) -> Result<bool, Self::Error>;

    /// Use the original XML key/SKI reader to compare a direct `X509Data` child
    /// with the certificate checked for this signature. Agreement requires the
    /// actual written value, never just the selected verification key or trust.
    /// Unsupported written key forms return `Unchecked`; resource and XML
    /// processing failures retain their original types. Join the certificate's
    /// producing execution with the current operation before reading its data.
    /// No lookup is performed.
    fn key_info_value<W: Work>(
        &self,
        snapshot: Snapshot<Self::Document, Self::Generation>,
        node: Self::Id,
        certificate: &Certificate<'_>,
        execution: &W,
    ) -> Result<KeyInfoValue, Self::Error>;
}

/// Why an original container cannot be used to read the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Structure {
    /// The proposed list element has a different expanded name.
    List,
    /// The selected Signature is not a direct child of the list.
    Signature,
    /// The selected Signature does not have exactly one direct `SignedInfo`.
    SignedInfo,
    /// More than one direct `KeyInfo` occurs in the selected Signature.
    KeyInfo,
    /// The adapter's direct reference ordinal names a different original node.
    ReferenceIdentity,
}

/// A terminal processing refusal, separate from a negative completed check.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error<E, N> {
    /// Original XML, snapshot or resource failure.
    Access(AccessError<E, N>),
    /// Unexpected text in an element-only container.
    Child(ChildError<E, N>),
    /// Required original structure or adapter identity failed.
    Structure {
        /// Original node where the problem was located.
        node: N,
        /// The failed requirement.
        kind: Structure,
    },
}

/// Best exact-target reference fact, in original `SignedInfo` order within each outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reference<N> {
    /// No original direct reference resolved to the selected list element.
    Missing,
    /// An exact-target reference wrote different transform syntax.
    Transforms(N),
    /// An exact-target reference uses the mandated ordered transforms.
    Match {
        /// Original checked Reference.
        node: N,
        /// Original digest outcome, separate from written transforms.
        status: Status,
        /// The original operation retained the required enveloped coverage.
        enveloped: bool,
    },
}

/// Binding of the scheme operator's `XAdES` identifier and written `KeyInfo` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Operator<N> {
    /// No checked `SigningCertificateV2` evidence was supplied.
    Unchecked,
    /// The supplied receipt does not identify this original signature/property.
    Foreign(N),
    /// The original certificate digest or selected-key association is unproven.
    Unbound(N),
    /// At least one original key or SKI value contradicts the checked certificate.
    KeyMismatch(N),
    /// At least one written key or SKI value has not been compared.
    KeyUnchecked(N),
    /// The original `SigningCertificateV2` and relevant keying values agree.
    Bound(N),
}

/// Located Annex B facts for exactly one selected signature.
#[derive(Debug)]
pub struct Report<N, D, G> {
    list: Location<N, D, G>,
    signature: N,
    signed_info: N,
    signature_status: Status,
    exclusive: bool,
    reference: Reference<N>,
    operator: Operator<N>,
}

impl<N: Copy, D: Copy, G: Copy> Report<N, D, G> {
    /// Exact list and original XML generation.
    #[must_use]
    pub const fn list(&self) -> Location<N, D, G> {
        self.list
    }
    /// Exact selected original Signature.
    #[must_use]
    pub const fn signature(&self) -> N {
        self.signature
    }
    /// Original `SignedInfo` whose method and references were inspected.
    #[must_use]
    pub const fn signed_info(&self) -> N {
        self.signed_info
    }
    /// Original `XMLDSig` verification status, separate from trust and profile.
    #[must_use]
    pub const fn signature_status(&self) -> Status {
        self.signature_status
    }
    /// Whether exactly one original `SignedInfo` method names exclusive C14N.
    #[must_use]
    pub const fn exclusive_signed_info(&self) -> bool {
        self.exclusive
    }
    /// Best original exact-target reference and its digest/coverage evidence.
    #[must_use]
    pub const fn reference(&self) -> Reference<N> {
        self.reference
    }
    /// Independent Annex B.1.1 certificate binding result.
    #[must_use]
    pub const fn operator(&self) -> Operator<N> {
        self.operator
    }
    /// The original structure and target meet the B.1.0 requirements.
    #[must_use]
    pub const fn matches_b_1_0(&self) -> bool {
        self.exclusive && matches!(self.reference, Reference::Match { .. })
    }
    /// The list reference supplies usable content coverage once this same
    /// signature is separately authorized by the caller. This is not a claim
    /// that the operator is trusted or that the Annex B.1.1 binding passed.
    #[must_use]
    pub const fn has_usable_coverage(&self) -> bool {
        matches!(self.signature_status, Status::Valid)
            && matches!(
                self.reference,
                Reference::Match {
                    status: Status::Valid,
                    enveloped: true,
                    ..
                }
            )
    }
}

type ProfileError<X> = Error<<X as Xml>::Error, <X as Xml>::Id>;
type ProfileResult<T, X> = Result<T, ProfileError<X>>;
/// A profile report using the original XML adapter's identity types.
pub type Evidence<X> = Report<<X as Xml>::Id, <X as Xml>::Document, <X as Xml>::Generation>;

/// Check the exact selected Annex B signature against the original list element.
///
/// Supply caller-constrained original/current Work. Passing a checked `XAdES`
/// certificate receipt reuses its digest and original verification-key result.
/// A caller doing B.1.0 inspection only may omit that receipt and will receive
/// `Operator::Unchecked`. This check never authorizes the list signer.
pub fn check<X: ProfileXml, W: Work>(
    access: &Access<'_, X, W>,
    root: X::Id,
    signature: X::Id,
    operator: Option<&Checked<'_, '_, X>>,
) -> Result<Evidence<X>, ProfileError<X>> {
    let profile = Profile { access, signature };
    if !access
        .has_name(root, Element::TrustServiceStatusList.name())
        .map_err(Error::Access)?
    {
        return Err(structure(root, Structure::List));
    }
    profile.require_direct_signature(root)?;
    let (signed_info, key_info) = profile.signature_children()?;
    let signature_status = access
        .query(signature, |xml, snapshot, work| {
            xml.signature_status(snapshot, signature, work)
        })
        .map_err(Error::Access)?;
    let (exclusive, reference) = profile.signed_info(root, signed_info)?;
    let operator = profile.operator(key_info, operator)?;
    Ok(Report {
        list: Location {
            snapshot: access.snapshot(),
            node: root,
        },
        signature,
        signed_info,
        signature_status,
        exclusive,
        reference,
        operator,
    })
}

struct Profile<'a, 'xml, X: Xml, W: Work> {
    access: &'a Access<'xml, X, W>,
    signature: X::Id,
}

impl<X: ProfileXml, W: Work> Profile<'_, '_, X, W> {
    fn require_direct_signature(&self, root: X::Id) -> Result<(), ProfileError<X>> {
        for node in self.access.children(root) {
            let node = node.map_err(Error::Child)?;
            if self.equal(node, self.signature)? && self.named(node, DS, "Signature")? {
                return Ok(());
            }
        }
        Err(structure(self.signature, Structure::Signature))
    }

    fn signature_children(&self) -> ProfileResult<(X::Id, Option<X::Id>), X> {
        let mut signed_info = None;
        let mut key_info = None;
        for child in self.access.children(self.signature) {
            let node = child.map_err(Error::Child)?;
            if self.named(node, DS, "SignedInfo")? {
                if signed_info.replace(node).is_some() {
                    return Err(structure(node, Structure::SignedInfo));
                }
            } else if self.named(node, DS, "KeyInfo")? && key_info.replace(node).is_some() {
                return Err(structure(node, Structure::KeyInfo));
            }
        }
        Ok((
            signed_info.ok_or(structure(self.signature, Structure::SignedInfo))?,
            key_info,
        ))
    }

    fn signed_info(
        &self,
        root: X::Id,
        signed_info: X::Id,
    ) -> Result<(bool, Reference<X::Id>), ProfileError<X>> {
        let count = self
            .access
            .query(self.signature, |xml, snapshot, work| {
                xml.reference_count(snapshot, self.signature, work)
            })
            .map_err(Error::Access)?;
        let mut ordinal = 0;
        let mut method = None;
        let mut duplicate_method = false;
        let mut best = Reference::Missing;
        for child in self.access.children(signed_info) {
            let node = child.map_err(Error::Child)?;
            if self.named(node, DS, "Reference")? {
                if ordinal < count && !covered(best) {
                    let reference = self.reference(root, node, ordinal)?;
                    if rank(reference) > rank(best) {
                        best = reference;
                    }
                }
                ordinal += 1;
            } else if self.named(node, DS, "CanonicalizationMethod")? {
                duplicate_method |= method.replace(node).is_some();
            }
        }
        if count > ordinal {
            return Err(structure(signed_info, Structure::ReferenceIdentity));
        }
        let exclusive = if duplicate_method {
            false
        } else if let Some(method) = method {
            self.algorithm(method, EXCLUSIVE)?
        } else {
            false
        };
        Ok((exclusive, best))
    }

    fn reference(
        &self,
        root: X::Id,
        node: X::Id,
        ordinal: usize,
    ) -> Result<Reference<X::Id>, ProfileError<X>> {
        let original = self
            .access
            .query(node, |xml, snapshot, work| {
                xml.reference(snapshot, self.signature, ordinal, work, |r| {
                    (r.node, r.target, r.status)
                })
            })
            .map_err(Error::Access)?;
        let (original_node, target, status) = original;
        if !self.equal(node, original_node)? {
            return Err(structure(node, Structure::ReferenceIdentity));
        }
        let Some(target) = target else {
            return Ok(Reference::Missing);
        };
        let fragment = self
            .access
            .attribute(node, unqualified("URI"), |value| {
                let Some(value) = value else {
                    return Ok(None);
                };
                // XMLDSig 1.1 §4.4.3 declares URI as XSD anyURI. For its empty
                // and fragment classes, XML whitespace trimming gives the
                // classification after the collapse facet, without copying.
                // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-URI
                // https://www.w3.org/TR/2004/REC-xmlschema-2-20041028/#rf-whiteSpace
                let value = self.access.trim_xml_whitespace(value)?;
                Ok(match value {
                    "" => Some(false),
                    value if value.starts_with('#') => Some(true),
                    _ => None,
                })
            })
            .map_err(Error::Access)?
            .map_err(|cause| Error::Access(AccessError::Resource { node, cause }))?;
        let Some(fragment) = fragment else {
            return Ok(Reference::Missing);
        };
        let exact = if fragment && self.equal(root, target)? {
            true
        } else {
            // XMLDSig 1.1 §§4.4.3.2–3 covers the original document for a null
            // URI or a document XPointer. Use the actual resolved node and
            // require the list to be that document's root element.
            // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-URI
            let original = self
                .access
                .query(root, |xml, snapshot, work| {
                    xml.document_root(snapshot, work)
                })
                .map_err(Error::Access)?;
            self.equal(target, original.document)? && self.equal(root, original.element)?
        };
        if !exact {
            return Ok(Reference::Missing);
        }
        if !self.transforms(node)? {
            return Ok(Reference::Transforms(node));
        }
        let enveloped = status == Status::Valid
            && self
                .access
                .query(node, |xml, snapshot, work| {
                    xml.enveloped_coverage(snapshot, self.signature, node, work)
                })
                .map_err(Error::Access)?;
        Ok(Reference::Match {
            node,
            status,
            enveloped,
        })
    }

    fn transforms(&self, reference: X::Id) -> Result<bool, ProfileError<X>> {
        // TS 119 612 V2.4.1 B.1.0(2): one explicit Transforms with exactly
        // enveloped-signature then exclusive C14N. Implicit C14N is insufficient.
        // https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/02.04.01_60/ts_119612v020401p.pdf#page=57
        let mut transforms = None;
        for child in self.access.children(reference) {
            let node = child.map_err(Error::Child)?;
            if self.named(node, DS, "Transforms")? && transforms.replace(node).is_some() {
                return Ok(false);
            }
        }
        let Some(transforms) = transforms else {
            return Ok(false);
        };
        let mut children = self.access.children(transforms);
        for algorithm in [ENVELOPED, EXCLUSIVE] {
            let Some(child) = children.next() else {
                return Ok(false);
            };
            let node = child.map_err(Error::Child)?;
            if !self.named(node, DS, "Transform")? || !self.algorithm(node, algorithm)? {
                return Ok(false);
            }
        }
        Ok(children.next().transpose().map_err(Error::Child)?.is_none())
    }

    fn operator(
        &self,
        key_info: Option<X::Id>,
        receipt: Option<&Checked<'_, '_, X>>,
    ) -> Result<Operator<X::Id>, ProfileError<X>> {
        let Some(receipt) = receipt else {
            return Ok(Operator::Unchecked);
        };
        let reference = receipt.reference();
        let node = reference.node();
        if reference.snapshot() != self.access.snapshot()
            || !self.equal(reference.signature(), self.signature)?
            || !self.named(node, XADES, "SigningCertificateV2")?
        {
            return Ok(Operator::Foreign(node));
        }
        if !receipt.is_bound() {
            return Ok(Operator::Unbound(node));
        }
        let Some(key_info) = key_info else {
            return Ok(Operator::Bound(node));
        };
        let mut unchecked = None;
        for child in self.access.children(key_info) {
            let data = child.map_err(Error::Child)?;
            if !self.named(data, DS, "X509Data")? {
                continue;
            }
            for entry in self.access.children(data) {
                let entry = entry.map_err(Error::Child)?;
                // B.1.1 requires consistency of written SKI or key material.
                // Unknown extensions remain the XML owner's classification.
                let value = self
                    .access
                    .query(entry, |xml, snapshot, work| {
                        xml.key_info_value(snapshot, entry, receipt.certificate(), work)
                    })
                    .map_err(Error::Access)?;
                match value {
                    KeyInfoValue::Mismatch => return Ok(Operator::KeyMismatch(entry)),
                    KeyInfoValue::Unchecked => {
                        unchecked.get_or_insert(entry);
                    }
                    KeyInfoValue::Matches => {}
                    KeyInfoValue::Unrelated => {
                        if self.named(entry, DS, "X509SKI")?
                            || self.named(entry, DS, "X509Certificate")?
                            || self.named(entry, DS, "KeyValue")?
                            || self.named(entry, DS11, "DEREncodedKeyValue")?
                        {
                            unchecked.get_or_insert(entry);
                        }
                    }
                }
            }
        }
        Ok(unchecked.map_or(Operator::Bound(node), Operator::KeyUnchecked))
    }

    fn named(&self, node: X::Id, namespace: &str, local: &str) -> Result<bool, ProfileError<X>> {
        self.access
            .has_name(node, Name { namespace, local })
            .map_err(Error::Access)
    }

    fn equal(&self, left: X::Id, right: X::Id) -> Result<bool, ProfileError<X>> {
        self.access
            .equal_id(left, right)
            .map_err(|cause| Error::Access(AccessError::Resource { node: left, cause }))
    }

    fn algorithm(&self, node: X::Id, expected: &str) -> Result<bool, ProfileError<X>> {
        let compared = self
            .access
            .attribute(node, unqualified("Algorithm"), |value| {
                if let Some(value) = value {
                    // XML Schema anyURI whitespace collapse can only match this
                    // fixed URI when no interior XML whitespace remains.
                    self.access
                        .equal(self.access.trim_xml_whitespace(value)?, expected)
                } else {
                    Ok(false)
                }
            })
            .map_err(Error::Access)?;
        compared.map_err(|cause| Error::Access(AccessError::Resource { node, cause }))
    }
}

const fn rank<N: Copy>(reference: Reference<N>) -> u8 {
    match reference {
        Reference::Missing => 0,
        Reference::Transforms(_) => 1,
        Reference::Match {
            status: Status::Valid,
            enveloped: true,
            ..
        } => 4,
        Reference::Match {
            status: Status::Valid,
            ..
        } => 3,
        Reference::Match { .. } => 2,
    }
}

const fn covered<N: Copy>(reference: Reference<N>) -> bool {
    matches!(
        reference,
        Reference::Match {
            status: Status::Valid,
            enveloped: true,
            ..
        }
    )
}

fn structure<E, N>(node: N, kind: Structure) -> Error<E, N> {
    Error::Structure { node, kind }
}

const fn unqualified(local: &str) -> Name<'_> {
    Name {
        namespace: "",
        local,
    }
}
