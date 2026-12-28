//! Qualification trees from the authenticated trusted-list reader.
//!
//! ETSI TS 119 612 V2.4.1 §5.5.9.2 and Annex C:
//! <https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/02.04.01_60/ts_119612v020401p.pdf#page=45>.
//! The caller evaluates the conditions against a certificate and applies
//! the qualifiers of every matching element. An unknown condition is
//! retained, including under negation. Criticality belongs to the extension.

use super::{
    Attribute, AuthenticatedXml, Element, Event, Fact, ReadError, Value, events, key_usage_bit,
};
use crate::xml::{Access, Xml};
use structured_asn1::{
    ErrorCode, OwnedOid,
    memory::{MemoryError, OwnedText, OwnedVec, Work},
};
use structured_ltv::source::Location;

type Source<X> = Location<<X as Xml>::Id, <X as Xml>::Document, <X as Xml>::Generation>;

/// A single original qualification element. Child indices are local to
/// this element and precede their parent. The final condition is the root.
pub struct Qualification<X: Xml, W: Work> {
    /// Original element, including the authenticated document generation.
    pub source: Source<X>,
    /// Current service information or historical service instance.
    pub service: Source<X>,
    /// Containing extension.
    pub extension: Source<X>,
    /// Whether the extension must be understood in full.
    pub critical: bool,
    /// Qualifiers granted together, in original order.
    pub qualifiers: OwnedVec<Qualifier<X>, W>,
    /// Conditions in evaluation order.
    pub conditions: OwnedVec<Condition<X, W>, W>,
}

/// A qualifier and its original lexical URI.
pub struct Qualifier<X: Xml> {
    /// Original qualifier element.
    pub source: Source<X>,
    /// URI after XML whitespace trimming.
    pub uri: OwnedText,
}

/// One original condition with its source.
pub struct Condition<X: Xml, W: Work> {
    /// Original criterion, including any opaque criterion.
    pub source: Source<X>,
    /// The condition's meaning.
    pub predicate: Predicate<X, W>,
}

/// Matching rule on the immediate children of a criteria list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assertion {
    /// Every child matches.
    All,
    /// At least one child matches.
    AtLeastOne,
    /// No child matches.
    None,
}

/// All identifiers in a set are required, even under an enclosing
/// `atLeastOne` or `none` assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Set {
    /// Certificate policy identifiers.
    Policy,
    /// Extended key purposes.
    ExtendedKeyUsage,
    /// Subject DN attribute types.
    SubjectDnAttribute,
}

/// An original identifier and its interpretation.
pub struct Identifier<X: Xml> {
    /// Original Identifier element.
    pub source: Source<X>,
    /// Parsed OID or unrecognized lexical value.
    pub value: IdentifierValue,
}

/// A recognized numeric OID or an uninterpreted identifier.
pub enum IdentifierValue {
    /// Arbitrary-width ASN.1 object identifier.
    Oid(OwnedOid),
    /// Original lexical value, retained for the caller's diagnostics.
    Unsupported(OwnedText),
}

/// A certificate condition. Each extension criterion requires the relevant
/// extension to be present, including when all requested bits are clear.
pub enum Predicate<X: Xml, W: Work> {
    /// Immediate children in source order.
    List {
        /// The rule applied to those children.
        assertion: Assertion,
        /// Indices into this qualification's conditions.
        children: OwnedVec<usize, W>,
    },
    /// RFC 5280 bit numbers, with bit zero in the least significant position.
    /// Overlapping masks express a contradiction and match no certificate.
    KeyUsage {
        /// Bits required to be set.
        required: u16,
        /// Bits required to be clear.
        forbidden: u16,
    },
    /// One assertion requiring every identifier in the set.
    Identifiers {
        /// Certificate property being tested.
        kind: Set,
        /// Original identifiers, including repeats and unsupported spellings.
        values: OwnedVec<Identifier<X>, W>,
    },
    /// A scheme-specific criterion. Inspect its source to interpret it.
    Unknown,
}

/// Failure to project a condition. Resource errors from the XML owner
/// remain in the outer reader error.
#[derive(Debug)]
pub enum ProjectionError {
    /// Original budget or allocator refusal.
    Resource(MemoryError),
    /// OID conversion failed for a reason other than unrecognized syntax.
    Identifier(structured_asn1::Error),
    /// Missing or inconsistent structural context.
    Structure,
}

impl From<MemoryError> for ProjectionError {
    fn from(error: MemoryError) -> Self {
        Self::Resource(error)
    }
}

/// Read the entire authenticated list once and return just its qualification
/// elements. No provisional tree escapes on a failed visit. The caller must
/// still account for other extension payloads when applying criticality.
///
/// # Errors
/// Returns the original coverage, XML, grammar, depth or projection failure.
pub fn read<X: AuthenticatedXml, W: Work>(
    access: &Access<'_, X, W>,
    root: X::Id,
) -> Result<OwnedVec<Qualification<X, W>, W>, ReadError<X, ProjectionError>> {
    let work = access.execution();
    let mut builder = Builder {
        access,
        complete: work.vector(),
        current: None,
        open: work.vector(),
        service: None,
        extension: None,
        critical: false,
        bit: 0,
        qualifier: Spelling::Unspecified,
    };
    events(access, root, |event| {
        work.charge_work(1)?;
        match event {
            Event::End(element) => builder.close(element),
            Event::Fact(fact) => builder.fact(fact),
        }
    })?;
    Ok(builder.complete)
}

struct Builder<'a, 'xml, X: Xml, W: Work> {
    access: &'a Access<'xml, X, W>,
    complete: OwnedVec<Qualification<X, W>, W>,
    current: Option<Qualification<X, W>>,
    open: OwnedVec<Condition<X, W>, W>,
    service: Option<Source<X>>,
    extension: Option<Source<X>>,
    critical: bool,
    bit: u16,
    qualifier: Spelling,
}

#[derive(Clone, Copy)]
enum Spelling {
    Unspecified,
    Urn,
    Uri,
    Unknown,
}

impl<X: Xml, W: Work> Builder<'_, '_, X, W> {
    fn fact(
        &mut self,
        Fact {
            location,
            parent,
            value,
        }: super::Reading<'_, X>,
    ) -> Result<(), ProjectionError> {
        let work = self.access.execution();
        match value {
            Value::Element(Element::ServiceInformationExtensions) => {
                self.service = parent.map(|node| Location {
                    node,
                    snapshot: location.snapshot,
                });
                Ok(())
            }
            Value::Element(Element::Extension) => {
                self.extension = Some(location);
                Ok(())
            }
            Value::Attribute {
                attribute: Attribute::Critical,
                lexical,
                ..
            } => {
                self.critical = matches!(self.access.trim_xml_whitespace(lexical)?, "true" | "1");
                Ok(())
            }
            Value::Element(Element::QualificationElement) => {
                self.current = Some(Qualification {
                    source: location,
                    service: self.service.ok_or(ProjectionError::Structure)?,
                    extension: self.extension.ok_or(ProjectionError::Structure)?,
                    critical: self.critical,
                    qualifiers: work.vector(),
                    conditions: work.vector(),
                });
                Ok(())
            }
            _ if self.current.is_none() => Ok(()),
            Value::Element(element) => self.open_condition(location, element),
            Value::Attribute {
                attribute, lexical, ..
            } => self.attribute(location, attribute, lexical),
            Value::Text { element, lexical } => self.text(location, element, lexical),
            Value::Opaque(_) => self.append(Condition {
                source: location,
                predicate: Predicate::Unknown,
            }),
        }
    }

    fn open_condition(
        &mut self,
        source: Source<X>,
        element: Element,
    ) -> Result<(), ProjectionError> {
        let work = self.access.execution();
        let kind = match element {
            Element::KeyUsage => {
                return Ok(self.open.try_push(Condition {
                    source,
                    predicate: Predicate::KeyUsage {
                        required: 0,
                        forbidden: 0,
                    },
                })?);
            }
            Element::PolicySet => Set::Policy,
            Element::ExtendedKeyUsage => Set::ExtendedKeyUsage,
            Element::CertSubjectDnAttribute => Set::SubjectDnAttribute,
            Element::Identifier => {
                self.qualifier = Spelling::Unspecified;
                return Ok(());
            }
            _ => return Ok(()),
        };
        self.open.try_push(Condition {
            source,
            predicate: Predicate::Identifiers {
                kind,
                values: work.vector(),
            },
        })?;
        Ok(())
    }

    fn attribute(
        &mut self,
        source: Source<X>,
        attribute: Attribute,
        lexical: &str,
    ) -> Result<(), ProjectionError> {
        let work = self.access.execution();
        match attribute {
            Attribute::Assertion => {
                let assertion = match lexical {
                    "all" => Assertion::All,
                    "atLeastOne" => Assertion::AtLeastOne,
                    "none" => Assertion::None,
                    _ => return Err(ProjectionError::Structure),
                };
                self.open.try_push(Condition {
                    source,
                    predicate: Predicate::List {
                        assertion,
                        children: work.vector(),
                    },
                })?;
            }
            Attribute::KeyUsageName => {
                self.bit = key_usage_bit(lexical).ok_or(ProjectionError::Structure)?;
            }
            Attribute::QualifierUri => {
                let uri = OwnedText::try_from_str(self.access.trim_xml_whitespace(lexical)?, work)?
                    .into_owned();
                self.current
                    .as_mut()
                    .ok_or(ProjectionError::Structure)?
                    .qualifiers
                    .try_push(Qualifier { source, uri })?;
            }
            Attribute::IdentifierQualifier => {
                self.qualifier = match lexical {
                    "OIDAsURN" => Spelling::Urn,
                    "OIDAsURI" => Spelling::Uri,
                    _ => Spelling::Unknown,
                };
            }
            _ => {}
        }
        Ok(())
    }

    fn text(
        &mut self,
        source: Source<X>,
        element: Element,
        lexical: &str,
    ) -> Result<(), ProjectionError> {
        match element {
            Element::KeyUsageBit => {
                let Some(Condition {
                    predicate:
                        Predicate::KeyUsage {
                            required,
                            forbidden,
                        },
                    ..
                }) = self.open.last_mut()
                else {
                    return Err(ProjectionError::Structure);
                };
                if matches!(self.access.trim_xml_whitespace(lexical)?, "true" | "1") {
                    *required |= self.bit;
                } else {
                    *forbidden |= self.bit;
                }
            }
            Element::Identifier => {
                let Some(Condition {
                    predicate: Predicate::Identifiers { values, .. },
                    ..
                }) = self.open.last_mut()
                else {
                    return Err(ProjectionError::Structure);
                };
                let value = identifier(self.access, lexical, self.qualifier)?;
                values.try_push(Identifier { source, value })?;
            }
            _ => {}
        }
        Ok(())
    }

    fn close(&mut self, element: Element) -> Result<(), ProjectionError> {
        match element {
            Element::QualificationElement => {
                let tree = self.current.take().ok_or(ProjectionError::Structure)?;
                self.complete.try_push(tree)?;
            }
            Element::CriteriaList
            | Element::KeyUsage
            | Element::PolicySet
            | Element::ExtendedKeyUsage
            | Element::CertSubjectDnAttribute => {
                let condition = self.open.pop().ok_or(ProjectionError::Structure)?;
                self.append(condition)?;
            }
            Element::Extension => self.extension = None,
            Element::ServiceInformationExtensions => self.service = None,
            _ => {}
        }
        Ok(())
    }

    fn append(&mut self, condition: Condition<X, W>) -> Result<(), ProjectionError> {
        let tree = self.current.as_mut().ok_or(ProjectionError::Structure)?;
        let index = tree.conditions.len();
        tree.conditions.try_push(condition)?;
        if let Some(parent) = self.open.last_mut() {
            let Predicate::List { children, .. } = &mut parent.predicate else {
                return Err(ProjectionError::Structure);
            };
            children.try_push(index)?;
        }
        Ok(())
    }
}

fn identifier<X: Xml, W: Work>(
    access: &Access<'_, X, W>,
    lexical: &str,
    qualifier: Spelling,
) -> Result<IdentifierValue, ProjectionError> {
    let work = access.execution();
    let text = access.trim_xml_whitespace(lexical)?;
    // RFC 8141 §3.1 makes the scheme and namespace case-insensitive.
    // https://www.rfc-editor.org/rfc/rfc8141#section-3.1
    // EN 319 132-1 §5.1.2 permits non-URN URIs. Only the numeric forms
    // can be interpreted without a scheme-specific URI resolver.
    let urn = text
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("urn:oid:"));
    // TS 119 612 §5.5.9.2.2.2–3 requires identifiers. Interpret bare
    // numbers and unqualified URNs for compatibility with existing lists.
    // An explicit contradictory or unknown qualifier remains uninterpreted.
    if matches!(qualifier, Spelling::Unspecified | Spelling::Urn if urn)
        || matches!(qualifier, Spelling::Unspecified | Spelling::Uri if !urn)
    {
        let number = if urn { &text[8..] } else { text };
        match OwnedOid::parse_in(number, work) {
            Ok(oid) => return Ok(IdentifierValue::Oid(oid)),
            Err(error) if error.code() == ErrorCode::MalformedOid => {}
            Err(error) => return Err(ProjectionError::Identifier(error)),
        }
    }
    Ok(IdentifierValue::Unsupported(
        OwnedText::try_from_str(lexical, work)?.into_owned(),
    ))
}
