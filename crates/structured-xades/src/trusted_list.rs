//! ETSI TS 119 612 trusted-list facts from an authenticated original XML node.
//!
//! The reader projects Annex C structure and original lexical values. It neither
//! evaluates certificate qualifications nor establishes trust in a list signer.

pub mod profile;
pub mod qualification;
mod schema;
#[cfg(test)]
mod tests;

use crate::reference::{LexicalSource, VisitError};
use crate::scalar::{TextValue, TextXml};
use crate::xml::{Access, AccessError, ChildError, Name, Node, Snapshot, Xml};
use schema::{Shape, shape};
use structured_asn1::memory::{MemoryError, Work};
use structured_ltv::source::Location;

pub use schema::Element;

/// Coverage established by the trusted XML owner for this exact list element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Coverage<N> {
    /// The caller-authorized signature covers all expanded element content.
    Complete,
    /// Only the specified direct `XMLDSig` Signature subtree was excluded.
    ///
    /// No other filtering is allowed. ETSI TS 119 612 V2.4.1 Annex B uses an
    /// enveloped signature. The reader never treats that subtree as list data.
    Enveloped(N),
    /// Coverage under a caller-authorized signature was not established.
    Uncovered,
}

/// Trusted adapter capability over the same original document as [`TextXml`].
///
/// The adapter must use verification evidence and caller-selected signer
/// authority for this exact root and generation. A matching name, ID, successful
/// signature math, or arbitrary transformed-data reference is insufficient.
/// The adapter joins original and current resource constraints, rejects foreign
/// and stale identities and preserves typed processing and resource errors.
pub trait AuthenticatedXml: TextXml {
    /// Determine conservative expanded-content coverage for the requested root.
    fn trusted_list_coverage<W: Work>(
        &self,
        snapshot: Snapshot<Self::Document, Self::Generation>,
        root: Self::Id,
        execution: &W,
    ) -> Result<Coverage<Self::Id>, Self::Error>;
}

/// Attributes projected by the reader, in the element's original XML scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Attribute {
    /// The root's `TSLTag`.
    Tag,
    /// The root's optional `Id`.
    Id,
    /// An explicit `xml:lang`.
    Language,
    /// An extension's required `Critical`.
    Critical,
    /// A supply point's optional `type`.
    SupplyPointType,
    /// A qualification criterion's `assert`.
    Assertion,
    /// A qualifier's `uri`.
    QualifierUri,
    /// A key-usage bit's `name`.
    KeyUsageName,
    /// An object identifier's optional `XAdES` `Qualifier`.
    IdentifierQualifier,
}

/// A located element, attribute, or lexical value. All text is scoped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Value<'a> {
    /// An element in the recognised trusted-list structure.
    Element(Element),
    /// Direct simple content after XML processing, before schema normalization.
    Text {
        /// The field that carries this content.
        element: Element,
        /// Original XML lexical value. Binary data stays in its XML encoding.
        lexical: &'a str,
    },
    /// An attribute and its original lexical value.
    Attribute {
        /// Element carrying the attribute.
        element: Element,
        /// Which attribute was present.
        attribute: Attribute,
        /// Original XML lexical value.
        lexical: &'a str,
    },
    /// An extension payload outside the projected vocabulary, or mixed text
    /// directly in an Extension. Inspect its original node for interpretation.
    Opaque(Node<'a>),
}

/// A fact and its place in the authenticated tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fact<'a, N, D, G> {
    /// Exact document, generation and node from which the fact was read.
    pub location: Location<N, D, G>,
    /// Original containing element. Absent for the selected root.
    pub parent: Option<N>,
    /// The projected information.
    pub value: Value<'a>,
}

/// Failure to read the entire authenticated list.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error<E, N, V> {
    /// Original XML-owner, generation or resource failure.
    Access(AccessError<E, N>),
    /// The selected element is not covered by the caller-authorized signature.
    Uncovered(N),
    /// The Annex C structure or a projected attribute was malformed.
    Malformed(N),
    /// Qualification criteria exceeded the reader's stack-safety ceiling.
    Depth(N),
    /// The caller refused a fact. Its original failure is preserved.
    Visitor(V),
}

type ReadError<X, V> = Error<<X as crate::xml::Xml>::Error, <X as crate::xml::Xml>::Id, V>;
type Reading<'a, X> = Fact<
    'a,
    <X as crate::xml::Xml>::Id,
    <X as crate::xml::Xml>::Document,
    <X as crate::xml::Xml>::Generation,
>;

// Internal closing events delimit nested criteria even when XML node IDs
// have no ordering or range semantics. The public visitor sees facts only.
enum Event<'a, X: Xml> {
    Fact(Reading<'a, X>),
    End(Element),
}

/// Visit trusted-list facts in original document order without owning XML text.
///
/// Supply an access guard using the execution constrained by both the original
/// source ceiling and the current operation. The expected snapshot is pinned
/// before the coverage check. Facts from a failed visit are provisional and
/// must not be committed by the caller.
/// Each child is associated with its original parent, including current and
/// historical service fields with identical names. Uninterpreted extension
/// payloads stay visible even when marked critical. The caller must handle
/// their semantics before using them to decide trust or qualification.
pub fn read<X: AuthenticatedXml, W: Work, V>(
    access: &Access<'_, X, W>,
    root: X::Id,
    mut visitor: impl for<'a> FnMut(Reading<'a, X>) -> Result<(), V>,
) -> Result<(), ReadError<X, V>> {
    events(access, root, |event| match event {
        Event::Fact(fact) => visitor(fact),
        Event::End(_) => Ok(()),
    })
}

fn events<X: AuthenticatedXml, W: Work, V>(
    access: &Access<'_, X, W>,
    root: X::Id,
    visitor: impl for<'a> FnMut(Event<'a, X>) -> Result<(), V>,
) -> Result<(), ReadError<X, V>> {
    let coverage = access
        .query(root, |xml, snapshot, work| {
            xml.trusted_list_coverage(snapshot, root, work)
        })
        .map_err(Error::Access)?;
    let excluded = match coverage {
        Coverage::Uncovered => return Err(Error::Uncovered(root)),
        Coverage::Complete => None,
        Coverage::Enveloped(signature) => Some(signature),
    };
    if !access
        .has_name(root, Element::TrustServiceStatusList.name())
        .map_err(Error::Access)?
    {
        return Err(Error::Malformed(root));
    }

    Reader {
        access,
        visitor,
        excluded,
    }
    .element(root, None, Element::TrustServiceStatusList, 0)
    .map(|_| ())
}

struct Reader<'a, 'xml, X: AuthenticatedXml, W: Work, F> {
    access: &'a Access<'xml, X, W>,
    visitor: F,
    excluded: Option<X::Id>,
}

impl<X: AuthenticatedXml, W: Work, V, F> Reader<'_, '_, X, W, F>
where
    F: for<'a> FnMut(Event<'a, X>) -> Result<(), V>,
{
    fn element(
        &mut self,
        node: X::Id,
        parent: Option<(X::Id, Element)>,
        element: Element,
        depth: u8,
    ) -> Result<bool, ReadError<X, V>> {
        // The only recursive grammar is CriteriaList. Bound stack independently
        // of a caller's Work limit, before descending or invoking a callback.
        if depth == 32 {
            return Err(Error::Depth(node));
        }
        let location = Location {
            snapshot: self.access.snapshot(),
            node,
        };
        let parent_node = parent.map(|(node, _)| node);
        (self.visitor)(Event::Fact(Fact {
            location,
            parent: parent_node,
            value: Value::Element(element),
        }))
        .map_err(Error::Visitor)?;
        for &(attribute, name, required) in
            schema::attributes(element, parent.map(|(_, kind)| kind))
        {
            self.access
                .query_fallible(node, |xml, snapshot, execution| {
                    xml.attribute(snapshot, node, name, execution, |lexical| {
                        let Some(lexical) = lexical else {
                            return if required {
                                Err(Error::Malformed(node))
                            } else {
                                Ok(())
                            };
                        };
                        if !valid_attribute(attribute, lexical, execution)
                            .map_err(|cause| Error::Access(AccessError::Resource { node, cause }))?
                        {
                            return Err(Error::Malformed(node));
                        }
                        (self.visitor)(Event::Fact(Fact {
                            location,
                            parent: parent_node,
                            value: Value::Attribute {
                                element,
                                attribute,
                                lexical,
                            },
                        }))
                        .map_err(Error::Visitor)
                    })
                    .map_err(VisitError::Processing)?
                    .map_err(VisitError::Visitor)
                })
                .map_err(visit_error)?;
        }
        let mut populated = true;
        match shape(element) {
            Shape::Text => self.text(location, parent_node, element),
            Shape::Opaque => Ok(()),
            Shape::Extension => {
                populated = self.extension(node, element, depth)?;
                Ok(())
            }
            Shape::Sequence(fields) => self.sequence(node, element, depth, fields),
            Shape::Choice(elements, min, max) => {
                self.choice(node, element, depth, elements, min..=max, false)
            }
            Shape::RepeatedChoiceArm(elements) => {
                self.choice(node, element, depth, elements, 1..=usize::MAX, true)
            }
        }?;
        (self.visitor)(Event::End(element)).map_err(Error::Visitor)?;
        Ok(populated)
    }

    fn text(
        &mut self,
        location: Location<X::Id, X::Document, X::Generation>,
        parent: Option<X::Id>,
        element: Element,
    ) -> Result<(), ReadError<X, V>> {
        self.access
            .query_fallible(location.node, |xml, snapshot, work| {
                xml.with_text(
                    snapshot,
                    location.node,
                    LexicalSource::SimpleContent,
                    work,
                    |text| {
                        let TextValue::Present(lexical) = text else {
                            return Err(Error::Malformed(location.node));
                        };
                        if element == Element::KeyUsageBit {
                            let value =
                                self.access.trim_xml_whitespace(lexical).map_err(|cause| {
                                    Error::Access(AccessError::Resource {
                                        node: location.node,
                                        cause,
                                    })
                                })?;
                            if !matches!(value, "true" | "false" | "1" | "0") {
                                return Err(Error::Malformed(location.node));
                            }
                        }
                        (self.visitor)(Event::Fact(Fact {
                            location,
                            parent,
                            value: Value::Text { element, lexical },
                        }))
                        .map_err(Error::Visitor)
                    },
                )
            })
            .map_err(visit_error)
    }

    fn sequence(
        &mut self,
        node: X::Id,
        owner: Element,
        depth: u8,
        fields: &[schema::Field],
    ) -> Result<(), ReadError<X, V>> {
        let mut field = 0;
        let mut count = 0;
        let mut omitted = false;
        let mut assertion = false;
        for child in self.access.children(node) {
            let child = child.map_err(child_error)?;
            let (index, element) = self
                .access
                .inspect(child, |value| {
                    let Node::Element(actual) = value else {
                        return Ok(None);
                    };
                    let mut index = field;
                    let mut count = count;
                    while let Some(rule) = fields.get(index) {
                        if count < rule.max && self.matches(actual, rule.element.name())? {
                            return Ok(Some((index, rule.element)));
                        }
                        if count < rule.min {
                            break;
                        }
                        index += 1;
                        count = 0;
                    }
                    Ok(None)
                })
                .map_err(Error::Access)?
                .map_err(|cause| Error::Access(AccessError::Resource { node: child, cause }))?
                .ok_or(Error::Malformed(child))?;
            if field != index {
                field = index;
                count = 0;
            }
            count += 1;
            if element == Element::Signature {
                if let Some(excluded) = self.excluded {
                    omitted = self.access.equal_id(child, excluded).map_err(|cause| {
                        Error::Access(AccessError::Resource { node: child, cause })
                    })?;
                    if !omitted {
                        return Err(Error::Uncovered(node));
                    }
                }
            } else {
                let populated = self.element(child, Some((node, owner)), element, depth + 1)?;
                assertion |= populated
                    && matches!(
                        element,
                        Element::KeyUsage
                            | Element::PolicySet
                            | Element::CriteriaList
                            | Element::OtherCriteriaList
                    );
            }
        }
        if fields.get(field).is_some_and(|rule| count < rule.min)
            || fields.iter().skip(field + 1).any(|rule| rule.min != 0)
        {
            return Err(Error::Malformed(node));
        }
        if owner == Element::TrustServiceStatusList && self.excluded.is_some() && !omitted {
            return Err(Error::Uncovered(node));
        }
        // §5.5.9.2.2.0 requires actual assertions. Neither a description
        // nor an empty otherCriteriaList supplies one.
        // https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/02.04.01_60/ts_119612v020401p.pdf#page=46
        if owner == Element::CriteriaList && !assertion {
            return Err(Error::Malformed(node));
        }
        Ok(())
    }

    fn choice(
        &mut self,
        parent: X::Id,
        owner: Element,
        depth: u8,
        choices: &[Element],
        count_range: core::ops::RangeInclusive<usize>,
        same_arm: bool,
    ) -> Result<(), ReadError<X, V>> {
        let mut count = 0;
        let mut previous = None;
        for child in self.access.children(parent) {
            let node = child.map_err(child_error)?;
            if count == *count_range.end() {
                return Err(Error::Malformed(node));
            }
            let element = self
                .access
                .inspect(node, |value| match value {
                    Node::Element(actual) => self.classify(actual, choices),
                    _ => Ok(None),
                })
                .map_err(Error::Access)?
                .map_err(|cause| Error::Access(AccessError::Resource { node, cause }))?
                .ok_or(Error::Malformed(node))?;
            if same_arm && previous.is_some_and(|previous| previous != element) {
                return Err(Error::Malformed(node));
            }
            self.element(node, Some((parent, owner)), element, depth + 1)?;
            count += 1;
            previous = Some(element);
        }
        if count < *count_range.start() {
            return Err(Error::Malformed(parent));
        }
        Ok(())
    }

    fn extension(
        &mut self,
        parent: X::Id,
        owner: Element,
        depth: u8,
    ) -> Result<bool, ReadError<X, V>> {
        let mut populated = false;
        let vocabulary = if owner == Element::Extension {
            schema::EXTENSIONS
        } else {
            schema::OTHER_CRITERIA
        };
        let mut next = self.access.first_child(parent).map_err(Error::Access)?;
        while let Some(node) = next {
            let location = Location {
                snapshot: self.access.snapshot(),
                node,
            };
            let classified = self
                .access
                .query_fallible(node, |xml, snapshot, execution| {
                    xml.inspect(snapshot, node, execution, |value| {
                        match value {
                            Node::Element(actual) => {
                                let element =
                                    self.classify(actual, vocabulary).map_err(|cause| {
                                        Error::Access(AccessError::Resource { node, cause })
                                    })?;
                                if element.is_some() {
                                    return Ok(element);
                                }
                            }
                            Node::Text(text) => {
                                if self
                                    .access
                                    .trim_xml_whitespace(text)
                                    .map_err(|cause| {
                                        Error::Access(AccessError::Resource { node, cause })
                                    })?
                                    .is_empty()
                                {
                                    return Ok(None);
                                }
                            }
                            Node::Other => return Ok(None),
                        }
                        populated = true;
                        (self.visitor)(Event::Fact(Fact {
                            location,
                            parent: Some(parent),
                            value: Value::Opaque(value),
                        }))
                        .map_err(Error::Visitor)?;
                        Ok(None)
                    })
                    .map_err(VisitError::Processing)?
                    .map_err(VisitError::Visitor)
                })
                .map_err(visit_error)?;
            if let Some(element) = classified {
                populated = true;
                self.element(node, Some((parent, owner)), element, depth + 1)?;
            }
            next = self
                .access
                .next_sibling(parent, node)
                .map_err(Error::Access)?;
        }
        Ok(populated)
    }

    fn classify(
        &self,
        actual: Name<'_>,
        choices: &[Element],
    ) -> Result<Option<Element>, MemoryError> {
        for &element in choices {
            if self.matches(actual, element.name())? {
                return Ok(Some(element));
            }
        }
        Ok(None)
    }

    fn matches(&self, actual: Name<'_>, expected: Name<'_>) -> Result<bool, MemoryError> {
        if !self.access.equal(actual.local, expected.local)? {
            return Ok(false);
        }
        self.access.equal(actual.namespace, expected.namespace)
    }
}

fn child_error<E, N, V>(error: ChildError<E, N>) -> Error<E, N, V> {
    match error {
        ChildError::Access(error) => Error::Access(error),
        ChildError::Text { node } => Error::Malformed(node),
    }
}

fn visit_error<E, N, V>(error: AccessError<VisitError<E, Error<E, N, V>>, N>) -> Error<E, N, V> {
    match error {
        AccessError::Xml(VisitError::Visitor(error)) => error,
        AccessError::Xml(VisitError::Processing(error)) => Error::Access(AccessError::Xml(error)),
        AccessError::Changed { node } => Error::Access(AccessError::Changed { node }),
        AccessError::Resource { node, cause } => {
            Error::Access(AccessError::Resource { node, cause })
        }
    }
}

fn valid_attribute(
    attribute: Attribute,
    lexical: &str,
    work: &impl Work,
) -> Result<bool, MemoryError> {
    match attribute {
        Attribute::Critical => {
            work.charge_work(u64::try_from(lexical.len()).map_err(|_| MemoryError::WorkExceeded)?)?;
            let value = lexical.trim_matches([' ', '\t', '\r', '\n']);
            Ok(matches!(value, "true" | "false" | "1" | "0"))
        }
        // TS 119 612 V2.4.1 §5.2.1 requires the exact Annex D.1 URI characters.
        Attribute::Tag => Ok(lexical == "http://uri.etsi.org/19612/TSLTag"),
        Attribute::Assertion => Ok(matches!(lexical, "all" | "atLeastOne" | "none")),
        Attribute::KeyUsageName => Ok(key_usage_bit(lexical).is_some()),
        _ => Ok(true),
    }
}

// ETSI TS 119 612 §5.5.9.2.2.1, in RFC 5280 §4.2.1.3 bit order.
// https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
fn key_usage_bit(name: &str) -> Option<u16> {
    Some(match name {
        "digitalSignature" => 1 << 0,
        "nonRepudiation" => 1 << 1,
        "keyEncipherment" => 1 << 2,
        "dataEncipherment" => 1 << 3,
        "keyAgreement" => 1 << 4,
        "keyCertSign" => 1 << 5,
        "crlSign" => 1 << 6,
        "encipherOnly" => 1 << 7,
        "decipherOnly" => 1 << 8,
        _ => return None,
    })
}
