use super::*;
use crate::xml::Xml;
use alloc::{sync::Arc, vec::Vec};
use core::cell::Cell;
use structured_asn1::memory::{Memory, MemoryAccount};

mod qualification;

fn memory(limit: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(0, limit)))
}

struct Row {
    name: Name<'static>,
    text: &'static str,
    children: Vec<usize>,
    attrs: Vec<(Name<'static>, &'static str)>,
}

struct Document {
    rows: Vec<Row>,
    generation: Cell<u8>,
    coverage: Coverage<usize>,
    covered_root: usize,
    reads: Cell<usize>,
}

impl Document {
    fn new() -> Self {
        Self {
            rows: Vec::new(),
            generation: Cell::new(1),
            coverage: Coverage::Complete,
            covered_root: 0,
            reads: Cell::new(0),
        }
    }

    fn add(&mut self, parent: Option<usize>, element: Element, text: &'static str) -> usize {
        let node = self.rows.len();
        self.rows.push(Row {
            name: element.name(),
            text,
            children: Vec::new(),
            attrs: Vec::new(),
        });
        if let Some(parent) = parent {
            self.rows[parent].children.push(node);
        }
        node
    }

    fn attr(
        &mut self,
        node: usize,
        namespace: &'static str,
        local: &'static str,
        value: &'static str,
    ) {
        self.rows[node]
            .attrs
            .push((Name { namespace, local }, value));
    }

    fn lang(&mut self, node: usize) {
        self.attr(node, "http://www.w3.org/XML/1998/namespace", "lang", "en");
    }

    fn named(&mut self, parent: usize, element: Element, value: &'static str) {
        let names = self.add(Some(parent), element, "");
        let name = self.add(Some(names), Element::Name, value);
        self.lang(name);
    }

    fn uri(&mut self, parent: usize, element: Element) {
        let uris = self.add(Some(parent), element, "");
        let uri = self.add(Some(uris), Element::Uri, "https://example.test/tl");
        self.lang(uri);
    }

    fn address(&mut self, parent: usize, element: Element) {
        use Element::*;
        let address = self.add(Some(parent), element, "");
        let postal_addresses = self.add(Some(address), PostalAddresses, "");
        let postal_address = self.add(Some(postal_addresses), PostalAddress, "");
        self.lang(postal_address);
        self.add(Some(postal_address), StreetAddress, "Example St");
        self.add(Some(postal_address), Locality, "Example City");
        self.add(Some(postal_address), CountryName, "XX");
        self.uri(address, ElectronicAddress);
    }

    fn check(&self, snapshot: Snapshot<u8, u8>, node: usize) -> Result<&Row, &'static str> {
        if snapshot != self.snapshot() {
            return Err("snapshot");
        }
        self.reads.set(self.reads.get() + 1);
        self.rows.get(node).ok_or("identity")
    }
}

impl Xml for Document {
    type Id = usize;
    type Document = u8;
    type Generation = u8;
    type Error = &'static str;

    fn snapshot(&self) -> Snapshot<u8, u8> {
        Snapshot {
            document: 1,
            generation: self.generation.get(),
        }
    }

    fn inspect<R, W: Work>(
        &self,
        snapshot: Snapshot<u8, u8>,
        node: usize,
        _: &W,
        visitor: impl for<'a> FnOnce(Node<'a>) -> R,
    ) -> Result<R, Self::Error> {
        Ok(visitor(Node::Element(self.check(snapshot, node)?.name)))
    }

    fn attribute<R, W: Work>(
        &self,
        snapshot: Snapshot<u8, u8>,
        node: usize,
        name: Name<'_>,
        _: &W,
        visitor: impl for<'a> FnOnce(Option<&'a str>) -> R,
    ) -> Result<R, Self::Error> {
        let row = self.check(snapshot, node)?;
        Ok(visitor(
            row.attrs
                .iter()
                .find(|(actual, _)| *actual == name)
                .map(|(_, text)| *text),
        ))
    }

    fn first_child<W: Work>(
        &self,
        snapshot: Snapshot<u8, u8>,
        parent: usize,
        _: &W,
    ) -> Result<Option<usize>, Self::Error> {
        Ok(self.check(snapshot, parent)?.children.first().copied())
    }

    fn next_sibling<W: Work>(
        &self,
        snapshot: Snapshot<u8, u8>,
        parent: usize,
        node: usize,
        _: &W,
    ) -> Result<Option<usize>, Self::Error> {
        let siblings = &self.check(snapshot, parent)?.children;
        let index = siblings
            .iter()
            .position(|&sibling| sibling == node)
            .ok_or("parent")?;
        Ok(siblings.get(index + 1).copied())
    }
}

impl TextXml for Document {
    fn with_text<R, V, W: Work>(
        &self,
        snapshot: Snapshot<u8, u8>,
        node: usize,
        source: LexicalSource<'_>,
        _: &W,
        visitor: impl for<'a> FnOnce(TextValue<'a>) -> Result<R, V>,
    ) -> Result<R, VisitError<Self::Error, V>> {
        assert!(matches!(source, LexicalSource::SimpleContent));
        let row = self.check(snapshot, node).map_err(VisitError::Processing)?;
        let text = if row.children.is_empty() {
            TextValue::Present(row.text)
        } else {
            TextValue::ComplexContent
        };
        visitor(text).map_err(VisitError::Visitor)
    }
}

impl AuthenticatedXml for Document {
    fn trusted_list_coverage<W: Work>(
        &self,
        snapshot: Snapshot<u8, u8>,
        root: usize,
        _: &W,
    ) -> Result<Coverage<usize>, Self::Error> {
        if self.snapshot() != snapshot || root >= self.rows.len() {
            return Err("coverage identity");
        }
        Ok(if root == self.covered_root {
            self.coverage
        } else {
            Coverage::Uncovered
        })
    }
}

struct Fixture {
    xml: Document,
    root: usize,
    signature: usize,
    current: usize,
    history: usize,
    extension: usize,
    criteria: usize,
}

fn national_list() -> Fixture {
    use Element::*;
    let mut xml = Document::new();
    let root = xml.add(None, TrustServiceStatusList, "");
    xml.attr(root, "", "TSLTag", "http://uri.etsi.org/19612/TSLTag");
    let scheme = xml.add(Some(root), SchemeInformation, "");
    xml.add(Some(scheme), Version, "6");
    xml.add(
        Some(scheme),
        SequenceNumber,
        "10000000000000000000000000000000",
    );
    xml.add(
        Some(scheme),
        ListType,
        "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric",
    );
    xml.named(scheme, SchemeOperatorName, "Example Scheme Operator");
    xml.address(scheme, SchemeOperatorAddress);
    xml.named(scheme, SchemeName, "Example National List");
    xml.uri(scheme, SchemeInformationUri);
    xml.add(
        Some(scheme),
        StatusDeterminationApproach,
        "https://example.test/status",
    );
    xml.add(Some(scheme), SchemeTerritory, "XX");
    xml.add(Some(scheme), HistoricalInformationPeriod, "10");
    xml.add(Some(scheme), ListIssueDateTime, "2026-01-01T10:00:00Z");
    xml.add(Some(scheme), NextUpdate, "");

    let providers = xml.add(Some(root), TrustServiceProviderList, "");
    let provider = xml.add(Some(providers), TrustServiceProvider, "");
    let info = xml.add(Some(provider), ProviderInformation, "");
    xml.named(info, ProviderName, "Example Provider");
    xml.address(info, ProviderAddress);
    xml.uri(info, ProviderInformationUri);
    let services = xml.add(Some(provider), Services, "");
    let service = xml.add(Some(services), Service, "");
    let current = xml.add(Some(service), ServiceInformation, "");
    service_record(
        &mut xml,
        current,
        X509Certificate,
        "AQID",
        "granted",
        "2025-01-01T00:00:00Z",
    );
    let extensions = xml.add(Some(current), ServiceInformationExtensions, "");
    let extension = xml.add(Some(extensions), Extension, "");
    xml.attr(extension, "", "Critical", " 1 ");
    let qualifications = xml.add(Some(extension), Qualifications, "");
    let qualification = xml.add(Some(qualifications), QualificationElement, "");
    let qualifiers = xml.add(Some(qualification), Qualifiers, "");
    let qualifier = xml.add(Some(qualifiers), Qualifier, "");
    xml.attr(qualifier, "", "uri", "https://example.test/qualifier");
    let criteria = xml.add(Some(qualification), CriteriaList, "");
    xml.attr(criteria, "", "assert", "all");
    let usage = xml.add(Some(criteria), KeyUsage, "");
    let bit = xml.add(Some(usage), KeyUsageBit, "true");
    xml.attr(bit, "", "name", "digitalSignature");
    let nested = xml.add(Some(criteria), CriteriaList, "");
    xml.attr(nested, "", "assert", "none");
    let policy = xml.add(Some(nested), PolicySet, "");
    let oid = xml.add(Some(policy), PolicyIdentifier, "");
    xml.add(Some(oid), Identifier, "urn:oid:1.2.3");
    let opaque = xml.add(Some(extension), OtherInformation, "");
    xml.rows[opaque].name = crate::xml::Name {
        namespace: "urn:example:custom",
        local: "Qualifications",
    };

    let history_list = xml.add(Some(service), ServiceHistory, "");
    let history = xml.add(Some(history_list), ServiceHistoryInstance, "");
    service_record(
        &mut xml,
        history,
        X509SubjectName,
        "CN=Example CA",
        "withdrawn",
        "2024-01-01T00:00:00Z",
    );
    let signature = xml.add(Some(root), Signature, "");
    xml.add(Some(signature), Service, "uncovered signature payload");
    xml.coverage = Coverage::Enveloped(signature);
    Fixture {
        xml,
        root,
        signature,
        current,
        history,
        extension,
        criteria,
    }
}

fn service_record(
    xml: &mut Document,
    parent: usize,
    identity: Element,
    contents: &'static str,
    status: &'static str,
    since: &'static str,
) {
    use Element::*;
    xml.add(
        Some(parent),
        ServiceTypeIdentifier,
        "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
    );
    xml.named(parent, ServiceName, "Example Service");
    let identities = xml.add(Some(parent), ServiceDigitalIdentity, "");
    let digital_id = xml.add(Some(identities), DigitalId, "");
    xml.add(Some(digital_id), identity, contents);
    xml.add(Some(parent), ServiceStatus, status);
    xml.add(Some(parent), StatusStartingTime, since);
}

#[test]
fn original_fact_positions_keep_history_and_uninterpreted_extensions() {
    // History and current values share element names but never source identities.
    let Fixture {
        xml,
        root,
        current,
        history,
        signature,
        extension,
        ..
    } = national_list();
    let work = memory(usize::MAX);
    let snapshot = xml.snapshot();
    let mut statuses = Vec::new();
    let mut identities = 0;
    let mut opaque = false;
    let mut critical = false;
    let mut levels = Vec::new();
    read(
        &Access::new(&xml, snapshot, &work),
        root,
        |fact| -> Result<(), ()> {
            assert_eq!(fact.location.snapshot, snapshot);
            assert_ne!(fact.location.node, signature);
            assert_ne!(fact.parent, Some(signature));
            match fact.value {
                Value::Text {
                    element: Element::ServiceStatus,
                    lexical,
                } => {
                    statuses.push((fact.parent.unwrap(), lexical == "granted"));
                }
                Value::Text {
                    element: Element::X509Certificate,
                    lexical,
                } => {
                    assert_eq!(lexical, "AQID");
                    identities += 1;
                }
                Value::Text {
                    element: Element::X509SubjectName,
                    lexical,
                } => {
                    assert_eq!(lexical, "CN=Example CA");
                    identities += 1;
                }
                Value::Attribute {
                    attribute: Attribute::Critical,
                    lexical,
                    ..
                } => {
                    assert_eq!(lexical, " 1 ");
                    assert_eq!(fact.location.node, extension);
                    critical = true;
                }
                Value::Attribute {
                    attribute: Attribute::Assertion,
                    lexical,
                    ..
                } => levels.push(lexical == "all"),
                Value::Opaque(Node::Element(name)) => {
                    assert_eq!(name.namespace, "urn:example:custom");
                    assert_eq!(fact.parent, Some(extension));
                    opaque = true;
                }
                _ => {}
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(statuses, [(current, true), (history, false)]);
    assert_eq!(identities, 2);
    assert_eq!(levels, [true, false]);
    assert!(critical && opaque);
}

#[test]
fn coverage_and_work_precede_facts() {
    // Matching names do not authenticate a substituted node or a stale snapshot.
    let Fixture {
        mut xml,
        root,
        current,
        ..
    } = national_list();
    let work = memory(usize::MAX);
    let snapshot = xml.snapshot();
    assert!(matches!(
        read(&Access::new(&xml, snapshot, &work), current, |_| -> Result<(), ()> { panic!("fact") }),
        Err(Error::Uncovered(node)) if node == current
    ));
    xml.generation.set(2);
    assert!(matches!(
        read(&Access::new(&xml, snapshot, &work), root, |_| -> Result<(), ()> { panic!("fact") }),
        Err(Error::Access(AccessError::Changed { node })) if node == root
    ));
    xml.coverage = Coverage::Complete;
    let work = memory(0);
    assert!(matches!(
        read(&Access::new(&xml, xml.snapshot(), &work), root, |_| -> Result<(), ()> { panic!("fact") }),
        Err(Error::Access(AccessError::Resource { node, cause: MemoryError::WorkExceeded })) if node == root
    ));
    assert_eq!(xml.reads.get(), 0);
}

#[test]
fn duplicate_fields_wrong_namespaces_and_wrong_enveloped_exclusions_fail() {
    // Every singleton is admitted in sequence and only the actual Signature may be excluded.
    let Fixture {
        mut xml,
        root,
        current,
        signature,
        ..
    } = national_list();
    let work = memory(usize::MAX);
    xml.coverage = Coverage::Enveloped(current);
    let project = |_: Reading<'_, Document>| -> Result<(), ()> { Ok(()) };
    assert!(matches!(
        read(&Access::new(&xml, xml.snapshot(), &work), root, project),
        Err(Error::Uncovered(node)) if node == root
    ));
    xml.coverage = Coverage::Enveloped(signature);
    let status = xml.rows[current].children[3];
    let old_name = xml.rows[status].name;
    xml.rows[status].name.namespace = "urn:example:spoof";
    assert!(matches!(
        read(&Access::new(&xml, xml.snapshot(), &work), root, project),
        Err(Error::Malformed(node)) if node == status
    ));
    xml.rows[status].name = old_name;
    xml.rows[current].children.insert(4, status);
    assert!(matches!(
        read(&Access::new(&xml, xml.snapshot(), &work), root, project),
        Err(Error::Malformed(node)) if node == status
    ));
}

#[test]
fn deep_criteria_and_visitor_refusal_are_distinct() {
    // Recursive qualification criteria have a stack ceiling even with unlimited Work.
    let Fixture {
        mut xml,
        root,
        criteria,
        ..
    } = national_list();
    let mut parent = criteria;
    for _ in 0..32 {
        parent = xml.add(Some(parent), Element::CriteriaList, "");
        xml.attr(parent, "", "assert", "atLeastOne");
    }
    let work = memory(usize::MAX);
    let access = Access::new(&xml, xml.snapshot(), &work);
    assert!(matches!(
        read(&access, root, |_| Ok::<_, ()>(())),
        Err(Error::Depth(_))
    ));
    assert!(matches!(
        read(&access, root, |fact| {
            if matches!(
                fact.value,
                Value::Text {
                    element: Element::SequenceNumber,
                    ..
                }
            ) {
                return Err("storage refused");
            }
            Ok(())
        }),
        Err(Error::Visitor("storage refused"))
    ));
}
