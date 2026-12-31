use super::{Document, Fixture, national_list};
use crate::trusted_list::{
    Element, Error,
    qualification::{self, Assertion, IdentifierValue, Predicate, ProjectionError, Set},
};
use crate::xml::{Access, Xml};
use alloc::sync::Arc;
use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};

fn budget(bytes: usize, work: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(bytes, work)))
}

fn add_identifier(doc: &mut Document, set: usize, wrapper: Element, value: &'static str) -> usize {
    let parent = doc.add(Some(set), wrapper, "");
    doc.add(Some(parent), Element::Identifier, value)
}

#[test]
fn nested_conditions_keep_unknowns_and_conflicting_bits() {
    // Deleting an unknown child of none changes the match. A contradictory
    // KeyUsage remains a single assertion with both requirements intact.
    use Element::*;
    let Fixture {
        mut xml,
        root,
        current,
        extension,
        criteria,
        ..
    } = national_list();
    let usage = xml.rows[criteria].children[0];
    let bit = xml.add(Some(usage), KeyUsageBit, " 0 ");
    xml.attr(bit, "", "name", "digitalSignature");
    let bit = xml.add(Some(usage), KeyUsageBit, "1");
    xml.attr(bit, "", "name", "decipherOnly");
    let nested = xml.rows[criteria].children[1];
    let other = xml.add(Some(nested), OtherCriteriaList, "");
    let unknown = xml.add(Some(other), OtherInformation, "");
    let eku = xml.add(Some(other), ExtendedKeyUsage, "");
    let purpose = add_identifier(&mut xml, eku, KeyPurposeId, " URN:OID:1.2.3 ");
    add_identifier(&mut xml, eku, KeyPurposeId, "1.2.4");
    let subject = xml.add(Some(other), CertSubjectDnAttribute, "");
    add_identifier(&mut xml, subject, AttributeOid, "2.5.4.3");
    add_identifier(&mut xml, subject, AttributeOid, "urn:oid:2.5.4.10");
    let work = budget(1 << 20, usize::MAX);
    let snapshot = xml.snapshot();
    let result = qualification::read(&Access::new(&xml, snapshot, &work), root).unwrap();
    let [tree] = &*result else {
        panic!("one element")
    };
    assert_eq!(tree.service.node, current);
    assert_eq!(tree.extension.node, extension);
    assert_eq!(tree.source.snapshot, snapshot);
    assert!(tree.critical);
    assert_eq!(
        tree.qualifiers[0].uri.as_str(),
        "https://example.test/qualifier"
    );
    let nodes = &tree.conditions;
    assert_eq!(nodes.len(), 7);
    assert!(matches!(
        nodes[0].predicate,
        Predicate::KeyUsage {
            required: 257,
            forbidden: 1
        }
    ));
    assert_eq!(nodes[2].source.node, unknown);
    assert!(matches!(nodes[2].predicate, Predicate::Unknown));
    for (index, expected) in [
        (1, Set::Policy),
        (3, Set::ExtendedKeyUsage),
        (4, Set::SubjectDnAttribute),
    ] {
        let Predicate::Identifiers { kind, values } = &nodes[index].predicate else {
            panic!("set")
        };
        assert_eq!(*kind, expected);
        assert_eq!(values.len(), if index == 1 { 1 } else { 2 });
        assert!(
            values
                .iter()
                .all(|id| matches!(id.value, IdentifierValue::Oid(_)))
        );
    }
    let Predicate::Identifiers { values, .. } = &nodes[3].predicate else {
        panic!("purposes")
    };
    assert_eq!(values[0].source.node, purpose);
    let IdentifierValue::Oid(oid) = &values[0].value else {
        panic!("OID")
    };
    assert_eq!(oid.as_oid().as_bytes(), [42, 3]);
    assert!(
        matches!(&nodes[5].predicate, Predicate::List { assertion: Assertion::None, children } if **children == [1, 2, 3, 4])
    );
    assert!(
        matches!(&nodes[6].predicate, Predicate::List { assertion: Assertion::All, children } if **children == [0, 5])
    );
    assert!(work.used() > 0);
    drop(result);
    assert_eq!(work.used(), 0);
}

#[test]
fn history_and_uninterpreted_identifiers_are_independent() {
    // A later service instance must not inherit the previous extension's
    // criticality, qualifiers or condition indices.
    use Element::*;
    let Fixture {
        mut xml,
        root,
        history,
        ..
    } = national_list();
    let extensions = xml.add(Some(history), ServiceInformationExtensions, "");
    let extension = xml.add(Some(extensions), Extension, "");
    xml.attr(extension, "", "Critical", "false");
    let group = xml.add(Some(extension), Qualifications, "");
    let source = xml.add(Some(group), QualificationElement, "");
    let qualifiers = xml.add(Some(source), Qualifiers, "");
    for uri in ["urn:example:first", "urn:example:second"] {
        let q = xml.add(Some(qualifiers), Qualifier, "");
        xml.attr(q, "", "uri", uri);
    }
    let list = xml.add(Some(source), CriteriaList, "");
    xml.attr(list, "", "assert", "atLeastOne");
    let set = xml.add(Some(list), PolicySet, "");
    for value in ["urn:oid:1.02.3", "https://example.test/policy", "1.2.3"] {
        add_identifier(&mut xml, set, PolicyIdentifier, value);
    }
    let contradicted = add_identifier(&mut xml, set, PolicyIdentifier, "1.2.4");
    xml.attr(contradicted, "", "Qualifier", "OIDAsURN");
    let work = budget(1 << 20, usize::MAX);
    let result = qualification::read(&Access::new(&xml, xml.snapshot(), &work), root).unwrap();
    let [current, past] = &*result else {
        panic!("two instances")
    };
    assert!(current.critical);
    assert!(!past.critical);
    assert_eq!(past.source.node, source);
    assert_eq!(past.service.node, history);
    assert_eq!(past.qualifiers.len(), 2);
    assert_eq!(past.qualifiers[1].uri.as_str(), "urn:example:second");
    let Predicate::Identifiers { values, .. } = &past.conditions[0].predicate else {
        panic!("policy")
    };
    assert_eq!(values.len(), 4);
    assert!(
        matches!(&values[0].value, IdentifierValue::Unsupported(text) if text.as_str() == "urn:oid:1.02.3")
    );
    assert!(matches!(values[1].value, IdentifierValue::Unsupported(_)));
    assert!(matches!(values[2].value, IdentifierValue::Oid(_)));
    assert!(matches!(values[3].value, IdentifierValue::Unsupported(_)));
    assert!(
        matches!(&past.conditions[1].predicate, Predicate::List { assertion: Assertion::AtLeastOne, children } if **children == [0])
    );
}

#[test]
fn failed_visits_release_all_storage_and_keep_the_cause() {
    // Admission failures and late grammar errors cannot publish a partial tree.
    let Fixture {
        mut xml,
        root,
        current,
        criteria,
        ..
    } = national_list();
    let snapshot = xml.snapshot();
    let work = budget(1 << 20, usize::MAX);
    let access = Access::new(&xml, snapshot, &work);
    assert!(matches!(
        qualification::read(&access, current),
        Err(Error::Uncovered(_))
    ));
    let before = work.work_used();
    drop(qualification::read(&access, root).unwrap());
    let exact = work.work_used() - before;
    let precise = budget(1 << 20, exact);
    drop(qualification::read(&Access::new(&xml, snapshot, &precise), root).unwrap());
    assert_eq!(precise.work_used(), exact);
    let short = budget(1 << 20, exact - 1);
    assert!(matches!(
        qualification::read(&Access::new(&xml, snapshot, &short), root),
        Err(
            Error::Visitor(ProjectionError::Resource(MemoryError::WorkExceeded))
                | Error::Access(crate::xml::AccessError::Resource {
                    cause: MemoryError::WorkExceeded,
                    ..
                })
        )
    ));
    assert_eq!(short.used(), 0);
    let empty = budget(0, usize::MAX);
    assert!(matches!(
        qualification::read(&Access::new(&xml, snapshot, &empty), root),
        Err(Error::Visitor(ProjectionError::Resource(
            MemoryError::LimitExceeded
        )))
    ));
    xml.rows[criteria].children.clear();
    assert!(
        matches!(qualification::read(&Access::new(&xml, snapshot, &work), root),
        Err(Error::Malformed(node)) if node == criteria)
    );
    assert_eq!(work.used(), 0);
}

#[test]
fn empty_wrapper_cannot_make_an_empty_assertion_true() {
    // §5.5.9.2.2.0 requires assertions, not just a container for them.
    let Fixture {
        mut xml,
        root,
        criteria,
        ..
    } = national_list();
    xml.rows[criteria].children.clear();
    xml.add(Some(criteria), Element::OtherCriteriaList, "");
    let work = budget(1 << 20, usize::MAX);
    let access = Access::new(&xml, xml.snapshot(), &work);
    assert!(matches!(
        qualification::read(&access, root),
        Err(Error::Malformed(_) | Error::Visitor(ProjectionError::Structure))
    ));
    assert_eq!(work.used(), 0);
}
