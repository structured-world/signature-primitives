use super::*;
use structured_xades::trusted_list::{Element, profile};

const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const SHA256: &str = "urn:test:checksum";

pub(super) struct Projection {
    root: profile::DocumentRoot<usize>,
    enveloped: Option<usize>,
    key_info: profile::KeyInfoValue,
}

impl profile::ProfileXml for Tree {
    fn document_root<W: Work>(
        &self,
        snapshot: Snapshot<u8, u8>,
        work: &W,
    ) -> Result<profile::DocumentRoot<usize>, Cause> {
        work.charge_work(1).map_err(Cause::Resource)?;
        let projection = self.trusted_list.as_ref().ok_or(Cause::Source)?;
        self.check(snapshot, projection.root.document)?;
        Ok(projection.root)
    }

    fn enveloped_coverage<W: Work>(
        &self,
        snapshot: Snapshot<u8, u8>,
        signature: usize,
        reference: usize,
        work: &W,
    ) -> Result<bool, Cause> {
        work.charge_work(1).map_err(Cause::Resource)?;
        self.check(snapshot, reference)?;
        if signature != 0 {
            return Err(Cause::Source);
        }
        Ok(self.trusted_list.as_ref().ok_or(Cause::Source)?.enveloped == Some(reference))
    }

    fn key_info_value<W: Work>(
        &self,
        snapshot: Snapshot<u8, u8>,
        node: usize,
        _: &structured_pkix::Certificate<'_>,
        work: &W,
    ) -> Result<profile::KeyInfoValue, Cause> {
        work.charge_work(1).map_err(Cause::Resource)?;
        self.check(snapshot, node)?;
        Ok(self.trusted_list.as_ref().ok_or(Cause::Source)?.key_info)
    }
}

fn add(
    tree: &mut Tree,
    parent: Option<usize>,
    namespace: &'static str,
    local: &'static str,
) -> usize {
    let node = tree.nodes.len();
    tree.nodes.push(element(parent, namespace, local));
    node
}

struct Fixture {
    tree: Tree,
    root: usize,
    document: usize,
    canonicalization: usize,
    transforms: usize,
    first: usize,
    second: usize,
    signing_certificate: usize,
    certificate_method: usize,
    ski: usize,
}

fn fixture() -> Fixture {
    let (mut tree, [signing_certificate, _, _, certificate_method, _, _]) = certificate_tree();
    let document = add(&mut tree, None, "", "Document");
    let tsl = Element::TrustServiceStatusList.name();
    let root = add(&mut tree, Some(document), tsl.namespace, tsl.local);
    tree.nodes[0].parent = Some(root);
    tree.references[0].target = Some(root);
    tree.evidence_attributes.push((10, "URI", "#list"));
    let canonicalization = add(&mut tree, Some(9), DS, "CanonicalizationMethod");
    let transforms = add(&mut tree, Some(10), DS, "Transforms");
    let first = add(&mut tree, Some(transforms), DS, "Transform");
    let second = add(&mut tree, Some(transforms), DS, "Transform");
    tree.digest_algorithms.extend([
        (canonicalization, EXCLUSIVE),
        (first, ENVELOPED),
        (second, EXCLUSIVE),
        (certificate_method, SHA256),
    ]);
    let data = add(&mut tree, Some(13), DS, "X509Data");
    let ski = add(&mut tree, Some(data), DS, "X509SKI");
    tree.trusted_list = Some(Projection {
        root: profile::DocumentRoot {
            document,
            element: root,
        },
        enveloped: Some(10),
        key_info: profile::KeyInfoValue::Matches,
    });
    Fixture {
        tree,
        root,
        document,
        canonicalization,
        transforms,
        first,
        second,
        signing_certificate,
        certificate_method,
        ski,
    }
}

fn inspect(tree: &Tree, root: usize) -> profile::Evidence<Tree> {
    let work = funded();
    profile::check(&Access::new(tree, tree.snapshot(), &work), root, 0, None).unwrap()
}

#[test]
fn tsl_profile_binds_exact_element_and_empty_uri_document_targets() {
    // Both forms can authenticate this list, even with SignedProperties.
    let Fixture {
        mut tree,
        root,
        document,
        ..
    } = fixture();
    let report = inspect(&tree, root);
    assert_eq!(report.list().node, root);
    assert_eq!(report.signature(), 0);
    assert_eq!(report.signed_info(), 9);
    assert_eq!(report.operator(), profile::Operator::Unchecked);
    assert!(report.matches_b_1_0());
    assert!(report.has_usable_coverage());
    tree.evidence_attributes[0].2 = "";
    tree.references[0].target = Some(document);
    assert!(inspect(&tree, root).matches_b_1_0());
    // XMLDSig §4.4.3.2 also defines this same-document XPointer as the
    // document node. It identifies the same list in the original snapshot.
    tree.evidence_attributes[0].2 = "#xpointer(/)";
    assert!(inspect(&tree, root).matches_b_1_0());
    tree.trusted_list.as_mut().unwrap().root.element = 2;
    assert_eq!(
        inspect(&tree, root).reference(),
        profile::Reference::Missing
    );
    tree.trusted_list.as_mut().unwrap().root.element = root;
    tree.evidence_attributes[0].2 = "https://example.test/other.xml";
    tree.references[0].target = Some(root);
    assert_eq!(
        inspect(&tree, root).reference(),
        profile::Reference::Missing
    );
    tree.evidence_attributes.clear();
    assert_eq!(
        inspect(&tree, root).reference(),
        profile::Reference::Missing
    );
}

#[test]
fn tsl_profile_applies_any_uri_whitespace_before_classifying_target() {
    // XMLDSig's anyURI attribute collapses XML whitespace before interpretation.
    let Fixture {
        mut tree,
        root,
        document,
        ..
    } = fixture();
    tree.evidence_attributes[0].2 = " \t#list \r";
    let fragment = inspect(&tree, root);
    assert!(fragment.matches_b_1_0());
    assert!(fragment.has_usable_coverage());
    tree.evidence_attributes[0].2 = " \t\r\n";
    tree.references[0].target = Some(document);
    let empty = inspect(&tree, root);
    assert!(empty.matches_b_1_0());
    assert!(empty.has_usable_coverage());
}

#[test]
fn tsl_profile_distinguishes_explicit_methods_from_actual_coverage() {
    // Correct URI spelling cannot substitute for verification evidence.
    let Fixture {
        mut tree,
        root,
        canonicalization,
        transforms,
        first,
        second,
        ..
    } = fixture();
    tree.trusted_list.as_mut().unwrap().enveloped = None;
    let report = inspect(&tree, root);
    assert!(report.matches_b_1_0());
    assert!(!report.has_usable_coverage());
    tree.trusted_list.as_mut().unwrap().enveloped = Some(10);
    tree.signature_status = Status::Invalid;
    assert!(!inspect(&tree, root).has_usable_coverage());
    tree.signature_status = Status::Valid;

    tree.digest_algorithms = vec![
        (canonicalization, EXCLUSIVE),
        (first, EXCLUSIVE),
        (second, ENVELOPED),
    ];
    assert_eq!(
        inspect(&tree, root).reference(),
        profile::Reference::Transforms(10)
    );
    tree.digest_algorithms = vec![
        (canonicalization, EXCLUSIVE),
        (first, ENVELOPED),
        (second, EXCLUSIVE),
    ];
    let extra = add(&mut tree, Some(transforms), DS, "Transform");
    assert_eq!(
        inspect(&tree, root).reference(),
        profile::Reference::Transforms(10)
    );
    tree.nodes[extra].parent = Some(1);
    add(&mut tree, Some(10), DS, "Transforms");
    assert_eq!(
        inspect(&tree, root).reference(),
        profile::Reference::Transforms(10)
    );
    tree.digest_algorithms[0].1 = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
    assert!(!inspect(&tree, root).exclusive_signed_info());
}

#[test]
fn tsl_profile_prefers_a_covered_reference_over_an_uncovered_match() {
    // An extra reference cannot mask a later valid exact-target reference.
    let Fixture { mut tree, root, .. } = fixture();
    tree.references[1].target = Some(root);
    tree.evidence_attributes.push((11, "URI", "#list"));
    let transforms = add(&mut tree, Some(11), DS, "Transforms");
    let first = add(&mut tree, Some(transforms), DS, "Transform");
    let second = add(&mut tree, Some(transforms), DS, "Transform");
    tree.digest_algorithms
        .extend([(first, ENVELOPED), (second, EXCLUSIVE)]);
    tree.trusted_list.as_mut().unwrap().enveloped = Some(11);
    assert_eq!(
        inspect(&tree, root).reference(),
        profile::Reference::Match {
            node: 11,
            status: Status::Valid,
            enveloped: true,
        }
    );
    tree.references[1].status = Status::Invalid;
    assert!(!inspect(&tree, root).has_usable_coverage());
}

#[test]
fn tsl_operator_binding_reuses_the_original_checked_certificate() {
    // Supply real common digest/key receipts and verify that SKI outcomes remain distinct.
    let Fixture {
        mut tree,
        root,
        signing_certificate,
        certificate_method,
        ski,
        ..
    } = fixture();
    let work = funded();
    let bytes = candidate_certificate();
    let parser = structured_asn1::Parser::der(work.clone());
    let candidate = structured_pkix::Certificate::read(&parser, &bytes, 900).unwrap();
    tree.binary = vec![bytes.iter().copied().fold(0, core::ops::BitXor::bitxor)];
    tree.key_association = certificate::KeyAssociation::Same;
    let access = Access::new(&tree, tree.snapshot(), &work);
    let layout = container::locate(&access, 0).unwrap();
    let bound = binding::bind(&access, &layout).unwrap();
    let signed = properties::read(&access, &bound).unwrap();
    let refs = certificate::read(&access, &signed).unwrap();
    let provider = WholeCertificate {
        mode: DigestMode::Available,
        method: certificate_method,
        calls: Cell::new(0),
        pointer: Cell::new(0),
    };
    let checked = certificate::check(&tree, &bound, &refs, &candidate, &provider, &work).unwrap();
    for (value, expected) in [
        (
            profile::KeyInfoValue::Matches,
            profile::Operator::Bound(signing_certificate),
        ),
        (
            profile::KeyInfoValue::Mismatch,
            profile::Operator::KeyMismatch(ski),
        ),
        (
            profile::KeyInfoValue::Unchecked,
            profile::Operator::KeyUnchecked(ski),
        ),
        (
            profile::KeyInfoValue::Unrelated,
            profile::Operator::KeyUnchecked(ski),
        ),
    ] {
        tree.trusted_list.as_mut().unwrap().key_info = value;
        let access = Access::new(&tree, tree.snapshot(), &work);
        assert_eq!(
            profile::check(&access, root, 0, Some(&checked))
                .unwrap()
                .operator(),
            expected
        );
    }
    let hashes = provider.calls.get();
    tree.generation.set(2);
    let access = Access::new(&tree, tree.snapshot(), &work);
    assert_eq!(
        profile::check(&access, root, 0, Some(&checked))
            .unwrap()
            .operator(),
        profile::Operator::Foreign(signing_certificate)
    );
    assert_eq!(provider.calls.get(), hashes);
}

#[test]
fn tsl_profile_rejects_foreign_reference_and_stale_or_unfunded_queries() {
    // Never use an ordinal receipt for a different original node.
    let Fixture { mut tree, root, .. } = fixture();
    let snapshot = tree.snapshot();
    let work = funded();
    tree.references[0].node = 11;
    assert!(matches!(
        profile::check(&Access::new(&tree, snapshot, &work), root, 0, None),
        Err(profile::Error::Structure {
            kind: profile::Structure::ReferenceIdentity,
            node: 10
        })
    ));
    tree.generation.set(2);
    assert!(matches!(
        profile::check(&Access::new(&tree, snapshot, &work), root, 0, None),
        Err(profile::Error::Access(AccessError::Changed { .. }))
    ));
    let no_work = Memory::new(Arc::new(MemoryAccount::new(0, 0)));
    assert!(matches!(
        profile::check(
            &Access::new(&tree, tree.snapshot(), &no_work),
            root,
            0,
            None
        ),
        Err(profile::Error::Access(AccessError::Resource {
            cause: MemoryError::WorkExceeded,
            ..
        }))
    ));
}
