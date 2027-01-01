//! Original extended property production and consumption with shared source plans.

use super::{
    lifecycle::{Draft, Written},
    *,
};
use sha2::{Digest as _, Sha256};
use structured_asn1::Parser;
use structured_cms::timestamp::{Request, Requested, Response};
use structured_xades::{
    extended,
    produce::{self, ExtendedAugmentation},
    timestamp::{ExtendedKind, ReferenceSyntax},
};

fn add(xml: &mut Tree, parent: usize, ns: &'static str, local: &'static str) -> usize {
    let node = xml.nodes.len();
    xml.nodes.push(element(Some(parent), ns, local));
    node
}

#[test]
fn retained_sibling_material_outlives_both_visits() {
    // A broken token occupies its original slot. Keep material borrowed
    // from the second token after its temporary CMS catalogue has dropped.
    use timestamp::{CarriedChoice, RetainedToken, TokenPipelineError, TokenProfile};
    let (mut xml, first, second) = token_pipeline_tree();
    let crl = readable_crl_fixture(b"261012120000Z");
    let ocsp = carried_ocsp_choice(&ocsp_material_with_certificate(&candidate_certificate()));
    xml.binary = inspection_token_with_choices(&[vec![0x30, 0], crl.clone(), ocsp].concat(), 5);
    xml.binary_routes.push((first, vec![0x30, 0]));
    let work = funded();
    let parser = Parser::der(work.clone());
    let operation = parser.read(&[], 0).unwrap();
    let access = Access::new(&xml, xml.snapshot(), &work);
    let bound = binding::bind(&access, &container::locate(&access, 0).unwrap()).unwrap();
    let held = work.used();
    let mut sources = Vec::new();
    extended::inspect_timestamps(&access, &bound, ReferenceSyntax::V2, |property, _| {
        property.retain_tokens(
            &xml,
            &operation,
            TokenProfile::Etsi,
            |_| false,
            |location, ordinal, retained| {
                let RetainedToken::Encoded(source) = retained else {
                    panic!("expected decoded token")
                };
                assert_eq!(source.location(), location);
                assert_eq!(source.token_index(), ordinal);
                assert_eq!(source.stamp_index(), property.ordinal());
                assert_eq!(source.bytes().as_ptr() as usize, xml.decoded_pointer.get());
                sources.push(source);
                Ok::<_, ()>(())
            },
        )
    })
    .unwrap();
    assert_eq!(sources.len(), 2);
    assert!(work.used() > held);
    assert!(matches!(
        sources[0].with_entry_in::<(), ()>(&operation, |_| panic!("broken token")),
        Err(TokenPipelineError::Token { location, cause }) if location.node == first && !cause.is_terminal()
    ));
    let (list, basic) = sources[1]
        .with_entry_in(&operation, |entry| {
            assert!(matches!(
                entry.source().encoding_conformance(),
                timestamp::EncodingConformance::Matches
            ));
            let mut list = None;
            let mut basic = None;
            let mut visited = 0;
            entry.inspect_material_in(&operation, 1, |location, origin, choice| {
                assert_eq!(location.node, second);
                assert_eq!((origin.token, origin.choice), (1, visited));
                match (visited, choice) {
                    (0, CarriedChoice::Unreadable(timestamp::CarriedCause::Pkix(cause))) => {
                        assert!(!cause.is_resource());
                    }
                    (1, CarriedChoice::Crl(value)) => list = Some(value),
                    (
                        2,
                        CarriedChoice::Ocsp {
                            basic: Ok(Some(value)),
                            ..
                        },
                    ) => basic = Some(value),
                    _ => panic!("unexpected choice"),
                }
                visited += 1;
                Ok(())
            })?;
            assert_eq!(visited, 3);
            Ok::<_, timestamp::CarriedError<_, _, _>>((list.unwrap(), basic.unwrap()))
        })
        .unwrap();
    let bytes = sources[1].bytes().as_ptr_range();
    assert_eq!(list.as_bytes(), crl);
    assert!(bytes.contains(&list.as_bytes().as_ptr()));
    assert!(bytes.contains(&basic.as_bytes().as_ptr()));
    drop((list, basic));
    drop(sources);
    assert_eq!(work.used(), held);
    let prepared = prepare::prepare(&access, 0, unsigned::Requirements::Archival, None).unwrap();
    assert!(matches!(
        timestamp::with_tokens(&xml, &prepared, &operation, TokenProfile::Etsi, |_, _| Ok::<_, ()>(())),
        Err(TokenPipelineError::Token { location, .. }) if location.node == first
    ));
}

#[test]
fn inspected_entry_propagates_query_and_visitor_refusals() {
    // A direct inspection entry pays for the later query even when the
    // producing operation has room. Visitor failure preserves its coordinates.
    let (mut xml, _, _) = token_pipeline_tree();
    xml.binary = inspection_token_with_choices(&[0x30, 0], 3);
    let work = funded();
    let parser = Parser::der(work.clone());
    let operation = parser.read(&[], 0).unwrap();
    let limited = Parser::new(
        structured_asn1::Encoding::Der,
        structured_asn1::Limits {
            max_work: 0,
            ..structured_asn1::Limits::default()
        },
        funded(),
    );
    let denied = limited.read(&[], 0).unwrap();
    let access = Access::new(&xml, xml.snapshot(), &work);
    let bound = binding::bind(&access, &container::locate(&access, 0).unwrap()).unwrap();
    let mut token = 0;
    extended::inspect_timestamps(&access, &bound, ReferenceSyntax::V2, |property, _| {
        property.inspect_tokens(&xml, &operation, timestamp::TokenProfile::Etsi, |_| false, |location, _, reading| {
            let timestamp::TokenInspection::Encoded(entry) = reading else { panic!("expected token") };
            let refused = entry.inspect_material_in(&denied, token, |_, _, _| panic!("unfunded")).unwrap_err();
            assert_eq!(refused.location, location);
            assert_eq!(refused.origin.token, token);
            assert!(matches!(refused.cause, timestamp::CarriedCause::Encoding(cause) if cause.is_resource()));
            let stopped = entry.inspect_material_in(&operation, token, |_, _, _| Err(MemoryError::WorkExceeded)).unwrap_err();
            assert_eq!(stopped.location, location);
            assert_eq!((stopped.origin.token, stopped.origin.choice), (token, 0));
            assert!(matches!(stopped.cause, timestamp::CarriedCause::Resource(MemoryError::WorkExceeded)));
            token += 1;
            Ok::<_, ()>(())
        })
    }).unwrap();
    assert_eq!(token, 2);
}

#[test]
fn deferred_properties_keep_their_original_token_readings() {
    // A duplicate in the first property must not force another parse of the
    // archive beside it when the TSA is selected after the walk.
    let (mut xml, _, second) = token_pipeline_tree();
    add(&mut xml, 8, XADES, "EncapsulatedTimeStamp");
    xml.binary = inspection_token();
    let work = funded();
    let parser = Parser::der(work.clone());
    let operation = parser.read(&[], 0).unwrap();
    let access = Access::new(&xml, xml.snapshot(), &work);
    let bound = binding::bind(&access, &container::locate(&access, 0).unwrap()).unwrap();
    let held = work.used();
    let mut items = Vec::new();
    extended::retain_timestamps(&access, &bound, ReferenceSyntax::V2, |item| {
        items.push(item);
        Ok::<_, ()>(())
    })
    .unwrap();
    assert_eq!(items.len(), 2);
    let later = items.pop().unwrap();
    assert!(items.pop().unwrap().into_reading().is_err());
    let property = later.property();
    assert_eq!(property.ordinal(), 1);
    let mut sources = Vec::new();
    property
        .retain_tokens(
            &xml,
            &operation,
            timestamp::TokenProfile::Etsi,
            |_| false,
            |_, _, token| {
                let timestamp::RetainedToken::Encoded(source) = token else {
                    panic!("encoded")
                };
                sources.push(source);
                Ok::<_, ()>(())
            },
        )
        .unwrap();
    let stamp = later.into_reading().unwrap();
    assert_eq!(stamp.tokens(), &[second]);
    let parsed = sources[0].read_in(&operation).unwrap();
    assert_eq!(parsed.entry().source().property(), stamp.node());
    assert_eq!(
        parsed.entry().source().bytes().as_ptr(),
        sources[0].bytes().as_ptr()
    );
    drop(parsed);
    drop((sources, stamp));
    assert_eq!(work.used(), held);
}

#[test]
fn inspection_preserves_failed_property_and_token_ordinals() {
    // Duplicate singleton tokens invalidate the property, even when one
    // parses. A later archive must keep its position and its own bytes.
    let (mut xml, first, second) = token_pipeline_tree();
    let duplicate = add(&mut xml, 8, XADES, "EncapsulatedTimeStamp");
    let archive = xml.nodes[second].parent.unwrap();
    let third = add(&mut xml, archive, XADES, "EncapsulatedTimeStamp");
    xml.binary = inspection_token();
    xml.binary_routes.push((first, vec![0x30, 0]));
    xml.binary_routes.push((second, vec![0x30, 0]));
    let work = funded();
    let parser = Parser::der(work.clone());
    let operation = parser.read(&[], 900).unwrap();
    let access = Access::new(&xml, xml.snapshot(), &work);
    let layout = container::locate(&access, 0).unwrap();
    let bound = binding::bind(&access, &layout).unwrap();
    let held = work.used();
    let mut seen = Vec::new();
    extended::inspect_timestamps(&access, &bound, ReferenceSyntax::V2, |property, reading| {
        let stamp = property.ordinal();
        if stamp == 0 {
            assert_eq!(property.role(), Role::Signature);
            assert!(
                matches!(reading,Err(timestamp::InputError::Duplicate{node}) if *node == duplicate)
            );
        } else {
            assert_eq!(property.role(), Role::Archive);
            assert_eq!(reading.as_ref().unwrap().tokens(), [second, third]);
        }
        property.inspect_tokens(
            &xml,
            &operation,
            timestamp::TokenProfile::Etsi,
            |_| false,
            |location, index, token| {
                let valid = match token {
                    timestamp::TokenInspection::Encoded(entry) => {
                        let source = entry.source();
                        assert_eq!(source.stamp_index(), stamp);
                        assert_eq!(source.token_index(), index);
                        assert_eq!(source.location(), location);
                        assert_eq!(source.property(), property.location().node);
                        assert_eq!(source.signature(), 0);
                        assert_eq!(source.bytes(), xml.binary);
                        assert_eq!(source.bytes().as_ptr() as usize, xml.decoded_pointer.get());
                        assert_eq!(entry.reading().reader().memory().used(), work.used());
                        true
                    }
                    timestamp::TokenInspection::Malformed { bytes, .. } => {
                        assert_eq!(bytes, [0x30, 0]);
                        false
                    }
                    _ => panic!("unexpected inspection"),
                };
                seen.push((stamp, index, location.node, valid));
                Ok::<_, ()>(())
            },
        )
    })
    .unwrap();
    assert_eq!(
        seen,
        [
            (0, 0, first, false),
            (0, 1, duplicate, true),
            (1, 0, second, false),
            (1, 1, third, true)
        ]
    );
    assert_eq!(work.used(), held);
    assert!(
        matches!(extended::prepare(&access,&bound,ReferenceSyntax::V2),
        Err(extended::Error::Timestamp(timestamp::InputError::Duplicate{node})) if node == duplicate)
    );
}

#[test]
fn inspection_stops_on_owner_generation_and_budget_refusal() {
    use timestamp::{InspectionError::Visitor, TokenPipelineError::Access as Failure};
    // An operational error must stop before any later reading. A visitor
    // changing the generation also invalidates the current source.
    for mode in 0..5 {
        let (mut xml, first, _) = token_pipeline_tree();
        xml.binary = inspection_token();
        if mode < 2 {
            xml.decoding = Decoding::Refuse;
        }
        if mode == 2 {
            xml.binary_encoding = Some("http://uri.etsi.org/01903/v1.2.2#PER");
        }
        let work = funded();
        let budget = if mode == 4 {
            Memory::new(Arc::new(MemoryAccount::new(1024, 0)))
        } else {
            work.clone()
        };
        let parser = Parser::der(budget);
        let operation = parser.read(&[], 0).unwrap();
        let access = Access::new(&xml, xml.snapshot(), &work);
        let layout = container::locate(&access, 0).unwrap();
        let bound = binding::bind(&access, &layout).unwrap();
        let mut calls = 0;
        let result =
            extended::inspect_timestamps(&access, &bound, ReferenceSyntax::V2, |property, _| {
                property.inspect_tokens(
                    &xml,
                    &operation,
                    timestamp::TokenProfile::Etsi,
                    |cause| mode == 1 && matches!(cause, Cause::Source),
                    |_, _, token| {
                        calls += 1;
                        match mode {
                            1 => assert!(matches!(
                                token,
                                timestamp::TokenInspection::Decode(Cause::Source)
                            )),
                            2 => assert!(matches!(
                                token,
                                timestamp::TokenInspection::Encoding(
                                    binary::Error::UnsupportedEncoding { .. }
                                )
                            )),
                            3 => xml.generation.set(xml.generation.get() + 1),
                            _ => panic!("terminal failure reached visitor"),
                        }
                        Ok::<_, ()>(())
                    },
                )
            });
        match mode {
            0 => assert!(matches!(
                result,
                Err(Visitor(Failure(AccessError::Xml(Cause::Source))))
            )),
            1 | 2 => {
                result.unwrap();
                assert_eq!(calls, 2);
            }
            3 => assert!(
                matches!(result,Err(Visitor(Failure(AccessError::Changed{node}))) if node == first)
            ),
            4 => assert!(matches!(
                result,
                Err(Visitor(Failure(AccessError::Resource {
                    cause: MemoryError::WorkExceeded,
                    ..
                })))
            )),
            _ => unreachable!(),
        }
    }
}

fn reference_prefix(xml: &mut Tree, syntax: ReferenceSyntax) -> [usize; 2] {
    let revocation = add(xml, 7, XADES, "CompleteRevocationRefs");
    let other = add(xml, revocation, XADES, "OtherRefs");
    add(xml, other, XADES, "OtherRef");
    let (ns, local) = match syntax {
        ReferenceSyntax::Original => (XADES, "CompleteCertificateRefs"),
        ReferenceSyntax::V2 => (XADES_141, "CompleteCertificateRefsV2"),
    };
    let certificates = add(xml, 7, ns, local);
    let certs = add(xml, certificates, ns, "CertRefs");
    let cert = add(xml, certs, XADES, "Cert");
    let digest = add(xml, cert, XADES, "CertDigest");
    add(xml, digest, DS, "DigestMethod");
    add(xml, digest, DS, "DigestValue");
    if syntax == ReferenceSyntax::Original {
        let issuer = add(xml, cert, XADES, "IssuerSerial");
        add(xml, issuer, DS, "X509IssuerName");
        add(xml, issuer, DS, "X509SerialNumber");
    }
    [revocation, certificates]
}

#[test]
fn c_hash_and_xl_value_bind_the_required_original_certificate() {
    // A matching C digest does not prove that the original XL value is present.
    // Both comparisons preserve the separately funded certificate source.
    let origin = funded();
    let input = candidate_certificate();
    let parser = Parser::new(
        structured_asn1::Encoding::Der,
        structured_asn1::Limits {
            max_work: 20_000,
            ..structured_asn1::Limits::default()
        },
        origin.clone(),
    );
    let certificate = structured_pkix::Certificate::read(&parser, &input, 100).unwrap();
    let required = [validation::ReferenceTarget::Certificate(&certificate)];
    let (mut xml, _, _) = Tree::stamped(Role::Signature);
    let syntax = ReferenceSyntax::Original;
    reference_prefix(&mut xml, syntax);
    let values = add(&mut xml, 7, XADES, "CertificateValues");
    add(&mut xml, values, XADES, "EncapsulatedX509Certificate");
    let work = funded();
    let hash = input.iter().fold(0, |hash, byte| hash ^ byte);
    for wire in [hash, hash ^ 1] {
        xml.binary = vec![wire];
        let access = Access::new(&xml, xml.snapshot(), &work);
        let layout = container::locate(&access, 0).unwrap();
        let bound = binding::bind(&access, &layout).unwrap();
        let prepared = extended::prepare(&access, &bound, syntax).unwrap();
        let reference = &prepared.references()[1].entries()[0];
        let (method, _) = reference.digest().unwrap();
        let provider = WholeCertificate {
            mode: DigestMode::Available,
            method,
            calls: Cell::new(0),
            pointer: Cell::new(0),
        };
        let expected = if wire == hash {
            validation::RequiredReferences::Complete
        } else {
            validation::RequiredReferences::Unmatched(reference.node())
        };
        assert_eq!(
            validation::check_required_references(
                &xml,
                &prepared.references()[1],
                &required,
                &provider,
                &work,
            )
            .unwrap(),
            expected,
        );
        assert_eq!(
            extended::check_incorporation(&xml, &prepared.values()[0], &required, &work).unwrap(),
            Some(0),
        );
    }
    xml.binary = input.clone();
    let access = Access::new(&xml, xml.snapshot(), &work);
    let catalogue = material::read(&access, values).unwrap();
    assert_eq!(
        extended::check_incorporation(&xml, &catalogue, &required, &work).unwrap(),
        None,
    );
    let producing = parser.execution_in(&origin);
    producing
        .charge_work(producing.work_remaining() as u64)
        .unwrap();
    assert!(matches!(
        extended::check_incorporation(&xml, &catalogue, &required, &work),
        Err(binary::Error::Callback {
            cause: MemoryError::WorkExceeded,
            ..
        }),
    ));
}

fn source_bytes(
    source: &mut impl stream::Source<Error = InputError<Cause, usize>>,
    work: &Memory,
) -> Vec<u8> {
    let mut output = Collect::new(work);
    stream::run(source, &mut output, work, "fixture", 0).unwrap();
    output.bytes().to_vec()
}

fn canonical_ids(input: &[u8]) -> Vec<usize> {
    input
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|entry| entry[0] == b'E')
        .map(|entry| usize::from(entry[1]))
        .collect()
}

#[test]
fn x1_and_x2_preserve_wire_order_in_both_vocabularies() {
    // Verify exactly the previously staged input after the token is inserted.
    // The order deliberately differs from the enumeration of allowed roles.
    for syntax in [ReferenceSyntax::Original, ReferenceSyntax::V2] {
        for x1 in [true, false] {
            let (mut xml, _, _) = Tree::stamped(Role::Signature);
            let refs = reference_prefix(&mut xml, syntax);
            let unrelated = add(&mut xml, 7, XADES, "CertificateValues");
            let method = add(&mut xml, 0, DS, "CanonicalizationMethod");
            let kind = if x1 {
                ExtendedKind::SignatureAndReferences(syntax)
            } else {
                ExtendedKind::ReferencesOnly(syntax)
            };
            let work = funded();
            let access = Access::new(&xml, xml.snapshot(), &work);
            let layout = container::locate(&access, 0).unwrap();
            let bound = binding::bind(&access, &layout).unwrap();
            let mut future =
                Input::prepare_extended_append(&xml, &bound, kind, method, &work).unwrap();
            let exact = source_bytes(&mut future, &work);
            let mut expected = if x1 { vec![12, 8] } else { vec![] };
            expected.extend(refs);
            assert_eq!(canonical_ids(&exact), expected);
            assert!(!expected.contains(&unrelated));
            drop(future);

            let name = kind.name();
            let stamp = add(&mut xml, 7, name.namespace, name.local);
            xml.nodes[method].parent = Some(stamp);
            add(&mut xml, stamp, XADES, "EncapsulatedTimeStamp");
            add(&mut xml, 7, XADES, "CompleteRevocationRefs");
            xml.generation.set(2);
            let access = Access::new(&xml, xml.snapshot(), &work);
            let layout = container::locate(&access, 0).unwrap();
            let bound = binding::bind(&access, &layout).unwrap();
            let stamp = timestamp::read_extended(&access, &bound, stamp, kind).unwrap();
            let mut actual = Input::prepare(&xml, &bound, &stamp, &work).unwrap();
            assert_eq!(source_bytes(&mut actual, &work), exact);
        }
    }
}

#[test]
fn c_x_xl_and_archive_inventory_retains_every_occurrence_in_its_scope() {
    // Reuse common field grammars and retain both A occurrences for checking.
    for syntax in [ReferenceSyntax::Original, ReferenceSyntax::V2] {
        let (mut xml, _, _) = Tree::stamped(Role::Signature);
        let refs = reference_prefix(&mut xml, syntax);
        let (x, _) = append_timestamp(&mut xml, 7, Role::SignatureAndReferences, 1);
        let name = ExtendedKind::SignatureAndReferences(syntax).name();
        xml.nodes[x] = element(Some(7), name.namespace, name.local);
        let certs = add(&mut xml, 7, XADES, "CertificateValues");
        let revocation = add(&mut xml, 7, XADES, "RevocationValues");
        let (a, _) = append_timestamp(&mut xml, 7, Role::Archive, 1);
        let (renewal, _) = append_timestamp(&mut xml, 7, Role::Archive, 1);
        let objects = add(&mut xml, 3, XADES, "SignedDataObjectProperties");
        let signed_stamp = add(&mut xml, objects, XADES, "AllDataObjectsTimeStamp");
        add(&mut xml, signed_stamp, DS, "CanonicalizationMethod");
        let signed_token = add(&mut xml, signed_stamp, XADES, "EncapsulatedTimeStamp");
        let work = funded();
        let access = Access::new(&xml, xml.snapshot(), &work);
        let layout = container::locate(&access, 0).unwrap();
        let bound = binding::bind(&access, &layout).unwrap();
        let prepared = extended::prepare(&access, &bound, syntax).unwrap();
        assert_eq!(
            prepared
                .references()
                .iter()
                .map(validation::ReferenceProperty::node)
                .collect::<Vec<_>>(),
            refs
        );
        assert_eq!(
            prepared.references()[1].entries()[0]
                .xml_issuer_serial()
                .is_some(),
            syntax == ReferenceSyntax::Original,
        );
        assert_eq!(
            prepared
                .values()
                .iter()
                .map(material::Catalogue::parent)
                .collect::<Vec<_>>(),
            [certs, revocation]
        );
        assert_eq!(
            prepared
                .timestamps()
                .iter()
                .map(timestamp::Stamp::node)
                .collect::<Vec<_>>(),
            [8, x, a, renewal, signed_stamp]
        );
        let prior = timestamp::extended_requirements(
            &access,
            &prepared,
            timestamp::TimestampSelection::BeforeArchive(2),
        )
        .unwrap();
        assert_eq!(
            prior
                .entries()
                .iter()
                .map(|entry| entry.property)
                .collect::<Vec<_>>(),
            [8, x, signed_stamp]
        );
        assert_eq!(prior.entries()[2].token, signed_token);
        assert_eq!(prepared.first_unverified(&[], &work).unwrap(), Some(8));
    }
}

#[test]
fn original_extended_preparation_accepts_original_signed_certificate() {
    // Original C/X/XL/A signatures protect SigningCertificate. The same
    // wire input remains outside the current EN baseline.
    let xml = super::legacy_tests::profile_tree(structured_xades::legacy::Profile::PreEn);
    let work = funded();
    let access = Access::new(&xml, xml.snapshot(), &work);
    assert!(
        prepare::prepare_extended_original(&access, 0, unsigned::Requirements::Basic, None).is_ok()
    );
    assert!(prepare::prepare(&access, 0, unsigned::Requirements::Basic, None).is_err());
}

#[test]
fn extended_stage_preparation_progresses_from_c_to_a_without_relaxing_baseline() {
    // References stay available for X and do not disqualify the XL material
    // census or A archives when the caller explicitly selects this profile.
    for syntax in [ReferenceSyntax::Original, ReferenceSyntax::V2] {
        let (mut xml, signature_stamp) = if syntax == ReferenceSyntax::Original {
            let mut xml =
                super::legacy_tests::profile_tree(structured_xades::legacy::Profile::PreEn);
            let (stamp, _) = append_timestamp(&mut xml, 7, Role::Signature, 1);
            (xml, stamp)
        } else {
            (preparation_tree(), 8)
        };
        let refs = reference_prefix(&mut xml, syntax);
        check_extended_stage(
            &xml,
            syntax,
            unsigned::Requirements::Timestamped,
            &refs,
            &[signature_stamp],
            &[],
        );

        let kind = ExtendedKind::SignatureAndReferences(syntax);
        let (x, _) = append_timestamp(&mut xml, 7, Role::SignatureAndReferences, 1);
        let name = kind.name();
        xml.nodes[x] = element(Some(7), name.namespace, name.local);
        check_extended_stage(
            &xml,
            syntax,
            unsigned::Requirements::Timestamped,
            &refs,
            &[signature_stamp, x],
            &[],
        );

        let certs = add(&mut xml, 7, XADES, "CertificateValues");
        let revocation = add(&mut xml, 7, XADES, "RevocationValues");
        let value = add(&mut xml, certs, XADES, "EncapsulatedX509Certificate");
        let artifact = candidate_certificate();
        xml.binary = artifact.clone();
        let values = [certs, revocation];
        check_extended_stage(
            &xml,
            syntax,
            unsigned::Requirements::LongTerm,
            &refs,
            &[signature_stamp, x],
            &values,
        );

        let (archive, _) = append_timestamp(&mut xml, 7, Role::Archive, 1);
        if syntax == ReferenceSyntax::Original {
            xml.nodes[archive] = element(Some(7), XADES, "ArchiveTimeStamp");
        }
        check_extended_stage(
            &xml,
            syntax,
            unsigned::Requirements::Archival,
            &refs,
            &[signature_stamp, x, archive],
            &values,
        );

        check_extended_certificate(&xml, syntax, value, &artifact);
        let work = funded();
        let access = Access::new(&xml, xml.snapshot(), &work);
        let baseline = prepare::prepare(&access, 0, unsigned::Requirements::Archival, None);
        if syntax == ReferenceSyntax::V2 {
            assert!(matches!(
                baseline,
                Err(prepare::Error::Property(properties::Error::Forbidden { node })) if refs.contains(&node)
            ));
        } else {
            assert!(baseline.is_err());
        }
    }
}

fn check_extended_certificate(xml: &Tree, syntax: ReferenceSyntax, value: usize, artifact: &[u8]) {
    let work = funded();
    let access = Access::new(xml, xml.snapshot(), &work);
    let parser = Parser::der(work.clone());
    let operation = parser.read(&[], 0).unwrap();
    if syntax == ReferenceSyntax::Original {
        let prepared =
            prepare::prepare_extended_original(&access, 0, unsigned::Requirements::LongTerm, None)
                .unwrap();
        let retained = material::retain_entry(xml, &prepared.properties.values()[0], 0, &operation)
            .unwrap()
            .unwrap();
        assert_eq!(retained.location().node, value);
        assert_eq!(retained.bytes(), artifact);
    } else {
        let prepared =
            prepare::prepare_extended_v2(&access, 0, unsigned::Requirements::LongTerm, None)
                .unwrap();
        material::with_values(xml, &prepared, &operation, |_, indexed| {
            let value = indexed
                .values()
                .iter()
                .find(|entry| entry.location.node == value)
                .unwrap();
            let material::Value::Certificate(certificate) = &value.value else {
                panic!("original certificate")
            };
            assert_eq!(certificate.as_bytes(), artifact);
            Ok::<_, ()>(())
        })
        .unwrap();
    }
}

fn check_extended_stage(
    xml: &Tree,
    syntax: ReferenceSyntax,
    stage: unsigned::Requirements,
    refs: &[usize],
    timestamps: &[usize],
    values: &[usize],
) {
    let work = funded();
    let access = Access::new(xml, xml.snapshot(), &work);
    let original;
    let v2;
    let prior = (stage == unsigned::Requirements::Archival)
        .then(|| timestamp::TimestampSelection::BeforeArchive(timestamps.len() - 1));
    let (references, material, stamps, required) = if syntax == ReferenceSyntax::Original {
        original = prepare::prepare_extended_original(&access, 0, stage, None).unwrap();
        assert!(matches!(
            original.prepared.signer(),
            structured_xades::legacy::SignerCertificate::References(_)
        ));
        let properties = &original.properties;
        (
            properties.references(),
            properties.values(),
            properties.timestamps(),
            prior.map(|selection| {
                timestamp::extended_requirements(&access, properties, selection).unwrap()
            }),
        )
    } else {
        v2 = prepare::prepare_extended_v2(&access, 0, stage, None).unwrap();
        assert_eq!(v2.extended_syntax(), Some(syntax));
        (
            v2.validation_references(),
            v2.material(),
            v2.timestamps(),
            prior.map(|selection| timestamp::requirements(&access, &v2, selection).unwrap()),
        )
    };
    assert_eq!(
        references
            .iter()
            .map(validation::ReferenceProperty::node)
            .collect::<Vec<_>>(),
        refs
    );
    assert_eq!(
        material
            .iter()
            .map(material::Catalogue::parent)
            .collect::<Vec<_>>(),
        values
    );
    assert_eq!(
        stamps
            .iter()
            .map(timestamp::Stamp::node)
            .collect::<Vec<_>>(),
        timestamps
    );
    if let Some(required) = required {
        let at = timestamps.len() - 1;
        assert_eq!(
            required
                .entries()
                .iter()
                .map(|token| token.property)
                .collect::<Vec<_>>(),
            timestamps[..at]
        );
    }
}

#[test]
fn signed_data_timestamps_use_the_default_only_in_the_historical_profile() {
    // TS 101 903 permits the implicit method on both signed timestamp forms.
    let (mut xml, _, _) = Tree::stamped(Role::Signature);
    let objects = add(&mut xml, 3, XADES, "SignedDataObjectProperties");
    let all = add(&mut xml, objects, XADES, "AllDataObjectsTimeStamp");
    add(&mut xml, all, XADES, "EncapsulatedTimeStamp");
    let one = add(&mut xml, objects, XADES, "IndividualDataObjectsTimeStamp");
    add(&mut xml, one, XADES, "Include");
    add(&mut xml, one, XADES, "EncapsulatedTimeStamp");
    let work = funded();
    let access = Access::new(&xml, xml.snapshot(), &work);
    let layout = container::locate(&access, 0).unwrap();
    let bound = binding::bind(&access, &layout).unwrap();
    let historical = extended::prepare(&access, &bound, ReferenceSyntax::Original).unwrap();
    for (stamp, node) in historical.timestamps()[1..].iter().zip([all, one]) {
        assert_eq!(stamp.node(), node);
        assert_eq!(stamp.explicit_method(), None);
    }
    assert_eq!(historical.timestamps().len(), 3);
    assert!(matches!(
        extended::prepare(&access, &bound, ReferenceSyntax::V2),
        Err(extended::Error::Timestamp(InputError::Missing { node, local: "CanonicalizationMethod" })) if node == all
    ));
}

#[test]
fn archive_names_select_distinct_original_object_and_property_coverage() {
    // The older archive omits referenced Objects and unlisted extension
    // properties. The 1.4.1 archive includes both and seals any earlier A.
    let (mut xml, _, _) = Tree::stamped(Role::Signature);
    let certs = add(&mut xml, 7, XADES, "CertificateValues");
    let revocation = add(&mut xml, 7, XADES, "RevocationValues");
    let extension = add(&mut xml, 7, "urn:extension", "Other");
    let covered = add(&mut xml, 0, DS, "Object");
    xml.references[0].target = Some(covered);
    let unreferenced = add(&mut xml, 0, DS, "Object");
    let (first, _) = append_timestamp(&mut xml, 7, Role::Archive, 1);
    xml.nodes[first] = element(Some(7), XADES, "ArchiveTimeStamp");
    let (renewal, _) = append_timestamp(&mut xml, 7, Role::Archive, 1);
    let work = funded();
    let access = Access::new(&xml, xml.snapshot(), &work);
    let layout = container::locate(&access, 0).unwrap();
    let bound = binding::bind(&access, &layout).unwrap();
    for (node, kind, expected) in [
        (
            first,
            ExtendedKind::Archive132,
            vec![9, 12, 13, 8, certs, revocation, unreferenced],
        ),
        (
            renewal,
            ExtendedKind::Archive141,
            vec![
                9,
                12,
                13,
                8,
                certs,
                revocation,
                extension,
                first,
                covered,
                unreferenced,
            ],
        ),
    ] {
        let stamp = timestamp::read_extended(&access, &bound, node, kind).unwrap();
        let mut input = Input::prepare(&xml, &bound, &stamp, &work).unwrap();
        assert_eq!(canonical_ids(&source_bytes(&mut input, &work)), expected);
    }
}

#[test]
fn p256_tsa_response_is_bound_to_the_exact_x_request_and_transaction() {
    // Reject a different request nonce and a foreign generation before
    // inserting the token. The accepted token contains real P256 evidence.
    let (mut xml, _, _) = Tree::stamped(Role::Signature);
    let refs = reference_prefix(&mut xml, ReferenceSyntax::V2);
    let method = add(&mut xml, 0, DS, "CanonicalizationMethod");
    let protected = [12, 8, refs[0], refs[1]]
        .into_iter()
        .flat_map(|node| {
            [
                b'E',
                u8::try_from(node).unwrap(),
                b'M',
                u8::try_from(method).unwrap(),
            ]
        })
        .collect::<Vec<_>>();
    let (provider, token, tsa_bytes, request_bytes) =
        timestamp_oracle::fixture_unstated_accuracy(&protected);
    let work = funded();
    let parser = Parser::der(work.clone());
    let mut query = parser.read(&request_bytes, 1000).unwrap();
    let element = query.next_element().unwrap().unwrap();
    let original = Request::read(&query, &element).unwrap();
    let structured_cms::timestamp::HashAlgorithmReading::Identifier(algorithm) =
        *original.imprint().algorithm()
    else {
        panic!("generated SHA-256");
    };
    let response_bytes = timestamp_oracle::tlv(48, &[&[48, 3, 2, 1, 0][..], &token].concat());
    let mut response_reader = parser.read(&response_bytes, 2000).unwrap();
    let response = Response::read(&mut response_reader).unwrap();
    let tsa = structured_pkix::Certificate::read(&parser, &tsa_bytes, 3000).unwrap();
    let utc = structured_pkix::temporal::LeapTable::new(0, 2_000_000_000, &[]).unwrap();
    let context = CheckContext {
        certificate: &tsa,
        certificate_parent: &query,
        key: structured_pkix::path::EffectiveKey::standing(tsa.tbs().public_key()),
        requested: Some(Requested {
            request: &original,
            parent: &query,
        }),
        utc: &utc,
        reference: Some(structured_pkix::temporal::Instant::new(1_800_000_000, 0).unwrap()),
        window: None,
        policy_accuracy: None,
    };
    let check = produce::ResponseCheck {
        response: &response,
        provider: &provider,
        query: &response_reader,
        context: &context,
    };
    let access = Access::new(&xml, xml.snapshot(), &work);
    let layout = container::locate(&access, 0).unwrap();
    let bound = binding::bind(&access, &layout).unwrap();
    let kind = ExtendedKind::SignatureAndReferences(ReferenceSyntax::V2);
    let mut plan = ExtendedAugmentation::prepare(&xml, &bound, kind, method, &work).unwrap();
    let request = |nonce| produce::ContentRequest {
        algorithm,
        nonce: Some(nonce),
        policy: None,
        cert_req: true,
        extensions: &[],
    };
    assert_ne!(
        plan.request(&provider, &query, &request(&[8])).unwrap(),
        request_bytes
    );
    assert!(matches!(
        plan.check_response(&check, |_, _| Ok::<_, ()>(false)),
        Err(produce::ResponseError::Admission(produce::Error::Foreign))
    ));
    assert_eq!(
        plan.request(&provider, &query, &request(&[7])).unwrap(),
        request_bytes
    );
    let checked = plan
        .check_response(&check, |_, _| Ok::<_, ()>(false))
        .unwrap();
    let mut draft = Draft::new(&xml, Some(7));
    plan.write_timestamp(&checked, &mut draft, &work).unwrap();
    assert_eq!(
        draft.events[0],
        Written::Begin(XADES_141, "SigAndRefsTimeStampV2")
    );
    assert!(draft.events.contains(&Written::Binary(token.clone())));
    xml.generation.set(2);
    assert!(matches!(
        plan.write_timestamp(&checked, &mut draft, &work),
        Err(produce::Error::Foreign)
    ));

    check_original_x1(&mut xml, method, token, &query, &provider, &context);
}

fn check_original_x1(
    xml: &mut Tree,
    method: usize,
    token: Vec<u8>,
    query: &structured_asn1::Reader<'_>,
    provider: &timestamp_oracle::Oracle,
    context: &CheckContext<'_, '_>,
) {
    // The same original X1 token must drive both TSA selection and the check.
    let name = ExtendedKind::SignatureAndReferences(ReferenceSyntax::V2).name();
    let property = add(xml, 7, name.namespace, name.local);
    xml.nodes[method].parent = Some(property);
    let token_node = add(xml, property, XADES, "EncapsulatedTimeStamp");
    xml.binary = token;
    let work = query.execution();
    let access = Access::new(xml, xml.snapshot(), &work);
    let layout = container::locate(&access, 0).unwrap();
    let bound = binding::bind(&access, &layout).unwrap();
    let properties = extended::prepare(&access, &bound, ReferenceSyntax::V2).unwrap();
    let census =
        timestamp::extended_requirements(&access, &properties, timestamp::TimestampSelection::All)
            .unwrap();
    assert_eq!(census.entries().len(), 2);
    assert_eq!(census.entries()[1].token, token_node);
    assert_eq!(
        census.entries()[1].purpose,
        Role::SignatureAndReferences.purpose()
    );
    let check = timestamp::Check {
        xml,
        provider,
        context,
    };
    timestamp::with_extended_tokens(
        xml,
        &properties,
        query,
        timestamp::TokenProfile::Etsi,
        |current, view| {
            let entry = view.entry(1).unwrap();
            let stamp = &properties.timestamps()[1];
            let actor = check
                .retain_actor_from(&bound, stamp, entry, current, |_, _| Ok::<_, ()>(false))
                .unwrap()
                .unwrap();
            assert_eq!(actor.verified().token().node, token_node);
            Ok::<_, ()>(())
        },
    )
    .unwrap();
}

impl produce::ReferenceWriter for Draft {
    fn distinguished_name<W: Work>(
        &mut self,
        _: &structured_pkix::Name<'_>,
        work: &W,
    ) -> Result<(), Cause> {
        work.charge_work(1).map_err(Cause::Resource)?;
        self.events.push(Written::Text("CN=fixture".into()));
        Ok(())
    }
    fn integer<W: Work>(
        &mut self,
        value: structured_asn1::Integer<'_>,
        work: &W,
    ) -> Result<(), Cause> {
        work.charge_work(1).map_err(Cause::Resource)?;
        self.events
            .push(Written::Text(value.as_u64().unwrap().to_string()));
        Ok(())
    }
    fn datetime<W: Work>(&mut self, _: structured_pkix::Time, work: &W) -> Result<(), Cause> {
        work.charge_work(1).map_err(Cause::Resource)?;
        self.events
            .push(Written::Text("2025-01-01T00:00:00Z".into()));
        Ok(())
    }
}

#[test]
fn c_hashes_whole_artifacts_and_xl_embeds_the_same_original_encodings() {
    // Whole-response OCSP bytes, exact CRL number, and V1 issuer/serial are
    // selected from parsed artifacts. V2 emits no invented issuer hint.
    let (provider, _, cert_bytes) = timestamp_oracle::fixture(b"irrelevant");
    let crl_bytes = timestamp_oracle::complete_crl_number(2, 37);
    let ocsp_bytes = timestamp_oracle::ocsp_response(2);
    let work = funded();
    let parser = Parser::der(work.clone());
    let cert = structured_pkix::Certificate::read(&parser, &cert_bytes, 1000).unwrap();
    let crl = structured_pkix::crl::CertificateList::read(&parser, &crl_bytes, 2000).unwrap();
    let structured_pkix::ocsp::Response::Successful(ocsp) =
        structured_pkix::ocsp::Response::read(&parser, &ocsp_bytes, 3000).unwrap()
    else {
        panic!("valid OCSP envelope");
    };
    let query = parser.read(&[], 0).unwrap();
    let basic = ocsp.basic_in(&query).unwrap().unwrap();
    let artifacts = [
        produce::ReferenceArtifact::ocsp::<Cause, _>(&ocsp, &basic, &work).unwrap(),
        produce::ReferenceArtifact::certificate(&cert),
        produce::ReferenceArtifact::crl(&crl),
    ];
    let values = [
        produce::Material::ocsp::<Cause, _>(&ocsp, &basic, &work).unwrap(),
        produce::Material::certificate(&cert),
        produce::Material::crl(&crl),
    ];
    let xml = Tree::normal();
    for syntax in [ReferenceSyntax::Original, ReferenceSyntax::V2] {
        let mut draft = Draft::new(&xml, Some(7));
        let selection = produce::References {
            syntax,
            role: produce::ReferenceRole::Signature,
            method: "http://www.w3.org/2001/04/xmlenc#sha256",
            artifacts: &artifacts,
        };
        selection
            .write(&mut draft, &provider, &work, |method, _| {
                assert_eq!(method, selection.method);
                Ok(DigestResolution::Supported((
                    structured_pkix::algorithm::digest::Algorithm::Sha256,
                    structured_xades::hashes::HashClass::OtherKnown,
                )))
            })
            .unwrap();
        let wire = if syntax == ReferenceSyntax::Original {
            Written::Begin(XADES, "CompleteCertificateRefs")
        } else {
            Written::Begin(XADES_141, "CompleteCertificateRefsV2")
        };
        assert_eq!(draft.events.first(), Some(&wire));
        assert_eq!(
            draft
                .events
                .contains(&Written::Begin(XADES, "IssuerSerial")),
            syntax == ReferenceSyntax::Original
        );
        assert!(draft.events.contains(&Written::Text("37".into())));
        let hashes: Vec<_> = draft
            .events
            .iter()
            .filter_map(|event| match event {
                Written::Binary(bytes) if bytes.len() == 32 => Some(bytes.as_slice()),
                _ => None,
            })
            .collect();
        assert_eq!(
            hashes,
            [&cert_bytes, &crl_bytes, &ocsp_bytes].map(|bytes| Sha256::digest(bytes).to_vec())
        );
        let mut values_draft = Draft::new(&xml, Some(7));
        produce::write_extended_values(
            &values,
            produce::ReferenceRole::Signature,
            &mut values_draft,
            &work,
        )
        .unwrap();
        assert_eq!(
            values_draft.events.first(),
            Some(&Written::Begin(XADES, "CertificateValues"))
        );
        for bytes in [&cert_bytes, &crl_bytes, &ocsp_bytes] {
            assert!(
                values_draft
                    .events
                    .contains(&Written::Binary(bytes.clone()))
            );
        }
    }
}
