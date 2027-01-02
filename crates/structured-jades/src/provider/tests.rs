//! What the names stand for and how a signature is rewritten.
extern crate alloc;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::*;
use core::error::Error as _;
use structured_asn1::memory::{Memory, MemoryAccount};
use structured_pkix::algorithm::signature::{Algorithm as Signature, with_algorithm};

fn account(memory: usize, work: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(memory, work)))
}

#[test]
fn jws_sources_preserve_resource_and_callback_errors() {
    // Error reporters can downcast the refusal without parsing diagnostic text.
    type Failure = JwsProviderError<core::fmt::Error>;
    let refused = Failure::Resource(MemoryError::WorkExceeded);
    assert_eq!(
        refused.source().unwrap().downcast_ref::<MemoryError>(),
        Some(&MemoryError::WorkExceeded)
    );
    let callback = Failure::Processing(DigestError::Callback(core::fmt::Error));
    assert!(callback.source().unwrap().is::<core::fmt::Error>());
    assert!(
        Failure::Processing(DigestError::Unstreamable)
            .source()
            .is_none()
    );
    assert!(
        Failure::Processing(DigestError::OutputWidth {
            expected: 32,
            actual: 31,
        })
        .source()
        .is_none()
    );
}

#[test]
fn jws_sources_preserve_the_cms_error_location() {
    // Wrapping a processing failure must preserve its original input offset.
    let parser = Parser::der(ample());
    let cause = structured_cms::SignedData::read(&parser, &[], 42).unwrap_err();
    let failure = JwsProviderError::<core::fmt::Error>::Processing(DigestError::Processing(cause));
    let source = failure
        .source()
        .unwrap()
        .downcast_ref::<structured_cms::Error>()
        .unwrap();
    assert_eq!(source.offset(), 42);
}

fn key_fit(name: &str, key_id: &[u8]) -> Checked<(), ()> {
    let work = ample();
    let parser = Parser::der(work.clone());
    // The EC reader checks point framing before returning the named curve.
    // Use the compressed P-256 generator. Other schemes inspect only the ID.
    let mut der = Vec::from([0x30, u8::try_from(key_id.len() + 36).unwrap()]);
    der.extend_from_slice(key_id);
    der.extend_from_slice(&[
        3, 34, 0, 3, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63,
        0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45,
        0xd8, 0x98, 0xc2, 0x96,
    ]);
    let (parent, element) = only_element(&parser, &der, CERTIFICATE, &work).unwrap();
    let spki =
        structured_pkix::PublicKeyInfo::read_element(&parent, &element, CERTIFICATE).unwrap();
    let scheme = Scheme::named(name).unwrap();
    let (parent, element) = only_element(&parser, scheme.identifier, ALGORITHM, &work).unwrap();
    let id = algorithm::read(&parent, &element, ALGORITHM).unwrap();
    scheme.require_key(EffectiveKey::standing(spki), id, &work)
}

#[test]
fn restricted_pss_and_named_curves_are_checked_before_dispatch() {
    // RFC 4055 §3.3 and RFC 7518 §3.4 bind the parameters to the key.
    let p256 = [
        48, 19, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7,
    ];
    key_fit("ES256", &p256).unwrap();
    key_fit("PS256", &PS256).unwrap();
    for (name, key) in [
        ("ES384", p256.as_slice()),
        ("PS384", &PS256),
        ("RS256", &PS256),
    ] {
        assert!(matches!(
            key_fit(name, key),
            Err(InputError::Sink(JwsProviderError::KeyMismatch))
        ));
    }
}

#[test]
fn ed448_differs_from_an_explicit_ed25519_key_requirement() {
    // RFC 9864 §2.2 specifies the curve, unlike the legacy EdDSA name.
    let ed448 = [48, 5, 6, 3, 43, 101, 113];
    assert!(matches!(
        key_fit("EdDSA", &ed448),
        Err(InputError::Sink(JwsProviderError::Unsupported))
    ));
    assert!(matches!(
        key_fit("Ed25519", &ed448),
        Err(InputError::Sink(JwsProviderError::KeyMismatch))
    ));
    key_fit("Ed25519", &ED25519).unwrap();
    key_fit("EdDSA", &ED25519).unwrap();
}

fn ample() -> Memory {
    account(1 << 16, 1 << 20)
}

/// Each identifier is read back by the shared ASN.1 reader, which knows
/// nothing of the JOSE names.
#[test]
fn every_name_stands_for_its_registered_algorithm() {
    let work = ample();
    let parser = Parser::der(work.clone());
    for (name, hash, salt) in [
        ("RS256", Algorithm::Sha256, None),
        ("RS384", Algorithm::Sha384, None),
        ("RS512", Algorithm::Sha512, None),
        ("PS256", Algorithm::Sha256, Some(32)),
        ("PS384", Algorithm::Sha384, Some(48)),
        ("PS512", Algorithm::Sha512, Some(64)),
        ("ES256", Algorithm::Sha256, None),
        ("ES384", Algorithm::Sha384, None),
        ("ES512", Algorithm::Sha512, None),
        ("Ed25519", Algorithm::Sha512, None),
        ("EdDSA", Algorithm::Sha512, None),
    ] {
        let scheme = Scheme::named(name).expect("a registered name");
        assert_eq!(scheme.digest, hash, "{name}");
        let (reader, element) =
            only_element(&parser, scheme.identifier, ALGORITHM, &work).expect("DER");
        let identifier = algorithm::read(&reader, &element, ALGORITHM).expect("an identifier");
        with_algorithm(identifier, &work, |algorithm| {
            match algorithm.expect("a known signature") {
                Signature::RsaPkcs1v15(written) => {
                    assert!(name.starts_with("RS"));
                    assert_eq!(written, hash, "{name}");
                }
                Signature::Ecdsa(written) => {
                    assert!(name.starts_with("ES"));
                    assert_eq!(written, hash, "{name}");
                }
                Signature::Ed25519 => assert!(name.starts_with("Ed")),
                Signature::RsaPss(parameters) => {
                    assert!(name.starts_with("PS"));
                    let Resolution::Supported(profile) =
                        parameters.profile(&work).expect("PSS parameters")
                    else {
                        panic!("{name}: a known profile");
                    };
                    assert_eq!((profile.hash(), profile.mask_hash()), (hash, hash));
                    assert_eq!(profile.salt().as_u64(), salt, "{name}");
                }
                other => panic!("{name}: {other:?}"),
            }
        })
        .expect("the parameters of the algorithm");
    }
}

#[test]
fn a_name_that_is_not_registered_here_has_no_scheme() {
    for name in [
        "", "none", "HS256", "es256", "ES256K", "ES256 ", "Ed448", "ED25519", "RSA-OAEP",
    ] {
        assert_eq!(Scheme::named(name), None, "{name}");
    }
}

#[test]
fn a_digest_name_belongs_to_its_registry() {
    use DigestRegistry::{Http, Jose, NamedInformation};
    for (registry, name, digest) in [
        (Jose, "S256", Some(Algorithm::Sha256)),
        (Jose, "S384", Some(Algorithm::Sha384)),
        (Jose, "S512", Some(Algorithm::Sha512)),
        (Jose, "sha-256", None),
        (Jose, "s256", None),
        (NamedInformation, "sha-256", Some(Algorithm::Sha256)),
        (NamedInformation, "sha-384", Some(Algorithm::Sha384)),
        (NamedInformation, "sha-512", Some(Algorithm::Sha512)),
        (NamedInformation, "sha3-224", Some(Algorithm::Sha3_224)),
        (NamedInformation, "sha3-256", Some(Algorithm::Sha3_256)),
        (NamedInformation, "sha3-384", Some(Algorithm::Sha3_384)),
        (NamedInformation, "sha3-512", Some(Algorithm::Sha3_512)),
        // 128 bits of SHA-256, not SHA-256.
        (NamedInformation, "sha-256-128", None),
        (NamedInformation, "S256", None),
        (Http, "SHA-256", Some(Algorithm::Sha256)),
        (Http, "sha-512", Some(Algorithm::Sha512)),
        (Http, "SHA", None),
        (Http, "MD5", None),
    ] {
        assert_eq!(named_digest(registry, name), digest, "{registry:?} {name}");
    }
}

fn wire(name: &str, signature: &[u8]) -> Option<Vec<u8>> {
    let scheme = Scheme::named(name).expect("a registered name");
    let mut scratch = [0; 141];
    let wire = scheme
        .wire_signature(signature, &mut scratch, &ample())
        .expect("room");
    wire.map(<[u8]>::to_vec)
}

/// X.690 §8.3.2: the first nine bits of an INTEGER are never all alike.
#[test]
fn coordinates_become_minimal_integers() {
    let mut signature = [0_u8; 64];
    signature[0] = 0x80; // R needs a zero octet before its top bit.
    signature[63] = 0x7f; // S is a single octet.
    let mut expected = Vec::from([0x30, 38, 2, 33, 0, 0x80]);
    expected.extend([0; 31]);
    expected.extend([2, 1, 0x7f]);
    assert_eq!(wire("ES256", &signature), Some(expected));
    // Zero is one octet; the provider refuses it as a coordinate.
    assert_eq!(
        wire("ES256", &[0; 64]),
        Some(Vec::from([0x30, 6, 2, 1, 0, 2, 1, 0]))
    );
}

#[test]
fn the_widest_signature_takes_the_long_form_of_lengths() {
    let encoded = wire("ES512", &[0xff; 132]).expect("the width of P-521");
    assert_eq!(encoded[..5], [0x30, 0x81, 138, 2, 67]);
    assert_eq!(encoded.len(), 141);
}

#[test]
fn a_signature_of_another_width_has_no_wire_form() {
    for (name, width) in [("ES256", 64), ("ES384", 96), ("ES512", 132)] {
        for other in [0, 1, width - 1, width + 1, 2 * width] {
            assert_eq!(wire(name, &[1].repeat(other)), None, "{name} {other}");
        }
        assert!(wire(name, &[1].repeat(width)).is_some(), "{name}");
    }
    // Only the provider knows how long these are.
    assert_eq!(wire("RS256", &[7]), Some(Vec::from([7])));
}

#[test]
fn the_rewritten_signature_is_paid_for() {
    let scheme = Scheme::named("ES256").expect("a registered name");
    let signature = [1; 64];
    assert_eq!(
        scheme
            .wire_signature(&signature, &mut [0; 141], &account(1 << 10, 63))
            .err(),
        Some(MemoryError::WorkExceeded)
    );
    let small = account(0, 1 << 10);
    assert!(
        scheme
            .wire_signature(&signature, &mut [0; 141], &small)
            .unwrap()
            .is_some()
    );
}
