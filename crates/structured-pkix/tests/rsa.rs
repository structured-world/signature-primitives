//! Independent RFC 8017 vectors and the public admission boundaries.
#![cfg(feature = "rsa")]

use sha2::Digest;
use std::sync::Arc;
use structured_asn1::{
    Encoding, Limits, Parser,
    digest::Resolution,
    memory::{Memory, MemoryAccount, MemoryError, Work},
};
use structured_pkix::{
    PublicKeyInfo,
    algorithm::{self, digest::Algorithm, pss},
    key,
    rsa::{self, Error, Scheme},
};

const MESSAGE: &[u8] = b"structured-pkix RSA verification fixture";
const PKCS: Scheme<'static> = Scheme::Pkcs1v15(Algorithm::Sha256);
const MIXED: Scheme<'static> = Scheme::Pss {
    hash: Algorithm::Sha256,
    mgf_hash: Algorithm::Sha512,
    salt_len: 32,
};

fn hex(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert_eq!(remainder, []);
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn vector(name: &str) -> Vec<u8> {
    let encoded = include_str!("rsa/vectors.txt")
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find(|(label, _)| *label == name)
        .unwrap()
        .1;
    hex(encoded)
}

fn memory(bytes: usize, units: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(bytes, units)))
}

fn parser() -> Parser {
    Parser::new(
        Encoding::Der,
        Limits {
            max_work: 4_000_000,
            ..Limits::default()
        },
        memory(1024 * 1024, 16_000_000),
    )
}

fn read<'a>(parser: &'a Parser, der: &'a [u8], work: &Memory) -> key::rsa::PublicKey<'a> {
    let mut reader = parser.read(der, 300).unwrap();
    let element = reader.next_element().unwrap().unwrap();
    let info = PublicKeyInfo::read_element(&reader, &element, "subjectPublicKeyInfo").unwrap();
    key::rsa::read(info, work).unwrap()
}

#[test]
fn public_verification_matches_independent_vectors_without_heap_capacity() {
    // The 2049-bit key exercises zero-padding into a larger limb tier and
    // PSS I2OSP's narrower output, with independent, zero and maximal salts.
    let source = parser();
    let spki = vector("SPKI");
    let key = read(&source, &spki, &memory(1024, 1_000_000));
    assert_eq!(key.modulus().bits(), 2049);
    let sha256 = sha2::Sha256::digest(MESSAGE);
    let sha1 = sha1::Sha1::digest(MESSAGE);
    let sha3 = sha3::Sha3_512::digest(MESSAGE);
    let work = memory(0, 16_000_000);
    for (name, scheme, digest) in [
        ("PKCS1", PKCS, sha256.as_slice()),
        ("PSS", MIXED, sha256.as_slice()),
        (
            "PSS_ZERO_SALT",
            Scheme::Pss {
                hash: Algorithm::Sha1,
                mgf_hash: Algorithm::Sha1,
                salt_len: 0,
            },
            sha1.as_slice(),
        ),
        (
            "PSS_SHA3",
            Scheme::Pss {
                hash: Algorithm::Sha3_512,
                mgf_hash: Algorithm::Sha3_224,
                salt_len: 190,
            },
            sha3.as_slice(),
        ),
    ] {
        let signature = vector(name);
        assert!(
            rsa::verify_prehash(key, scheme, digest, &signature, &work).unwrap(),
            "{name}"
        );
        let wrong = [0; 64];
        assert!(
            !rsa::verify_prehash(key, scheme, &wrong[..digest.len()], &signature, &work).unwrap(),
            "{name}"
        );
    }
    assert_eq!(work.used(), 0);
}

#[test]
fn malformed_signatures_and_capability_errors_are_distinct() {
    // Short and out-of-range inputs never enter modular exponentiation.
    // The synthetic PSS representative has a nonzero extra I2OSP octet.
    let source = parser();
    let spki = vector("SPKI");
    let k = read(&source, &spki, &memory(1024, 1_000_000));
    let modulus = k.modulus().as_bytes();
    let exponent = k.exponent().as_bytes();
    let digest = sha2::Sha256::digest(MESSAGE);
    let cheap = memory(0, 2000);
    for signature in [&modulus[1..], modulus] {
        assert_eq!(
            rsa::verify_components(modulus, exponent, PKCS, &digest, signature, &cheap),
            Ok(false)
        );
    }
    let work = memory(0, 16_000_000);
    let signature = vector("PSS");
    assert_eq!(
        rsa::verify_components(
            modulus,
            exponent,
            MIXED,
            &digest,
            &vector("PSS_HIGH_EM"),
            &work
        ),
        Ok(false)
    );
    for scheme in [
        Scheme::Pss {
            hash: Algorithm::Sha256,
            mgf_hash: Algorithm::Sha256,
            salt_len: 32,
        },
        Scheme::Pss {
            hash: Algorithm::Sha256,
            mgf_hash: Algorithm::Sha512,
            salt_len: 33,
        },
        Scheme::Pss {
            hash: Algorithm::Sha256,
            mgf_hash: Algorithm::Sha512,
            salt_len: usize::MAX,
        },
    ] {
        assert_eq!(
            rsa::verify_components(modulus, exponent, scheme, &digest, &signature, &work),
            Ok(false)
        );
    }
    assert_eq!(
        rsa::verify_components(modulus, &[1], PKCS, &digest, &signature, &work),
        Err(Error::InvalidKey)
    );
    assert_eq!(
        rsa::verify_components(modulus, exponent, PKCS, &digest[..31], &signature, &work),
        Err(Error::DigestLength)
    );
    assert_eq!(
        rsa::verify_components(&[1; 2049], exponent, PKCS, &digest, &signature, &work),
        Err(Error::UnsupportedSize)
    );
    assert_eq!(
        rsa::verify_components(
            modulus,
            exponent,
            Scheme::Pkcs1v15(Algorithm::Kupyna256),
            &digest,
            &signature,
            &work
        ),
        Err(Error::UnsupportedDigest(Algorithm::Kupyna256))
    );
}

#[test]
fn largest_limb_tier_completes_with_no_heap_capacity() {
    // With s = 2 and e = 3 the representative is 8, so it cannot
    // match PKCS#1 padding. This still exercises the largest arithmetic tier.
    let modulus = [0xff; rsa::MAX_MODULUS_BITS / 8];
    let mut signature = [0; rsa::MAX_MODULUS_BITS / 8];
    *signature.last_mut().unwrap() = 2;
    let work = memory(0, 16_000_000);
    assert_eq!(
        rsa::verify_components(&modulus, &[3], PKCS, &[0; 32], &signature, &work),
        Ok(false)
    );
    assert_eq!(work.used(), 0);
}

#[test]
fn arithmetic_and_hash_work_require_both_producing_budgets() {
    // Separate parser sessions and a foreign operation cannot launder either
    // source's exhausted work, even when the other two accounts can pay.
    let encoded = hex(concat!(
        "304106092a864886f70d01010a3034a00f300d06096086480165030402010500",
        "a11c301a06092a864886f70d010108300d06096086480165030402030500a203020120"
    ));
    let spki = vector("SPKI");
    let digest = sha2::Sha256::digest(MESSAGE);
    let signature = vector("PSS");
    for exhaust_profile in [true, false] {
        let keys = parser();
        let profiles = parser();
        let work = memory(16_384, 16_000_000);
        let key = read(&keys, &spki, &work);
        let mut reader = profiles.read(&encoded, 900).unwrap();
        let element = reader.next_element().unwrap().unwrap();
        let identifier = algorithm::read(&reader, &element, "signatureAlgorithm").unwrap();
        let parameters = pss::read(identifier, &work).unwrap().unwrap();
        let Resolution::Supported(profile) = parameters.profile(&work).unwrap() else {
            panic!("supported independent digest profile");
        };
        let scheme = Scheme::PssProfile(&profile);
        assert_eq!(
            rsa::verify_prehash(key, scheme, &digest, &signature, &work),
            Ok(true)
        );
        let denied = Err(Error::Resource(MemoryError::WorkExceeded));
        assert_eq!(
            rsa::verify_prehash(key, scheme, &digest, &signature, &memory(0, 1000)),
            denied
        );
        let producing = if exhaust_profile { &profiles } else { &keys };
        let source = producing.execution_in(&work);
        source.charge_work(source.work_remaining() as u64).unwrap();
        assert_eq!(
            rsa::verify_prehash(key, scheme, &digest, &signature, &memory(0, 16_000_000)),
            denied
        );
    }
}
