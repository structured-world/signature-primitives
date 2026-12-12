//! Independent PKCS#8 fixtures and resource checks for private-key components.
#![cfg(feature = "openssl")]

use std::sync::Arc;

use der::{
    Decode, Encode, Reader,
    asn1::{OctetStringRef, SequenceRef, UintRef},
};
use pkcs8::PrivateKeyInfoRef;
use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
use structured_cms::openssl::{DsaComponents, Error, Key, private_component, rsa_from_exponents};
use zeroize::Zeroizing;

fn budget(bytes: usize, work: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(bytes, work)))
}

fn rsa_fields(bytes: &[u8]) -> [&[u8]; 8] {
    let info = PrivateKeyInfoRef::from_der(bytes).unwrap();
    let sequence = <&SequenceRef>::from_der(info.private_key.as_bytes()).unwrap();
    let mut fields = der::SliceReader::new(sequence.as_bytes()).unwrap();
    assert_eq!(u8::decode(&mut fields).unwrap(), 0);
    let key = core::array::from_fn(|_| UintRef::decode(&mut fields).unwrap().as_bytes());
    fields.finish().unwrap();
    key
}

#[test]
fn reconstructs_openssl_keys_across_the_public_exponent_range() {
    // All eight integers, including CRT values, are independently generated.
    for (fixture, expected_e) in [
        (
            include_bytes!("fixtures/openssl/rsa-small.p8.der").as_slice(),
            3u64,
        ),
        (
            include_bytes!("fixtures/openssl/rsa-standard.p8.der").as_slice(),
            65_537,
        ),
        (
            include_bytes!("fixtures/openssl/rsa-wide.p8.der").as_slice(),
            u64::MAX,
        ),
    ] {
        let expected = rsa_fields(fixture);
        let [n, e, d, ..] = expected;
        assert_eq!(
            e.iter().fold(0, |v, &b| (v << 8) | u64::from(b)),
            expected_e
        );
        let work = budget(8192, usize::MAX);
        let output = rsa_from_exponents(n, e, d, 1024, &work).unwrap();
        assert_eq!(rsa_fields(output.as_bytes()), expected);
        assert_eq!(work.used(), output.as_bytes().len());
        let scalar = private_component(output.as_bytes(), &work)
            .unwrap()
            .unwrap();
        assert_eq!(scalar.as_bytes(), d);
        assert_eq!(work.used(), output.as_bytes().len() + d.len());
        drop(scalar);
        drop(output);
        assert_eq!(work.used(), 0);
    }
}

#[test]
fn rsa_distinguishes_invalid_size_and_resource_refusal() {
    let n = [55];
    let e = [3];
    let d = [7];
    let work = budget(256, usize::MAX);
    assert_eq!(
        rsa_from_exponents(&n, &e, &[9], 8192, &work).err(),
        Some(Error::InvalidKey)
    );
    assert_eq!(
        rsa_from_exponents(&n, &e, &d, 5, &work).err(),
        Some(Error::RsaSize)
    );
    assert_eq!(
        rsa_from_exponents(&n, &e, &d, 6, &budget(256, 3)).err(),
        Some(Error::Resource(MemoryError::WorkExceeded))
    );
    let no_storage = budget(0, usize::MAX);
    assert!(matches!(
        rsa_from_exponents(&n, &e, &d, 6, &no_storage),
        Err(Error::Resource(_))
    ));
    assert_eq!(no_storage.used(), 0);
    let with_padding = rsa_from_exponents(&[0, 55], &[0, 3], &[0, 7], 6, &work).unwrap();
    assert_eq!(
        private_component(with_padding.as_bytes(), &work)
            .unwrap()
            .unwrap()
            .as_bytes(),
        [7]
    );
}

#[test]
fn dsa_components_reuse_the_traditional_encoder_and_check_public_value() {
    let original = include_bytes!("fixtures/openssl/dsa.der");
    let expected = include_bytes!("fixtures/openssl/dsa.p8.der");
    let sequence = <&SequenceRef>::from_der(original).unwrap();
    let mut fields = der::SliceReader::new(sequence.as_bytes()).unwrap();
    assert_eq!(u8::decode(&mut fields).unwrap(), 0);
    let mut next = || UintRef::decode(&mut fields).unwrap().as_bytes();
    let parts = DsaComponents {
        p: next(),
        q: next(),
        g: next(),
        y: next(),
        x: next(),
    };
    fields.finish().unwrap();
    let work = budget(4096, usize::MAX);
    let plan = Key::from_dsa_components(parts, 512, &work).unwrap();
    let mut output = Zeroizing::new(vec![0; plan.encoded_len()]);
    assert_eq!(plan.write(&mut output, &work).unwrap(), expected);
    assert_eq!(
        private_component(&output, &work)
            .unwrap()
            .unwrap()
            .as_bytes(),
        parts.x
    );
    assert_eq!(
        Key::from_dsa_components(DsaComponents { y: &[2], ..parts }, 512, &work).err(),
        Some(Error::InvalidKey)
    );
    assert_eq!(
        Key::from_dsa_components(parts, 1, &work).err(),
        Some(Error::ComponentLimit)
    );
}

#[test]
fn extraction_distinguishes_unknown_algorithm_invalid_der_and_budget() {
    let ec = include_bytes!("fixtures/openssl/prime256v1.sec1.p8.der");
    let rsa = include_bytes!("fixtures/openssl/rsa-small.p8.der");
    let work = budget(8192, usize::MAX);
    assert!(private_component(ec, &work).unwrap().is_none());
    let mut info = PrivateKeyInfoRef::from_der(rsa).unwrap();
    info.private_key = OctetStringRef::new(&[0x30, 0x00]).unwrap();
    let malformed = info.to_der().unwrap();
    assert_eq!(
        private_component(&malformed, &work).err(),
        Some(Error::InvalidKey)
    );
    assert_eq!(
        private_component(rsa, &budget(8192, rsa.len() - 1)).err(),
        Some(Error::Resource(MemoryError::WorkExceeded))
    );
    let no_storage = budget(0, usize::MAX);
    assert!(matches!(
        private_component(rsa, &no_storage),
        Err(Error::Resource(_))
    ));
    assert_eq!(no_storage.used(), 0);
}

#[test]
fn extracts_the_original_exponent_from_multiprime_pkcs8() {
    let key = include_bytes!("fixtures/openssl/rsa-multiprime.p8.der");
    let info = PrivateKeyInfoRef::from_der(key).unwrap();
    let sequence = <&SequenceRef>::from_der(info.private_key.as_bytes()).unwrap();
    let mut fields = der::SliceReader::new(sequence.as_bytes()).unwrap();
    assert_eq!(u8::decode(&mut fields).unwrap(), 1);
    for _ in 0..2 {
        UintRef::decode(&mut fields).unwrap();
    }
    let expected = UintRef::decode(&mut fields).unwrap().as_bytes();
    let output = private_component(key, &budget(8192, usize::MAX))
        .unwrap()
        .unwrap();
    assert_eq!(output.as_bytes(), expected);
}
