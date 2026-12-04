//! Known-answer and provider-boundary tests for fixed-length RSA recovery.

#![cfg(feature = "rsa")]

use core::cell::Cell;
use std::sync::Arc;

use crypto_bigint::BoxedUint;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use rsa::{
    PrivateKey,
    pkcs8::DecodePrivateKey,
    traits::{PrivateKeyParts, PublicKeyParts},
};
use structured_asn1::memory::{Memory, MemoryAccount, Work};
use structured_pkix::rsa::{
    ImplicitRejectionError as Error, ImplicitRejectionKey, decrypt_pkcs1v15_implicit,
};
use zeroize::Zeroizing;

fn memory(units: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(0, units)))
}

fn hex(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert_eq!(remainder, []);
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

// An independent private arithmetic oracle. It is not the library backend or
// evidence for allocator accounting inside an application provider.
struct Oracle(PrivateKey);

fn write_integer(integer: &BoxedUint, output: &mut [u8]) {
    let bytes = Zeroizing::new(integer.to_be_bytes());
    let used = output.len().min(bytes.len());
    let offset = output.len() - used;
    output[..offset].fill(0);
    output[offset..].copy_from_slice(&bytes[bytes.len() - used..]);
}

impl ImplicitRejectionKey for Oracle {
    type Error = rsa::errors::Error;

    fn modulus_len(&self) -> usize {
        self.0.size()
    }

    fn write_modulus(&self, output: &mut [u8]) -> Result<(), Self::Error> {
        write_integer(self.0.n().as_ref(), output);
        Ok(())
    }

    fn write_private_exponent(&self, output: &mut [u8]) -> Result<(), Self::Error> {
        write_integer(self.0.d(), output);
        Ok(())
    }

    fn decrypt_in_place<W: Work>(&self, block: &mut [u8], _work: &W) -> Result<(), Self::Error> {
        let representative = BoxedUint::from_be_slice(block, self.0.n_bits_precision())?;
        let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
        let decoded = Zeroizing::new(rsa::hazmat::rsa_decrypt_and_check(
            &self.0,
            Some(&mut rng),
            &representative,
        )?);
        write_integer(&decoded, block);
        Ok(())
    }
}

#[test]
fn published_vectors_cover_valid_and_rejected_encodings() {
    // Test keys and KATs are from draft-irtf-cfrg-rsa-guidance-10,
    // Appendices B.1 and B.2, including the 2049-bit modulus's partial octet.
    let keys = [
        Oracle(PrivateKey::from_pkcs8_pem(include_str!("rsa/guidance-2048.pem")).unwrap()),
        Oracle(PrivateKey::from_pkcs8_pem(include_str!("rsa/guidance-2049.pem")).unwrap()),
    ];
    let lines: Vec<_> = include_str!("rsa/implicit-rejection.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(lines.len(), 15);
    let work = memory(100_000_000);
    for [section, ciphertext, expected] in lines.as_chunks::<3>().0 {
        let key = &keys[usize::from(section.starts_with("B.2."))];
        let ciphertext = hex(ciphertext);
        let expected = hex(expected);
        let mut output = vec![0; expected.len()];
        decrypt_pkcs1v15_implicit(key, &ciphertext, &mut output, &work).unwrap();
        assert_eq!(output, expected, "{section}");
        if matches!(*section, "B.1.6" | "B.2.6") {
            // These vectors expose enough of AM to verify suffix extraction
            // both within an IRPRF block and across block boundaries.
            for length in [0, 1, 16, 24, 31, 32, 33, 65] {
                let mut suffix = vec![0; length];
                for _ in 0..2 {
                    decrypt_pkcs1v15_implicit(key, &ciphertext, &mut suffix, &work).unwrap();
                    assert_eq!(
                        suffix,
                        &expected[expected.len() - length..],
                        "{section}, {length}"
                    );
                }
            }
        }
    }
}

struct TestKey {
    modulus: [u8; 16],
    decoded: [u8; 16],
    input: Cell<[u8; 16]>,
    calls: Cell<u32>,
    refuse: bool,
}

impl ImplicitRejectionKey for TestKey {
    type Error = &'static str;

    fn modulus_len(&self) -> usize {
        self.modulus.len()
    }

    fn write_modulus(&self, output: &mut [u8]) -> Result<(), Self::Error> {
        output.copy_from_slice(&self.modulus);
        Ok(())
    }

    fn write_private_exponent(&self, output: &mut [u8]) -> Result<(), Self::Error> {
        output.fill(0x55);
        Ok(())
    }

    fn decrypt_in_place<W: Work>(&self, block: &mut [u8], _work: &W) -> Result<(), Self::Error> {
        self.calls.set(self.calls.get() + 1);
        self.input.set(block.try_into().unwrap());
        block.copy_from_slice(&self.decoded);
        if self.refuse {
            Err("fault check")
        } else {
            Ok(())
        }
    }
}

fn test_key() -> TestKey {
    let mut decoded = [0x33; 16];
    decoded[0] = 0;
    decoded[1] = 2;
    decoded[11] = 0;
    TestKey {
        modulus: [0xab; 16],
        decoded,
        input: Cell::new([0; 16]),
        calls: Cell::new(0),
        refuse: false,
    }
}

#[test]
fn every_encoding_check_selects_the_same_substitute() {
    // The test backend isolates padding validation and captures the actual
    // representative; the same ciphertext keeps the substitute fixed.
    let mut key = test_key();
    let work = memory(2_000_000);
    let ciphertext = [0x10; 16];
    let mut output = [0; 4];
    decrypt_pkcs1v15_implicit(&key, &ciphertext, &mut output, &work).unwrap();
    assert_eq!(output, [0x33; 4]);
    assert_eq!(key.input.get(), ciphertext);
    let good = key.decoded;
    let mut expected = None;
    for (offset, octet) in [(0, 1), (1, 1), (2, 0), (9, 0), (10, 0), (11, 0x33)] {
        key.decoded = good;
        key.decoded[offset] = octet;
        decrypt_pkcs1v15_implicit(&key, &ciphertext, &mut output, &work).unwrap();
        assert_ne!(output, [0x33; 4]);
        assert_eq!(output, *expected.get_or_insert(output));
    }
    key.decoded = good;
    let mut longer = [0; 5];
    decrypt_pkcs1v15_implicit(&key, &ciphertext, &mut longer, &work).unwrap();
    assert_eq!(&longer[1..], &expected.unwrap());
    let mut wrong_width = [0; 3];
    decrypt_pkcs1v15_implicit(&key, &ciphertext, &mut wrong_width, &work).unwrap();
    assert_eq!(wrong_width, expected.unwrap()[1..]);

    for original in [key.modulus, [0xff; 16]] {
        decrypt_pkcs1v15_implicit(&key, &original, &mut output, &work).unwrap();
        assert_eq!(&key.input.get()[..15], &[0; 15]);
        assert_eq!(key.input.get()[15], 2);
        assert_ne!(output, expected.unwrap());
        assert_ne!(output, [0x33; 4]);
    }
    assert_eq!(key.calls.get(), 11);
}

#[test]
fn refusals_preserve_the_output_and_do_not_confuse_padding_with_errors() {
    // Public shapes and depleted Work stop before private arithmetic; a
    // provider failure propagates without exposing partial plaintext.
    let mut key = test_key();
    let work = memory(1_000_000);
    let ciphertext = [0x10; 16];
    let mut output = [0xdd; 4];
    assert_eq!(
        decrypt_pkcs1v15_implicit(&key, &ciphertext[1..], &mut output, &work),
        Err(Error::CiphertextWidth)
    );
    assert_eq!(
        decrypt_pkcs1v15_implicit(&key, &ciphertext, &mut [0; 6], &work),
        Err(Error::MessageWidth)
    );
    assert!(matches!(
        decrypt_pkcs1v15_implicit(&key, &ciphertext, &mut output, &memory(1)),
        Err(Error::Resource(_))
    ));
    assert_eq!(key.calls.get(), 0);
    assert_eq!(output, [0xdd; 4]);
    key.refuse = true;
    assert_eq!(
        decrypt_pkcs1v15_implicit(&key, &ciphertext, &mut output, &work),
        Err(Error::Backend("fault check"))
    );
    assert_eq!(key.calls.get(), 1);
    assert_eq!(output, [0xdd; 4]);
}
