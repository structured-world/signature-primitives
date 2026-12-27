use super::*;
use Algorithm::*;
use aes::cipher::{StreamCipherSeek, consts::U12};
use aes_gcm::{AeadInOut, AesGcm};
use alloc::vec::Vec;
use hex_literal::hex;

const CASES: [(Algorithm, usize); 4] = [
    (Aes128Gcm, 16),
    (Aes192Gcm, 24),
    (Aes256Gcm, 32),
    (ChaCha20Poly1305, 32),
];

fn exercise(
    algorithm: Algorithm,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
    expected: &[u8],
    tag: &Tag,
) {
    for chunk in [usize::MAX, 1, 15, 16, 17, 63, 64, 65] {
        let mut seal = Seal::begin(algorithm, key, nonce, aad).unwrap();
        let mut data = plain.to_vec();
        seal.update(&mut []).unwrap();
        for part in data.chunks_mut(chunk) {
            seal.update(part).unwrap();
        }
        assert_eq!(data, expected);
        assert_eq!(&seal.finalize(), tag);

        let mut auth = Authenticate::begin(algorithm, key, nonce, aad).unwrap();
        for part in data.chunks(chunk) {
            auth.update(part).unwrap();
            auth.update(&[]).unwrap();
        }
        let mut decrypt = auth.finalize(tag).unwrap();
        assert_eq!(decrypt.authenticated_len(), data.len() as u64);
        for part in data.chunks_mut(if chunk == 1 { 17 } else { 1 }) {
            decrypt.update(part).unwrap();
        }
        decrypt.finalize().unwrap();
        assert_eq!(data, plain);
    }
}

// NIST GCM examples, 96-bit IV, one zero block. Each key size uses its own schedule.
#[test]
fn nist_gcm() {
    for (algorithm, size, ciphertext, tag) in [
        (
            Aes128Gcm,
            16,
            hex!("0388dace60b6a392f328c2b971b2fe78"),
            hex!("ab6e47d42cec13bdf53a67b21257bddf"),
        ),
        (
            Aes192Gcm,
            24,
            hex!("98e7247c07f0fe411c267e4384b0f600"),
            hex!("2ff58d80033927ab8ef4d4587514f0fb"),
        ),
        (
            Aes256Gcm,
            32,
            hex!("cea7403d4d606b6e074ec5d3baf39d18"),
            hex!("d0d1c8a799996bf0265b98b5d48ab919"),
        ),
    ] {
        exercise(
            algorithm,
            &[0; 32][..size],
            &[0; 12],
            &[],
            &[0; 16],
            &ciphertext,
            &tag,
        );
    }
}

// RFC 8439 §2.8.2 fixes binary AAD, the partial final block and the full tag.
#[test]
fn rfc8439() {
    exercise(ChaCha20Poly1305,
        &hex!("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
        &hex!("070000004041424344454647"), &hex!("50515253c0c1c2c3c4c5c6c7"),
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
        &hex!("d31a8d34648e60db7b86afbc53ef7ec2 a4aded51296e08fea9e2b5a736ee62d6
           3dbea45e8ca9671282fafb69da92728b 1a71de0a9e060b2905d6a5b67ecd3b36
           92ddbd7f2d778b8c9803aee328091b58 fab324e4fad675945585808b4831d7bc
           3ff4def08e4b7a9de576d26586cec64b 6116"),
        &hex!("1ae10b594f09e26a7e902ecbd0600691"));
}

fn compare<C: AeadInOut<NonceSize = U12> + KeyInit>(algorithm: Algorithm, key: &[u8]) {
    let nonce = [4; 12];
    let cipher = C::new_from_slice(key).unwrap();
    let plain = (0..=255u8).cycle().take(4097).collect::<Vec<_>>();
    for aad_len in [0, 1, 15, 16, 17, 255] {
        let aad = &plain[..aad_len];
        for size in [0, 1, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 129, 4097] {
            let input = &plain[..size];
            let mut expected = input.to_vec();
            let tag = cipher
                .encrypt_inout_detached((&nonce).into(), aad, expected.as_mut_slice().into())
                .unwrap();
            exercise(
                algorithm,
                key,
                &nonce,
                aad,
                input,
                &expected,
                tag.as_slice().try_into().unwrap(),
            );
            cipher
                .decrypt_inout_detached((&nonce).into(), aad, expected.as_mut_slice().into(), &tag)
                .unwrap();
            assert_eq!(expected, input);
        }
    }
}

// Compare both directions across partial and parallel block boundaries.
#[test]
fn one_shot_interop() {
    compare::<aes_gcm::Aes128Gcm>(Aes128Gcm, &[1; 16]);
    compare::<AesGcm<aes::Aes192, U12>>(Aes192Gcm, &[2; 24]);
    compare::<aes_gcm::Aes256Gcm>(Aes256Gcm, &[3; 32]);
    compare::<chacha20poly1305::ChaCha20Poly1305>(ChaCha20Poly1305, &[4; 32]);
}

// Neither altered inputs nor a changed tag may yield a decrypting state.
#[test]
fn reject_tampering() {
    for (algorithm, size) in CASES {
        let key = &[5; 32][..size];
        let nonce = [6; 12];
        let mut seal = Seal::begin(algorithm, key, &nonce, b"aad").unwrap();
        let mut data = [0; 65];
        assert_eq!(
            seal.update_into(&[7; 65], &mut data[..64]),
            Err(Error::OutputLength)
        );
        seal.update_into(&[7; 65], &mut data).unwrap();
        let tag = seal.finalize();
        let check = |nonce: &[u8; 12], aad: &[u8], input: &[u8], tag: &Tag| {
            let mut auth = Authenticate::begin(algorithm, key, nonce, aad).unwrap();
            auth.update(input).unwrap();
            auth.finalize(tag)
        };
        let mut changed = data;
        changed[64] ^= 1;
        let mut bad = tag;
        bad[15] ^= 1;
        for result in [
            check(&nonce, b"aad", &changed, &tag),
            check(&nonce, b"aad", &data, &bad),
            check(&[7; 12], b"aad", &data, &tag),
            check(&nonce, b"AAD", &data, &tag),
        ] {
            assert!(matches!(result, Err(Error::TagMismatch)));
        }
        assert!(matches!(
            Seal::begin(algorithm, &key[..size - 1], &nonce, b""),
            Err(Error::InvalidKeyLength)
        ));
        let mut replay = check(&nonce, b"aad", &data, &tag).unwrap();
        replay.update(&mut changed).unwrap();
        assert_eq!(replay.finalize(), Err(Error::ReplayMismatch));
        let mut replay = check(&nonce, b"aad", &data, &tag).unwrap();
        replay.update_into(&data[..64], &mut [0; 64]).unwrap();
        assert_eq!(replay.finalize(), Err(Error::ReplayLength));
        let mut replay = check(&nonce, b"aad", &data, &tag).unwrap();
        let mut out = [9; 66];
        assert_eq!(replay.update(&mut out), Err(Error::ReplayLength));
        assert_eq!(out, [9; 66]);
        assert_eq!(
            replay.update_into(&data, &mut out),
            Err(Error::OutputLength)
        );
        replay.update_into(&data, &mut out[..65]).unwrap();
        replay.finalize().unwrap();
        assert_eq!(&out[..65], &[7; 65]);
    }
}

// Seek directly to the last legal block. A split update must use its cached
// remainder exactly once, with refusal before writing any excess byte.
#[test]
fn last_counter() {
    for (algorithm, size) in CASES {
        let key = &[1; 32][..size];
        let nonce = [2; 12];
        let mut seal = Seal::begin(algorithm, key, &nonce, &[]).unwrap();
        let (limit, block) = match &mut seal.stream {
            Stream::Aes128(s) => {
                s.seek(GCM_LIMIT - 16);
                (GCM_LIMIT, 16)
            }
            Stream::Aes192(s) => {
                s.seek(GCM_LIMIT - 16);
                (GCM_LIMIT, 16)
            }
            Stream::Aes256(s) => {
                s.seek(GCM_LIMIT - 16);
                (GCM_LIMIT, 16)
            }
            Stream::ChaCha(s) => {
                s.seek(CHACHA_LIMIT);
                (CHACHA_LIMIT, 64)
            }
        };
        seal.mac.len = limit - block;
        let mut bytes = [0; 64];
        let bytes = &mut bytes[..usize::try_from(block).unwrap()];
        seal.update(&mut bytes[..1]).unwrap();
        seal.update(&mut bytes[1..]).unwrap();
        // The last block must use counter 0xffffffff, not the initial
        // authenticator block or a wrapped payload counter.
        if algorithm == ChaCha20Poly1305 {
            let mut last = chacha20::ChaCha20::new_from_slices(key, &nonce).unwrap();
            last.seek(CHACHA_LIMIT);
            let mut expected = [0; 64];
            last.unchecked_write_keystream(&mut expected);
            assert_eq!(bytes, expected);
        } else {
            let mut counter = aes::Block::default();
            counter[..12].copy_from_slice(&nonce);
            counter[12..].fill(0xff);
            match algorithm {
                Aes128Gcm => aes::Aes128Enc::new_from_slice(key)
                    .unwrap()
                    .encrypt_block(&mut counter),
                Aes192Gcm => aes::Aes192Enc::new_from_slice(key)
                    .unwrap()
                    .encrypt_block(&mut counter),
                Aes256Gcm => aes::Aes256Enc::new_from_slice(key)
                    .unwrap()
                    .encrypt_block(&mut counter),
                ChaCha20Poly1305 => unreachable!(),
            }
            assert_eq!(bytes, counter.as_slice());
        }
        assert_eq!(seal.mac.len, limit);
        let mut extra = [11];
        assert_eq!(seal.update(&mut extra), Err(Error::LengthLimit));
        assert_eq!(extra, [11]);
        let mut auth = Authenticate::begin(algorithm, key, &nonce, &[]).unwrap();
        auth.mac.len = limit - block;
        auth.update(bytes).unwrap();
        assert_eq!(auth.update(&extra), Err(Error::LengthLimit));
        auth.finalize(&seal.finalize()).unwrap();
    }
    assert_eq!(extend(u64::MAX, 1, u64::MAX), Err(Error::LengthLimit));
    assert_eq!(extend(u64::MAX / 8 - 1, 1, u64::MAX / 8), Ok(u64::MAX / 8));
    assert_eq!(
        extend(u64::MAX / 8, 1, u64::MAX / 8),
        Err(Error::LengthLimit)
    );
}
