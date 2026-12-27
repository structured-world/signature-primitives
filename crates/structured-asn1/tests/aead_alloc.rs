//! Check complete streaming operations with caller-owned input and output.
#![cfg(feature = "aead")]
use structured_asn1::aead::{Algorithm, Authenticate, Seal};

// Neither a partial block nor many chunks may allocate within the operation.
#[test]
fn no_heap() {
    for (algorithm, size) in [
        (Algorithm::Aes128Gcm, 16),
        (Algorithm::Aes192Gcm, 24),
        (Algorithm::Aes256Gcm, 32),
        (Algorithm::ChaCha20Poly1305, 32),
    ] {
        for len in [0, 17, 1024 * 1024 + 1] {
            let mut data = vec![1; len];
            let key = &[2; 32][..size];
            let nonce = [3; 12];
            let result = allocation_counter::measure(|| {
                let mut seal = Seal::begin(algorithm, key, &nonce, b"header").unwrap();
                for chunk in data.chunks_mut(4093) {
                    seal.update(chunk).unwrap();
                }
                let tag = seal.finalize();
                let mut auth = Authenticate::begin(algorithm, key, &nonce, b"header").unwrap();
                for chunk in data.chunks(4096) {
                    auth.update(chunk).unwrap();
                }
                let mut decrypt = auth.finalize(&tag).unwrap();
                for chunk in data.chunks_mut(4097) {
                    decrypt.update(chunk).unwrap();
                }
                decrypt.finalize().unwrap();
            });
            assert_eq!(result.count_total, 0);
            assert!(data.iter().all(|byte| *byte == 1));
        }
    }
}
