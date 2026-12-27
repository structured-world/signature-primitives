//! Check complete streaming operations with caller-owned input and output.
#![cfg(feature = "aead")]
use structured_asn1::aead::{Algorithm, Authenticate, Seal};

// The record and both replay cursors use only caller storage and fixed state.
#[test]
fn record_no_heap() {
    use std::{num::NonZeroU32, sync::Arc};
    use structured_asn1::{
        aead::record::Writer,
        memory::{Memory, MemoryAccount},
    };
    use zeroize::Zeroizing;
    let work = Memory::new(Arc::new(MemoryAccount::new(0, 1_000_000)));
    let mut store = [0; 80];
    let measured = allocation_counter::measure(|| {
        let mut writer = Writer::begin(
            work,
            Algorithm::Aes256Gcm,
            Zeroizing::new([2; 32]),
            [7; 16],
            NonZeroU32::new(64).unwrap(),
        )
        .unwrap();
        writer
            .append(&mut [3; 64], |_, data, tag| {
                store[..64].copy_from_slice(data);
                store[64..].copy_from_slice(tag);
                Ok::<(), ()>(())
            })
            .unwrap();
        let record = writer.finish(&mut [], |_, _, _| Ok::<(), ()>(())).unwrap();
        for mut reader in [record.reader(), record.reader()] {
            let mut scratch = [0; 64];
            assert_eq!(
                reader
                    .read(&mut scratch, |offset, buf| {
                        let offset = usize::try_from(offset).unwrap();
                        let n = buf.len().min(store.len() - offset);
                        buf[..n].copy_from_slice(&store[offset..offset + n]);
                        Ok::<usize, ()>(n)
                    })
                    .unwrap(),
                Some(&[3; 64][..])
            );
        }
    });
    assert_eq!(measured.count_total, 0);
}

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
