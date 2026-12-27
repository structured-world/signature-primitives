//! Compare single-tag streaming and one-shot sealing with the same input size.
use aes_gcm::{AeadInOut, KeyInit};
use std::{hint::black_box, time::Instant};
use structured_asn1::aead::{Algorithm, Seal};

fn measure(mut run: impl FnMut(&mut [u8])) -> f64 {
    let mut buffer = vec![0; 1024 * 1024];
    run(&mut buffer);
    let start = Instant::now();
    for _ in 0..16 {
        run(black_box(&mut buffer));
    }
    16.0 / start.elapsed().as_secs_f64()
}

fn compare<C: AeadInOut<NonceSize = aes::cipher::consts::U12> + KeyInit>(algorithm: Algorithm) {
    let key = [1; 32];
    let nonce = [2; 12];
    let aad = [3; 17];
    let one_shot = |buf: &mut [u8]| {
        let c = C::new_from_slice(&key).unwrap();
        black_box(
            c.encrypt_inout_detached((&nonce).into(), &aad, buf.into())
                .unwrap(),
        );
    };
    let stream = |buf: &mut [u8]| {
        let mut seal = Seal::begin(algorithm, &key, &nonce, &aad).unwrap();
        for chunk in buf.chunks_mut(16 * 1024) {
            seal.update(chunk).unwrap();
        }
        black_box(seal.finalize());
    };
    // Alternate order to avoid attributing a change in host load to one path.
    let mut one = [0.0; 9];
    let mut streaming = [0.0; 9];
    for i in 0..one.len() {
        if i % 2 == 0 {
            one[i] = measure(one_shot);
            streaming[i] = measure(stream);
        } else {
            streaming[i] = measure(stream);
            one[i] = measure(one_shot);
        }
    }
    one.sort_by(f64::total_cmp);
    streaming.sort_by(f64::total_cmp);
    println!(
        "{algorithm:?} median MiB/s one-shot {:.1}, streaming {:.1}",
        one[4], streaming[4]
    );
}

fn main() {
    compare::<aes_gcm::Aes256Gcm>(Algorithm::Aes256Gcm);
    compare::<chacha20poly1305::ChaCha20Poly1305>(Algorithm::ChaCha20Poly1305);
}
