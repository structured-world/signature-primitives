//! RSA message encodings with exact byte comparison for PKCS#1 v1.5.

use super::{Algorithm, Error, Scheme};
use sha2::Digest;

type Hash = fn(&[&[u8]], &mut [u8; 64]);

fn hash<D: Digest>(parts: &[&[u8]], output: &mut [u8; 64]) {
    let mut digest = D::new();
    for part in parts {
        digest.update(part);
    }
    let bytes = digest.finalize();
    output[..bytes.len()].copy_from_slice(&bytes);
}

fn backend(algorithm: Algorithm) -> Result<Hash, Error> {
    Ok(match algorithm {
        Algorithm::Sha1 => hash::<sha1::Sha1>,
        Algorithm::Sha224 => hash::<sha2::Sha224>,
        Algorithm::Sha256 => hash::<sha2::Sha256>,
        Algorithm::Sha384 => hash::<sha2::Sha384>,
        Algorithm::Sha512 => hash::<sha2::Sha512>,
        Algorithm::Sha512_224 => hash::<sha2::Sha512_224>,
        Algorithm::Sha512_256 => hash::<sha2::Sha512_256>,
        Algorithm::Sha3_224 => hash::<sha3::Sha3_224>,
        Algorithm::Sha3_256 => hash::<sha3::Sha3_256>,
        Algorithm::Sha3_384 => hash::<sha3::Sha3_384>,
        Algorithm::Sha3_512 => hash::<sha3::Sha3_512>,
        unsupported => return Err(Error::UnsupportedDigest(unsupported)),
    })
}

#[derive(Clone, Copy)]
pub(super) struct Encoding {
    hash: Algorithm,
    form: Form,
}

#[derive(Clone, Copy)]
enum Form {
    Pkcs1v15(&'static [u8]),
    Pss {
        digest: Hash,
        mask: Hash,
        mask_width: usize,
        em_bits: usize,
        salt: usize,
    },
}

impl Encoding {
    pub(super) fn new(
        scheme: Scheme<'_>,
        modulus_bits: usize,
        prehash: &[u8],
    ) -> Result<Option<Self>, Error> {
        let (hash, mgf_hash, salt) = match scheme {
            Scheme::Pkcs1v15(hash) => return Self::new_pkcs1(hash, modulus_bits, prehash, false),
            Scheme::Pkcs1v15AbsentParameters(hash) => {
                return Self::new_pkcs1(hash, modulus_bits, prehash, true);
            }
            Scheme::Pss {
                hash,
                mgf_hash,
                salt_len,
            } => (hash, mgf_hash, Some(salt_len)),
            Scheme::PssProfile(profile) => (
                profile.hash(),
                profile.mask_hash(),
                profile
                    .salt()
                    .as_u64()
                    .and_then(|salt| usize::try_from(salt).ok()),
            ),
        };
        let digest = backend(hash)?;
        if prehash.len() != hash.width() {
            return Err(Error::DigestLength);
        }
        let mask = backend(mgf_hash)?;
        let em_bits = modulus_bits - 1;
        let Some(salt) = salt else { return Ok(None) };
        let Some(capacity) = em_bits.div_ceil(8).checked_sub(hash.width() + 2) else {
            return Ok(None);
        };
        if salt > capacity {
            return Ok(None);
        }
        Ok(Some(Self {
            hash,
            form: Form::Pss {
                digest,
                mask,
                mask_width: mgf_hash.width(),
                em_bits,
                salt,
            },
        }))
    }

    fn new_pkcs1(
        hash: Algorithm,
        modulus_bits: usize,
        prehash: &[u8],
        omit_parameters: bool,
    ) -> Result<Option<Self>, Error> {
        let parameters = match hash {
            Algorithm::Sha1
            | Algorithm::Sha224
            | Algorithm::Sha256
            | Algorithm::Sha384
            | Algorithm::Sha512
            | Algorithm::Sha512_224
            | Algorithm::Sha512_256 => {
                // RFC 8017 Appendix B.1 requires NULL in EMSA-PKCS1-v1_5.
                // Only the explicit legacy scheme omits it.
                // https://www.rfc-editor.org/rfc/rfc8017.html#appendix-B.1
                if omit_parameters { &[][..] } else { &[0x05, 0] }
            }
            // RFC 9688 §§2 and 3.1 require absent SHA3 digest parameters.
            // https://www.rfc-editor.org/rfc/rfc9688.html#section-2
            Algorithm::Sha3_224
            | Algorithm::Sha3_256
            | Algorithm::Sha3_384
            | Algorithm::Sha3_512
                if !omit_parameters =>
            {
                &[]
            }
            _ => return Err(Error::UnsupportedDigest(hash)),
        };
        if prehash.len() != hash.width() {
            return Err(Error::DigestLength);
        }
        if modulus_bits.div_ceil(8)
            < digest_info_length(hash.identifier().as_bytes(), parameters, prehash) + 11
        {
            return Ok(None);
        }
        Ok(Some(Self {
            hash,
            form: Form::Pkcs1v15(parameters),
        }))
    }

    pub(super) fn work(self) -> u64 {
        match self.form {
            Form::Pkcs1v15(_) => 0,
            Form::Pss {
                mask_width,
                em_bits,
                salt,
                ..
            } => {
                let hash_width = self.hash.width();
                let db_len = em_bits.div_ceil(8) - hash_width - 1;
                // Each MGF1 hash takes at most two SHA blocks/permutations.
                // H' absorbs at most 8 + 64 + salt bytes (SHA-3 rate >=72).
                let rounds = db_len.div_ceil(mask_width) + (8 + hash_width + salt).div_ceil(64) + 2;
                1024 * rounds as u64
            }
        }
    }

    pub(super) fn matches(self, encoded: &mut [u8], prehash: &[u8]) -> bool {
        match self.form {
            Form::Pkcs1v15(parameters) => pkcs1(
                encoded,
                self.hash.identifier().as_bytes(),
                parameters,
                prehash,
            ),
            Form::Pss {
                digest,
                mask,
                mask_width,
                em_bits,
                salt,
            } => pss(encoded, prehash, em_bits, salt, (digest, mask, mask_width)),
        }
    }
}

fn digest_info_length(oid: &[u8], params: &[u8], prehash: &[u8]) -> usize {
    8 + oid.len() + params.len() + prehash.len()
}

fn pkcs1(encoded: &[u8], oid: &[u8], params: &[u8], prehash: &[u8]) -> bool {
    let body = oid.len() + params.len() + 2;
    let digest_info_len = digest_info_length(oid, params, prehash);
    let (padding, info) = encoded.split_at(encoded.len() - digest_info_len);
    let [0, 1, pad @ .., 0] = padding else {
        return false;
    };
    if pad.iter().any(|&byte| byte != 0xff) {
        return false;
    }
    // All supported OIDs and digests fit the DER short-length form.
    let head = [
        0x30,
        der_octet(digest_info_len - 2),
        0x30,
        der_octet(body),
        0x06,
        der_octet(oid.len()),
    ];
    let tail = [0x04, der_octet(prehash.len())];
    let (header, rest) = info.split_at(head.len());
    let (algorithm, rest) = rest.split_at(oid.len());
    let (parameter_bytes, rest) = rest.split_at(params.len());
    let (octets, digest) = rest.split_at(tail.len());
    header == head
        && algorithm == oid
        && parameter_bytes == params
        && octets == tail
        && digest == prehash
}

fn der_octet(value: usize) -> u8 {
    u8::try_from(value).expect("fixed SHA DigestInfo fields fit in one octet")
}

fn pss(
    encoded: &mut [u8],
    prehash: &[u8],
    em_bits: usize,
    salt: usize,
    hashes: (Hash, Hash, usize),
) -> bool {
    let (hash, mask, mask_width) = hashes;
    // RFC 8017 §8.1.2 I2OSP uses ceil((modBits - 1)/8), which can be
    // one octet shorter than the RSA signature. A nonzero extra octet fails.
    let em_len = em_bits.div_ceil(8);
    let (extra, encoded) = encoded.split_at_mut(encoded.len() - em_len);
    if extra.iter().any(|&byte| byte != 0) {
        return false;
    }
    let Some((0xbc, encoded)) = encoded.split_last_mut() else {
        return false;
    };
    let (db, h) = encoded.split_at_mut(encoded.len() - prehash.len());
    let allowed = 0xff >> (8 * em_len - em_bits);
    if db[0] & !allowed != 0 {
        return false;
    }
    let mut output = [0; 64];
    for (counter, chunk) in (0u32..).zip(db.chunks_mut(mask_width)) {
        mask(&[h, &counter.to_be_bytes()], &mut output);
        for (byte, &mask) in chunk.iter_mut().zip(&output) {
            *byte ^= mask;
        }
    }
    db[0] &= allowed;
    let (padding, salt) = db.split_at(db.len() - salt);
    let [zeros @ .., 1] = padding else {
        return false;
    };
    if zeros.iter().any(|&byte| byte != 0) {
        return false;
    }
    hash(&[&[0; 8], prehash, salt], &mut output);
    h == &output[..prehash.len()]
}
