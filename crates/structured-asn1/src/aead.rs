//! Incremental authenticated encryption of one message with a single detached tag.
//!
//! Use a fresh nonce for every seal under a key. The caller selects the algorithm,
//! supplies the complete associated data at initialization and enforces quotas.
//! Each update preserves length. State is fixed-size and does not borrow inputs.
//!
//! # Opening a message
//!
//! [`Authenticate`] consumes ciphertext without producing plaintext. A successful
//! tag check yields [`Decrypt`] for exactly that message. Read the same immutable
//! ciphertext twice, or keep **all** second-pass output private until
//! [`Decrypt::finalize`] succeeds. A mutable source can substitute bytes after
//! authentication. The final check detects that only after intermediate output
//! has been written. Never publish or act on such output before success. Discard
//! it on error or cancellation.
//!
//! ```compile_fail,E0599
//! use structured_asn1::aead::{Algorithm, Authenticate};
//! let mut check = Authenticate::begin(Algorithm::Aes128Gcm, &[0; 16], &[0; 12], &[]).unwrap();
//! check.update_into(&[0], &mut [0]).unwrap();
//! ```

use aes::cipher::{
    BlockCipherEncrypt, InOutBuf, InnerIvInit, KeyInit, KeyIvInit, StreamCipher, consts::U16,
};
use ctutils::CtEq;
use ghash::universal_hash::{Block, UniversalHash};
use zeroize::Zeroizing;

pub mod record;

#[cfg(test)]
mod tests;

/// The complete authentication tag.
pub type Tag = [u8; 16];

/// Algorithms with a 96-bit nonce and 128-bit tag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Algorithm {
    /// AES-GCM with a 16-byte key.
    Aes128Gcm,
    /// AES-GCM with a 24-byte key.
    Aes192Gcm,
    /// AES-GCM with a 32-byte key.
    Aes256Gcm,
    /// IETF ChaCha20-Poly1305 with a 32-byte key.
    ChaCha20Poly1305,
}

/// Initialization, admission or authentication failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    /// The key length does not match the selected algorithm.
    #[error("invalid AEAD key length")]
    InvalidKeyLength,
    /// The algorithm's associated data or message limit would be exceeded.
    #[error("AEAD length limit exceeded")]
    LengthLimit,
    /// The destination must have exactly the input length.
    #[error("AEAD input and output lengths differ")]
    OutputLength,
    /// The first pass did not authenticate.
    #[error("AEAD tag mismatch")]
    TagMismatch,
    /// The second pass is shorter or longer than the authenticated message.
    #[error("AEAD replay length differs")]
    ReplayLength,
    /// The second pass has a different authentication tag.
    #[error("AEAD replay tag differs")]
    ReplayMismatch,
}

// SP 800-38D §5.2.1.1 uses bit lengths, RFC 8439 §2.8 uses octets.
// https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf
// https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8
const GCM_LIMIT: u64 = (1 << 36) - 32;
const CHACHA_LIMIT: u64 = 64 * u32::MAX as u64;

fn extend(len: u64, count: usize, limit: u64) -> Result<u64, Error> {
    let count = u64::try_from(count).map_err(|_| Error::LengthLimit)?;
    let next = len.checked_add(count).ok_or(Error::LengthLimit)?;
    if next > limit {
        return Err(Error::LengthLimit);
    }
    Ok(next)
}

enum Stream {
    Aes128(ctr::Ctr32BE<aes::Aes128Enc>),
    Aes192(ctr::Ctr32BE<aes::Aes192Enc>),
    Aes256(ctr::Ctr32BE<aes::Aes256Enc>),
    ChaCha(chacha20::ChaCha20),
}

impl Stream {
    fn apply(&mut self, data: InOutBuf<'_, '_, u8>) {
        // Admission precedes every call. GCM starts at 2 and ends at 0xffffffff.
        // RFC 8439 §2.8 starts at 1 and includes 0xffffffff. RustCrypto's
        // checked wrapper reserves that last counter for the next position.
        // The byte limit includes cached partial blocks and forbids any use
        // of a wrapped counter, even when the last block spans several calls.
        match self {
            Self::Aes128(s) => s.unchecked_apply_keystream_inout(data),
            Self::Aes192(s) => s.unchecked_apply_keystream_inout(data),
            Self::Aes256(s) => s.unchecked_apply_keystream_inout(data),
            Self::ChaCha(s) => s.unchecked_apply_keystream_inout(data),
        }
    }
}

#[derive(Clone)]
#[cfg_attr(
    target_arch = "x86_64",
    allow(
        clippy::large_enum_variant,
        reason = "RustCrypto's AVX2 Poly1305 state is 576 bytes. Both passes require inline storage without heap allocation."
    )
)]
enum Hash {
    Gcm(ghash::GHash, Zeroizing<aes::Block>),
    Poly(poly1305::Poly1305),
}

// Only the unfinished ciphertext block crosses updates. AAD is padded once
// at initialization, ciphertext once at finalization (38D §7.1, RFC 8439 §2.8).
#[derive(Clone)]
struct Mac {
    hash: Hash,
    aad_len: u64,
    len: u64,
    tail: Block<ghash::GHash>,
}

fn absorb<H: UniversalHash<BlockSize = U16>>(
    hash: &mut H,
    tail: &mut Block<H>,
    used: usize,
    mut data: &[u8],
) {
    if used != 0 {
        let n = data.len().min(16 - used);
        tail[used..used + n].copy_from_slice(&data[..n]);
        if used + n < 16 {
            return;
        }
        hash.update(core::slice::from_ref(tail));
        data = &data[n..];
    }
    let (blocks, rest) = Block::<H>::slice_as_chunks(data);
    if !blocks.is_empty() {
        hash.update(blocks);
    }
    tail[..rest.len()].copy_from_slice(rest);
}

impl Mac {
    fn next(&self, n: usize) -> Result<u64, Error> {
        let limit = match self.hash {
            Hash::Gcm(..) => GCM_LIMIT,
            Hash::Poly(_) => CHACHA_LIMIT,
        };
        extend(self.len, n, limit)
    }

    fn absorb(&mut self, bytes: &[u8], next: u64) {
        let used = (self.len % 16) as usize;
        match &mut self.hash {
            Hash::Gcm(h, _) => absorb(h, &mut self.tail, used, bytes),
            Hash::Poly(h) => absorb(h, &mut self.tail, used, bytes),
        }
        self.len = next;
    }

    fn tag(self) -> Tag {
        let used = (self.len % 16) as usize;
        let mut lengths = Block::<ghash::GHash>::default();
        match self.hash {
            Hash::Gcm(mut h, mask) => {
                h.update_padded(&self.tail[..used]);
                lengths[..8].copy_from_slice(&(self.aad_len * 8).to_be_bytes());
                lengths[8..].copy_from_slice(&(self.len * 8).to_be_bytes());
                h.update(&[lengths]);
                let mut tag = h.finalize();
                for (a, b) in tag.iter_mut().zip(mask.iter()) {
                    *a ^= b;
                }
                tag.into()
            }
            Hash::Poly(mut h) => {
                h.update_padded(&self.tail[..used]);
                lengths[..8].copy_from_slice(&self.aad_len.to_le_bytes());
                lengths[8..].copy_from_slice(&self.len.to_le_bytes());
                h.update(&[lengths]);
                h.finalize().into()
            }
        }
    }
}

fn gcm<C: BlockCipherEncrypt<BlockSize = U16> + KeyInit>(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
) -> Result<(ctr::Ctr32BE<C>, Hash), Error> {
    let cipher = C::new_from_slice(key).map_err(|_| Error::InvalidKeyLength)?;
    let mut h = Zeroizing::new(aes::Block::default());
    cipher.encrypt_block(&mut h);
    let mut hash = ghash::GHash::new(&h);
    hash.update_padded(aad);
    // SP 800-38D §7.1: J0 masks the tag. Payload starts at inc32(J0).
    let mut counter = aes::Block::default();
    counter[..12].copy_from_slice(nonce);
    counter[15] = 1;
    let mut mask = Zeroizing::new(counter);
    cipher.encrypt_block(&mut mask);
    counter[15] = 2;
    let stream = ctr::Ctr32BE::from_core(ctr::CtrCore::inner_iv_init(cipher, &counter));
    Ok((stream, Hash::Gcm(hash, mask)))
}

fn begin(
    algorithm: Algorithm,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
) -> Result<(Stream, Mac), Error> {
    let aad_len = extend(
        0,
        aad.len(),
        match algorithm {
            Algorithm::ChaCha20Poly1305 => u64::MAX,
            _ => u64::MAX / 8,
        },
    )?;
    let (stream, hash) = match algorithm {
        Algorithm::Aes128Gcm => {
            let (s, h) = gcm(key, nonce, aad)?;
            (Stream::Aes128(s), h)
        }
        Algorithm::Aes192Gcm => {
            let (s, h) = gcm(key, nonce, aad)?;
            (Stream::Aes192(s), h)
        }
        Algorithm::Aes256Gcm => {
            let (s, h) = gcm(key, nonce, aad)?;
            (Stream::Aes256(s), h)
        }
        Algorithm::ChaCha20Poly1305 => {
            let mut s = chacha20::ChaCha20::new_from_slices(key, nonce)
                .map_err(|_| Error::InvalidKeyLength)?;
            // RFC 8439 §§2.6, 2.8: reserve the whole first block for the MAC.
            let mut first = Zeroizing::new([0u8; 64]);
            s.try_write_keystream(&mut first[..])
                .map_err(|_| Error::LengthLimit)?;
            let mut h = poly1305::Poly1305::new_from_slice(&first[..32])
                .map_err(|_| Error::InvalidKeyLength)?;
            h.update_padded(aad);
            (Stream::ChaCha(s), Hash::Poly(h))
        }
    };
    Ok((
        stream,
        Mac {
            hash,
            aad_len,
            len: 0,
            tail: Block::<ghash::GHash>::default(),
        },
    ))
}

/// Encrypt one message. The key and nonce pair must be unique.
pub struct Seal {
    stream: Stream,
    mac: Mac,
}

impl Seal {
    /// Initialize with the complete associated data.
    pub fn begin(
        algorithm: Algorithm,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
    ) -> Result<Self, Error> {
        let (stream, mac) = begin(algorithm, key, nonce, aad)?;
        Ok(Self { stream, mac })
    }

    /// Encrypt in place. A rejected chunk leaves the state and buffer unchanged.
    pub fn update(&mut self, plaintext: &mut [u8]) -> Result<(), Error> {
        self.encrypt(plaintext.into())
    }

    /// Encrypt into an equally sized destination.
    pub fn update_into(&mut self, plaintext: &[u8], ciphertext: &mut [u8]) -> Result<(), Error> {
        self.encrypt(InOutBuf::new(plaintext, ciphertext).map_err(|_| Error::OutputLength)?)
    }

    fn encrypt(&mut self, mut data: InOutBuf<'_, '_, u8>) -> Result<(), Error> {
        let next = self.mac.next(data.len())?;
        self.stream.apply(data.reborrow());
        self.mac.absorb(data.get_out(), next);
        Ok(())
    }

    /// Finish the message and return its detached tag.
    #[must_use]
    pub fn finalize(self) -> Tag {
        self.mac.tag()
    }
}

/// First pass over the ciphertext. This state has no plaintext output.
pub struct Authenticate {
    stream: Stream,
    mac: Mac,
    initial: Mac,
}

impl Authenticate {
    /// Initialize with the complete associated data.
    pub fn begin(
        algorithm: Algorithm,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
    ) -> Result<Self, Error> {
        let (stream, mac) = begin(algorithm, key, nonce, aad)?;
        Ok(Self {
            stream,
            initial: mac.clone(),
            mac,
        })
    }

    /// Authenticate another ciphertext chunk, without decrypting it.
    pub fn update(&mut self, ciphertext: &[u8]) -> Result<(), Error> {
        let next = self.mac.next(ciphertext.len())?;
        self.mac.absorb(ciphertext, next);
        Ok(())
    }

    /// Compare the full tag in constant time. Only success enables decryption.
    pub fn finalize(self, expected: &Tag) -> Result<Decrypt, Error> {
        let len = self.mac.len;
        if !bool::from(self.mac.tag().ct_eq(expected)) {
            return Err(Error::TagMismatch);
        }
        Ok(Decrypt {
            stream: self.stream,
            mac: self.initial,
            len,
            tag: *expected,
        })
    }
}

/// Second pass over the authenticated ciphertext.
///
/// Only [`Authenticate::finalize`] can construct this state. For mutable
/// sources, keep output private until [`Self::finalize`] succeeds.
pub struct Decrypt {
    stream: Stream,
    mac: Mac,
    len: u64,
    tag: Tag,
}

impl Decrypt {
    /// Exact authenticated ciphertext length, excluding the tag.
    #[must_use]
    pub fn authenticated_len(&self) -> u64 {
        self.len
    }

    /// Decrypt in place. Keep the output private unless the input was immutable
    /// across both passes. Excess input is rejected before any write.
    pub fn update(&mut self, ciphertext: &mut [u8]) -> Result<(), Error> {
        self.decrypt(ciphertext.into())
    }

    /// Decrypt into an equally sized private destination. See [`Self::update`].
    pub fn update_into(&mut self, ciphertext: &[u8], plaintext: &mut [u8]) -> Result<(), Error> {
        self.decrypt(InOutBuf::new(ciphertext, plaintext).map_err(|_| Error::OutputLength)?)
    }

    fn decrypt(&mut self, data: InOutBuf<'_, '_, u8>) -> Result<(), Error> {
        let next = extend(self.mac.len, data.len(), self.len).map_err(|_| Error::ReplayLength)?;
        self.mac.absorb(data.get_in(), next);
        self.stream.apply(data);
        Ok(())
    }

    /// Check the exact length and recomputed tag before releasing private output.
    pub fn finalize(self) -> Result<(), Error> {
        if self.mac.len != self.len {
            return Err(Error::ReplayLength);
        }
        if !bool::from(self.mac.tag().ct_eq(&self.tag)) {
            return Err(Error::ReplayMismatch);
        }
        Ok(())
    }
}
