//! Fixed-length implicit rejection for legacy RSA key transport.

use hmac::{
    Hmac, KeyInit as _,
    digest::{FixedOutput, Update},
};
use sha2::{Digest, Sha256};
use structured_asn1::memory::{MemoryError, Work};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

use super::MAX_MODULUS_BITS;

const HASH_LEN: usize = 32;

/// One selected, validated RSA private key and its private operation.
///
/// The components and private operation must belong to the same key. This is
/// a trusted cryptographic provider boundary. The caller chooses its key,
/// backend, randomness source and applicable key-transport policy.
pub trait ImplicitRejectionKey {
    /// An independent provider failure, such as a resource, RNG or fault refusal.
    type Error;

    /// Exact significant modulus length in octets. This value is public.
    fn modulus_len(&self) -> usize;

    /// Write the unsigned big-endian modulus into a slice of that length.
    ///
    /// This is a fixed-width copy under the caller's admission.
    ///
    /// # Errors
    /// An independent provider failure.
    fn write_modulus(&self, output: &mut [u8]) -> Result<(), Self::Error>;

    /// Write the stored private exponent as I2OSP(d, k), with leading zeros.
    ///
    /// The output has the public modulus width and is erased by the caller of
    /// this method. The implementation uses no secret-dependent width, branch
    /// or memory access. It uses the original exponent from the key.
    ///
    /// # Errors
    /// An independent provider failure.
    fn write_private_exponent(&self, output: &mut [u8]) -> Result<(), Self::Error>;

    /// Apply blinded, fault-checked RSADP to an in-range representative.
    ///
    /// Replace the input with I2OSP(m, k), keeping the full modulus width.
    /// The operation uses fresh blinding, is constant time with respect to the
    /// private components and the decrypted representative, and admits its
    /// own work and storage under the supplied operation budget. It performs
    /// no padding checks or backend fallback.
    ///
    /// # Errors
    /// A provider, randomness, fault or resource refusal, independent of padding.
    fn decrypt_in_place<W: Work>(
        &self,
        representative: &mut [u8],
        work: &W,
    ) -> Result<(), Self::Error>;
}

/// Failure independent of the validity of the encrypted padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImplicitRejectionError<E> {
    /// The public modulus width is outside the supported range.
    ModulusWidth,
    /// The ciphertext width differs from the modulus width.
    CiphertextWidth,
    /// The expected message width cannot fit with the required padding.
    MessageWidth,
    /// The backend did not supply the advertised public modulus width.
    InvalidModulus,
    /// The current execution refused work before processing.
    Resource(MemoryError),
    /// The selected key backend refused the operation independently of padding.
    Backend(E),
}

impl<E: core::fmt::Display> core::fmt::Display for ImplicitRejectionError<E> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ModulusWidth => formatter.write_str("unsupported RSA modulus width"),
            Self::CiphertextWidth => formatter.write_str("wrong RSA ciphertext width"),
            Self::MessageWidth => formatter.write_str("unsupported RSA message width"),
            Self::InvalidModulus => formatter.write_str("invalid RSA modulus"),
            Self::Resource(error) => error.fmt(formatter),
            Self::Backend(error) => error.fmt(formatter),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for ImplicitRejectionError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Resource(error) => Some(error),
            Self::Backend(error) => Some(error),
            _ => None,
        }
    }
}

/// Recover a message of known public length for legacy RSAES-PKCS1-v1_5.
///
/// The output length selects the only accepted message length. Every admitted
/// ciphertext produces either that message or a deterministic substitute of
/// that length. The result carries no padding or length-match indication.
/// The caller supplies and erases the output buffer. This function allocates
/// no heap storage. The selected key performs and accounts for private RSA.
///
/// The alternative is the suffix of AM from
/// [CFRG RSA guidance draft-10 §7.2](https://www.ietf.org/archive/id/draft-irtf-cfrg-rsa-guidance-10.html#section-7.2),
/// using the expected public length for the
/// [usage-specific API in §8](https://www.ietf.org/archive/id/draft-irtf-cfrg-rsa-guidance-10.html#section-8).
///
/// # Errors
/// Returns public input or resource refusals and the selected backend's
/// independent errors. The caller's output is preserved on error.
pub fn decrypt_pkcs1v15_implicit<K: ImplicitRejectionKey + ?Sized, W: Work>(
    key: &K,
    ciphertext: &[u8],
    output: &mut [u8],
    work: &W,
) -> Result<(), ImplicitRejectionError<K::Error>> {
    use ImplicitRejectionError as Error;
    work.charge_work(1).map_err(Error::Resource)?;
    let width = key.modulus_len();
    if !(11..=MAX_MODULUS_BITS / 8).contains(&width) {
        return Err(Error::ModulusWidth);
    }
    if ciphertext.len() != width {
        return Err(Error::CiphertextWidth);
    }
    if output.len() > width - 11 {
        return Err(Error::MessageWidth);
    }
    let skip = width - output.len();
    let blocks = if output.is_empty() {
        0
    } else {
        width.div_ceil(HASH_LEN) - skip / HASH_LEN
    };
    // Cover the SHA-256 digest, both HMAC passes, the public comparison,
    // padding scan, and the zeroizing buffer writes, before any key callback.
    let units = MAX_MODULUS_BITS + 8 * width + 1024 * (blocks + 2);
    work.charge_work(units as u64).map_err(Error::Resource)?;

    let mut scratch = Zeroizing::new([0; MAX_MODULUS_BITS / 8]);
    let block = &mut scratch[..width];
    key.write_modulus(block).map_err(Error::Backend)?;
    if block[0] == 0 || block[width - 1] & 1 == 0 {
        return Err(Error::InvalidModulus);
    }
    let in_range = less_than(ciphertext, block);

    block.fill(0);
    key.write_private_exponent(block).map_err(Error::Backend)?;
    let mut kdk = Zeroizing::new([0; HASH_LEN]);
    let mut hash = Sha256::new();
    Digest::update(&mut hash, &*block);
    Digest::finalize_into(hash, (&mut *kdk).into());
    let mut mac = keyed_mac(&*kdk);
    mac.update(ciphertext);
    mac.finalize_into((&mut *kdk).into());

    // RFC 8017 §5.1.2 requires c < n. Give the backend a fixed-width valid
    // representative even when the public input is out of range, and force
    // the substitute for that input. KDK always covers the original bytes.
    // <https://www.rfc-editor.org/rfc/rfc8017.html#section-5.1.2>
    for (position, (byte, ciphertext)) in block.iter_mut().zip(ciphertext).enumerate() {
        let replacement = u8::from(position + 1 == width) << 1;
        *byte = u8::conditional_select(&replacement, ciphertext, in_range);
    }
    key.decrypt_in_place(block, work).map_err(Error::Backend)?;

    let separator = skip - 1;
    // RFC 8017 §7.2.2 Step 3 requires 00 || 02 || nonzero PS || 00 || M,
    // with at least eight PS octets. The public length fixes the split.
    // <https://www.rfc-editor.org/rfc/rfc8017.html#section-7.2.2>
    let mut valid = in_range & block[0].ct_eq(&0) & block[1].ct_eq(&2);
    for byte in &block[2..separator] {
        valid &= !byte.ct_eq(&0);
    }
    valid &= block[separator].ct_eq(&0);

    select_message(&*kdk, width, &block[skip..], valid, output);
    Ok(())
}

fn less_than(left: &[u8], right: &[u8]) -> Choice {
    let mut borrow = 0u16;
    for (&left, &right) in left.iter().zip(right).rev() {
        borrow = u16::from(left).wrapping_sub(u16::from(right) + borrow) >> 15;
    }
    Choice::from(u8::from(borrow != 0))
}

fn keyed_mac(key: &[u8]) -> Hmac<Sha256> {
    Hmac::new_from_slice(key).expect("HMAC accepts any key length")
}

fn select_message(kdk: &[u8], width: usize, message: &[u8], valid: Choice, output: &mut [u8]) {
    // Draft-10 §7.1 binds every HMAC block to the full k-octet output length.
    // A block wholly before the public suffix cannot affect the output.
    if output.is_empty() {
        return;
    }
    let length = u16::try_from(width * 8).expect("bounded RSA modulus width");
    let start = width - output.len();
    let keyed = keyed_mac(kdk);
    let mut remaining = output;
    let mut message = message;
    let mut offset = start % HASH_LEN;
    let mut bytes = Zeroizing::new([0; HASH_LEN]);
    for counter in start / HASH_LEN..width.div_ceil(HASH_LEN) {
        let counter = u16::try_from(counter).expect("bounded RSA modulus width");
        let mut mac = keyed.clone();
        mac.update(&counter.to_be_bytes());
        mac.update(b"message");
        mac.update(&length.to_be_bytes());
        mac.finalize_into((&mut *bytes).into());
        let count = remaining.len().min(HASH_LEN - offset);
        let (chunk, tail) = remaining.split_at_mut(count);
        let (source, rest) = message.split_at(count);
        for ((target, fallback), source) in chunk.iter_mut().zip(&bytes[offset..]).zip(source) {
            *target = u8::conditional_select(fallback, source, valid);
        }
        remaining = tail;
        message = rest;
        offset = 0;
    }
}
