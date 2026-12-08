//! Bounded RSA signature verification and fixed-length legacy key recovery.
//!
//! Verification uses fixed stack storage, with no runtime heap allocation,
//! randomness or I/O. Its operands are public and verification is variable
//! time. The caller selects the scheme,
//! establishes key restrictions (including RFC 4055), and applies key policy.
//! <https://www.rfc-editor.org/rfc/rfc8017.html#section-8>
//!
//! The key-recovery entry point delegates the blinded private operation to
//! the caller's selected backend and uses constant-time padding selection.

use crate::algorithm::{digest::Algorithm, pss::profile::Profile};
use crate::key::rsa::PublicKey;
use crypto_bigint::{
    Limb, Odd, Uint,
    modular::{FixedMontyForm, FixedMontyParams},
};
use structured_asn1::{
    Parser,
    memory::{MemoryError, Work},
};

mod encoding;
mod implicit_rejection;

pub use implicit_rejection::{
    ImplicitRejectionError, ImplicitRejectionKey, decrypt_pkcs1v15_implicit,
};

/// Largest supported modulus size. A caller may enforce a tighter bound.
pub const MAX_MODULUS_BITS: usize = 16_384;

/// The already selected signature scheme. PSS uses MGF1 and trailer 0xbc.
#[derive(Debug, Clone, Copy)]
pub enum Scheme<'a> {
    /// Strict DER `DigestInfo` with the selected digest.
    Pkcs1v15(Algorithm),
    /// Legacy SHA-1/SHA-2 compatibility with an exact DER `DigestInfo` whose
    /// digest parameters are absent. A `DigestInfo` containing NULL fails.
    /// SHA3 already uses absent parameters with [`Self::Pkcs1v15`].
    /// <https://www.rfc-editor.org/rfc/rfc8017.html#section-9.2>
    Pkcs1v15AbsentParameters(Algorithm),
    /// Explicit effective PSS parameters, for example from an XML method.
    Pss {
        /// Digest of the signed message and the PSS encoding.
        hash: Algorithm,
        /// Independent digest underlying MGF1.
        mgf_hash: Algorithm,
        /// Exact salt length in octets.
        salt_len: usize,
    },
    /// A retained ASN.1 profile. Its producing ceiling also pays for verification.
    PssProfile(&'a Profile<'a>),
}

/// A verification request that could not be evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The public components do not describe an admissible RSA operation.
    InvalidKey,
    /// The modulus or exponent exceeds the backend's fixed arithmetic bound.
    UnsupportedSize,
    /// This backend does not implement the selected digest.
    UnsupportedDigest(Algorithm),
    /// The caller's prehash length does not match the selected digest.
    DigestLength,
    /// Original or current work was exhausted.
    Resource(MemoryError),
}

impl core::fmt::Display for Error {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidKey => formatter.write_str("invalid RSA public components"),
            Self::UnsupportedSize => formatter.write_str("RSA components exceed supported widths"),
            Self::UnsupportedDigest(hash) => write!(formatter, "unsupported RSA digest {hash:?}"),
            Self::DigestLength => formatter.write_str("wrong RSA prehash length"),
            Self::Resource(cause) => cause.fmt(formatter),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Resource(cause) => Some(cause),
            _ => None,
        }
    }
}

/// Verify against an already read RSA public key. The producing parser and the
/// current operation both pay. Only the mathematics of the selected scheme
/// is checked here; the caller uses the original SPKI to enforce restrictions.
///
/// # Errors
/// A malformed key, unsupported input, wrong digest width or resource refusal.
/// A malformed signature encoding or unsuccessful verification is `Ok(false)`.
pub fn verify_prehash<W: Work>(
    key: PublicKey<'_>,
    scheme: Scheme<'_>,
    digest: &[u8],
    signature: &[u8],
    work: &W,
) -> Result<bool, Error> {
    verify(
        key.modulus().as_bytes(),
        key.exponent().as_bytes(),
        Some(key.parser),
        scheme,
        digest,
        signature,
        work,
    )
}

/// Verify using unsigned big-endian modulus and exponent magnitudes.
/// They must be non-empty and minimally encoded. Exponents up to 64 bits
/// are supported; smaller policy limits remain the caller's responsibility.
///
/// # Errors
/// The same typed refusals as [`verify_prehash`]. The caller admits any
/// format-specific work needed to obtain the components and prehash.
pub fn verify_components<W: Work>(
    modulus: &[u8],
    exponent: &[u8],
    scheme: Scheme<'_>,
    digest: &[u8],
    signature: &[u8],
    work: &W,
) -> Result<bool, Error> {
    verify(modulus, exponent, None, scheme, digest, signature, work)
}

fn admit<W: Work>(
    work: &W,
    key: Option<&Parser>,
    parameters: Option<&Parser>,
    units: u64,
) -> Result<(), Error> {
    match (key, parameters) {
        (Some(key), Some(parameters)) => work.charge_work_from([key, parameters], units),
        (Some(parser), None) | (None, Some(parser)) => work.charge_work_from([parser; 2], units),
        (None, None) => work.charge_work(units),
    }
    .map_err(Error::Resource)
}

fn verify<W: Work>(
    modulus: &[u8],
    exponent: &[u8],
    key: Option<&Parser>,
    scheme: Scheme<'_>,
    digest: &[u8],
    signature: &[u8],
    work: &W,
) -> Result<bool, Error> {
    let parameters = match scheme {
        Scheme::PssProfile(profile) => Some(profile.parser),
        _ => None,
    };
    // Initial admission precedes even the invalid-key and unsupported branches.
    // Only the bounded widths are inspected before the next charge.
    admit(work, key, parameters, 1)?;
    if modulus.len() > MAX_MODULUS_BITS / 8 || exponent.len() > size_of::<u64>() {
        return Err(Error::UnsupportedSize);
    }
    let width = modulus.len();
    admit(work, key, parameters, 16 + 2 * width as u64)?;
    let bits = match modulus {
        [] | [0 | 1] | [0, ..] => return Err(Error::InvalidKey),
        [first, ..] => width * 8 - first.leading_zeros() as usize,
    };
    // RFC 8017 §3.1: the modulus is odd and 3 <= e < n. An even
    // exponent cannot be coprime to lambda(n) for an RSA modulus.
    if modulus[width - 1] & 1 == 0
        || matches!(exponent, [] | [0 | 1] | [0, ..])
        || exponent[exponent.len() - 1] & 1 == 0
        || exponent.len() > width
        || (exponent.len() == width && exponent >= modulus)
    {
        return Err(Error::InvalidKey);
    }
    let e = exponent
        .iter()
        .fold(0u64, |value, &byte| (value << 8) | u64::from(byte));
    let Some(encoding) = encoding::Encoding::new(scheme, bits, digest)? else {
        return Ok(false);
    };
    // RFC 8017 §§8.1.2/8.2.2 and §5.2.2: require exactly k octets and
    // enforce s < n before entering Montgomery arithmetic.
    if signature.len() != width || signature >= modulus {
        return Ok(false);
    }
    let input = Operation {
        modulus,
        e,
        signature,
        digest,
        encoding,
    };
    match width {
        1..=64 => input.execute::<{ 64 / Limb::BYTES }, W>(key, parameters, work),
        65..=128 => input.execute::<{ 128 / Limb::BYTES }, W>(key, parameters, work),
        129..=192 => input.execute::<{ 192 / Limb::BYTES }, W>(key, parameters, work),
        193..=256 => input.execute::<{ 256 / Limb::BYTES }, W>(key, parameters, work),
        257..=384 => input.execute::<{ 384 / Limb::BYTES }, W>(key, parameters, work),
        385..=512 => input.execute::<{ 512 / Limb::BYTES }, W>(key, parameters, work),
        513..=768 => input.execute::<{ 768 / Limb::BYTES }, W>(key, parameters, work),
        769..=1024 => input.execute::<{ 1024 / Limb::BYTES }, W>(key, parameters, work),
        1025..=1536 => input.execute::<{ 1536 / Limb::BYTES }, W>(key, parameters, work),
        _ => input.execute::<{ 2048 / Limb::BYTES }, W>(key, parameters, work),
    }
}

struct Operation<'a> {
    modulus: &'a [u8],
    e: u64,
    signature: &'a [u8],
    digest: &'a [u8],
    encoding: encoding::Encoding,
}

impl Operation<'_> {
    fn execute<const LIMBS: usize, W: Work>(
        &self,
        key: Option<&Parser>,
        parameters: Option<&Parser>,
        work: &W,
    ) -> Result<bool, Error> {
        // Charge for the selected limb tier and the actual public exponent.
        // The setup allowance covers wide reductions, inversion and conversion.
        let limbs = LIMBS as u64;
        let steps = u64::from(self.e.ilog2() + self.e.count_ones() - 1);
        let units = limbs * limbs * (16 + 2 * steps) + 8 * (LIMBS * Limb::BYTES) as u64;
        admit(work, key, parameters, units + self.encoding.work())?;
        Ok(self.run::<LIMBS>())
    }

    #[inline(never)]
    fn run<const LIMBS: usize>(&self) -> bool {
        // The tier covers both checked widths, so this decoder only zero-pads.
        let n = Uint::<LIMBS>::from_be_slice_truncated(self.modulus, Uint::<LIMBS>::BITS);
        let Some(n) = Option::from(Odd::new(n)) else {
            return false;
        };
        let params = FixedMontyParams::new_vartime(n);
        let signature = Uint::<LIMBS>::from_be_slice_truncated(self.signature, Uint::<LIMBS>::BITS);
        let base = FixedMontyForm::new(&signature, &params);
        // Start at the leading set bit. The usual exponent 65537 takes
        // sixteen squares and one multiply, without a window table.
        let mut power = base;
        for bit in (0..self.e.ilog2()).rev() {
            power = power.square();
            if (self.e >> bit) & 1 != 0 {
                power = power.mul(&base);
            }
        }
        let mut encoded = power.retrieve().to_be_bytes();
        let full = encoded.as_mut();
        let start = full.len() - self.modulus.len();
        self.encoding.matches(&mut full[start..], self.digest)
    }
}
