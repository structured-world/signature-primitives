use crypto_bigint::{
    NonZero, Odd, Uint,
    modular::{FixedMontyForm, FixedMontyParams},
    nlimbs,
};
use der::asn1::UintRef;
use sha2::{Digest, Sha256};
use structured_asn1::memory::Work;
use zeroize::{Zeroize, Zeroizing};

use super::{Error, RsaDer, write_rsa};
use crate::personal::Plaintext;

#[cfg(test)]
mod tests;

const RECOVERY_ATTEMPTS: u8 = 64;
const PRIME_ROUNDS: u8 = 32;

pub(super) fn encode<W: Work>(
    n: &[u8],
    e: &[u8],
    d: &[u8],
    exponent: u64,
    work: &W,
) -> Result<Plaintext, Error> {
    // Spare 64 bits hold e*d-1 without truncation. No bigint uses heap storage.
    match n.len() {
        0..=64 => recover::<{ nlimbs(576) }, _>(n, e, d, exponent, work),
        65..=128 => recover::<{ nlimbs(1088) }, _>(n, e, d, exponent, work),
        129..=256 => recover::<{ nlimbs(2112) }, _>(n, e, d, exponent, work),
        257..=384 => recover::<{ nlimbs(3136) }, _>(n, e, d, exponent, work),
        385..=512 => recover::<{ nlimbs(4160) }, _>(n, e, d, exponent, work),
        513..=1024 => recover::<{ nlimbs(8256) }, _>(n, e, d, exponent, work),
        1025..=1536 => recover::<{ nlimbs(12352) }, _>(n, e, d, exponent, work),
        _ => recover::<{ nlimbs(16448) }, _>(n, e, d, exponent, work),
    }
}

#[inline(never)]
fn recover<const N: usize, W: Work>(
    modulus_bytes: &[u8],
    public_bytes: &[u8],
    secret_bytes: &[u8],
    exponent: u64,
    work: &W,
) -> Result<Plaintext, Error> {
    admit::<N>(4, work)?;
    let modulus = Uint::<N>::from_be_slice_truncated(modulus_bytes, Uint::<N>::BITS);
    let secret = Zeroizing::new(Uint::<N>::from_be_slice_truncated(
        secret_bytes,
        Uint::<N>::BITS,
    ));
    let product = Zeroizing::new(secret.wrapping_mul(&Uint::<{ nlimbs(64) }>::from(exponent)));
    let k = Zeroizing::new(product.wrapping_sub(&Uint::ONE));
    let seed: [u8; 32] = Sha256::digest(modulus_bytes).into();
    let factors = find_factors(&modulus, &k, &seed, RECOVERY_ATTEMPTS, work)?;
    let crt = components(&secret, &k, &factors, work)?;
    // One final allocation. The stack encodings retain their wiping guards
    // until the DER writer has finished, including every refusal path.
    let p = Zeroizing::new(factors.0.to_be_bytes());
    let q = Zeroizing::new(factors.1.to_be_bytes());
    let p = super::magnitude(p.as_slice(), work)?;
    let q = super::magnitude(q.as_slice(), work)?;
    if !prime(p, &seed, 1, work)? || !prime(q, &seed, 2, work)? {
        return Err(Error::InvalidKey);
    }
    let dp = Zeroizing::new(crt.0.to_be_bytes());
    let dq = Zeroizing::new(crt.1.to_be_bytes());
    let inverse = Zeroizing::new(crt.2.to_be_bytes());
    let integer = |bytes| UintRef::new(bytes).map_err(|_| Error::InvalidKey);
    write_rsa(
        RsaDer {
            version: 0,
            n: integer(modulus_bytes)?,
            e: integer(public_bytes)?,
            d: integer(secret_bytes)?,
            p: integer(p)?,
            q: integer(q)?,
            dp: integer(dp.as_slice())?,
            dq: integer(dq.as_slice())?,
            inverse: integer(inverse.as_slice())?,
            other: None,
        },
        work,
    )
}

// Bill fixed-width Montgomery operations and bounded divide/GCD preparation in
// 64-bit limb-pair units. The phase multiplier covers exponentiation, all
// trailing squares, and at most one divisor extraction per attempt.
fn admit<const N: usize>(multiplier: u64, work: &impl Work) -> Result<(), Error> {
    let bits = u64::from(Uint::<N>::BITS);
    let limbs = bits / 64;
    work.charge_work(multiplier * (bits + 256) * limbs * limbs)?;
    Ok(())
}

type SecretPair<const N: usize> = Zeroizing<(Uint<N>, Uint<N>)>;
type SecretCrt<const N: usize> = Zeroizing<(Uint<N>, Uint<N>, Uint<N>)>;

fn odd<const N: usize>(value: Uint<N>) -> Result<Odd<Uint<N>>, Error> {
    Option::from(Odd::new(value)).ok_or(Error::InvalidKey)
}

fn nonzero<const N: usize>(value: Uint<N>) -> Result<NonZero<Uint<N>>, Error> {
    Option::from(NonZero::new(value)).ok_or(Error::InvalidKey)
}

fn find_factors<const N: usize>(
    modulus: &Uint<N>,
    exponent_product: &Uint<N>,
    seed: &[u8; 32],
    attempts: u8,
    work: &impl Work,
) -> Result<SecretPair<N>, Error> {
    // NIST SP 800-56B Rev. 2 Appendix C.1: use the nontrivial square
    // root of unity exposed by k = ed-1. Public-input-derived bases make
    // this a reproducible import operation with explicit retry exhaustion.
    let params = FixedMontyParams::new_vartime(odd(*modulus)?);
    let squares = exponent_product.trailing_zeros_vartime();
    let exponent = Zeroizing::new(exponent_product.shr_vartime(squares));
    let minus_one = modulus.wrapping_sub(&Uint::ONE);
    let range = nonzero(modulus.wrapping_sub(&Uint::from(3u8)))?;
    let one = FixedMontyForm::new(&Uint::ONE, &params);
    let negative_one = FixedMontyForm::new(&minus_one, &params);
    for attempt in 0..attempts {
        admit::<N>(4, work)?;
        let candidate = base(&range, seed, 0, attempt);
        let initial = FixedMontyForm::new(&candidate, &params);
        let mut current = power(&initial, &exponent);
        if *current == one || *current == negative_one {
            continue;
        }
        let mut found = None;
        for _ in 0..squares {
            let next = Zeroizing::new(current.square());
            if *next == one {
                let root = Zeroizing::new(current.retrieve());
                let root_minus = Zeroizing::new(root.wrapping_sub(&Uint::ONE));
                found = Some(Zeroizing::new(root_minus.gcd_vartime(modulus)));
                break;
            }
            current.zeroize();
            *current = *next;
            if *current == negative_one {
                break;
            }
        }
        if found.is_none() && *current != negative_one {
            let divisor = Zeroizing::new(candidate.gcd_vartime(modulus));
            if *divisor == Uint::ONE {
                // A coprime witness with a^k != 1 disproves the exponent pair.
                return Err(Error::InvalidKey);
            }
            found = Some(divisor);
        }
        if let Some(factor) = found {
            if *factor <= Uint::ONE || *factor >= *modulus {
                return Err(Error::InvalidKey);
            }
            let divisor = Zeroizing::new(nonzero(*factor)?);
            let mut split = Zeroizing::new(modulus.div_rem_vartime(&divisor));
            if split.1 != Uint::ZERO || split.0 == *factor {
                return Err(Error::InvalidKey);
            }
            split.1 = *factor;
            if split.0 < split.1 {
                let (q, p) = &mut *split;
                core::mem::swap(q, p);
            }
            return Ok(split);
        }
    }
    Err(Error::RecoveryExhausted)
}

fn components<const N: usize>(
    private_exponent: &Uint<N>,
    exponent_product: &Uint<N>,
    factors: &SecretPair<N>,
    work: &impl Work,
) -> Result<SecretCrt<N>, Error> {
    admit::<N>(4, work)?;
    let (p, q) = (&factors.0, &factors.1);
    let p_sub = Zeroizing::new(nonzero(p.wrapping_sub(&Uint::ONE))?);
    let q_sub = Zeroizing::new(nonzero(q.wrapping_sub(&Uint::ONE))?);
    // RFC 8017 §3.2: e*d == 1 mod lcm(p-1, q-1).
    let p_remainder = Zeroizing::new(exponent_product.rem_vartime(&p_sub));
    let q_remainder = Zeroizing::new(exponent_product.rem_vartime(&q_sub));
    if *p_remainder != Uint::ZERO || *q_remainder != Uint::ZERO {
        return Err(Error::InvalidKey);
    }
    let p_odd = Zeroizing::new(odd(*p)?);
    let inverse = Zeroizing::new(q.invert_odd_mod(&p_odd).unwrap_or(Uint::ZERO));
    if *inverse == Uint::ZERO {
        return Err(Error::InvalidKey);
    }
    Ok(Zeroizing::new((
        private_exponent.rem_vartime(&p_sub),
        private_exponent.rem_vartime(&q_sub),
        *inverse,
    )))
}

fn prime(bytes: &[u8], seed: &[u8; 32], role: u8, work: &impl Work) -> Result<bool, Error> {
    // Factor sizes are independently bounded by the admitted modulus.
    // Pick a tier for each factor to avoid modulus-wide exponentiation.
    match bytes.len() {
        0..=64 => probable_prime::<{ nlimbs(512) }>(bytes, seed, role, work),
        65..=128 => probable_prime::<{ nlimbs(1024) }>(bytes, seed, role, work),
        129..=192 => probable_prime::<{ nlimbs(1536) }>(bytes, seed, role, work),
        193..=256 => probable_prime::<{ nlimbs(2048) }>(bytes, seed, role, work),
        257..=384 => probable_prime::<{ nlimbs(3072) }>(bytes, seed, role, work),
        385..=512 => probable_prime::<{ nlimbs(4096) }>(bytes, seed, role, work),
        513..=768 => probable_prime::<{ nlimbs(6144) }>(bytes, seed, role, work),
        769..=1024 => probable_prime::<{ nlimbs(8192) }>(bytes, seed, role, work),
        _ => probable_prime::<{ nlimbs(16384) }>(bytes, seed, role, work),
    }
}

#[inline(never)]
fn probable_prime<const N: usize>(
    bytes: &[u8],
    seed: &[u8; 32],
    role: u8,
    work: &impl Work,
) -> Result<bool, Error> {
    if bytes == [3] {
        return Ok(true);
    }
    admit::<N>(2, work)?;
    let number = Zeroizing::new(Uint::<N>::from_be_slice_truncated(bytes, Uint::<N>::BITS));
    let params = Zeroizing::new(FixedMontyParams::new_vartime(odd(*number)?));
    let minus_one = Zeroizing::new(number.wrapping_sub(&Uint::ONE));
    let range = Zeroizing::new(nonzero(number.wrapping_sub(&Uint::from(3u8)))?);
    let s = minus_one.trailing_zeros_vartime();
    let exponent = Zeroizing::new(minus_one.shr_vartime(s));
    let one = Zeroizing::new(FixedMontyForm::new(&Uint::ONE, &params));
    let negative_one = Zeroizing::new(FixedMontyForm::new(&minus_one, &params));
    for attempt in 0..PRIME_ROUNDS {
        admit::<N>(3, work)?;
        let candidate = Zeroizing::new(base(&range, seed, role, attempt));
        let initial = Zeroizing::new(FixedMontyForm::new(&candidate, &params));
        let mut current = power(&initial, &exponent);
        if *current == *one {
            continue;
        }
        for _ in 1..s {
            if *current == *negative_one {
                break;
            }
            let next = Zeroizing::new(current.square());
            current.zeroize();
            *current = *next;
        }
        if *current != *negative_one {
            return Ok(false);
        }
    }
    Ok(true)
}

fn power<const N: usize>(
    base: &FixedMontyForm<N>,
    exponent: &Uint<N>,
) -> Zeroizing<FixedMontyForm<N>> {
    // Both decompositions supply a positive odd exponent. Keep every
    // intermediate accumulator in wiping storage rather than a window table.
    let mut value = Zeroizing::new(*base);
    for bit in (0..exponent.bit_width_vartime() - 1).rev() {
        let square = Zeroizing::new(value.square());
        value.zeroize();
        if exponent.bit_vartime(bit) {
            *value = square.mul(base);
        } else {
            *value = *square;
        }
    }
    value
}

fn base<const N: usize>(range: &NonZero<Uint<N>>, seed: &[u8; 32], role: u8, round: u8) -> Uint<N> {
    // Cover the range width with domain-separated public hash blocks, then
    // map to [2, modulus-2]. A bounded check does not claim primality proof.
    let mut buffer = Uint::<N>::ZERO.to_be_bytes();
    for (block, chunk) in (0u32..).zip(buffer.as_mut_slice().chunks_mut(32)) {
        let mut hash = Sha256::new();
        hash.update(seed);
        hash.update([role, round]);
        hash.update(block.to_be_bytes());
        chunk.copy_from_slice(&hash.finalize()[..chunk.len()]);
    }
    let candidate = Uint::<N>::from_be_slice_truncated(buffer.as_slice(), Uint::<N>::BITS);
    let reduced = Zeroizing::new(candidate.rem_vartime(range));
    reduced.wrapping_add(&Uint::from(2u8))
}
