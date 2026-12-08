//! Unsigned big-endian magnitudes and ASCII digit conversion.
//!
//! Magnitudes are independent of signed ASN.1 INTEGER encoding. Conversion
//! takes explicit limits and accounts for storage and work. In-place word
//! operations and comparisons allocate nothing; callers admit their traversal.

use core::{cmp::Ordering, fmt, num::NonZeroU32};

mod digits;
pub use digits::{DigitsError, FormatError, InvalidRadix, Radix, from_digits, to_digits};

/// The most significant octets that did not fit in an in-place operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Carry([u8; 4]);

impl Carry {
    /// The carry in big-endian order, with leading zeros stripped.
    #[must_use]
    pub fn octets(&self) -> &[u8] {
        significant(&self.0)
    }
}

/// A subtraction that would produce a negative magnitude.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Underflow;

impl fmt::Display for Underflow {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("unsigned subtraction underflow")
    }
}

impl core::error::Error for Underflow {}

/// Multiply the buffer in place by a nonzero word, keeping its length.
/// Prepend the returned carry to obtain the complete product.
#[must_use]
pub fn multiply(magnitude: &mut [u8], multiplier: NonZeroU32) -> Carry {
    Carry(multiply_add(magnitude.iter_mut().rev(), multiplier.get(), 0).to_be_bytes())
}

fn multiply_add<'a>(octets: impl Iterator<Item = &'a mut u8>, factor: u32, addend: u32) -> u32 {
    let factor = u64::from(factor);
    let mut carry = u64::from(addend);
    for octet in octets {
        carry += factor * u64::from(*octet);
        *octet = carry.to_le_bytes()[0];
        carry >>= 8;
    }
    u32::try_from(carry).expect("carry is at most the initial addend or factor")
}

/// Divide the buffer in place by a nonzero word and return the remainder.
pub fn divide(magnitude: &mut [u8], divisor: NonZeroU32) -> u32 {
    divide_by(magnitude, divisor.get())
}

fn divide_by(magnitude: &mut [u8], divisor: u32) -> u32 {
    let divisor = u64::from(divisor);
    let mut remainder = 0;
    for octet in magnitude {
        let current = (remainder << 8) | u64::from(*octet);
        *octet = u8::try_from(current / divisor).expect("quotient is an octet");
        remainder = current % divisor;
    }
    u32::try_from(remainder).expect("remainder is below the divisor")
}

/// Add a word in place, keeping the buffer length.
/// Prepend the returned carry to obtain the complete sum.
#[must_use]
pub fn add(magnitude: &mut [u8], value: u32) -> Carry {
    let mut carry = u64::from(value);
    for octet in magnitude.iter_mut().rev() {
        if carry == 0 {
            break;
        }
        carry += u64::from(*octet);
        *octet = carry.to_le_bytes()[0];
        carry >>= 8;
    }
    let bytes = carry.to_be_bytes();
    Carry([bytes[4], bytes[5], bytes[6], bytes[7]])
}

/// Subtract a word in place, keeping the buffer length.
///
/// # Errors
/// Returns [`Underflow`] if the result is negative. The buffer then holds an
/// unspecified value.
pub fn subtract(magnitude: &mut [u8], value: u32) -> Result<(), Underflow> {
    let mut borrow = value;
    for octet in magnitude.iter_mut().rev() {
        if borrow == 0 {
            break;
        }
        let (difference, wrapped) = octet.overflowing_sub(borrow.to_le_bytes()[0]);
        *octet = difference;
        borrow = (borrow >> 8) + u32::from(wrapped);
    }
    if borrow != 0 {
        return Err(Underflow);
    }
    Ok(())
}

/// Borrow the significant big-endian octets. Zero gives an empty slice.
#[must_use]
pub fn significant(magnitude: &[u8]) -> &[u8] {
    let first = magnitude
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(magnitude.len());
    &magnitude[first..]
}

/// Compare two big-endian magnitudes, ignoring leading zeros.
#[must_use]
pub fn compare(left: &[u8], right: &[u8]) -> Ordering {
    let left = significant(left);
    let right = significant(right);
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

/// Compare a big-endian magnitude with a little-endian magnitude.
#[must_use]
pub fn compare_reversed(left: &[u8], right: &[u8]) -> Ordering {
    let left = significant(left);
    let right_len = right
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |last| last + 1);
    left.len()
        .cmp(&right_len)
        .then_with(|| left.iter().cmp(right[..right_len].iter().rev()))
}
