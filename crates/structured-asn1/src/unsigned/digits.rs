use core::fmt;

use super::{divide_by, multiply_add, significant};
use crate::memory::{MemoryError, OwnedText, OwnedVec, TextErrorKind, Work};

const DIGITS: &[u8; 16] = b"0123456789ABCDEF";

/// A radix from 2 through 16.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Radix(u8);

impl Radix {
    /// Base 2.
    pub const BINARY: Self = Self(2);
    /// Base 10.
    pub const DECIMAL: Self = Self(10);
    /// Base 16.
    pub const HEXADECIMAL: Self = Self(16);
    /// Largest supported radix.
    pub const MAX: u32 = 16;

    /// The numeric base.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0 as u32
    }

    fn block(self) -> (u32, usize) {
        let radix = self.get();
        let mut power = radix;
        let mut digits = 1;
        while let Some(next) = power.checked_mul(radix) {
            power = next;
            digits += 1;
        }
        (power, digits)
    }
}

impl TryFrom<u32> for Radix {
    type Error = InvalidRadix;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match u8::try_from(value) {
            Ok(radix @ 2..=16) => Ok(Self(radix)),
            _ => Err(InvalidRadix(value)),
        }
    }
}

/// A numeric base outside the supported range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidRadix(pub u32);

impl fmt::Display for InvalidRadix {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "radix {} is outside 2 through 16", self.0)
    }
}

impl core::error::Error for InvalidRadix {}

/// A conversion from an ASCII digit stream could not complete.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DigitsError {
    /// A byte is outside the selected radix.
    InvalidDigit {
        /// The offending byte.
        octet: u8,
        /// Zero-based index in the supplied stream.
        index: usize,
    },
    /// There is another digit beyond the caller's limit.
    TooLong {
        /// Maximum input digits.
        maximum: usize,
    },
    /// The canonical result would exceed the output octet limit.
    MagnitudeTooLarge {
        /// Maximum output octets.
        maximum: usize,
    },
    /// Work or storage admission failed.
    Resource(MemoryError),
}

impl fmt::Display for DigitsError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDigit { octet, index } => {
                write!(out, "invalid digit {octet} at index {index}")
            }
            Self::TooLong { maximum } => write!(out, "digit count exceeds {maximum}"),
            Self::MagnitudeTooLarge { maximum } => {
                write!(out, "output magnitude exceeds {maximum} octets")
            }
            Self::Resource(error) => error.fmt(out),
        }
    }
}

impl core::error::Error for DigitsError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Resource(error) => Some(error),
            _ => None,
        }
    }
}

impl From<MemoryError> for DigitsError {
    fn from(error: MemoryError) -> Self {
        Self::Resource(error)
    }
}

/// An unsigned magnitude could not be formatted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum FormatError {
    /// The input exceeds the caller's octet limit.
    TooLong {
        /// Input size, including leading zero octets.
        actual: usize,
        /// Maximum input octets.
        maximum: usize,
    },
    /// Work or storage admission failed.
    Resource(MemoryError),
}

impl fmt::Display for FormatError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { actual, maximum } => {
                write!(out, "input magnitude of {actual} octets exceeds {maximum}")
            }
            Self::Resource(error) => error.fmt(out),
        }
    }
}

impl core::error::Error for FormatError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Resource(error) => Some(error),
            _ => None,
        }
    }
}

impl From<MemoryError> for FormatError {
    fn from(error: MemoryError) -> Self {
        Self::Resource(error)
    }
}

/// Parse ASCII digits into a canonical magnitude. Empty input and all-zero
/// digits yield one zero octet. ASCII letters may be in either case.
///
/// The caller strips protocol-specific separators and accounts for work inside
/// its iterator, such as scanning skipped bytes. The primitive admits each
/// pull, conversion and allocation under `work`. `max_octets` optionally
/// bounds output growth, including the zero octet. The output retains its
/// capacity charge independently of the caller's Work.
///
/// # Errors
/// Returns an input, output or resource refusal. At most one extra item is
/// pulled to detect an overlong input. That item is neither interpreted nor
/// accumulated.
pub fn from_digits<W: Work>(
    digits: impl IntoIterator<Item = u8>,
    radix: Radix,
    max_digits: usize,
    max_octets: Option<usize>,
    work: &W,
) -> Result<OwnedVec<u8>, DigitsError> {
    let mut digits = digits.into_iter();
    let mut value = work.vector();
    let radix = radix.get();
    let maximum = max_octets.unwrap_or(usize::MAX);
    let mut index = 0;
    let mut block = 0;
    let mut factor = 1u32;
    let max_factor = u32::MAX / radix;
    loop {
        work.charge_work(1)?;
        let Some(octet) = digits.next() else { break };
        if index == max_digits {
            return Err(DigitsError::TooLong {
                maximum: max_digits,
            });
        }
        let digit = match octet {
            b'0'..=b'9' => octet - b'0',
            b'A'..=b'F' => octet - b'A' + 10,
            b'a'..=b'f' => octet - b'a' + 10,
            _ => return Err(DigitsError::InvalidDigit { octet, index }),
        };
        if u32::from(digit) >= radix {
            return Err(DigitsError::InvalidDigit { octet, index });
        }
        index += 1;
        factor *= radix;
        block = block * radix + u32::from(digit);
        if factor > max_factor {
            accumulate(&mut value, factor, block, maximum, work)?;
            factor = 1;
            block = 0;
        }
    }
    if factor != 1 {
        accumulate(&mut value, factor, block, maximum, work)?;
    }
    if value.is_empty() {
        if maximum == 0 {
            return Err(DigitsError::MagnitudeTooLarge { maximum });
        }
        value.try_extend_from_slice(&[0])?;
    } else {
        work.charge_work(value.len() as u64)?;
        value.reverse();
    }
    Ok(value.into_owned())
}

fn accumulate<W: Work>(
    value: &mut OwnedVec<u8, W>,
    factor: u32,
    block: u32,
    maximum: usize,
    work: &W,
) -> Result<(), DigitsError> {
    work.charge_work(value.len() as u64)?;
    // Keep digits little-endian internally so a carry can extend the tail.
    let carry = multiply_add(value.iter_mut(), factor, block);
    if carry == 0 {
        return Ok(());
    }
    let count = (u32::BITS - carry.leading_zeros()).div_ceil(8) as usize;
    if maximum - value.len() < count {
        return Err(DigitsError::MagnitudeTooLarge { maximum });
    }
    let length = value.len() + count;
    if length > value.capacity() {
        let doubled = value.capacity().checked_mul(2).unwrap_or(length);
        let capacity = doubled.max(length).min(maximum);
        value.try_reserve_exact(capacity - value.len())?;
    }
    value.try_extend_from_slice(&carry.to_le_bytes()[..count])?;
    Ok(())
}

/// Format an unsigned magnitude as uppercase digits without leading zeros.
/// All zero representations, including empty input, emit "0".
///
/// # Errors
/// Refuses input larger than `max_octets` before scanning, including leading
/// zeros in the length. Work and memory refusals retain their typed cause.
pub fn to_digits<W: Work>(
    magnitude: &[u8],
    radix: Radix,
    max_octets: usize,
    work: &W,
) -> Result<OwnedText, FormatError> {
    if magnitude.len() > max_octets {
        return Err(FormatError::TooLong {
            actual: magnitude.len(),
            maximum: max_octets,
        });
    }
    work.charge_work(magnitude.len() as u64)?;
    let magnitude = significant(magnitude);
    if magnitude.is_empty() {
        return Ok(OwnedText::try_from_str("0", work)?.into_owned());
    }
    let mut digits = work.vector();
    if radix.get().is_power_of_two() {
        format_binary_radix(magnitude, radix, &mut digits, work)?;
    } else {
        format_grouped(magnitude, radix, &mut digits, work)?;
    }
    work.charge_work(digits.len() as u64)?;
    digits.reverse();
    match OwnedText::from_utf8(digits) {
        Ok(text) => Ok(text.into_owned()),
        Err(error) => match error.kind() {
            TextErrorKind::Resource(cause) => Err(cause.into()),
            TextErrorKind::Utf8(_) => unreachable!("only ASCII digits are emitted"),
        },
    }
}

fn format_binary_radix<W: Work>(
    magnitude: &[u8],
    radix: Radix,
    digits: &mut OwnedVec<u8, W>,
    work: &W,
) -> Result<(), MemoryError> {
    let width = radix.get().trailing_zeros();
    let bits = magnitude
        .len()
        .checked_mul(8)
        .ok_or(MemoryError::CapacityOverflow)?
        - magnitude[0].leading_zeros() as usize;
    work.charge_work(magnitude.len() as u64)?;
    digits.try_reserve_exact(bits.div_ceil(width as usize))?;
    let mut pending = 0u16;
    let mut available = 0;
    let mask = u16::from(radix.0 - 1);
    for (index, &byte) in magnitude.iter().enumerate().rev() {
        let bits = if index == 0 {
            8 - byte.leading_zeros()
        } else {
            8
        };
        pending |= u16::from(byte) << available;
        available += bits;
        while available >= width {
            digits.try_push(DIGITS[usize::from(pending & mask)])?;
            pending >>= width;
            available -= width;
        }
    }
    if available != 0 {
        digits.try_push(DIGITS[usize::from(pending)])?;
    }
    Ok(())
}

fn format_grouped<W: Work>(
    magnitude: &[u8],
    radix: Radix,
    digits: &mut OwnedVec<u8, W>,
    work: &W,
) -> Result<(), MemoryError> {
    let mut quotient = work.vector();
    quotient.try_extend_from_slice(magnitude)?;
    let (divisor, group) = radix.block();
    let base = radix.get();
    let mut first = 0;
    while first < quotient.len() {
        let remaining = &mut quotient[first..];
        work.charge_work(2 * remaining.len() as u64)?;
        let mut remainder = divide_by(remaining, divisor);
        first += remaining.len() - significant(remaining).len();
        let mut count = 0;
        loop {
            digits.try_push(DIGITS[(remainder % base) as usize])?;
            remainder /= base;
            count += 1;
            if count == group || (first == quotient.len() && remainder == 0) {
                break;
            }
        }
    }
    Ok(())
}
