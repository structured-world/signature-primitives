//! Public API tests for bounded unsigned magnitude conversion and arithmetic.

use core::{cell::Cell, cmp::Ordering, num::NonZeroU32};
use std::sync::Arc;

use structured_asn1::{
    Encoding, Limits, Parser,
    memory::{Memory, MemoryAccount, MemoryError},
    unsigned::{
        DigitsError, FormatError, InvalidRadix, Radix, Underflow, add, compare, compare_reversed,
        divide, from_digits, multiply, significant, subtract, to_digits,
    },
};

fn memory(bytes: usize, work: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(bytes, work)))
}

fn reference_digits(mut value: u128, base: u32) -> Vec<u8> {
    let mut reversed = Vec::new();
    loop {
        let digit = u8::try_from(value % u128::from(base)).unwrap();
        reversed.push(if digit < 10 {
            b'0' + digit
        } else {
            b'A' + digit - 10
        });
        value /= u128::from(base);
        if value == 0 {
            reversed.reverse();
            return reversed;
        }
    }
}

#[test]
fn all_radices_match_an_independent_word_reference_and_round_trip_wide_values() {
    // Cover incomplete binary groups, complete decimal blocks, zero and
    // conversion beyond the range of a machine integer.
    let work = memory(1024, 1_000_000);
    for base in 2..=16 {
        let radix = Radix::try_from(base).unwrap();
        for value in [0, 7, 255, 256, 65_537, 1 << 64, (1 << 127) + 1, u128::MAX] {
            let bytes = value.to_be_bytes();
            let expected = reference_digits(value, base);
            let text = to_digits(&bytes, radix, bytes.len(), &work).unwrap();
            assert_eq!(text.as_bytes(), expected);
            let read = from_digits(
                expected.iter().copied(),
                radix,
                expected.len(),
                Some(16),
                &work,
            )
            .unwrap();
            assert_eq!(
                &*read,
                if value == 0 {
                    &[0]
                } else {
                    significant(&bytes)
                }
            );
        }
        let wide = [0x93; 64];
        let text = to_digits(&wide, radix, 64, &work).unwrap();
        let read = from_digits(text.bytes(), radix, text.len(), Some(64), &work).unwrap();
        assert_eq!(read, wide);
    }
    for invalid in [0, 1, 17, u32::MAX] {
        assert_eq!(Radix::try_from(invalid), Err(InvalidRadix(invalid)));
    }
    assert_eq!(
        from_digits(b"aBcd".iter().copied(), Radix::HEXADECIMAL, 4, None, &work).unwrap(),
        [0xab, 0xcd]
    );
}

#[test]
fn exact_public_limits_precede_allocation_or_interpretation() {
    // An extra invalid byte is classified as over-limit, never accumulated.
    // Padded inputs may fail formatting before requesting any Work.
    let work = memory(128, 10_000);
    let parse = |bytes: &[u8], limit, maximum| {
        from_digits(bytes.iter().copied(), Radix::DECIMAL, limit, maximum, &work)
    };
    assert_eq!(parse(b"255", 3, Some(1)).unwrap(), [255]);
    assert_eq!(
        parse(b"256", 3, Some(1)),
        Err(DigitsError::MagnitudeTooLarge { maximum: 1 })
    );
    assert_eq!(
        parse(b"12?", 2, None),
        Err(DigitsError::TooLong { maximum: 2 })
    );
    for (bytes, octet, index) in [
        (&b"-1"[..], b'-', 0),
        (&b"1 "[..], b' ', 1),
        (&b"12A"[..], b'A', 2),
        (&b"+1"[..], b'+', 0),
    ] {
        assert_eq!(
            parse(bytes, 3, None),
            Err(DigitsError::InvalidDigit { octet, index })
        );
    }
    assert_eq!(parse(b"", 0, Some(1)).unwrap(), [0]);
    assert_eq!(parse(b"0000000000", 10, Some(1)).unwrap(), [0]);
    assert_eq!(
        parse(b"0", 1, Some(0)),
        Err(DigitsError::MagnitudeTooLarge { maximum: 0 })
    );
    assert_eq!(
        to_digits(&[0, 0, 5], Radix::DECIMAL, 3, &work)
            .unwrap()
            .as_str(),
        "5"
    );
    let exhausted = memory(0, 0);
    assert_eq!(
        to_digits(&[0, 0, 5], Radix::DECIMAL, 2, &exhausted).unwrap_err(),
        FormatError::TooLong {
            actual: 3,
            maximum: 2
        },
    );
    assert_eq!(exhausted.work_used(), 0);
}

#[test]
fn conversion_charges_before_callbacks_and_releases_scratch_on_refusal() {
    // The local parser ceiling can independently prevent the next iterator
    // pull. The returned owned value retains its capacity after parser drop.
    let storage = memory(64, 10_000);
    let parser = Parser::new(
        Encoding::Der,
        Limits {
            max_work: 2,
            ..Limits::default()
        },
        storage.clone(),
    );
    let reader = parser.read(&[], 0).unwrap();
    let pulls = Cell::new(0);
    let input = core::iter::from_fn(|| {
        pulls.set(pulls.get() + 1);
        Some(b'1')
    });
    assert_eq!(
        from_digits(input, Radix::BINARY, 64, None, &reader.execution()),
        Err(DigitsError::Resource(MemoryError::WorkExceeded)),
    );
    assert_eq!(pulls.get(), 2);
    assert_eq!(storage.used(), 0);

    let limited = memory(1, 1000);
    assert_eq!(
        from_digits(b"256".iter().copied(), Radix::DECIMAL, 3, None, &limited),
        Err(DigitsError::Resource(MemoryError::LimitExceeded)),
    );
    assert_eq!(
        to_digits(&[1, 0], Radix::DECIMAL, 2, &limited).unwrap_err(),
        FormatError::Resource(MemoryError::LimitExceeded),
    );
    assert_eq!(limited.used(), 0);
    let text = {
        let parser = Parser::der(storage.clone());
        let reader = parser.read(&[], 0).unwrap();
        to_digits(&[1, 0], Radix::HEXADECIMAL, 2, &reader.execution()).unwrap()
    };
    assert_eq!(text.as_str(), "100");
    assert_eq!(storage.used(), text.capacity());
    drop(text);
    assert_eq!(storage.used(), 0);
}

#[test]
fn arithmetic_preserves_in_place_width_and_reports_carry_remainder_and_underflow() {
    // Exercise both large operands and carry/borrow across a run of zeros.
    let mut value = [255; 4];
    let carry = multiply(&mut value, NonZeroU32::new(2_147_483_647).unwrap());
    assert_eq!(carry.octets(), [127, 255, 255, 254]);
    assert_eq!(value, [128, 0, 0, 1]);
    assert_eq!(add(&mut [], 300).octets(), [1, 44]);
    assert_eq!(add(&mut [255], 1).octets(), [1]);
    let mut quotient = [0, 1, 0];
    assert_eq!(divide(&mut quotient, NonZeroU32::new(3).unwrap()), 1);
    assert_eq!(quotient, [0, 0, 85]);
    assert_eq!(
        divide(&mut quotient, NonZeroU32::new(u32::MAX).unwrap()),
        85
    );
    assert_eq!(quotient, [0; 3]);
    let mut value = [1, 0, 0];
    assert_eq!(subtract(&mut value, 1), Ok(()));
    assert_eq!(value, [0, 255, 255]);
    let mut value = [128, 0, 0, 0];
    assert_eq!(subtract(&mut value, 1 << 31), Ok(()));
    assert_eq!(value, [0; 4]);
    assert_eq!(subtract(&mut value, 1), Err(Underflow));
    assert_eq!(compare(&[0, 2, 1], &[2, 1]), Ordering::Equal);
    assert_eq!(compare(&[255], &[1, 0]), Ordering::Less);
    assert_eq!(compare_reversed(&[0, 2, 1], &[1, 2, 0]), Ordering::Equal);
    assert_eq!(compare_reversed(&[], &[0, 0]), Ordering::Equal);
}
