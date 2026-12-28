use super::{Check, NOT_QUALIFIED, STATEMENT, table};

// Tables 1–3, rows 1–15 and columns 1–5. The first row has two
// certificate encodings. Each line contains the expected three axes.
#[test]
fn every_regulation_cell() {
    use Check::{Indeterminate as I, NotQualified as N, Qualified as Q};
    let rows = [
        (true, 0, [Q, N, N]),
        (true, 1, [Q, N, N]),
        (true, 2, [N, Q, N]),
        (true, 4, [N, N, Q]),
        (true, 3, [I, I, N]),
        (true, 5, [I, N, I]),
        (true, 6, [N, I, I]),
        (true, 7, [I, I, I]),
        (false, 0, [I, I, I]),
        (false, 1, [Q, N, N]),
        (false, 2, [N, Q, N]),
        (false, 4, [N, N, Q]),
        (false, 3, [I, I, N]),
        (false, 5, [I, N, I]),
        (false, 6, [N, I, I]),
        (false, 7, [I, I, I]),
    ];
    for (compliance, types, expected) in rows {
        for (index, indication) in expected.into_iter().enumerate() {
            let bit = 1 << index;
            let explicit = u16::from(bit);
            let default = if compliance { indication } else { N };
            let override_type = if compliance { Q } else { N };
            for (flags, answer) in [
                (0, default),
                (NOT_QUALIFIED, N),
                (NOT_QUALIFIED | explicit, N),
                (STATEMENT, indication),
                (explicit, override_type),
                (STATEMENT | explicit, Q),
            ] {
                assert_eq!(
                    table(compliance, types, bit, flags),
                    answer,
                    "compliance={compliance}, types={types}, purpose={bit}, flags={flags}"
                );
            }
        }
    }
}
