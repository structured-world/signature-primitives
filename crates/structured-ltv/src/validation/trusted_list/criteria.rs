//! TS 119 612 V2.4.1 §5.5.9.2.2, evaluated on subscriber facts.
//! <https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/02.04.01_60/ts_119612v020401p.pdf#page=46>

use super::{Facts, Object};
use structured_asn1::{
    Oid,
    memory::{MemoryError, Work},
};

/// One original qualification element. Children precede their parents,
/// and the last condition is the root. All qualifier URIs apply together.
#[derive(Clone, Copy)]
pub struct Rule<'a> {
    /// Original qualification element.
    pub source: Object,
    /// Criticality of the containing extension.
    pub critical: bool,
    /// Conditions in evaluation order.
    pub conditions: &'a [Condition<'a>],
    /// Original qualifier URIs.
    pub qualifiers: &'a [&'a str],
}

/// A condition on the signing certificate. A set of identifiers is a
/// conjunction, even when it occurs under a disjunction or negation.
#[derive(Clone, Copy)]
pub enum Condition<'a> {
    /// Every child matches.
    All(&'a [usize]),
    /// At least one child matches.
    AtLeastOne(&'a [usize]),
    /// Every child fails to match.
    None(&'a [usize]),
    /// RFC 5280 bit order, bit zero in the least significant position.
    KeyUsage {
        /// Bits required to be set.
        required: u16,
        /// Bits required to be clear.
        forbidden: u16,
    },
    /// All of these policy identifiers must be present.
    Policies(&'a [Oid<'a>]),
    /// All of these extended key purposes must be present.
    ExtendedUsage(&'a [Oid<'a>]),
    /// All of these subject DN attribute types must be present.
    Subject(&'a [Oid<'a>]),
    /// A scheme-specific criterion or uninterpreted identifier.
    Unknown,
}

/// Three-valued matching keeps an unknown child unknown under negation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    /// The condition matches.
    Yes,
    /// It does not match.
    No,
    /// The available evidence cannot determine the condition.
    Unknown,
}

fn contains_all(
    wanted: &[Oid<'_>],
    actual: &[Oid<'_>],
    work: &impl Work,
) -> Result<Match, MemoryError> {
    if wanted.is_empty() {
        return Ok(Match::Unknown);
    }
    for oid in wanted {
        work.charge_work(1)?;
        let mut found = false;
        for value in actual {
            work.charge_work(1 + oid.as_bytes().len().max(value.as_bytes().len()) as u64)?;
            if value == oid {
                found = true;
                break;
            }
        }
        if !found {
            return Ok(Match::No);
        }
    }
    Ok(Match::Yes)
}

/// Evaluate one criterion tree without recursive traversal. Absence of
/// a required extension is a non-match. Empty or malformed groups and
/// uninterpreted criteria cannot be used to establish a positive match.
///
/// # Errors
/// Returns a work or storage refusal, never an unknown match for exhaustion.
pub fn applies(
    conditions: &[Condition<'_>],
    facts: &Facts<'_>,
    work: &impl Work,
) -> Result<Match, MemoryError> {
    // Keep common trees on the stack. Both paths use the same evaluator
    // and charge the read and write of each condition before evaluation.
    let mut inline = [Match::Unknown; 8];
    let mut heap;
    let answers = if conditions.len() <= inline.len() {
        &mut inline[..conditions.len()]
    } else {
        heap = work.vector();
        heap.try_reserve_exact(conditions.len())?;
        for _ in conditions {
            heap.try_push(Match::Unknown)?;
        }
        &mut *heap
    };
    for (index, &condition) in conditions.iter().enumerate() {
        work.charge_work(2)?;
        let answer = match condition {
            Condition::KeyUsage {
                required,
                forbidden,
            } => {
                if required | forbidden == 0 {
                    Match::Unknown
                } else if facts
                    .key_usage
                    .is_some_and(|bits| bits & required == required && bits & forbidden == 0)
                {
                    Match::Yes
                } else {
                    Match::No
                }
            }
            Condition::Policies(ids) => contains_all(ids, facts.policies, work)?,
            Condition::ExtendedUsage(ids) => contains_all(ids, facts.extended_usage, work)?,
            Condition::Subject(ids) => contains_all(ids, facts.subject, work)?,
            Condition::Unknown => Match::Unknown,
            Condition::All(children)
            | Condition::AtLeastOne(children)
            | Condition::None(children) => {
                if children.is_empty() {
                    return Ok(Match::Unknown);
                }
                let all = matches!(condition, Condition::All(_));
                let stop = if all { Match::No } else { Match::Yes };
                let mut value = if all { Match::Yes } else { Match::No };
                for &child in children {
                    work.charge_work(1)?;
                    let Some(&answer) = answers[..index].get(child) else {
                        return Ok(Match::Unknown);
                    };
                    if answer == stop {
                        value = stop;
                    } else if answer == Match::Unknown && value != stop {
                        value = Match::Unknown;
                    }
                }
                if matches!(condition, Condition::None(_)) {
                    match value {
                        Match::Yes => Match::No,
                        Match::No => Match::Yes,
                        Match::Unknown => Match::Unknown,
                    }
                } else {
                    value
                }
            }
        };
        answers[index] = answer;
    }
    Ok(answers.last().copied().unwrap_or(Match::Unknown))
}
