use alloc::sync::Arc;
use core::cell::Cell;
use core::hash::{Hash, Hasher};
use core::sync::atomic::Ordering;

use super::{HashWork, MapExecution, OwnedMap, RetainError};
use crate::memory::{Execution, Memory, MemoryAccount, MemoryError, Work};
use crate::{Encoding, Limits, Parser};

fn memory(storage: usize, work: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(storage, work)))
}

#[test]
fn equal_operations_cost_equal_work_in_every_table() {
    // Each table has its own random seed. A budget that completed once must
    // complete again: neither hits, misses, growth, updates nor removals may
    // charge for keys that merely share a few hash bits under one seed.
    let run = || {
        let memory = memory(1 << 20, usize::MAX);
        let mut map = memory.map();
        for key in 0..300usize {
            map.try_insert(key, key).unwrap();
        }
        for key in 0..600 {
            assert_eq!(map.get(&key, &memory).unwrap().is_some(), key < 300);
        }
        for key in (0..300).step_by(2) {
            map.try_insert(key, 0).unwrap();
            map.remove(&key, &memory).unwrap();
        }
        for key in 600..900 {
            map.try_insert(key, key).unwrap();
        }
        map.try_retain(&memory, |key, _| Ok::<_, ()>(*key % 5 == 0))
            .unwrap();
        for key in 900..1500 {
            map.try_insert(key, key).unwrap();
        }
        (memory.work_used(), memory.used())
    };
    let first = run();
    for _ in 0..32 {
        assert_eq!(run(), first);
    }
}

#[test]
fn replacing_keys_forever_keeps_a_bounded_table() {
    // Removed slots are not counted as vacant, so a small live set rebuilds
    // its table from time to time. It must do so in place, not by growing.
    for live in [1, 3, 20, 100usize] {
        let memory = memory(1 << 20, usize::MAX);
        let mut map = memory.map();
        for key in 0..live {
            map.try_insert(key, key).unwrap();
        }
        let mut settled = 0;
        for key in live..live + 20_000 {
            assert_eq!(
                map.remove(&(key - live), &memory).unwrap(),
                Some(key - live)
            );
            map.try_insert(key, key).unwrap();
            if key == live + 2_000 {
                settled = memory.used();
            }
        }
        assert_eq!(map.len(), live);
        assert_eq!(memory.used(), settled);
        assert!(map.maximum_capacity <= 8 * live.max(3));
        for key in 20_000..20_000 + live {
            assert_eq!(map.get(&key, &memory).unwrap(), Some(&key));
        }
    }
}

#[test]
fn rebind_moves_execution_without_copying_or_account_owner_increment() {
    // Repeated foreign-source census updates must not add an atomic owner
    // increment per artifact. Transfer back preserves the same value address,
    // capacity charge and old execution, including after scoped refusal.
    let account = Arc::new(MemoryAccount::new(4096, 100_000));
    let memory = Memory::new(account.clone());
    let mut map = memory.map();
    map.try_insert(7usize, 42usize).unwrap();
    let address = core::ptr::from_ref(map.get(&7, &memory).unwrap().unwrap());
    let parser = Parser::new(
        Encoding::Der,
        Limits {
            max_work: 0,
            ..Limits::default()
        },
        memory.clone(),
    );
    let execution = parser.execution_in(&memory);
    let owners = Arc::strong_count(&account);
    let charged = memory.used();
    let used_work = memory.work_used();
    let MapExecution::Changed { mut map, previous } = map.rebind(execution) else {
        panic!("same account");
    };
    assert_eq!(Arc::strong_count(&account), owners);
    assert_eq!(memory.used(), charged);
    assert_eq!(memory.work_used(), used_work);
    assert_eq!(map.try_insert(8, 43), Err(MemoryError::WorkExceeded));
    let MapExecution::Changed { map, .. } = map.rebind(previous) else {
        panic!("original account");
    };
    assert_eq!(Arc::strong_count(&account), owners);
    assert_eq!(memory.used(), charged);
    assert_eq!(
        core::ptr::from_ref(map.get(&7, &memory).unwrap().unwrap()),
        address
    );
    assert_eq!(map.get(&8, &memory).unwrap(), None);
    drop(map);
    assert_eq!(memory.used(), 0);
}

#[test]
fn rebind_mismatch_returns_both_original_owners_without_work() {
    // An account mismatch cannot lose either owned execution or move a table
    // charge to a different allocator. Both unchanged inputs remain usable.
    let original = memory(4096, 100_000);
    let other = memory(0, 0);
    let mut map = original.map();
    map.try_insert(7usize, 42usize).unwrap();
    let charged = original.used();
    let used_work = original.work_used();
    let MapExecution::Foreign { map, requested } = map.rebind(other) else {
        panic!("different accounts");
    };
    assert_eq!(original.used(), charged);
    assert_eq!(original.work_used(), used_work);
    assert_eq!(requested.used(), 0);
    assert_eq!(requested.work_used(), 0);
    assert!(!requested.same_account(map.memory()));
    assert_eq!(map.get(&7, &original).unwrap(), Some(&42));
    drop(map);
    assert_eq!(original.used(), 0);
}

#[test]
fn rebind_drops_each_retained_value_once() {
    // Execution ownership changes do not duplicate or prematurely drop values.
    struct Value<'a>(&'a Cell<usize>);
    impl Drop for Value<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    let dropped = Cell::new(0);
    let memory = memory(4096, 100_000);
    let parser = Parser::der(memory.clone());
    let mut map = memory.map();
    map.try_insert(0usize, Value(&dropped)).unwrap();
    let MapExecution::Changed { map, previous } = map.rebind(parser.execution_in(&memory)) else {
        panic!("same account");
    };
    assert_eq!(dropped.get(), 0);
    let MapExecution::Changed { map, .. } = map.rebind(previous) else {
        panic!("original account");
    };
    assert_eq!(dropped.get(), 0);
    drop(map);
    assert_eq!(dropped.get(), 1);
    assert_eq!(memory.used(), 0);
}

#[test]
fn fingerprint_retains_its_table_seed_through_growth_and_rebinding() {
    // Retained source fingerprints remain bucket hints for this table even
    // after a resize or execution transfer. Computing one needs current Work.
    let memory = memory(65536, 1_000_000);
    let mut map = memory.map();
    map.try_insert(0usize, 0usize).unwrap();
    let first = map.fingerprint(&999usize, &memory).unwrap();
    for value in 1..100 {
        map.try_insert(value, value).unwrap();
    }
    assert_eq!(map.fingerprint(&999usize, &memory).unwrap(), first);
    let refused = super::tests::memory(0, 0);
    assert_eq!(
        map.fingerprint(&999usize, &refused),
        Err(MemoryError::WorkExceeded)
    );
    let parser = Parser::der(memory.clone());
    let MapExecution::Changed { map, previous } = map.rebind(parser.execution_in(&memory)) else {
        panic!("same account");
    };
    assert_eq!(map.fingerprint(&999usize, &memory).unwrap(), first);
    let MapExecution::Changed { map, .. } = map.rebind(previous) else {
        panic!("original account");
    };
    assert_eq!(map.fingerprint(&999usize, &memory).unwrap(), first);
}

#[derive(Default)]
struct BorrowedCounters {
    hashes: Cell<usize>,
    borrows: Cell<usize>,
    equals: Cell<usize>,
}

impl BorrowedCounters {
    fn reset(&self) {
        self.hashes.set(0);
        self.borrows.set(0);
        self.equals.set(0);
    }
}

struct BorrowedQuery<'a> {
    value: usize,
    calls: &'a BorrowedCounters,
}

impl Hash for BorrowedQuery<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.calls.hashes.set(self.calls.hashes.get() + 1);
        // Deliberately collide: every stored candidate must be paid before Eq.
        0usize.hash(state);
    }
}
impl PartialEq for BorrowedQuery<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.calls.equals.set(self.calls.equals.get() + 1);
        self.value == other.value
    }
}
impl Eq for BorrowedQuery<'_> {}
impl HashWork for BorrowedQuery<'_> {
    fn hash_work(&self) -> Result<u64, MemoryError> {
        Ok(1)
    }
}

struct BorrowedKey<'a>(BorrowedQuery<'a>);
impl<'a> core::borrow::Borrow<BorrowedQuery<'a>> for BorrowedKey<'a> {
    fn borrow(&self) -> &BorrowedQuery<'a> {
        self.0.calls.borrows.set(self.0.calls.borrows.get() + 1);
        &self.0
    }
}
impl Hash for BorrowedKey<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}
impl PartialEq for BorrowedKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl Eq for BorrowedKey<'_> {}
impl HashWork for BorrowedKey<'_> {
    fn hash_work(&self) -> Result<u64, MemoryError> {
        Ok(1)
    }
}

#[test]
fn borrowed_lookup_admits_hash_borrow_and_each_collision_before_side_effects() {
    // Admission covers the entire group and its second probe before the
    // first Borrow/Eq. The query hash must never be retried.
    let calls = BorrowedCounters::default();
    let storage = memory(4096, 100_000);
    let mut map = storage.map();
    for value in 0..4 {
        map.try_insert(
            BorrowedKey(BorrowedQuery {
                value,
                calls: &calls,
            }),
            (),
        )
        .unwrap();
    }
    let query = BorrowedQuery {
        value: 99,
        calls: &calls,
    };
    let hash_cost = 1 + usize::try_from(map.control_work().unwrap()).unwrap();
    let capacity = storage.used();
    let original_work = storage.work_used();
    let needed = hash_cost + usize::try_from(map.control_work().unwrap()).unwrap() + 8;
    for (work, comparisons, success) in [
        (0, 0, false),
        (hash_cost, 0, false),
        (hash_cost + 7, 0, false),
        (needed - 1, 0, false),
        (needed, 4, true),
    ] {
        calls.reset();
        let current = memory(0, work);
        let result = map.get_key_value_borrowed(&query, &current);
        if success {
            assert!(result.unwrap().is_none());
        } else {
            assert!(matches!(result, Err(MemoryError::WorkExceeded)));
        }
        assert_eq!(calls.hashes.get(), usize::from(work > 0));
        assert_eq!(calls.borrows.get(), comparisons);
        assert_eq!(calls.equals.get(), comparisons);
        assert_eq!(map.len(), 4);
        assert_eq!(storage.used(), capacity);
        assert_eq!(storage.work_used(), original_work);
        assert_eq!(current.used(), 0);
    }
    // The original &K route shares this kernel without calling Borrow<Query>.
    calls.reset();
    let key = BorrowedKey(BorrowedQuery {
        value: 2,
        calls: &calls,
    });
    assert_eq!(map.get(&key, &memory(0, 4096)).unwrap(), Some(&()));
    assert_eq!(calls.hashes.get(), 1);
    assert_eq!(calls.borrows.get(), 0);
}

#[test]
fn borrowed_lookup_exact_parser_ceiling_is_not_bypassed_by_current_account() {
    // Probe/hash admission is not enough for unpaid candidate equality. A
    // local refusal and an aggregate refusal must preserve the same boundary.
    let calls = BorrowedCounters::default();
    let storage = memory(4096, 100_000);
    let mut map = storage.map();
    map.try_insert(
        BorrowedKey(BorrowedQuery {
            value: 7,
            calls: &calls,
        }),
        (),
    )
    .unwrap();
    let needed = 1 + map.control_work().unwrap() + 2;
    for (local, aggregate, success) in [
        (needed - 1, 1000, false),
        (1000, needed - 1, false),
        (needed, needed, true),
    ] {
        calls.reset();
        let current = memory(0, usize::try_from(aggregate).unwrap());
        let parser = Parser::new(
            Encoding::Der,
            Limits {
                max_work: local,
                ..Limits::default()
            },
            current.clone(),
        );
        let reader = parser.read(&[], 0).unwrap();
        let query = BorrowedQuery {
            value: 7,
            calls: &calls,
        };
        let result = map.get_key_value_borrowed(&query, &reader.execution());
        if success {
            assert_eq!(result.unwrap().unwrap().0.0.value, 7);
        } else {
            assert!(matches!(result, Err(MemoryError::WorkExceeded)));
        }
        assert_eq!(calls.hashes.get(), 1);
        assert_eq!(calls.borrows.get(), usize::from(success));
        assert_eq!(calls.equals.get(), usize::from(success));
        assert_eq!(current.used(), 0);
    }
}

#[test]
fn borrowed_mutation_collision_refusal_stops_before_unpaid_borrow_or_erase() {
    // Refusing a collision group must not borrow a key, expose a mutable
    // value or erase a colliding key.
    let calls = BorrowedCounters::default();
    let storage = memory(4096, 100_000);
    let mut map = storage.map();
    for value in 0..4 {
        map.try_insert(
            BorrowedKey(BorrowedQuery {
                value,
                calls: &calls,
            }),
            (),
        )
        .unwrap();
    }
    let query = BorrowedQuery {
        value: 99,
        calls: &calls,
    };
    let hash_cost = 1 + usize::try_from(map.control_work().unwrap()).unwrap();
    let capacity = storage.used();
    let producer_work = storage.work_used();
    let needed = hash_cost + usize::try_from(map.control_work().unwrap()).unwrap() + 8;
    for remove in [false, true] {
        for (work, comparisons, success) in [
            (0, 0, false),
            (hash_cost, 0, false),
            (hash_cost + 7, 0, false),
            (needed - 1, 0, false),
            (needed, 4, true),
        ] {
            calls.reset();
            let current = memory(0, work);
            let result = if remove {
                map.remove_borrowed(&query, &current)
            } else {
                map.get_mut_borrowed(&query, &current)
                    .map(Option::<&mut ()>::copied)
            };
            if success {
                assert_eq!(result, Ok(None));
            } else {
                assert_eq!(result, Err(MemoryError::WorkExceeded));
            }
            assert_eq!(calls.hashes.get(), usize::from(work > 0));
            assert_eq!(calls.borrows.get(), comparisons);
            assert_eq!(calls.equals.get(), comparisons);
            assert_eq!(map.len(), 4);
            assert_eq!(storage.used(), capacity);
            assert_eq!(storage.work_used(), producer_work);
            assert_eq!(current.used(), 0);
        }
    }
}

#[cfg(feature = "std")]
#[test]
fn borrowed_remove_key_drop_panic_leaves_a_consistent_usable_map() {
    // The entry must leave the table before the removed key's destructor can
    // unwind. Otherwise dropping the map would drop the same key again.
    struct PanicKey<'a> {
        value: &'static str,
        panic: &'a Cell<bool>,
    }
    impl core::borrow::Borrow<str> for PanicKey<'_> {
        fn borrow(&self) -> &str {
            self.value
        }
    }
    impl Hash for PanicKey<'_> {
        fn hash<H: Hasher>(&self, state: &mut H) {
            self.value.hash(state);
        }
    }
    impl PartialEq for PanicKey<'_> {
        fn eq(&self, other: &Self) -> bool {
            self.value == other.value
        }
    }
    impl Eq for PanicKey<'_> {}
    impl HashWork for PanicKey<'_> {
        fn hash_work(&self) -> Result<u64, MemoryError> {
            Ok(self.value.len() as u64 + 1)
        }
    }
    impl Drop for PanicKey<'_> {
        fn drop(&mut self) {
            assert!(!self.panic.replace(false), "deliberate key drop panic");
        }
    }
    let panic = Cell::new(true);
    let storage = memory(4096, 100_000);
    let mut map = storage.map();
    map.try_insert(
        PanicKey {
            value: "key",
            panic: &panic,
        },
        1,
    )
    .unwrap();
    let current = memory(0, 4096);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        map.remove_borrowed("key", &current)
    }));
    assert!(result.is_err());
    assert!(map.is_empty());
    map.try_insert(
        PanicKey {
            value: "other",
            panic: &panic,
        },
        2,
    )
    .unwrap();
    assert_eq!(map.get_mut_borrowed("other", &current), Ok(Some(&mut 2)));
    drop(map);
    assert_eq!(storage.used(), 0);
}

#[test]
fn retain_empty_and_sparse_maps_keep_storage_and_charge_current_scan() {
    // Sparse holes are work too; deletion never allocates a second key list
    // or refunds the backing table while it remains reusable.
    let storage = memory(16_384, 100_000);
    let mut empty = storage.map::<usize, usize>();
    let zero = memory(0, 0);
    empty
        .try_retain(&zero, |_, _| -> Result<bool, ()> { panic!("empty") })
        .unwrap();
    assert_eq!(zero.work_used(), 0);
    let mut map = storage.map();
    for key in 0..32usize {
        map.try_insert(key, key).unwrap();
    }
    for key in 0..31usize {
        map.remove(&key, &storage).unwrap();
    }
    let capacity = storage.used();
    let old_work = storage.work_used();
    let maximum = map.maximum_capacity;
    let mut visits = 0;
    assert_eq!(
        map.try_retain(&zero, |_, _| {
            visits += 1;
            Ok::<_, ()>(false)
        }),
        Err(RetainError::Resource(MemoryError::WorkExceeded))
    );
    assert_eq!(visits, 0);
    assert_eq!(map.len(), 1);
    assert_eq!(map.buckets().unwrap(), 64);
    let current = memory(0, 66);
    map.try_retain(&current, |key, value| {
        assert_eq!((*key, *value), (31, 31));
        Ok::<_, ()>(false)
    })
    .unwrap();
    assert_eq!(current.work_used(), 66);
    assert_eq!(current.used(), 0);
    assert!(map.is_empty());
    assert_eq!(map.maximum_capacity, maximum);
    assert_eq!(storage.work_used(), old_work);
    assert_eq!(storage.used(), capacity);
    drop(map);
    assert_eq!(storage.used(), 0);
}

#[test]
fn retain_local_and_aggregate_refusal_precede_predicate_and_erase() {
    // Enough storage is not permission to spend another operation's work.
    // Exact scan admission allows a predicate, but not an unpaid erase.
    let storage = memory(1024, 100_000);
    let mut map = storage.map();
    map.try_insert(1usize, 42usize).unwrap();
    for (local, aggregate, expected_visits, removed) in [
        (0, 100, 0, false),
        (100, 0, 0, false),
        (4, 100, 1, false),
        (100, 4, 1, false),
        (6, 6, 1, true),
    ] {
        let current = memory(0, aggregate);
        let parser = Parser::new(
            Encoding::Der,
            Limits {
                max_work: local,
                ..Limits::default()
            },
            current.clone(),
        );
        let reader = parser.read(&[], 700).unwrap();
        let mut visits = 0;
        let result = map.try_retain(&reader.execution(), |_, _| {
            visits += 1;
            Ok::<_, ()>(false)
        });
        assert_eq!(visits, expected_visits);
        if removed {
            assert_eq!(result, Ok(()));
        } else {
            assert_eq!(
                result,
                Err(RetainError::Resource(MemoryError::WorkExceeded))
            );
        }
        assert_eq!(map.len(), usize::from(!removed));
        assert_eq!(current.used(), 0);
    }
}

#[test]
fn retain_first_callback_error_preserves_remaining_entries_and_prior_edits() {
    // Order is intentionally unspecified. Two prior removals and the failing
    // callback's value edit survive; no later callback may run.
    let storage = memory(8192, 100_000);
    let mut map = storage.map();
    for key in 0..8usize {
        map.try_insert(key, 0usize).unwrap();
    }
    let current = memory(0, 1000);
    let before = storage.used();
    let cause = 37;
    let mut visits = 0;
    let result = map.try_retain(&current, |_, value| {
        visits += 1;
        *value += 1;
        if visits == 3 { Err(&cause) } else { Ok(false) }
    });
    assert_eq!(result, Err(RetainError::Predicate(&cause)));
    assert_eq!(visits, 3);
    assert_eq!(map.len(), 6);
    assert_eq!(
        map.try_iter(&current)
            .unwrap()
            .filter(|(_, v)| **v == 1)
            .count(),
        1
    );
    assert_eq!(storage.used(), before);
    for key in 8..64usize {
        map.try_insert(key, 0).unwrap();
    }
    assert_eq!(map.len(), 62);
    for key in 8..64usize {
        assert_eq!(map.get(&key, &storage).unwrap(), Some(&0));
    }
}

#[derive(Debug)]
struct Collision<'a> {
    id: usize,
    hashes: &'a Cell<usize>,
    equals: &'a Cell<usize>,
    metadata: &'a Cell<usize>,
}
impl Hash for Collision<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.hashes.set(self.hashes.get() + 1);
        state.write_u8(0);
    }
}
impl PartialEq for Collision<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.equals.set(self.equals.get() + 1);
        self.id == other.id
    }
}
impl Eq for Collision<'_> {}
impl HashWork for Collision<'_> {
    fn hash_work(&self) -> Result<u64, MemoryError> {
        self.metadata.set(self.metadata.get() + 1);
        Ok(1)
    }
}

#[test]
fn collision_refusal_leaves_the_same_budget_for_unequal_key_costs() {
    // Admission must not spend an arbitrary prefix of an unordered group.
    #[derive(PartialEq, Eq)]
    struct Key(u64);
    impl Hash for Key {
        fn hash<H: Hasher>(&self, state: &mut H) {
            state.write_u8(0);
        }
    }
    impl HashWork for Key {
        fn hash_work(&self) -> Result<u64, MemoryError> {
            Ok(self.0 + 1)
        }
    }
    let mut map = memory(1 << 20, usize::MAX).map();
    for id in 0..32 {
        map.try_insert(Key(id), id).unwrap();
    }
    let full = memory(0, usize::MAX);
    assert_eq!(map.get(&Key(3), &full).unwrap(), Some(&3));
    let short = memory(0, full.work_used() - 1);
    assert_eq!(map.get(&Key(3), &short), Err(MemoryError::WorkExceeded));
    assert_eq!(
        short.work_used(),
        4 + usize::try_from(map.control_work().unwrap()).unwrap()
    );
}

#[test]
fn collision_hits_cost_the_same_after_growth() {
    // Resizing can reorder keys with identical full hashes. No position in
    // that group may require a larger budget than another for equal-cost keys.
    let hashes = Cell::new(0);
    let equals = Cell::new(0);
    let metadata = Cell::new(0);
    let key = |id| Collision {
        id,
        hashes: &hashes,
        equals: &equals,
        metadata: &metadata,
    };
    let run = || {
        let storage = memory(1 << 20, usize::MAX);
        let mut map = storage.map();
        for id in 0..32 {
            map.try_insert(key(id), id).unwrap();
        }
        let lookup = 1 + 2 * usize::try_from(map.control_work().unwrap()).unwrap() + 2 * map.len();
        for id in 0..32 {
            let exact = memory(0, lookup);
            assert_eq!(map.get(&key(id), &exact).unwrap(), Some(&id));
            assert_eq!(exact.work_remaining(), 0);
            let short = memory(0, lookup - 1);
            assert_eq!(
                map.get_mut(&key(id), &short),
                Err(MemoryError::WorkExceeded)
            );
        }
        let replace = lookup + 2 * size_of::<usize>();
        let parser = Parser::new(
            Encoding::Der,
            Limits {
                max_work: (replace - 1) as u64,
                ..Limits::default()
            },
            storage.clone(),
        );
        let reader = parser.read(&[], 0).unwrap();
        let mut map = map.with_execution(&reader.execution()).unwrap();
        assert_eq!(map.try_insert(key(0), 42), Err(MemoryError::WorkExceeded));
        let mut map = map.into_owned();
        let before = storage.work_used();
        assert_eq!(map.try_insert(key(0), 42).unwrap(), Some(0));
        assert_eq!(storage.work_used() - before, replace);
        let erase = lookup + 2 * size_of::<super::Entry<Collision<'_>, usize>>() + 2;
        assert_eq!(
            map.remove(&key(0), &memory(0, erase - 1)),
            Err(MemoryError::WorkExceeded)
        );
        assert_eq!(map.remove(&key(0), &memory(0, erase)).unwrap(), Some(42));
        storage.work_used()
    };
    let expected = run();
    for _ in 0..32 {
        assert_eq!(run(), expected);
    }
}

#[test]
fn retain_removal_refusal_is_sticky_without_hash_equality_or_extra_storage() {
    // Even a collision cluster is filtered directly. Only the first erase is
    // funded; the second callback cannot authorize removal or later key access.
    let hashes = Cell::new(0);
    let equals = Cell::new(0);
    let metadata = Cell::new(0);
    let storage = memory(4096, 100_000);
    let mut map = storage.map();
    for id in 0..16 {
        map.try_insert(
            Collision {
                id,
                hashes: &hashes,
                equals: &equals,
                metadata: &metadata,
            },
            (),
        )
        .unwrap();
    }
    hashes.set(0);
    equals.set(0);
    metadata.set(0);
    let before = storage.used();
    let current = memory(0, usize::try_from(map.buckets().unwrap()).unwrap() + 2);
    let mut visits = 0;
    assert_eq!(
        map.try_retain(&current, |_, ()| {
            visits += 1;
            Ok::<_, ()>(false)
        }),
        Err(RetainError::Resource(MemoryError::WorkExceeded))
    );
    assert_eq!(visits, 2);
    assert_eq!(map.len(), 15);
    assert_eq!(hashes.get(), 0);
    assert_eq!(equals.get(), 0);
    assert_eq!(metadata.get(), 0);
    assert_eq!(storage.used(), before);
    assert_eq!(current.used(), 0);
    let next = memory(0, 1000);
    map.try_retain(&next, |_, ()| Ok::<_, ()>(false)).unwrap();
    assert!(map.is_empty());
}

#[test]
fn retain_predicate_cause_precedes_unneeded_erase_admission() {
    // The callback's own error wins even when no erase work remains. Retaining
    // this item is not permission to run the predicate on later entries.
    let storage = memory(1024, 100_000);
    let mut map = storage.map();
    map.try_insert(1usize, 7usize).unwrap();
    let current = memory(0, 4);
    assert_eq!(
        map.try_retain(&current, |_, _| Err(37)),
        Err(RetainError::Predicate(37))
    );
    assert_eq!(current.work_used(), 4);
    assert_eq!(map.len(), 1);
}

#[test]
fn retain_query_does_not_rebind_scoped_storage_or_revive_producer_work() {
    // A later current query can filter a producer-funded map after the producer
    // is spent. That does not give future insertions the new query's allowance.
    let storage = memory(4096, 100_000);
    let parser = Parser::new(
        Encoding::Der,
        Limits {
            max_work: 10_000,
            ..Limits::default()
        },
        storage.clone(),
    );
    let reader = parser.read(&[], 400).unwrap();
    let execution = reader.execution();
    let mut map = execution.map();
    map.try_insert(1usize, 1usize).unwrap();
    map.try_insert(2usize, 2usize).unwrap();
    execution
        .charge_work(10_000 - storage.work_used() as u64)
        .unwrap();
    assert_eq!(execution.charge_work(1), Err(MemoryError::WorkExceeded));
    let capacity = storage.used();
    let current = memory(0, 8);
    map.try_retain(&current, |_, _| Ok::<_, ()>(false)).unwrap();
    assert_eq!(current.work_used(), 8);
    assert_eq!(storage.work_used(), 10_000);
    assert_eq!(storage.used(), capacity);
    assert_eq!(map.try_insert(3, 3), Err(MemoryError::WorkExceeded));
    assert!(map.is_empty());
    drop(map);
    assert_eq!(storage.used(), 0);
}

#[test]
fn retain_zero_sized_pair_drops_once_and_keeps_table_capacity_until_drop() {
    // ZST payloads still have a real hash table allocation. Filtering must drop
    // the value once without refunding that allocation or reserving query memory.
    use core::sync::atomic::{AtomicUsize, Ordering};
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    #[derive(Hash, PartialEq, Eq)]
    struct Key;
    impl HashWork for Key {
        fn hash_work(&self) -> Result<u64, MemoryError> {
            Ok(1)
        }
    }
    struct Value;
    impl Drop for Value {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    assert_eq!(core::mem::size_of::<(Key, Value)>(), 0);
    let storage = memory(1024, 1000);
    let mut map = storage.map();
    map.try_insert(Key, Value).unwrap();
    let before = storage.used();
    assert!(before > 0);
    // The engine chooses the minimum table from the entry size and the
    // target's control group. Fund that actual table, not a bucket assumption.
    let scan = usize::try_from(map.buckets().unwrap()).unwrap();
    let current = memory(0, scan + 2);
    map.try_retain(&current, |_, _| Ok::<_, ()>(false)).unwrap();
    assert_eq!(DROPS.load(Ordering::Relaxed), 1);
    assert_eq!(current.work_used(), scan + 2);
    assert_eq!(storage.used(), before);
    assert_eq!(current.used(), 0);
    drop(map);
    assert_eq!(DROPS.load(Ordering::Relaxed), 1);
    assert_eq!(storage.used(), 0);
}

fn limited(work: u64, memory: &Memory) -> Parser {
    Parser::new(
        Encoding::Der,
        Limits {
            max_work: work,
            ..Limits::default()
        },
        memory.clone(),
    )
}

/// Three usize pairs fill the smallest table; the next insertion must grow.
fn full_map(storage: &Memory) -> OwnedMap<usize, usize> {
    let mut map = storage.map();
    for key in 0..3 {
        map.try_insert(key, key).unwrap();
    }
    assert_eq!(map.values.capacity(), map.len());
    map
}

#[test]
fn into_owned_keeps_the_same_table_and_charge_after_its_parser_ends() {
    // Finishing must not copy, rehash or recharge: the stored value keeps its
    // address, and the parser's borrowed execution is no longer needed.
    let storage = memory(16_384, 100_000);
    let (owned, address, capacity, used) = {
        let parser = limited(100_000, &storage);
        let reader = parser.read(&[], 0).unwrap();
        let mut map = reader.execution().map();
        for key in 0..20usize {
            map.try_insert(key, key * 2).unwrap();
        }
        let address = core::ptr::from_ref(map.get(&7, &storage).unwrap().unwrap());
        let capacity = map.values.capacity();
        let maximum = map.maximum_capacity;
        let (used, work) = (storage.used(), storage.work_used());
        let owned = map.into_owned();
        assert_eq!((storage.used(), storage.work_used()), (used, work));
        assert_eq!(owned.maximum_capacity, maximum);
        (owned, address, capacity, used)
    };
    let query = memory(0, 4096);
    let value = owned.get(&7, &query).unwrap().unwrap();
    assert_eq!(*value, 14);
    assert_eq!(core::ptr::from_ref(value), address);
    assert_eq!(owned.len(), 20);
    assert_eq!(owned.values.capacity(), capacity);
    assert_eq!(storage.used(), used);
    assert_eq!(query.used(), 0);
    drop(owned);
    assert_eq!(storage.used(), 0);
}

#[test]
fn with_execution_rejects_a_foreign_account_and_attaches_a_same_account_ceiling() {
    // A foreign account cannot adopt this table's storage. A same-account
    // execution moves it without work, and its own local ceiling then governs
    // insertion even though the aggregate account is ample.
    let storage = memory(16_384, 100_000);
    let map = full_map(&storage);
    let (used, work) = (storage.used(), storage.work_used());
    let foreign = memory(16_384, 100_000);
    let map = map.with_execution(&foreign).unwrap_err();
    assert_eq!(map.len(), 3);
    assert_eq!((storage.used(), storage.work_used()), (used, work));
    assert_eq!((foreign.used(), foreign.work_used()), (0, 0));
    let parser = limited(0, &storage);
    let reader = parser.read(&[], 0).unwrap();
    let mut scoped = map.with_execution(&reader.execution()).unwrap();
    assert_eq!((storage.used(), storage.work_used()), (used, work));
    assert_eq!(scoped.try_insert(9, 9), Err(MemoryError::WorkExceeded));
    assert_eq!(scoped.len(), 3);
    assert_eq!(storage.used(), used);
    let mut owned = scoped.into_owned();
    owned.try_insert(9, 9).unwrap();
    assert_eq!(owned.get(&9, &storage).unwrap(), Some(&9));
}

#[test]
fn local_growth_exhaustion_refuses_in_the_allocator_before_the_backend() {
    // Sweep the attached local ceiling. Some ceiling funds the rehash
    // estimate but not the new table; that refusal must come from the
    // allocator, report WorkExceeded and leave buckets and charge unchanged.
    let storage = memory(1 << 20, usize::MAX);
    let mut owned = full_map(&storage);
    let capacity = storage.used();
    let mut allocator_refusals = 0;
    for local in 0..100_000 {
        let parser = limited(local, &storage);
        let reader = parser.read(&[], 0).unwrap();
        let mut scoped = owned.with_execution(&reader.execution()).unwrap();
        scoped.values.allocator().clear_failure();
        let attempts = scoped.values.allocator().attempts.load(Ordering::Relaxed);
        let result = scoped.try_insert(99, 99);
        if storage.used() != capacity {
            assert!(allocator_refusals > 0);
            return;
        }
        assert_eq!(result, Err(MemoryError::WorkExceeded));
        assert_eq!(
            scoped.values.allocator().attempts.load(Ordering::Relaxed),
            attempts
        );
        assert_eq!(scoped.len(), 3);
        assert_eq!(scoped.values.capacity(), 3);
        if scoped.values.allocator().failure() == MemoryError::WorkExceeded {
            allocator_refusals += 1;
        }
        owned = scoped.into_owned();
    }
    panic!("no local ceiling funded the growth");
}

#[test]
fn aggregate_growth_exhaustion_refuses_in_the_allocator_before_the_backend() {
    // The same sweep on the aggregate account alone, with a fresh account per
    // ceiling so that only this growth decides the outcome. Each fresh map
    // costs exactly the measured base.
    let base = {
        let storage = memory(1 << 20, usize::MAX);
        full_map(&storage);
        storage.work_used()
    };
    let mut allocator_refusals = 0;
    for extra in 0..100_000 {
        let storage = memory(1 << 20, base + extra);
        let mut map = full_map(&storage);
        let capacity = storage.used();
        map.values.allocator().clear_failure();
        let result = map.try_insert(99, 99);
        if storage.used() != capacity {
            assert!(allocator_refusals > 0);
            return;
        }
        assert_eq!(result, Err(MemoryError::WorkExceeded));
        assert_eq!(map.values.allocator().attempts.load(Ordering::Relaxed), 1);
        assert_eq!(map.len(), 3);
        assert_eq!(map.values.capacity(), 3);
        if map.values.allocator().failure() == MemoryError::WorkExceeded {
            allocator_refusals += 1;
        }
    }
    panic!("no aggregate allowance funded the growth");
}

#[test]
fn storage_exhaustion_on_growth_reports_limit_before_work_or_backend() {
    // Capacity is reserved first: an exact storage limit refuses the new
    // table with LimitExceeded and admits no allocation work.
    let base = memory(1 << 20, usize::MAX);
    let capacity = {
        let _map = full_map(&base);
        base.used()
    };
    let storage = memory(capacity, usize::MAX);
    let mut map = full_map(&storage);
    assert_eq!(map.try_insert(99, 99), Err(MemoryError::LimitExceeded));
    assert_eq!(map.values.allocator().attempts.load(Ordering::Relaxed), 1);
    assert_eq!(map.len(), 3);
    assert_eq!(storage.used(), capacity);
}

#[test]
fn backend_refusal_after_admission_keeps_work_and_rolls_back_capacity() {
    // Admitted allocation work stays spent when the backend fails; storage
    // returns to the old table and the map remains usable afterwards.
    let storage = memory(1 << 20, usize::MAX);
    let mut map = full_map(&storage);
    let (used, work) = (storage.used(), storage.work_used());
    let estimate = 1 + map.control_work().unwrap() + map.rehash_work().unwrap();
    map.values
        .allocator()
        .fail_backend
        .store(true, Ordering::Relaxed);
    assert_eq!(map.try_insert(99, 99), Err(MemoryError::OutOfMemory));
    assert_eq!(map.values.allocator().attempts.load(Ordering::Relaxed), 2);
    assert_eq!(map.len(), 3);
    assert_eq!(map.values.capacity(), 3);
    assert_eq!(storage.used(), used);
    assert!(storage.work_used() as u64 > work as u64 + estimate);
    map.values
        .allocator()
        .fail_backend
        .store(false, Ordering::Relaxed);
    map.try_insert(99, 99).unwrap();
    assert_eq!(map.len(), 4);
    drop(map);
    assert_eq!(storage.used(), 0);
}

struct Spender<'a> {
    id: usize,
    execution: Option<Execution<'a>>,
    hashes: &'a Cell<usize>,
    refused: &'a Cell<usize>,
}
impl Hash for Spender<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.hashes.set(self.hashes.get() + 1);
        if let Some(execution) = self.execution
            && execution.charge_work(5).is_err()
        {
            self.refused.set(self.refused.get() + 1);
        }
        state.write_usize(self.id);
    }
}
impl PartialEq for Spender<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}
impl Eq for Spender<'_> {}
impl HashWork for Spender<'_> {
    fn hash_work(&self) -> Result<u64, MemoryError> {
        Ok(1)
    }
}

/// Inserts three keys and one growing key; returns total work and hashes.
fn spend(spends: bool, local: u64) -> (usize, usize, usize, usize) {
    let storage = memory(1 << 20, usize::MAX);
    let parser = limited(local, &storage);
    let reader = parser.read(&[], 0).unwrap();
    let execution = reader.execution();
    let (hashes, refused) = (Cell::new(0), Cell::new(0));
    let key = |id| Spender {
        id,
        execution: spends.then_some(execution),
        hashes: &hashes,
        refused: &refused,
    };
    let mut map = execution.map();
    for id in 0..3 {
        map.try_insert(key(id), ()).unwrap();
    }
    assert_eq!(map.values.capacity(), 3);
    let grown = map.try_insert(key(99), ());
    assert!(!map.values.allocator().scope_installed());
    let len = map.len();
    assert!(len == 3 || len == 4);
    assert_eq!(grown.is_ok(), len == 4);
    drop(map);
    assert_eq!(storage.used(), 0);
    (storage.work_used(), hashes.get(), refused.get(), len)
}

#[test]
fn growth_keeps_stored_hashes_and_a_spending_hash_is_never_double_counted() {
    // Each insertion hashes its key once and growth hashes none again. A Hash
    // that spends the same execution sees the real remainder: totals add
    // exactly, and under a tight ceiling the local limit is never exceeded.
    let (plain, plain_hashes, _, _) = spend(false, 1_000_000);
    let (spent, hashes, refused, len) = spend(true, 1_000_000);
    assert_eq!((hashes, plain_hashes), (4, 4));
    assert_eq!((refused, len), (0, 4));
    assert_eq!(spent, plain + 5 * hashes);
    let exact = spend(true, spent as u64);
    assert_eq!((exact.0, exact.2, exact.3), (spent, 0, 4));
    for local in [spent as u64 - 1, plain as u64 + 5, plain as u64] {
        // Some charge is refused, by the caller's Hash or by the map, and
        // the shared ceiling is never overdrawn by the two spenders together.
        let (used, _, refused, len) = spend(true, local);
        assert!(used as u64 <= local);
        assert!(refused > 0 || len == 3);
    }
}

#[cfg(feature = "std")]
#[test]
fn retain_drop_panic_leaves_a_consistent_usable_map() {
    // Hashbrown erases before running Drop, so a caller's destructor may
    // unwind out of the filter without its entry being dropped again.
    struct Value<'a>(&'a Cell<bool>);
    impl Drop for Value<'_> {
        fn drop(&mut self) {
            assert!(!self.0.replace(false), "one deliberate drop panic");
        }
    }
    let panic = Cell::new(true);
    let storage = memory(4096, 100_000);
    let mut map = storage.map();
    map.try_insert(1usize, Value(&panic)).unwrap();
    let current = memory(0, 6);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        map.try_retain(&current, |_, _| Ok::<_, ()>(false))
    }));
    assert!(result.is_err());
    assert!(map.is_empty());
    map.try_insert(2, Value(&panic)).unwrap();
    assert_eq!(map.len(), 1);
    drop(map);
    assert_eq!(storage.used(), 0);
}
