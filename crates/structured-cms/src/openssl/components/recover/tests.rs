use super::{Error, find_factors, nlimbs};
use crypto_bigint::Uint;
use structured_asn1::memory::{Memory, MemoryAccount};

#[test]
fn exhausted_search_does_not_classify_key_as_inconsistent() {
    // This valid key (n=55, e=3, d=7) is undecided if no attempts remain.
    let work = Memory::new(alloc::sync::Arc::new(MemoryAccount::new(0, usize::MAX)));
    let n = Uint::<{ nlimbs(64) }>::from(55u8);
    let k = Uint::from(20u8);
    assert_eq!(
        find_factors(&n, &k, &[0; 32], 0, &work).err(),
        Some(Error::RecoveryExhausted)
    );
}
