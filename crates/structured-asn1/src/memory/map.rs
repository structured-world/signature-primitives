//! Accounted storage and pre-admitted hashing for the existing hashbrown engine.

use core::borrow::Borrow;
use core::fmt;
use core::hash::{BuildHasher, Hash};

use hashbrown::{DefaultHashBuilder, HashTable, TryReserveError};

use super::allocator::{self, TableAllocator};
use super::{Memory, MemoryError, Work};

#[cfg(test)]
mod tests;

/// A refused in-place filter, preserving the predicate's own cause.
#[derive(Debug, PartialEq, Eq)]
pub enum RetainError<E> {
    /// The map could not admit its traversal or erase metadata.
    Resource(MemoryError),
    /// The caller's predicate refused further processing.
    Predicate(E),
}

impl From<RetainError<MemoryError>> for MemoryError {
    fn from(error: RetainError<MemoryError>) -> Self {
        match error {
            RetainError::Resource(reason) | RetainError::Predicate(reason) => reason,
        }
    }
}

/// A trusted key type's upper bound for hashing and equality work.
///
/// Implementations must cover all bytes examined by Hash and Eq. This is a
/// contract for caller-provided code, not a value an untrusted document supplies.
/// The bound must remain unchanged and successful while a key is stored, just
/// as Hash and Eq must remain stable: every comparison with that key charges it.
pub trait HashWork: Hash + Eq {
    /// Work units for one hash/equality traversal, including constant overhead.
    fn hash_work(&self) -> Result<u64, MemoryError>;
}

impl HashWork for usize {
    fn hash_work(&self) -> Result<u64, MemoryError> {
        Ok(1)
    }
}

impl HashWork for u8 {
    fn hash_work(&self) -> Result<u64, MemoryError> {
        Ok(1)
    }
}

impl HashWork for u32 {
    fn hash_work(&self) -> Result<u64, MemoryError> {
        Ok(1)
    }
}

impl HashWork for (usize, usize, usize) {
    fn hash_work(&self) -> Result<u64, MemoryError> {
        Ok(3)
    }
}

impl HashWork for (usize, usize) {
    fn hash_work(&self) -> Result<u64, MemoryError> {
        Ok(2)
    }
}

impl HashWork for &[u8] {
    fn hash_work(&self) -> Result<u64, MemoryError> {
        Ok(self.len() as u64 + 1)
    }
}

impl HashWork for str {
    fn hash_work(&self) -> Result<u64, MemoryError> {
        (self.len() as u64)
            .checked_add(1)
            .ok_or(MemoryError::WorkExceeded)
    }
}

impl HashWork for crate::Oid<'_> {
    fn hash_work(&self) -> Result<u64, MemoryError> {
        Ok(self.as_bytes().len() as u64 + 1)
    }
}

impl HashWork for (crate::Oid<'_>, crate::Oid<'_>) {
    fn hash_work(&self) -> Result<u64, MemoryError> {
        self.0
            .hash_work()?
            .checked_add(self.1.hash_work()?)
            .ok_or(MemoryError::WorkExceeded)
    }
}

/// A hash map whose backing allocation and operations share one resource domain.
///
/// Hashbrown supplies bucket/probing/SIMD machinery. Reservations include its
/// control bytes and alignment, not merely the initialized entries. Hashing and
/// actual collision comparisons are admitted before examining candidate keys.
///
/// Short tag matches and bucket order do not affect lookup charges. Each
/// lookup admits the complete group with the same full hash, even when the
/// matching key comes first. Visiting order does depend on the seed, so neither
/// results nor charges may depend on the order of [`OwnedMap::try_iter`] or
/// [`OwnedMap::try_retain`].
///
/// The table's storage belongs to its account, not to the execution `W`, so
/// [`OwnedMap::into_owned`] and [`OwnedMap::with_execution`] move a finished
/// table between executions without copying or rehashing it.
pub struct OwnedMap<K: HashWork, V, W: Work = Memory> {
    values: HashTable<Entry<K, V>, TableAllocator>,
    hasher: DefaultHashBuilder,
    execution: W,
    maximum_capacity: usize,
    /// Insertions the table surely accepts before it is rebuilt. A removal
    /// returns nothing here: whether the engine can reuse that slot depends on
    /// the seed, and the moment and price of a rebuild must not.
    vacant: usize,
}

/// A pair beside its key's full hash. The hash rejects a chance tag match
/// without reading the key, and growth moves entries without hashing keys.
struct Entry<K, V> {
    hash: u64,
    key: K,
    value: V,
}

impl<K, V> Entry<K, V> {
    fn hash(&self) -> u64 {
        self.hash
    }
}

impl<K: HashWork, V> OwnedMap<K, V> {
    /// Temporarily attaches the current operation's work ceilings.
    ///
    /// The execution must use this table's existing account. On mismatch the
    /// original map is returned unchanged. On success the table, entries,
    /// capacity, charge and stored hashes move without copying,
    /// rehashing, allocation or new work. Previously admitted work is neither
    /// reset nor charged again. Later [`OwnedMap::try_insert`] growth is paid
    /// by `execution`; reads keep using the execution passed to each call.
    /// Call [`OwnedMap::into_owned`] to retain the table independently again.
    ///
    /// # Examples
    /// ```
    /// use std::sync::Arc;
    /// use structured_asn1::{Parser, memory::{Memory, MemoryAccount}};
    /// let memory = Memory::new(Arc::new(MemoryAccount::new(4096, 4096)));
    /// let mut map = memory.map();
    /// map.try_insert(1usize, 10).unwrap();
    /// let other = Memory::new(Arc::new(MemoryAccount::new(4096, 4096)));
    /// let map = map.with_execution(&other).unwrap_err();
    /// let parser = Parser::ber(memory.clone());
    /// let reader = parser.read(&[], 0).unwrap();
    /// let mut scoped = map.with_execution(&reader.execution()).unwrap();
    /// scoped.try_insert(2, 20).unwrap();
    /// let map = scoped.into_owned();
    /// assert_eq!(map.get(&2, &memory).unwrap(), Some(&20));
    /// ```
    pub fn with_execution<W: Work>(self, execution: &W) -> Result<OwnedMap<K, V, W>, Self> {
        if !self.memory().same_account(execution.memory()) {
            return Err(self);
        }
        Ok(OwnedMap {
            values: self.values,
            hasher: self.hasher,
            execution: execution.clone(),
            maximum_capacity: self.maximum_capacity,
            vacant: self.vacant,
        })
    }
}

impl<K: HashWork + fmt::Debug, V: fmt::Debug, W: Work> fmt::Debug for OwnedMap<K, V, W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.values.iter().map(|entry| (&entry.key, &entry.value)))
            .finish()
    }
}

/// Owning execution transfer, preserving both inputs on account mismatch.
/// No table allocation, key traversal or account-owner clone is performed.
#[must_use]
pub enum MapExecution<K: HashWork, V, Old: Work, New: Work> {
    /// Same allocation and account under the requested execution.
    Changed {
        /// Existing table, now using the requested execution.
        map: OwnedMap<K, V, New>,
        /// Previous execution, moved without cloning.
        previous: Old,
    },
    /// Different accounts cannot exchange retained allocation charges.
    Foreign {
        /// Original unchanged table and execution.
        map: OwnedMap<K, V, Old>,
        /// Requested execution, returned unchanged.
        requested: New,
    },
}

impl<K: HashWork, V, W: Work> OwnedMap<K, V, W> {
    /// Hashes a value once using this table's existing non-cryptographic seed.
    /// The result remains stable across rebind/growth, not across new tables.
    /// This is a bucket hint, never an identity proof: callers retaining only
    /// this fingerprint must still compare actual values on collisions.
    pub fn fingerprint<Q: HashWork + ?Sized>(
        &self,
        value: &Q,
        execution: &impl Work,
    ) -> Result<u64, MemoryError> {
        self.hash_key(value, execution)
    }

    /// Moves a temporary execution into this table and returns its previous
    /// owner for restoration. Rebinding back transfers that same owner rather
    /// than cloning its account on each scoped mutation. No prior work or
    /// retained capacity charge is reset, and mismatch preserves both inputs.
    pub fn rebind<New: Work>(self, execution: New) -> MapExecution<K, V, W, New> {
        if !self.memory().same_account(execution.memory()) {
            return MapExecution::Foreign {
                map: self,
                requested: execution,
            };
        }
        MapExecution::Changed {
            map: OwnedMap {
                values: self.values,
                hasher: self.hasher,
                execution,
                maximum_capacity: self.maximum_capacity,
                vacant: self.vacant,
            },
            previous: self.execution,
        }
    }

    pub(super) fn new(execution: W) -> Self {
        Self {
            values: HashTable::new_in(TableAllocator::new(execution.memory().clone())),
            hasher: DefaultHashBuilder::default(),
            execution,
            maximum_capacity: 0,
            vacant: 0,
        }
    }

    /// Finishes bounded construction as an independently owned table.
    ///
    /// Transfers the existing table and its original account without copying
    /// entries, rehashing, reallocating, changing capacity or reserving again.
    /// Subsequent growth uses that aggregate account; the parser-local ceiling
    /// governed construction and is no longer attached. Borrows in `K` and `V`
    /// retain their own lifetimes.
    ///
    /// # Examples
    /// ```
    /// use std::sync::Arc;
    /// use structured_asn1::{Parser, memory::{Memory, MemoryAccount, Work}};
    /// let memory = Memory::new(Arc::new(MemoryAccount::new(4096, 4096)));
    /// let result;
    /// {
    ///     let parser = Parser::ber(memory.clone());
    ///     let reader = parser.read(&[], 0)?;
    ///     let mut scratch = reader.execution().map();
    ///     scratch.try_insert(7usize, "seven").unwrap();
    ///     result = scratch.into_owned();
    /// }
    /// assert_eq!(result.get(&7, &memory).unwrap(), Some(&"seven"));
    /// drop(result);
    /// assert_eq!(memory.used(), 0);
    /// # Ok::<(), structured_asn1::Error>(())
    /// ```
    #[must_use]
    pub fn into_owned(self) -> OwnedMap<K, V> {
        // One shared-owner increment per finished table: the account handle
        // the table already holds cannot also serve as the map's execution
        // while hashbrown borrows the table mutably during insertion.
        let execution = self.values.allocator().memory().clone();
        OwnedMap {
            values: self.values,
            hasher: self.hasher,
            execution,
            maximum_capacity: self.maximum_capacity,
            vacant: self.vacant,
        }
    }

    /// The shared account retained until the table is deallocated.
    #[must_use]
    pub fn memory(&self) -> &Memory {
        self.values.allocator().memory()
    }

    /// Number of initialized entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Whether there are no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Borrowed entries after admitting a full control-bucket traversal in
    /// the current execution domain, independently of retained storage.
    /// Sparse holes count too. Partial consumption retains the conservative
    /// prepayment; the opaque iterator exposes no cloning/restart operation.
    /// The order differs between tables with equal entries.
    ///
    /// # Examples
    /// ```
    /// # extern crate alloc;
    /// # use alloc::sync::Arc;
    /// # use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
    /// # let memory = Memory::new(Arc::new(MemoryAccount::new(1024, 1024)));
    /// let mut map = memory.map();
    /// map.try_insert(1usize, 42)?;
    /// let mut entries = map.try_iter(&memory)?;
    /// assert_eq!(entries.next(), Some((&1, &42)));
    /// # Ok::<(), MemoryError>(())
    /// ```
    pub fn try_iter<'a, E: Work>(
        &'a self,
        execution: &E,
    ) -> Result<impl Iterator<Item = (&'a K, &'a V)> + 'a + use<'a, K, V, W, E>, MemoryError> {
        execution.charge_work(self.buckets()?)?;
        Ok(self.values.iter().map(|entry| (&entry.key, &entry.value)))
    }

    /// Retains entries selected by a fallible predicate, without allocating.
    ///
    /// The supplied current execution admits the entire control-bucket scan,
    /// including sparse holes, before the first predicate call. Every erase
    /// separately admits its metadata work before removal. The predicate must
    /// admit its own data-dependent work; arbitrary key/value destructors are
    /// likewise caller-owned code. No key hashing or equality is performed.
    ///
    /// Entries are visited in unspecified order. On the first refusal no more
    /// predicates run; the engine finishes its already admitted scan while
    /// retaining all remaining entries. Earlier removals and predicate value
    /// edits, including an edit made by a failing predicate, remain. Refusal never reports a successful partial filter.
    ///
    /// The original allocation, capacity charge and storage account remain
    /// unchanged. Future growth still uses the map's original execution.
    /// Filtering under another execution does not rebind that allocator.
    ///
    /// # Examples
    /// ```
    /// # extern crate alloc;
    /// # use alloc::sync::Arc;
    /// use structured_asn1::memory::{Memory, MemoryAccount};
    /// let memory = Memory::new(Arc::new(MemoryAccount::new(1024, 1024)));
    /// let mut map = memory.map();
    /// map.try_insert(1usize, 10).unwrap();
    /// map.try_insert(2usize, 20).unwrap();
    /// map.try_retain(&memory, |key, value| {
    ///     *value += 1;
    ///     Ok::<_, core::convert::Infallible>(*key == 2)
    /// }).unwrap();
    /// assert_eq!(map.len(), 1);
    /// assert_eq!(map.get(&2, &memory).unwrap(), Some(&21));
    /// ```
    pub fn try_retain<E>(
        &mut self,
        execution: &impl Work,
        mut predicate: impl FnMut(&K, &mut V) -> Result<bool, E>,
    ) -> Result<(), RetainError<E>> {
        let buckets = self.buckets().map_err(RetainError::Resource)?;
        execution
            .charge_work(buckets)
            .map_err(RetainError::Resource)?;
        let mut failure = None;
        self.values.retain(|entry| {
            if failure.is_some() {
                return true;
            }
            match predicate(&entry.key, &mut entry.value) {
                Ok(true) => true,
                Err(reason) => {
                    failure = Some(RetainError::Predicate(reason));
                    true
                }
                Ok(false) => {
                    // In hashbrown 0.17.1, RawTableInner::erase loads the
                    // adjacent two control groups, then drops the pair in place.
                    // It neither hashes keys nor moves entries to another table.
                    if let Err(reason) = execution.charge_work(2) {
                        failure = Some(RetainError::Resource(reason));
                        return true;
                    }
                    false
                }
            }
        });
        match failure {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }

    fn buckets(&self) -> Result<u64, MemoryError> {
        // Audited hashbrown 0.17.1 raw::bucket_mask_to_capacity: tables with
        // four/eight buckets keep one empty slot; larger tables use 7/8 of
        // the buckets. Maximum capacity records each table immediately after
        // reserve, before tombstones can reduce the public capacity value.
        match self.maximum_capacity {
            0 => Ok(0),
            capacity @ 1..=7 => Ok(capacity as u64 + 1),
            capacity => (capacity as u64 / 7)
                .checked_mul(8)
                .ok_or(MemoryError::WorkExceeded),
        }
    }

    fn control_work(&self) -> Result<u64, MemoryError> {
        let buckets = self.buckets()?;
        // The audited engine's narrowest control group is four bytes. Wider
        // scalar/SIMD groups perform the same fixed group operations. One unit
        // admits one group visit, including its fixed number of stored-hash
        // comparisons; triangular probing visits each group once.
        Ok(buckets / 4)
    }

    fn rehash_work(&self) -> Result<u64, MemoryError> {
        // A rebuild doubles the current buckets or rehashes in place. Every
        // entry brings its stored hash; each slot search may visit all groups.
        // In-place rehash additionally scans every bucket and swaps entries.
        let buckets = self.buckets()?;
        let groups = buckets.checked_mul(2).ok_or(MemoryError::WorkExceeded)? / 4;
        let moves = (core::mem::size_of::<Entry<K, V>>() as u64)
            .checked_mul(2)
            .ok_or(MemoryError::WorkExceeded)?;
        groups
            .checked_add(moves)
            .and_then(|per_entry| per_entry.checked_mul(self.values.len() as u64))
            .and_then(|work| {
                buckets
                    .checked_mul(2)
                    .and_then(|scan| work.checked_add(scan))
            })
            .ok_or(MemoryError::WorkExceeded)
    }

    fn hash_key<Q: HashWork + ?Sized, E: Work>(
        &self,
        key: &Q,
        execution: &E,
    ) -> Result<u64, MemoryError> {
        let work = key
            .hash_work()?
            .checked_add(self.control_work()?)
            .ok_or(MemoryError::WorkExceeded)?;
        execution.charge_work(work)?;
        Ok(self.hasher.hash_one(key))
    }

    /// Growth may reorder even keys whose Hash implementations write
    /// identical bytes. Admit the whole group at once so that even a refused
    /// lookup leaves the same budget regardless of bucket order.
    fn matching_bucket<Q: HashWork + ?Sized>(
        &self,
        hash: u64,
        query: &Q,
        execution: &impl Work,
    ) -> Result<Option<usize>, MemoryError>
    where
        K: Borrow<Q>,
    {
        let mut first = None;
        let mut collision = false;
        let mut total = 0u64;
        for index in self.values.iter_hash_buckets(hash) {
            let candidate = self.values.get_bucket(index).expect("occupied bucket");
            if candidate.hash != hash {
                continue;
            }
            if first.is_none() {
                first = Some((index, candidate));
            } else {
                collision = true;
            }
            let cost = candidate.key.hash_work()?;
            total = total
                .checked_add(query.hash_work()?)
                .and_then(|sum| sum.checked_add(cost))
                .ok_or(MemoryError::WorkExceeded)?;
        }
        let Some((index, candidate)) = first else {
            return Ok(None);
        };
        if !collision {
            execution.charge_work(total)?;
            return Ok((query == candidate.key.borrow()).then_some(index));
        }
        // Only a full collision needs another probe. Reuse the query hash
        // and avoid allocating a list of candidate indices.
        execution.charge_work(
            total
                .checked_add(self.control_work()?)
                .ok_or(MemoryError::WorkExceeded)?,
        )?;
        Ok(self.values.find_bucket_index(hash, |entry| {
            entry.hash == hash && query == entry.key.borrow()
        }))
    }

    /// Looks up a key after admitting its complete possible probe work.
    /// The current execution domain pays independently of stored capacity.
    ///
    /// # Examples
    /// ```
    /// # extern crate alloc;
    /// # use alloc::sync::Arc;
    /// # use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
    /// # let memory = Memory::new(Arc::new(MemoryAccount::new(1024, 1024)));
    /// # let mut map = memory.map();
    /// # map.try_insert(1usize, 42)?;
    /// assert_eq!(map.get(&1, &memory)?, Some(&42));
    /// assert_eq!(map.get(&2, &memory)?, None);
    /// # Ok::<(), MemoryError>(())
    /// ```
    pub fn get(&self, key: &K, execution: &impl Work) -> Result<Option<&V>, MemoryError> {
        self.get_key_value_borrowed(key, execution)
            .map(|entry| entry.map(|(_, value)| value))
    }

    /// Finds the canonical stored key and value using an allocation-free query.
    ///
    /// Owned and borrowed forms must have identical Hash/Eq semantics, as
    /// required by [`Borrow`]. Current work admits query hashing, table probes
    /// and every candidate comparison before executing them. The stored key's
    /// [`HashWork`] bound must also cover its `Borrow<Q>` operation, which must
    /// not allocate. A refusal returns `Err`, never successful absence or a
    /// synthetic match. No table/account is rebound and no query key is copied.
    ///
    /// Returning the canonical key lets an interner clone its existing shared
    /// owner without a second lookup or a temporary owned query allocation.
    ///
    /// ```
    /// use std::sync::Arc;
    /// use structured_asn1::memory::{Memory, MemoryAccount};
    /// let storage = Memory::new(Arc::new(MemoryAccount::new(4096, 4096)));
    /// let mut map = storage.map();
    /// map.try_insert(7usize, "retained")?;
    /// let query = Memory::new(Arc::new(MemoryAccount::new(0, 1024)));
    /// assert_eq!(map.get_key_value_borrowed(&7, &query)?, Some((&7, &"retained")));
    /// # Ok::<(), structured_asn1::memory::MemoryError>(())
    /// ```
    pub fn get_key_value_borrowed<Q: HashWork + ?Sized>(
        &self,
        key: &Q,
        execution: &impl Work,
    ) -> Result<Option<(&K, &V)>, MemoryError>
    where
        K: Borrow<Q>,
    {
        let hash = self.hash_key(key, execution)?;
        let Some(index) = self.matching_bucket(hash, key, execution)? else {
            return Ok(None);
        };
        let Some(entry) = self.values.get_bucket(index) else {
            unreachable!("the matching bucket is still occupied");
        };
        Ok(Some((&entry.key, &entry.value)))
    }

    /// Looks up an entry for mutation without exposing table growth.
    /// Hashing, probing and equality use the supplied execution domain.
    ///
    /// # Examples
    /// ```
    /// # extern crate alloc;
    /// # use alloc::sync::Arc;
    /// # use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
    /// # let memory = Memory::new(Arc::new(MemoryAccount::new(1024, 1024)));
    /// # let mut map = memory.map();
    /// # map.try_insert(1usize, 42)?;
    /// if let Some(value) = map.get_mut(&1, &memory)? { *value = 7; }
    /// assert_eq!(map.get(&1, &memory)?, Some(&7));
    /// # Ok::<(), MemoryError>(())
    /// ```
    pub fn get_mut(
        &mut self,
        key: &K,
        execution: &impl Work,
    ) -> Result<Option<&mut V>, MemoryError> {
        self.get_mut_borrowed(key, execution)
    }

    /// Finds a mutable value using an allocation-free borrowed query.
    ///
    /// Uses the same Hash/Eq/`Borrow` and [`HashWork`] requirements as
    /// [`Self::get_key_value_borrowed`]. Current work admits hashing, probes and
    /// each candidate comparison before exposing a mutable value. Refusal is
    /// `Err`, never absence or a synthetic match. No owned query, second hash
    /// or table/account rebinding is performed.
    pub fn get_mut_borrowed<Q: HashWork + ?Sized>(
        &mut self,
        key: &Q,
        execution: &impl Work,
    ) -> Result<Option<&mut V>, MemoryError>
    where
        K: Borrow<Q>,
    {
        let hash = self.hash_key(key, execution)?;
        let Some(index) = self.matching_bucket(hash, key, execution)? else {
            return Ok(None);
        };
        Ok(Some(self.matched_value_mut(index)))
    }

    /// The caller obtained this index from `matching_bucket` and has not
    /// modified the table since that lookup.
    fn matched_value_mut(&mut self, index: usize) -> &mut V {
        let Some(entry) = self.values.get_bucket_mut(index) else {
            unreachable!("the matching bucket is still occupied");
        };
        &mut entry.value
    }

    /// Inserts a value fallibly, or replaces the value for an existing key.
    /// This storage mutation runs in the map's attached execution, including
    /// hashing, rehashing, allocation and copying work. Table growth admits
    /// its storage and work before the allocator backend, in the same order
    /// as [`super::OwnedVec`]. To mutate under another same-account execution,
    /// attach it with [`OwnedMap::with_execution`].
    pub fn try_insert(&mut self, key: K, value: V) -> Result<Option<V>, MemoryError> {
        let hash = self.hash_key(&key, &self.execution)?;
        if let Some(index) = self.matching_bucket(hash, &key, &self.execution)? {
            let moves = (core::mem::size_of::<V>() as u64)
                .checked_mul(2)
                .ok_or(MemoryError::WorkExceeded)?;
            self.execution.charge_work(moves)?;
            return Ok(Some(core::mem::replace(
                self.matched_value_mut(index),
                value,
            )));
        }
        if self.vacant == 0 {
            self.rebuild()?;
        }
        // No key equality is needed: the first lookup established absence and
        // resize preserves keys. Admit the one search for an insertion slot; it
        // cannot grow the table, which surely has a vacant slot by now.
        self.execution.charge_work(
            self.control_work()?
                .checked_add(core::mem::size_of::<Entry<K, V>>() as u64)
                .ok_or(MemoryError::WorkExceeded)?,
        )?;
        debug_assert!(self.values.capacity() - self.values.len() >= self.vacant);
        self.values
            .insert_unique(hash, Entry { hash, key, value }, Entry::hash);
        self.vacant -= 1;
        Ok(None)
    }

    /// Makes room for at least one insertion, at a moment and a price that
    /// depend only on the operations so far.
    fn rebuild(&mut self) -> Result<(), MemoryError> {
        self.execution.charge_work(self.rehash_work()?)?;
        // Audited hashbrown 0.17.1 RawTableInner::reserve_rehash_inner: a
        // reserve to at most half the capacity rehashes in place, or does
        // nothing if the slots are already free; a larger one reallocates.
        // Staying in place must free a quarter of the slots to amortize.
        let (capacity, len) = (self.maximum_capacity, self.values.len());
        let additional = if len <= capacity / 4 {
            (capacity / 2 - len).max(1)
        } else {
            capacity + 1 - len
        };
        self.values.allocator().clear_failure();
        allocator::scoped(
            &mut self.values,
            HashTable::allocator,
            &self.execution,
            |values| values.try_reserve(additional, Entry::hash),
        )
        .map_err(|error| match error {
            TryReserveError::CapacityOverflow => MemoryError::CapacityOverflow,
            TryReserveError::AllocError { .. } => self.values.allocator().failure(),
        })?;
        self.maximum_capacity = capacity.max(self.values.capacity());
        self.vacant = if self.maximum_capacity > capacity {
            self.maximum_capacity - len
        } else {
            additional
        };
        Ok(())
    }

    /// Removes an entry, retaining table capacity and its storage charge.
    /// The supplied execution domain pays for lookup and removal before mutation.
    ///
    /// # Examples
    /// ```
    /// # extern crate alloc;
    /// # use alloc::sync::Arc;
    /// # use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
    /// # let memory = Memory::new(Arc::new(MemoryAccount::new(1024, 1024)));
    /// # let mut map = memory.map();
    /// # map.try_insert(1usize, 42)?;
    /// let capacity_charge = memory.used();
    /// assert_eq!(map.remove(&1, &memory)?, Some(42));
    /// assert_eq!(memory.used(), capacity_charge);
    /// # Ok::<(), MemoryError>(())
    /// ```
    pub fn remove(&mut self, key: &K, execution: &impl Work) -> Result<Option<V>, MemoryError> {
        self.remove_borrowed(key, execution)
    }

    /// Removes a value using an allocation-free borrowed query.
    ///
    /// Uses the same Hash/Eq/`Borrow` and [`HashWork`] requirements as
    /// [`Self::get_key_value_borrowed`]. Current work admits lookup and erase
    /// metadata/value movement before mutation. Refusal leaves the entry intact.
    /// The original table capacity and allocator remain retained; the removed
    /// key is dropped and the value transfers its independent ownership.
    /// Arbitrary key/value destructor work remains caller-owned.
    pub fn remove_borrowed<Q: HashWork + ?Sized>(
        &mut self,
        key: &Q,
        execution: &impl Work,
    ) -> Result<Option<V>, MemoryError>
    where
        K: Borrow<Q>,
    {
        let hash = self.hash_key(key, execution)?;
        let Some(index) = self.matching_bucket(hash, key, execution)? else {
            return Ok(None);
        };
        // Erase examines the adjacent control groups; returning the entry
        // moves its storage. Admit both before changing the table.
        let work = (core::mem::size_of::<Entry<K, V>>() as u64)
            .checked_mul(2)
            .and_then(|work| work.checked_add(2))
            .ok_or(MemoryError::WorkExceeded)?;
        execution.charge_work(work)?;
        let Ok(entry) = self.values.get_bucket_entry(index) else {
            unreachable!("the matching bucket is still occupied");
        };
        let (removed, _) = entry.remove();
        Ok(Some(removed.value))
    }
}
