# structured-asn1 — borrowed ASN.1 BER/DER parsing in Rust

[![crates.io](https://img.shields.io/crates/v/structured-asn1)](https://crates.io/crates/structured-asn1)
[![downloads](https://img.shields.io/crates/d/structured-asn1)](https://crates.io/crates/structured-asn1)
[![docs.rs](https://img.shields.io/docsrs/structured-asn1)](https://docs.rs/structured-asn1)
[![CI](https://github.com/structured-world/signature-primitives/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/structured-world/signature-primitives/actions/workflows/ci.yml)
[![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/structured-world/signature-primitives/blob/main/LICENSE)

A Rust ASN.1 reader for BER and DER that borrows encoded values and preserves
their exact byte ranges. Useful for format parsers that must verify digital
signatures over the bytes received. Nested readers share depth, element, length
and work limits; resource exhaustion is distinct from malformed input.

Enable `hmac` for the incremental `structured_asn1::hmac` API with SHA-1
and SHA-2. Enable `legacy-hmac` for MD5 and RIPEMD-160 as well. Both feature
sets support `no_std` and require neither CMS nor PKIX.

Enable `aead` for `structured_asn1::aead` with AES-128/192/256-GCM and
ChaCha20-Poly1305. The module uses fixed storage and no heap allocation.
Use a unique nonce for each message under a key. Authenticate the entire
ciphertext before decrypting it. Use an immutable source across passes or
keep all output private until the second pass verifies the length and tag.

`aead::record` protects temporary storage with a fresh provider-generated key
per writer. Keep the completed handle in trusted memory. Each reader verifies
the identity, position and length of every block before returning plaintext.
The caller supplies storage callbacks, scratch buffers and policy. A protected
record does not replace authentication of the original message.

**`no_std + alloc` by default · Rust 1.92+ · No mandatory cryptographic backend or I/O**

## Install

These snippets target the coordinated 0.34 API family. Earlier releases keep
their versioned guides on [docs.rs](https://docs.rs/crate/structured-asn1/latest).

```toml
[dependencies]
structured-asn1 = "0.34"
```

Enable the optional `std` feature for a standard-library integration, or name
`alloc` explicitly for an alloc-only feature graph. See the
[API reference](https://docs.rs/structured-asn1) for parser limits and value types.

`Error` and `memory::MemoryError` implement `core::error::Error` in every feature
configuration. Alloc-only consumers can use them as typed error sources without
enabling `std`; the same implementations also satisfy `std::error::Error`.

## Seeded table hashing

`hash::SeededState<B>` combines a seeded non-cryptographic integer fast path
with a caller-supplied keyed byte builder. The first byte write prefixes the
integer state, then all later typed writes stay in that byte stream. This keeps
mixed document identities and string fields in their original order.

With `std`, `hash::RandomState::default()` supplies independent per-table
seeding through the standard library. Without `std`, use
`SeededState::new(integer_seed, byte_builder)` with trusted seed material and
an appropriate `core::hash::BuildHasher + Clone` implementation. No new entropy
source or mutable global store is introduced.

The helper does not replace resource admission or make arbitrary `Hash`
implementations prefix-free. Charge input work and collection storage before
using it. The integer path is not cryptographic and does not promise resistance
to adaptive seed recovery; hashes must not be persisted across versions or
platforms. Hashing has fixed state, with byte-builder costs determined by the
injected implementation. Existing accounted maps keep their current builder.

Run `cargo bench -p structured-asn1 --features std --bench seeded_hash` for
integer, composite-identity and mixed-key comparisons against standard hashing.

## Quick start

```rust
use std::sync::Arc;
use structured_asn1::{Parser, Tag, universal};
use structured_asn1::memory::{Memory, MemoryAccount};

fn main() -> Result<(), structured_asn1::Error> {
    // SEQUENCE { INTEGER 1 }; shared limits: storage bytes and work units.
    let bytes = [0x30, 0x03, 0x02, 0x01, 0x01];
    let memory = Memory::new(Arc::new(MemoryAccount::new(1024, 1024)));
    let parser = Parser::der(memory);
    let mut reader = parser.read(&bytes, 0)?;
    let sequence = reader.expect(Tag::constructed(universal::SEQUENCE))?;
    let mut inside = reader.enter(&sequence)?;
    let integer = inside.expect(Tag::primitive(universal::INTEGER))?;

    assert_eq!(integer.contents(), &[1]);
    assert_eq!(integer.span().start, 2);
    assert_eq!(integer.span().length, 3);
    Ok(())
}
```

The value is a view into `bytes`. Choose `Parser::ber` for BER input, or use
`Parser::new` to supply encoding and parser-local `Limits` explicitly. Borrowed
values require the document to remain alive.

## Scratch belonging to a parse

The source API adds `Reader::execution()` and the sealed `memory::Work` contract.
Use `reader.execution().vector()` (with `Work` imported) when temporary schema
processing belongs to the original parser session. Allocator growth, copies,
sorting and explicit `charge_work` then admit both the parser-local and current
aggregate work limits before execution. The borrowed scratch cannot outlive the
reader/account. Reader paths and diagnostic copies also reserve their local work
before allocation, while their containers charge aggregate work once.

`Work::work_remaining()` (since 0.8.1) reports how much work `charge_work` would
still admit across every applicable limit, without reserving it. Use it to cap
an external engine that cannot be charged step by step, then charge the work
before running it.

`current_work.execution_for(&source_parser)` borrows the original source's
work ceiling and the current root-operation ceiling for metadata-only queries.
It creates no Reader, allocation or account clone and adds no ASN.1 nesting
level. Call `charge_work` on that view before inspecting data. Switching
foreign sources replaces the source ceiling while retaining the same current
operation; an identical source/operation budget is charged once. Use the
existing source/nested-reader methods when actually entering encoded values.

`Memory::vector()` remains the independently owned result boundary. Its capacity
charge survives the parser; moving it does not reserve again. The default
`OwnedVec<T>` still uses this owner, while parser-bound scratch uses the additional
execution type parameter.

`OwnedVec::try_drain_all` prepays the larger of initialized byte size and element
count through the original execution, then moves non-Clone values in source
order without allocating or discarding working capacity. Refusal leaves the
source unchanged. Dropping a partial iterator drops its remaining values;
forgetting one can leak values but does not refund the retained allocation.
Element destructors remain responsible for their own arbitrary work.

## Reading by range

`range::RangeSource` supplies original octets asynchronously, and `range::Window`
holds one page of them over a pinned source stamp. `range::FrameReader` walks
BER/DER elements through a window, holding their headers only. `take` and
`take_rest` keep chosen elements as a `range::Fragment`, whose `reader` reads them
at their original offsets, depth, path and element indices. Large contents are
skipped by length or streamed through the window.

## Incremental digest contract

`digest::Digest<'a>` is the one execution contract a consumer implements over
its cryptographic backend, shared by the PKIX, CMS and XAdES crates: `width`,
`compare`, `start`, `update`, `finish` and `matches`, each admitting its work in
the supplied execution first. `start` answers `Unsupported` for a backend without
streaming capability instead of buffering. `digest::matches_once` runs the same
contract over one contiguous input. `Resolution` (Supported / Unsupported /
Malformed) is the shared resolution answer; which algorithm a document names is
resolved by the format that wrote it. The crate itself contains no engine.

## Explicit INTEGER recovery

`Reader::integer` and `read_integer` are strict: X.690 §8.3.2 requires minimal
sign octets already under BER. The source version adds
`Reader::integer_reading(&Element)` for schema readers that retain a uniquely
readable value together with its nonminimal-encoding fault. This addition is
not in crates.io 0.1.3.

`IntegerReading::as_bytes()` keeps the original contents; `value()` borrows a
minimal suffix for bounded numeric conversion. `fault()` retains the original
located `IntegerNotMinimal`, and `into_parts()` moves that diagnostic without
an allocating clone. Recovery never repairs the received signed bytes or claims
BER/DER conformance. Primitive implicit tags remain supported; empty and
constructed contents remain errors. The producing Reader admits padding work
through both local and current aggregate ceilings before scanning, and diagnostic
storage remains charged until drop. Resource refusal never becomes a recovered
value without its fault.

## Unsigned integer magnitudes

`unsigned` converts radix 2–16 ASCII digits and big-endian unsigned octets.
`from_digits` accepts a digit stream, an input digit limit and an optional
output octet limit. `to_digits` checks the input octet limit before scanning,
including any leading zeros. Both operations take the current `Work` and
return accounted owners. Signs, separators and wire encodings belong to the
calling format.

```rust
use std::sync::Arc;
use structured_asn1::{
    memory::{Memory, MemoryAccount},
    unsigned::{Radix, from_digits, to_digits},
};

let work = Memory::new(Arc::new(MemoryAccount::new(64, 1024)));
let magnitude = from_digits(b"65535".iter().copied(), Radix::DECIMAL, 5, Some(2), &work)?;
assert_eq!(&*magnitude, &[0xff, 0xff]);
assert_eq!(to_digits(&magnitude, Radix::HEXADECIMAL, 2, &work)?.as_str(), "FFFF");
# Ok::<(), Box<dyn core::error::Error>>(())
```

In-place word arithmetic and magnitude comparisons operate on the caller's
slices without allocating. The caller admits these traversals and, when needed,
prepends the returned carry.

## OIDs and retained memory

OID identity uses its encoded bytes. `Oid::text(&Memory)` and
`Arc::text(&Memory)` materialize exact decimal text with fallible work and
capacity admission. Returned text retains its storage charge until released;
OID and arc values do not implement `Display`. Borrowed arc iteration leaves
its traversal admission to the caller.

The source version also adds `OwnedOid::parse(text, &Memory)` for strict
dotted-decimal identifiers with arbitrary-width arcs, and
`OwnedOid::from_oid(oid, &Memory)` for fallible retained copies. Its validated
immutable `as_oid()` view is constant-time and does not rescan the encoding.
The independent result keeps its capacity charge; these additions are not
available in the initial crates.io 0.1.0 release.

Owned vectors, maps and strings retain allocated capacity on their original
resource account. Container construction, growth and copies operate in that
declared domain. Map lookup/removal and `try_iter(&Memory)` may instead use a
current execution account; iteration prepays control buckets, including sparse
holes. Rebuilding a collection in another domain requires an explicit fallible
copy; retained allocations are never silently rebound.

`OwnedMap::get_key_value_borrowed(query, &current_work)` looks up an owned key
through its `Borrow<Q>` view and returns the canonical stored key and value.
This avoids allocating a temporary owned query or doing a second lookup to
recover its owner. `HashWork` is implemented for `str`; owned and borrowed forms
must have identical Hash/Eq semantics. The stored key's work bound must also
cover its non-allocating Borrow operation. Query hashing, control probes and
every actual candidate comparison use current work before execution. Refusal
is an error, never successful absence. The original account and table stay put.

`OwnedMap` admits all keys with the query's full hash in one charge before
comparing them. Only a group of two or more needs another probe, which reuses
the hash. Short tag matches and bucket order affect neither the charge nor the
budget left after refusal. Each map uses its own random seed and growth reuses
stored hashes. The seed decides the order of `try_iter` and
`try_retain`; a result or cost that must repeat needs an order of its own.

`OwnedMap::get_mut_borrowed` and `remove_borrowed` query retained keys through
`Borrow<Q>` under the supplied current Work. They share the canonical lookup's
Hash/Eq and paid hashing/probing/comparison contract, with no owned query,
shared-owner clone or second hash. Removal additionally admits erase/movement
before changing the table, retaining capacity and the original allocator/account.
Refusal stays distinct from absence. The typed `get_mut`/`remove` paths delegate
to the same kernels; arbitrary value mutation and destructors remain caller work.

`OwnedMap::try_retain(&current_work, predicate)` filters in place without copying
keys or allocating another table. It admits the sparse control scan before
calling the predicate and erase metadata before removing an entry. The first
resource or predicate error stops further callbacks; earlier removals/value
edits remain, while later entries are retained. `RetainError` preserves those
two error classes. The original allocation/account stay attached, and future
growth still uses the original execution; the predicate funds its own work.

`SharedString::try_from_str(text, &current_work)` creates independently retained
immutable UTF-8 with one allocation for the bytes, non-atomic reference count
and account owner. The complete allocator-visible layout (including padding)
and copying work are admitted before allocation/copy. Quota, work and actual
allocator refusal remain distinct. The last handle deallocates before releasing
the storage charge; forgetting a handle leaks its charge along with its storage.
Empty text also owns an accounted header.

`Clone`, `as_str`, `Borrow<str>` and `Deref<Target = str>` are O(1), without
allocation, revalidation, copying or extra account reference-count traffic.
The type has no weak/mutable access and is neither `Send` nor `Sync`. Clone
panics without changing the count if the count would overflow. Callers admit
input-dependent handle fan-out and all Hash/Eq/formatting scans; its `HashWork`
implementation lets `OwnedMap` admit key hashing/comparison before traversal.
Pointer/count/UTF-8 view operations remain inside the allocator's narrow unsafe
boundary; public construction and borrowing are safe.

`OwnedText::from_utf8(bytes)` closes an existing `OwnedVec<u8, W>` into
single-owner validated text. It admits a complete UTF-8 scan under the buffer's
original execution and validates once; `TextError::kind` distinguishes resource
refusal from invalid UTF-8, and `into_bytes` returns the unchanged buffer on
failure. Success retains its pointer, capacity and original account without
allocation or copying. `try_from_str(text, &work)` instead uses the existing
accounted copy path for already-valid UTF-8. `into_owned` moves a scoped buffer
into independently retained storage, with no extra copy, validation or charge.

`OwnedText::as_str`, `as_bytes`, `Borrow<str>` and `Deref<Target = str>` are O(1).
`try_push_str(&mut self, suffix)` appends already valid UTF-8 through the same
accounted vector. It pays suffix copying and actual growth under the original
execution without rescanning the existing prefix. On refusal, the original
text, allocation and storage charge remain intact; existing views must end
before the exclusive append. Empty suffixes require no work.
When the total output length is known, `try_reserve_exact(additional)` prepares
space once through the same accounted vector, without changing text or scanning
its prefix. Existing sufficient capacity needs no work; actual growth retains
the same old/new peak admission and refusal rollback.
Mutable bytes are available only by consuming the text with `into_bytes`;
subsequent reconstruction validates again. There is no reference count or
infallible allocating clone. Memory-owned text is `Send + Sync` through the
existing vector/account types, with no unsafe thread-safety implementation.
As with shared text, callers fund Hash/Eq/formatting scans; `HashWork` enables
paid borrowed map lookup. Its validated immutable UTF-8 view is confined to
the narrowly scoped allocator boundary.

The manifest accepts compatible versions of the allocator, map and inflate
dependencies. The lockfile records the versions used to qualify allocation
layouts, map probing and inflate block costs. Review those implementation
bounds when updating the resolved versions. The two allocator interfaces
forward to the same account allocator and share capacity, work, growth-peak
and rollback rules.

Raw byte views and ordinary formatting/equality traits leave application-owned
traversal and output storage to the caller. An explicit budget bounds admitted
mechanism work; it does not automatically account arbitrary caller code.

## Related crate

For X.509 certificate parsing and provider-neutral path validation, use
[structured-pkix](https://crates.io/crates/structured-pkix). This crate reads
encoding structure; it does not decide certificate trust or signature validity.

## License and source

Licensed under Apache-2.0. Source, issues and contribution instructions are in
[signature-primitives](https://github.com/structured-world/signature-primitives).
