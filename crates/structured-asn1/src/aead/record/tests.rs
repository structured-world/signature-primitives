use super::*;
use crate::memory::{Memory, MemoryAccount};
use alloc::{sync::Arc, vec::Vec};

fn writer(id: u8, algorithm: Algorithm, work: Memory) -> Writer<Memory> {
    Writer::begin(
        work,
        algorithm,
        Zeroizing::new([id; 32]),
        [id; 16],
        NonZeroU32::new(8).unwrap(),
    )
    .unwrap()
}
fn write(store: &mut Vec<u8>) -> impl FnOnce(u64, &[u8], &Tag) -> Result<(), u8> + '_ {
    move |offset, block, tag| {
        assert_eq!(offset, store.len() as u64);
        store.extend_from_slice(block);
        store.extend_from_slice(tag);
        Ok(())
    }
}
fn read(store: &[u8]) -> impl FnMut(u64, &mut [u8]) -> Result<usize, u8> + '_ {
    move |offset, buf| {
        let data = store
            .get(usize::try_from(offset).unwrap()..)
            .unwrap_or_default();
        let n = buf.len().min(data.len()).min(3);
        buf[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }
}
fn record(id: u8, algorithm: Algorithm, data: &[u8]) -> (Record<Memory>, Vec<u8>) {
    let mut w = writer(id, algorithm, crate::test_memory());
    let mut out = Vec::new();
    let (parts, tail) = data.as_chunks::<8>();
    for part in parts {
        w.append(&mut part.to_vec(), write(&mut out)).unwrap();
    }
    let record = w.finish(&mut tail.to_vec(), write(&mut out)).unwrap();
    (record, out)
}

// Short reads must preserve block boundaries and independent replay cursors.
#[test]
fn replay() {
    for algorithm in [Algorithm::Aes256Gcm, Algorithm::ChaCha20Poly1305] {
        for len in [0, 1, 7, 8, 9, 16, 19, 64] {
            let input = [5; 64];
            let (r, store) = record(1, algorithm, &input[..len]);
            assert_eq!(r.len(), len as u64);
            assert_eq!(r.stored_len(), store.len() as u64);
            assert_eq!(r.is_empty(), len == 0);
            let mut a = r.reader();
            let mut b = r.reader();
            let mut scratch = [0; 8];
            for chunk in input[..len].chunks(8) {
                for reader in [&mut a, &mut b] {
                    assert_eq!(
                        reader.read(&mut scratch, read(&store)).unwrap(),
                        Some(chunk)
                    );
                }
            }
            assert_eq!(a.read(&mut scratch, read(&store)).unwrap(), None);
            assert_eq!(b.read(&mut scratch, read(&store)).unwrap(), None);
        }
    }
}

// A different record, reordered blocks and changed tags cannot produce plaintext.
#[test]
fn substitution() {
    let (r, data) = record(2, Algorithm::Aes256Gcm, &[4; 16]);
    let (_, other) = record(3, Algorithm::Aes256Gcm, &[4; 16]);
    let mut reordered = data.clone();
    reordered.rotate_left(24);
    let mut changed = data.clone();
    changed[23] ^= 1;
    let mut body = data.clone();
    body[0] ^= 1;
    for store in [other, reordered, changed, body] {
        let mut reader = r.reader();
        let mut scratch = [0; 8];
        assert_eq!(
            reader.read(&mut scratch, read(&store)),
            Err(Error::Crypto(super::super::Error::TagMismatch))
        );
        assert_eq!(reader.read(&mut scratch, read(&data)), Err(Error::Closed));
    }
}

// No short EOF or excess byte may turn into a successful last block.
#[test]
fn extent() {
    let (r, mut store) = record(5, Algorithm::ChaCha20Poly1305, &[6; 7]);
    for len in 0..store.len() {
        assert_eq!(
            r.reader().read(&mut [0; 8], read(&store[..len])),
            Err(Error::Truncated)
        );
    }
    store.push(0);
    assert_eq!(
        r.reader().read(&mut [0; 8], read(&store)),
        Err(Error::Trailing)
    );
    let (empty, _) = record(6, Algorithm::Aes256Gcm, &[]);
    assert_eq!(
        empty.reader().read(&mut [], read(&store)),
        Err(Error::Trailing)
    );
}

// A failed write cannot commit an incomplete record or repeat the nonce.
#[test]
fn failure() {
    let mut w = writer(7, Algorithm::Aes256Gcm, crate::test_memory());
    assert_eq!(
        w.append(&mut [0; 8], |_, _, _| Err(5)),
        Err(Error::Storage(5))
    );
    assert!(matches!(
        w.finish(&mut [], |_, _, _| Ok::<(), u8>(())),
        Err(Error::Closed)
    ));
    let (r, _) = record(8, Algorithm::Aes256Gcm, &[0; 8]);
    assert_eq!(
        r.reader().read(&mut [0; 8], |_, _| Err(4)),
        Err(Error::Storage(4))
    );
    assert_eq!(
        r.reader().read(&mut [0; 8], |_, _| Ok::<_, u8>(9)),
        Err(Error::ReadCount)
    );
    assert_eq!(
        r.reader().read(&mut [0; 7], |_, _| Ok::<_, u8>(0)),
        Err(Error::BlockSize)
    );
    let pos = Position {
        stored: u64::MAX - 16,
        bytes: 0,
        ordinal: 0,
    };
    assert!(matches!(pos.advance::<u8>(1), Err(Error::Overflow)));
}

// The producer's remaining budget covers every later replay before I/O.
#[test]
fn budget() {
    let work = Memory::new(Arc::new(MemoryAccount::new(0, 80)));
    let mut w = writer(9, Algorithm::Aes256Gcm, work);
    let mut store = Vec::new();
    w.append(&mut [0; 8], write(&mut store)).unwrap();
    let r = w.finish(&mut [], write(&mut store)).unwrap();
    assert_eq!(
        r.reader()
            .read(&mut [0; 8], |_, _| panic!("read before admission")),
        Err(Error::<u8>::Resource(MemoryError::WorkExceeded))
    );
    let mut w = writer(
        10,
        Algorithm::Aes256Gcm,
        Memory::new(Arc::new(MemoryAccount::new(0, 0))),
    );
    let mut data = [9; 8];
    assert_eq!(
        w.append(&mut data, |_, _, _| panic!("write before admission")),
        Err(Error::<u8>::Resource(MemoryError::WorkExceeded))
    );
    assert_eq!(data, [9; 8]);
}
