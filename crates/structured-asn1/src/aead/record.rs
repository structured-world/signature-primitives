//! Private temporary records for an untrusted, mutable medium.
//!
//! The trusted caller supplies a fresh independent 256-bit key for **each** writer,
//! including retries. Never reuse that key, even after cancellation. Keep the
//! completed descriptor in trusted memory. Discard incomplete storage on failure.
//! The caller owns the buffers, I/O, quotas and publication decision. Protecting
//! a record does not authenticate its original message or authorize publication.
//!
//! Storage is a sequence of ciphertext blocks with a 16-byte tag after each.
//! Only the final block can be short. An empty record occupies zero bytes.
//! Readers derive every boundary from the trusted descriptor. The medium cannot
//! choose the key, ordinal, boundaries or end of the record.

use super::{Algorithm, Authenticate, Seal, Tag};
use crate::memory::{MemoryError, Work};
use core::num::NonZeroU32;
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

/// Failure of a record operation. A failed operation closes its cursor.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error<E> {
    /// An earlier operation failed or was interrupted.
    #[error("closed record cursor")]
    Closed,
    /// Incorrect block length or insufficient caller buffer.
    #[error("incorrect block size")]
    BlockSize,
    /// The logical or stored extent would overflow.
    #[error("record extent overflow")]
    Overflow,
    /// The medium ended before the expected block or tag.
    #[error("truncated record")]
    Truncated,
    /// Bytes follow the expected extent.
    #[error("trailing record data")]
    Trailing,
    /// The medium reported more bytes than requested.
    #[error("invalid read count")]
    ReadCount,
    /// The supplied storage operation failed.
    #[error("record storage failure")]
    Storage(E),
    /// The scoped resource limit refused work.
    #[error(transparent)]
    Resource(#[from] MemoryError),
    /// The underlying AEAD operation failed.
    #[error(transparent)]
    Crypto(#[from] super::Error),
}

struct Context<W> {
    work: W,
    algorithm: Algorithm,
    key: Zeroizing<[u8; 32]>,
    identity: [u8; 16],
    size: NonZeroU32,
}

impl<W: Work> Context<W> {
    fn parameters<E>(&self, ordinal: u64, len: usize) -> Result<([u8; 12], [u8; 32]), Error<E>> {
        let len = u32::try_from(len).map_err(|_| Error::BlockSize)?;
        // One independent key per record. The ordinal is injective within that
        // key. Bind the record identity and both lengths to the same tag.
        let mut nonce = *b"REC1\0\0\0\0\0\0\0\0";
        nonce[4..].copy_from_slice(&ordinal.to_be_bytes());
        let mut aad = [0; 32];
        aad[..16].copy_from_slice(&self.identity);
        aad[16..24].copy_from_slice(&ordinal.to_be_bytes());
        aad[24..28].copy_from_slice(&self.size.get().to_be_bytes());
        aad[28..].copy_from_slice(&len.to_be_bytes());
        Ok((nonce, aad))
    }
}

#[derive(Default)]
struct Position {
    bytes: u64,
    stored: u64,
    ordinal: u64,
}

impl Position {
    fn advance<E>(&self, len: usize) -> Result<Self, Error<E>> {
        let len = u64::try_from(len).map_err(|_| Error::Overflow)?;
        Ok(Self {
            bytes: self.bytes.checked_add(len).ok_or(Error::Overflow)?,
            stored: self
                .stored
                .checked_add(len)
                .and_then(|n| n.checked_add(16))
                .ok_or(Error::Overflow)?,
            ordinal: self.ordinal.checked_add(1).ok_or(Error::Overflow)?,
        })
    }
}

/// A single-use record writer. Each append encrypts its input in place.
pub struct Writer<W> {
    context: Context<W>,
    position: Option<Position>,
}

impl<W: Work> Writer<W> {
    /// Start a new record with a fresh, dedicated key supplied by the selected provider.
    /// The identity binds the logical record to its owning operation.
    pub fn begin(
        work: W,
        algorithm: Algorithm,
        key: Zeroizing<[u8; 32]>,
        identity: [u8; 16],
        size: NonZeroU32,
    ) -> Result<Self, super::Error> {
        if !matches!(
            algorithm,
            Algorithm::Aes256Gcm | Algorithm::ChaCha20Poly1305
        ) {
            return Err(super::Error::InvalidKeyLength);
        }
        Ok(Self {
            context: Context {
                work,
                algorithm,
                key,
                identity,
                size,
            },
            position: Some(Position::default()),
        })
    }

    /// Encrypt one full block. Write the entire ciphertext followed by its tag
    /// at the supplied offset. A failed callback permanently closes this writer.
    pub fn append<E>(
        &mut self,
        data: &mut [u8],
        write: impl FnOnce(u64, &[u8], &Tag) -> Result<(), E>,
    ) -> Result<(), Error<E>> {
        let position = self.position.take().ok_or(Error::Closed)?;
        if data.len() != self.context.size.get() as usize {
            return Err(Error::BlockSize);
        }
        self.position = Some(self.store(&position, data, write)?);
        Ok(())
    }

    fn store<E>(
        &self,
        position: &Position,
        data: &mut [u8],
        write: impl FnOnce(u64, &[u8], &Tag) -> Result<(), E>,
    ) -> Result<Position, Error<E>> {
        let next = position.advance(data.len())?;
        let (nonce, aad) = self.context.parameters(position.ordinal, data.len())?;
        // Admit the fixed setup, encryption and authentication before any write.
        self.context.work.charge_work(
            64 + 2 * u64::from(u32::try_from(data.len()).map_err(|_| Error::BlockSize)?),
        )?;
        let mut seal = Seal::begin(self.context.algorithm, &self.context.key[..], &nonce, &aad)?;
        seal.update(data)?;
        write(position.stored, data, &seal.finalize()).map_err(Error::Storage)?;
        Ok(next)
    }

    /// Commit the record with a tail shorter than the block size. The callback
    /// runs only for a nonempty tail. The trusted descriptor is issued once.
    pub fn finish<E>(
        mut self,
        tail: &mut [u8],
        write: impl FnOnce(u64, &[u8], &Tag) -> Result<(), E>,
    ) -> Result<Record<W>, Error<E>> {
        let mut position = self.position.take().ok_or(Error::Closed)?;
        if tail.len() >= self.context.size.get() as usize {
            return Err(Error::BlockSize);
        }
        if !tail.is_empty() {
            position = self.store(&position, tail, write)?;
        }
        Ok(Record {
            context: self.context,
            end: position,
        })
    }
}

/// Trusted completion evidence. Keep this value outside the untrusted medium.
pub struct Record<W> {
    context: Context<W>,
    end: Position,
}

impl<W: Work> Record<W> {
    /// Exact plaintext byte count.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.end.bytes
    }

    /// Whether the record has zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.end.bytes == 0
    }

    /// Exact stored byte count, including tags.
    #[must_use]
    pub fn stored_len(&self) -> u64 {
        self.end.stored
    }

    /// Start an independent read from the beginning under the original scoped budget.
    pub fn reader(&self) -> Reader<'_, W> {
        Reader {
            record: self,
            position: Some(Position::default()),
            done: false,
        }
    }
}

/// A sequential reader with its own cursor.
pub struct Reader<'a, W> {
    record: &'a Record<W>,
    position: Option<Position>,
    done: bool,
}

fn fill<E>(
    read: &mut impl FnMut(u64, &mut [u8]) -> Result<usize, E>,
    mut offset: u64,
    mut buf: &mut [u8],
) -> Result<(), Error<E>> {
    while !buf.is_empty() {
        let n = read(offset, buf).map_err(Error::Storage)?;
        if n == 0 {
            return Err(Error::Truncated);
        }
        if n > buf.len() {
            return Err(Error::ReadCount);
        }
        offset = offset.checked_add(n as u64).ok_or(Error::Overflow)?;
        buf = &mut buf[n..];
    }
    Ok(())
}

impl<W: Work> Reader<'_, W> {
    /// Read one authenticated block into caller scratch. Only the returned
    /// slice is valid output. On error discard the scratch contents.
    /// The callback reads at the supplied offset and returns its actual count,
    /// with zero indicating EOF. The final block is withheld until EOF is checked.
    /// An empty record also requires an EOF check before returning `None`.
    pub fn read<'b, E>(
        &mut self,
        scratch: &'b mut [u8],
        mut read: impl FnMut(u64, &mut [u8]) -> Result<usize, E>,
    ) -> Result<Option<&'b [u8]>, Error<E>> {
        if self.done {
            return Ok(None);
        }
        let position = self.position.take().ok_or(Error::Closed)?;
        let context = &self.record.context;
        let remaining = self.record.end.bytes - position.bytes;
        let len = remaining.min(u64::from(context.size.get()));
        let size = usize::try_from(len).map_err(|_| Error::BlockSize)?;
        let block = scratch.get_mut(..size).ok_or(Error::BlockSize)?;
        let last = len == remaining;
        // Two authentication passes and one decryption pass, with fixed setup
        // and a bounded EOF probe. Each positive short read consumes a byte.
        context.work.charge_work(65 + 3 * len)?;
        if len == 0 {
            end(&mut read, position.stored)?;
            self.done = true;
            return Ok(None);
        }
        let mut tag = [0; 16];
        let next = position.advance(block.len())?;
        fill(&mut read, position.stored, block)?;
        fill(&mut read, next.stored - 16, &mut tag)?;
        if last {
            end(&mut read, next.stored)?;
        }
        let (nonce, aad) = context.parameters(position.ordinal, block.len())?;
        let mut auth = Authenticate::begin(context.algorithm, &context.key[..], &nonce, &aad)?;
        auth.update(block)?;
        let mut decrypt = auth.finalize(&tag)?;
        decrypt.update(block)?;
        decrypt.finalize()?;
        self.done = last;
        self.position = Some(next);
        Ok(Some(block))
    }
}

fn end<E>(
    read: &mut impl FnMut(u64, &mut [u8]) -> Result<usize, E>,
    offset: u64,
) -> Result<(), Error<E>> {
    match read(offset, &mut [0]).map_err(Error::Storage)? {
        0 => Ok(()),
        1 => Err(Error::Trailing),
        _ => Err(Error::ReadCount),
    }
}
