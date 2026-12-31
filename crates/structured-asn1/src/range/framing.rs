//! Original ASN.1 framing without materializing the value.

use super::{InputError, RangeSource, Window};
use crate::memory::Work;
use crate::{Encoding, ErrorCode, Length, Span, Tag, reader::header_at};

/// One original header and its declared contents. An indefinite value
/// still needs a matching end-of-contents marker within the parent.
#[derive(Debug, Clone, Copy)]
pub struct Frame {
    /// Identifier from the original header.
    pub tag: Tag,
    /// Exact identifier and length octets.
    pub header: Span,
    /// Declared length or indefinite form.
    pub length: Length,
}

/// Errors while acquiring or decoding an original header.
#[derive(Debug)]
pub enum FrameError<E> {
    /// Source, generation or acquisition failure.
    Input(InputError<E>),
    /// ASN.1 error at the original offset.
    Encoding(ErrorCode, u64),
}

impl<S: RangeSource> Window<'_, S> {
    /// Read one header within the enclosing exclusive end. The caller
    /// checks that a returned end marker closes an indefinite parent.
    /// No payload bytes are copied into a result.
    ///
    /// # Errors
    /// Returns original acquisition failures, malformed headers, or
    /// resource limits. A definite value must fit the parent.
    pub async fn frame(
        &mut self,
        start: u64,
        end: u64,
        encoding: Encoding,
        depth: u32,
    ) -> Result<Frame, FrameError<S::Error>> {
        let work = self.execution();
        let budget = work.budget();
        let limit = |reason| FrameError::Encoding(ErrorCode::LimitExceeded(reason), start);
        budget.depth(depth).map_err(limit)?;
        budget.element().map_err(limit)?;
        let first = self.chunk_at(start, end).await.map_err(FrameError::Input)?;
        let parsed = header_at(first, encoding, start, budget, work.memory());
        let header = match parsed {
            Ok(value) => value,
            Err((ErrorCode::UnexpectedEnd, _)) if (first.len() as u64) < end - start => {
                // At most 17 identifier octets and 127 length octets.
                // Only a split header needs this bounded scratch.
                let mut bytes = [0; 144];
                let mut used = first.len();
                bytes[..used].copy_from_slice(first);
                work.charge_work(used as u64).map_err(|cause| {
                    FrameError::Input(InputError::Resource {
                        range: Span {
                            start,
                            length: used as u64,
                        },
                        cause,
                    })
                })?;
                let mut missing = 1;
                loop {
                    let chunk = self
                        .chunk_at(start + used as u64, end)
                        .await
                        .map_err(FrameError::Input)?;
                    let count = chunk.len().min(missing);
                    work.charge_work(count as u64).map_err(|cause| {
                        FrameError::Input(InputError::Resource {
                            range: Span {
                                start: start + used as u64,
                                length: count as u64,
                            },
                            cause,
                        })
                    })?;
                    bytes[used..used + count].copy_from_slice(&chunk[..count]);
                    used += count;
                    missing -= count;
                    if missing != 0 && (used as u64) < end - start {
                        continue;
                    }
                    match header_at(&bytes[..used], encoding, start, budget, work.memory()) {
                        Ok(value) => break value,
                        Err((ErrorCode::UnexpectedEnd, offset))
                            if used < bytes.len() && (used as u64) < end - start =>
                        {
                            // Fetch only the missing length octets once the
                            // identifier and length prefix are complete.
                            missing = if offset > start && offset < start + used as u64 {
                                let index = usize::try_from(offset - start).map_err(|_| {
                                    FrameError::Encoding(ErrorCode::OffsetTooLarge, offset)
                                })?;
                                1 + usize::from(bytes[index] & 0x7f) - (used - index)
                            } else {
                                1
                            };
                        }
                        Err((code, offset)) => return Err(FrameError::Encoding(code, offset)),
                    }
                }
            }
            Err((code, offset)) => return Err(FrameError::Encoding(code, offset)),
        };
        let span = Span {
            start,
            length: header.len as u64,
        };
        if header.tag.is_end_of_contents()
            && (header.len != 2 || header.length != Length::Definite(0))
        {
            return Err(FrameError::Encoding(
                ErrorCode::MalformedEndOfContents,
                start,
            ));
        }
        match header.length {
            Length::Definite(length) => {
                budget.length(length).map_err(limit)?;
                if length > end - span.end() {
                    return Err(FrameError::Encoding(ErrorCode::UnexpectedEnd, start));
                }
            }
            Length::Indefinite if !header.tag.is_constructed() => {
                return Err(FrameError::Encoding(ErrorCode::WrongConstruction, start));
            }
            Length::Indefinite => {}
        }
        Ok(Frame {
            tag: header.tag,
            header: span,
            length: header.length,
        })
    }
}
