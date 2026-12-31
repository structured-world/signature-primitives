//! Bounded original-range acquisition for CMS signed content.

#[cfg(test)]
mod tests;

use crate::stream::{AsyncSource, Receiver, Refused};
mod message;
pub use message::{Message, Metadata};
use structured_asn1::{
    Encoding, ErrorCode, Length, Parser, Span, Tag,
    memory::{MemoryError, OwnedVec, Work},
    range::{FrameError, InputError, RangeSource, Stamp, Window},
    universal,
};

/// Failure during acquisition or replay of an original message.
#[derive(Debug)]
pub enum Error<E> {
    /// Header, source or generation failure.
    Frame(FrameError<E>),
    /// Source acquisition failure during payload replay.
    Input(InputError<E>),
    /// Resource refusal during range collection.
    Resource(MemoryError),
    /// Invalid encapsulated content at the original offset.
    Content(ErrorCode, u64),
    /// The receiver stopped the pass.
    Receiver(Refused),
}

/// Original encapsulated octets bound to the selected source. Empty
/// attachments still have a carrier and are distinct from absent content.
pub struct Payload<'a, S: RangeSource> {
    source: &'a S,
    parser: &'a Parser,
    stamp: Stamp<S::Document, S::Generation>,
    carrier: Span,
    pieces: OwnedVec<Span>,
}

struct Container {
    end: u64,
    indefinite: bool,
}

impl<'a, S: RangeSource> Payload<'a, S> {
    /// Read one explicitly located OCTET STRING, including nested BER
    /// segments, inside the original enclosing extent.
    ///
    /// # Errors
    /// Returns source, framing or resource failure without a partial payload.
    pub async fn read(
        source: &'a S,
        parser: &'a Parser,
        work: &impl Work,
        bounds: Span,
        encoding: Encoding,
        depth: u32,
    ) -> Result<Self, Error<S::Error>> {
        let stamp = source.stamp();
        let execution = work.execution_for(parser);
        let mut window = Window::new(source, stamp, bounds, execution).map_err(Error::Input)?;
        Self::scan(source, parser, &mut window, bounds, encoding, depth).await
    }

    async fn scan(
        source: &'a S,
        parser: &'a Parser,
        window: &mut Window<'_, S>,
        bounds: Span,
        encoding: Encoding,
        depth: u32,
    ) -> Result<Self, Error<S::Error>> {
        let stamp = window.stamp();
        let execution = window.execution();
        if bounds.length == 0 {
            return Err(Error::Content(ErrorCode::UnexpectedEnd, bounds.start));
        }
        let mut pieces = execution.vector();
        let mut stack = execution.vector::<Container>();
        let mut offset = bounds.start;
        let mut end = bounds.end();
        let mut indefinite = false;
        loop {
            if offset == end {
                if indefinite {
                    return Err(Error::Content(ErrorCode::UnterminatedContents, offset));
                }
            } else {
                let level = u32::try_from(stack.len())
                    .ok()
                    .and_then(|n| depth.checked_add(n))
                    .ok_or(Error::Content(
                        ErrorCode::LimitExceeded(structured_asn1::Limit::Depth),
                        offset,
                    ))?;
                let frame = window
                    .frame(offset, end, encoding, level)
                    .await
                    .map_err(Error::Frame)?;
                offset = frame.header.end();
                if frame.tag == Tag::primitive(universal::OCTET_STRING) {
                    let Length::Definite(length) = frame.length else {
                        return Err(Error::Content(
                            ErrorCode::WrongConstruction,
                            frame.header.start,
                        ));
                    };
                    pieces
                        .try_push(Span {
                            start: offset,
                            length,
                        })
                        .map_err(Error::Resource)?;
                    offset += length;
                    if !stack.is_empty() {
                        continue;
                    }
                } else if frame.tag == Tag::constructed(universal::OCTET_STRING)
                    && !encoding.is_der()
                {
                    stack
                        .try_push(Container { end, indefinite })
                        .map_err(Error::Resource)?;
                    indefinite = frame.length == Length::Indefinite;
                    if let Length::Definite(length) = frame.length {
                        end = offset + length;
                    }
                    continue;
                } else if !frame.tag.is_end_of_contents() || !indefinite {
                    return Err(Error::Content(ErrorCode::UnexpectedTag, frame.header.start));
                }
            }
            let Some(parent) = stack.pop() else { break };
            if stack.is_empty() {
                break;
            }
            end = parent.end;
            indefinite = parent.indefinite;
        }
        let carrier = Span {
            start: bounds.start,
            length: offset - bounds.start,
        };
        window.check(carrier).map_err(Error::Input)?;
        Ok(Self {
            source,
            parser,
            stamp,
            carrier,
            pieces: pieces.into_owned(),
        })
    }

    /// The original OCTET STRING including framing.
    #[must_use]
    pub fn carrier(&self) -> Span {
        self.carrier
    }

    /// Primitive content ranges in logical order.
    #[must_use]
    pub fn pieces(&self) -> &[Span] {
        &self.pieces
    }
}

impl<S: RangeSource> AsyncSource for &Payload<'_, S> {
    type Error = Error<S::Error>;

    async fn stream<'q, W: Work + 'q, R: Receiver + 'q>(
        &'q mut self,
        receiver: &'q mut R,
        execution: &'q W,
    ) -> Result<(), Self::Error> {
        let work = execution.execution_for(self.parser);
        let mut window =
            Window::new(self.source, self.stamp, self.carrier, work).map_err(Error::Input)?;
        for &piece in &self.pieces {
            work.charge_work(1).map_err(Error::Resource)?;
            let mut offset = piece.start;
            while offset < piece.end() {
                let chunk = window
                    .chunk_at(offset, piece.end())
                    .await
                    .map_err(Error::Input)?;
                receiver.write(chunk).map_err(Error::Receiver)?;
                offset += chunk.len() as u64;
            }
        }
        window.check(self.carrier).map_err(Error::Input)
    }
}
