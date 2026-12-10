use structured_asn1::memory::{MemoryError, Work};
use structured_base64::URL_SAFE_NO_PAD;
use structured_cms::stream::{Receiver, Refused, Sink, Source};

/// Failure while streaming the original or prescribed synthetic input.
#[derive(Debug)]
pub enum InputError<E> {
    /// The producing Work domain refused traversal or encoding.
    Resource(MemoryError),
    /// The selected cryptographic or writing callback refused a chunk.
    Sink(E),
}

/// Original and synthetic ranges of one JWS signing or timestamp input.
///
/// The format transformation never needs to collect a contiguous copy.
/// A callback must propagate a streaming refusal and finish only after success.
pub struct Input<'a> {
    first: &'a [&'a [u8]],
    objects: Objects<'a>,
    last: &'a [&'a [u8]],
}

enum Objects<'a> {
    Ranges(&'a [&'a [u8]], bool),
    Http(&'a [u8], &'a [HttpRange<'a>]),
}

pub(crate) enum HttpRange<'a> {
    Header(core::ops::Range<usize>),
    Body(&'a [u8]),
}

impl<'a> Input<'a> {
    pub(crate) const fn ranges(
        first: &'a [&'a [u8]],
        objects: &'a [&'a [u8]],
        b64: bool,
        last: &'a [&'a [u8]],
    ) -> Self {
        Self {
            first,
            objects: Objects::Ranges(objects, b64),
            last,
        }
    }

    pub(crate) const fn http(
        first: &'a [&'a [u8]],
        head: &'a [u8],
        ranges: &'a [HttpRange<'a>],
        last: &'a [&'a [u8]],
    ) -> Self {
        Self {
            first,
            objects: Objects::Http(head, ranges),
            last,
        }
    }

    /// Feed the exact octets to a caller-supplied sink.
    pub fn write<W: Work, S: Sink>(
        &self,
        sink: &mut S,
        work: &W,
    ) -> Result<(), InputError<S::Error>> {
        for bytes in self.first {
            chunk(bytes, sink, work)?;
        }
        match self.objects {
            Objects::Ranges(ranges, b64) => {
                for bytes in ranges {
                    if b64 {
                        encode(bytes, sink, work)?;
                    } else {
                        chunk(bytes, sink, work)?;
                    }
                }
            }
            Objects::Http(head, ranges) => {
                for range in ranges {
                    match range {
                        HttpRange::Header(range) => chunk(&head[range.clone()], sink, work)?,
                        HttpRange::Body(body) => chunk(body, sink, work)?,
                    }
                }
            }
        }
        for bytes in self.last {
            chunk(bytes, sink, work)?;
        }
        Ok(())
    }
}

struct CopyToReceiver<'a, R>(&'a mut R);

impl<R: Receiver> Sink for CopyToReceiver<'_, R> {
    type Error = Refused;

    fn write<W: Work>(&mut self, bytes: &[u8], _work: &W) -> Result<(), Self::Error> {
        self.0.write(bytes)
    }
}

impl Source for &Input<'_> {
    type Error = InputError<Refused>;

    fn stream<W: Work>(
        &mut self,
        receiver: &mut impl Receiver,
        work: &W,
    ) -> Result<(), Self::Error> {
        self.write(&mut CopyToReceiver(receiver), work)
    }
}

fn chunk<W: Work, S: Sink>(
    bytes: &[u8],
    sink: &mut S,
    work: &W,
) -> Result<(), InputError<S::Error>> {
    work.charge_work(1).map_err(InputError::Resource)?;
    if bytes.is_empty() {
        return Ok(());
    }
    sink.write(bytes, work).map_err(InputError::Sink)
}

fn encode<W: Work, S: Sink>(
    bytes: &[u8],
    sink: &mut S,
    work: &W,
) -> Result<(), InputError<S::Error>> {
    work.charge_work(bytes.len() as u64)
        .map_err(InputError::Resource)?;
    let mut buffer = [0; 1024];
    // Each non-final chunk is a full set of Base64 quanta.
    for part in bytes.chunks(768) {
        let length = URL_SAFE_NO_PAD
            .encode_slice(part, &mut buffer)
            .expect("768 octets fit in 1024 Base64url characters");
        chunk(&buffer[..length], sink, work)?;
    }
    Ok(())
}
