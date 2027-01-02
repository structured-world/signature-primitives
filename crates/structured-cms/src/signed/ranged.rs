//! `SignedData` read by original range, holding everything but its content.

use super::metadata::{Content, Prefix};
use super::{Metadata, read_version};
use crate::content::read_kind;
use crate::stream::{AsyncSource, Receiver, Refused};
use crate::{ErrorCode, oid};
use core::num::NonZeroUsize;
use structured_asn1::memory::Work;
use structured_asn1::range::{
    Fragment, Frame, FrameError, FrameReader, InputError, PAGE, RangeSource, Stamp, Window,
};
use structured_asn1::{Encoding, Parser, Reader, Span, Tag, universal};

const ENVELOPE: &str = "contentInfo";
const TYPE: &str = "contentInfo.contentType";
const WRAPPER: &str = "contentInfo.content";
const SIGNED: &str = "signedData";
const ENCAPSULATED: &str = "signedData.encapContentInfo";
const CONTENT: &str = "signedData.encapContentInfo.eContent";

/// Why a ranged message or its content could not be read.
#[derive(Debug)]
pub enum Error<E> {
    /// The source failed, changed since it was pinned, or broke its contract.
    /// Never a resource refusal: that is a [`Error::Message`] whose
    /// [`crate::Error::is_resource`] holds.
    Source(InputError<E>),
    /// A malformed message or refused resources, as the resident reader says it.
    Message(crate::Error),
    /// The receiver stopped the pass and holds its own cause.
    Receiver(Refused),
}

impl<E> From<FrameError<E>> for Error<E> {
    fn from(error: FrameError<E>) -> Self {
        match error {
            FrameError::Input(cause) => Self::Source(cause),
            FrameError::Encoding { source, context } => {
                Self::Message(crate::Error::encoding(source, context))
            }
        }
    }
}

impl<E> Error<E> {
    fn schema(code: ErrorCode, field: &'static str, offset: u64) -> Self {
        Self::Message(crate::Error::schema(code, field, offset))
    }

    pub(crate) fn acquisition(error: InputError<E>, field: &'static str) -> Self {
        match error {
            InputError::Resource { range, cause } => {
                Self::Message(crate::Error::resource(cause, field, range.start))
            }
            error => Self::Source(error),
        }
    }
}

/// One CMS `ContentInfo` carrying `SignedData`, read from a range source.
///
/// The original octets of every field except `eContent` are held here, and
/// [`Self::metadata`] reads them exactly as [`SignedData`](super::SignedData)
/// reads a resident message. The content stays in the source: only the
/// headers of its segments are read, and [`Self::payload`] replays its octets.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use structured_asn1::memory::{Memory, MemoryAccount};
/// use structured_asn1::{Parser, range::Slice, source::Snapshot};
/// use structured_cms::signed::ranged::Message;
/// use structured_cms::stream::{AsyncSource, Receiver, Refused};
///
/// struct Count(u64);
/// impl Receiver for Count {
///     fn write(&mut self, bytes: &[u8]) -> Result<(), Refused> {
///         self.0 += bytes.len() as u64;
///         Ok(())
///     }
/// }
///
/// # async fn read() -> Option<()> {
/// // No signers, and the three octets "abc" as attached content.
/// let file = [
///     0x30, 42, 6, 9, 42, 134, 72, 134, 247, 13, 1, 7, 2, 0xa0, 29, 0x30, 27, 2, 1, 1, 0x31, 0,
///     0x30, 18, 6, 9, 42, 134, 72, 134, 247, 13, 1, 7, 1, 0xa0, 5, 4, 3, b'a', b'b', b'c',
///     0x31, 0,
/// ];
/// let source = Slice::new(&file, Snapshot { document: 1, generation: 1 });
/// let memory = Memory::new(Arc::new(MemoryAccount::new(16_384, 65_536)));
/// let parser = Parser::der(memory.clone());
///
/// let message = Message::read(&source, &parser).await.ok()?;
/// let metadata = message.metadata().ok()?;
/// assert!(metadata.signers().is_empty() && !metadata.is_detached());
///
/// let mut count = Count(0);
/// message.payload()?.stream(&mut count, &memory).await.ok()?;
/// assert_eq!(count.0, 3);
/// # Some(())
/// # }
/// # let future = std::pin::pin!(read());
/// # let mut context = std::task::Context::from_waker(std::task::Waker::noop());
/// # assert!(matches!(future.poll(&mut context), std::task::Poll::Ready(Some(()))));
/// ```
pub struct Message<'a, S: RangeSource> {
    source: &'a S,
    parser: &'a Parser,
    stamp: Stamp<S::Document, S::Generation>,
    span: Span,
    envelopes: [Envelope; 3],
    version: Fragment,
    algorithms: Fragment,
    encapsulated: Encapsulation,
    // Certificates, revocations and signers, in one original run.
    rest: Fragment,
    page: NonZeroUsize,
}

/// Original framing of one container around the message's fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope {
    /// The tag and length octets.
    pub header: Span,
    /// The contents, without the end-of-contents octets of an indefinite form.
    pub contents: Span,
    /// Whether the length is indefinite, so two zero octets follow the contents.
    pub indefinite: bool,
}

/// A container being read, whose end is not known yet.
struct Opened {
    start: u64,
    contents: u64,
    indefinite: bool,
}

impl Opened {
    fn enter<S: RangeSource>(
        frames: &mut FrameReader<'_, S>,
        frame: Frame,
        field: &'static str,
    ) -> Result<Self, Error<S::Error>> {
        let start = frame.start();
        let indefinite = frame.contents().is_none();
        frames.enter(frame, field)?;
        Ok(Self {
            start,
            contents: frames.offset(),
            indefinite,
        })
    }

    async fn close<S: RangeSource>(
        self,
        frames: &mut FrameReader<'_, S>,
        field: &'static str,
    ) -> Result<Envelope, Error<S::Error>> {
        close(frames, field).await?;
        // X.690 §8.1.5: the end-of-contents octets are two, and were just read.
        // https://www.itu.int/rec/T-REC-X.690-202102-I/en
        let end = frames.offset() - if self.indefinite { 2 } else { 0 };
        Ok(Envelope {
            header: Span {
                start: self.start,
                length: self.contents - self.start,
            },
            contents: Span {
                start: self.contents,
                length: end - self.contents,
            },
            indefinite: self.indefinite,
        })
    }
}

struct Encapsulation {
    kind: Fragment,
    span: Span,
    content: Option<Carrier>,
}

/// The attached OCTET STRING, and how many content octets it carries.
#[derive(Clone, Copy)]
struct Carrier {
    span: Span,
    length: u64,
}

impl<'a, S: RangeSource> Message<'a, S> {
    /// Reads one whole source as a single envelope, under the parser's own
    /// encoding, limits and memory.
    ///
    /// The source's stamp is pinned here, for this pass and every later one.
    /// Errors carry the code, field, offset and path a resident reader gives.
    /// Where a message breaks several rules, the one written first in the
    /// document is reported, and faults inside the held fields are reported by
    /// [`Self::metadata`].
    ///
    /// Dropping the future leaves nothing behind.
    ///
    /// # Errors
    /// A failed or changed source, malformed framing, or refused resources.
    pub async fn read(source: &'a S, parser: &'a Parser) -> Result<Self, Error<S::Error>> {
        Self::read_paged(source, parser, PAGE).await
    }

    /// Reads as [`Self::read`] does, in reads of at most `page` octets, for a
    /// source where one read costs much more than the octets it returns.
    ///
    /// One page is held during the read. [`Self::payload`] keeps the choice.
    ///
    /// # Errors
    /// What [`Self::read`] refuses.
    pub async fn read_paged(
        source: &'a S,
        parser: &'a Parser,
        page: NonZeroUsize,
    ) -> Result<Self, Error<S::Error>> {
        let stamp = source.stamp();
        let bounds = Span {
            start: 0,
            length: stamp.length,
        };
        let work = parser.memory().execution_for(parser);
        let window = Window::paged(source, stamp, bounds, work, page)
            .map_err(|error| Error::acquisition(error, ENVELOPE))?;
        let sequence = Tag::constructed(universal::SEQUENCE);
        let mut frames = FrameReader::new(window, parser.encoding());

        let envelope = frames.expect(sequence, ENVELOPE).await?;
        let start = envelope.start();
        let envelope = Opened::enter(&mut frames, envelope, ENVELOPE)?;
        let kind = frames.expect(Tag::primitive(universal::OID), TYPE).await?;
        let kind = frames.take(kind).await?;
        require_signed_data(&kind, parser, start).map_err(Error::Message)?;
        let wrapper = frames.expect(Tag::context(true, 0), WRAPPER).await?;
        let start = wrapper.start();
        let wrapper = Opened::enter(&mut frames, wrapper, WRAPPER)?;
        let signed = frames
            .next(WRAPPER)
            .await?
            .ok_or_else(|| Error::schema(ErrorCode::MissingField, WRAPPER, start))?;
        let start = signed.start();
        if signed.tag() != sequence {
            return Err(Error::schema(ErrorCode::UnexpectedTag, SIGNED, start));
        }
        let signed = Opened::enter(&mut frames, signed, SIGNED)?;

        let version = frames
            .expect(Tag::primitive(universal::INTEGER), "signedData.version")
            .await?;
        let version = frames.take(version).await?;
        let algorithms = required(
            &mut frames,
            Tag::constructed(universal::SET),
            "signedData.digestAlgorithms",
        )
        .await?;
        let algorithms = frames.take(algorithms).await?;
        let encapsulated = required(&mut frames, sequence, ENCAPSULATED).await?;
        let encapsulated = encapsulation(&mut frames, encapsulated).await?;
        let rest = frames.take_rest("signedData.signerInfos").await?;
        let signed = signed.close(&mut frames, SIGNED).await?;
        let span = Span {
            start,
            length: frames.offset() - start,
        };
        let wrapper = wrapper.close(&mut frames, WRAPPER).await?;
        let envelope = envelope.close(&mut frames, ENVELOPE).await?;
        close(&mut frames, ENVELOPE).await?;
        frames
            .window()
            .check(bounds)
            .map_err(|error| Error::acquisition(error, ENVELOPE))?;
        Ok(Self {
            source,
            parser,
            stamp,
            span,
            envelopes: [envelope, wrapper, signed],
            version,
            algorithms,
            encapsulated,
            rest,
            page,
        })
    }

    /// Reads the held fields with the resident reader's own schema.
    ///
    /// Each call reads them again, so keep the result while it is needed.
    ///
    /// # Errors
    /// Malformed fields or refused resources.
    pub fn metadata(&self) -> crate::Result<Metadata<'_>> {
        let version = read_version(&mut self.open(&self.version, "signedData.version")?)?;
        let mut inside = self.open(&self.algorithms, "signedData.digestAlgorithms")?;
        let prefix = Prefix::read(version, &mut inside)?;
        let mut inside = self.open(
            &self.encapsulated.kind,
            "signedData.encapContentInfo.eContentType",
        )?;
        let (kind, element) = read_kind(&mut inside)?;
        let content = Content {
            kind,
            kind_encoding: element.as_bytes(),
            detached: self.encapsulated.content.is_none(),
            span: self.encapsulated.span,
        };
        let mut inside = self.open(&self.rest, "signedData.signerInfos")?;
        Metadata::read(prefix, content, &mut inside, self.span)
    }

    /// A reader of this message's session, positioned after its `SignedData`,
    /// as [`ContentInfo::read`](crate::content::ContentInfo::read) returns.
    ///
    /// # Errors
    /// The parser's own depth, work or memory ceiling.
    pub fn reader(&self) -> crate::Result<Reader<'_>> {
        // ContentInfo is the first element, its content wrapper the second
        // member, and SignedData the wrapper's first.
        self.parser
            .read_fragment(&[], self.span.end(), &[0, 1], 1)
            .map_err(|error| crate::Error::encoding(error, WRAPPER))
    }

    /// Original range of the whole `SignedData`.
    #[must_use]
    pub fn span(&self) -> Span {
        self.span
    }

    /// The attached content, or `None` when the envelope omitted `eContent`.
    ///
    /// Written empty content is a payload of no octets, not detached content.
    #[must_use]
    pub fn payload(&self) -> Option<Payload<'a, S>> {
        let carrier = self.encapsulated.content?;
        Some(Payload {
            source: self.source,
            parser: self.parser,
            stamp: self.stamp,
            carrier,
            page: self.page,
        })
    }

    /// The whole original `encapContentInfo`, content and framing included.
    ///
    /// Historical archive time-stamps cover these octets as they were written,
    /// so BER lengths and end-of-contents octets are part of them.
    #[must_use]
    pub fn encapsulated(&self) -> Original<'a, S> {
        self.original(self.encapsulated.span)
    }

    /// The whole original `ContentInfo` the source holds.
    #[must_use]
    pub fn document(&self) -> Original<'a, S> {
        self.original(Span {
            start: 0,
            length: self.stamp.length,
        })
    }

    /// One original range of [`Self::document`], or `None` outside it.
    #[must_use]
    pub fn range(&self, span: Span) -> Option<Original<'a, S>> {
        let end = span.start.checked_add(span.length)?;
        (end <= self.stamp.length).then(|| self.original(span))
    }

    /// The `ContentInfo`, its `[0]` content wrapper and the `SignedData`, from
    /// the outside in, as the document frames them.
    ///
    /// A reduced message, as RFC 4998 Appendix A covers, keeps the octets
    /// between these headers and changes only the lengths.
    #[must_use]
    pub fn envelopes(&self) -> [Envelope; 3] {
        self.envelopes
    }

    fn original(&self, span: Span) -> Original<'a, S> {
        Original {
            source: self.source,
            parser: self.parser,
            stamp: self.stamp,
            span,
            page: self.page,
        }
    }

    /// Whether [`Self::metadata`] of this very message gave `metadata`.
    ///
    /// Equal octets of another message do not count. `signerInfos` is always
    /// written and borrows the held run, so its address names the message.
    #[must_use]
    pub fn produced(&self, metadata: &Metadata<'_>) -> bool {
        self.rest
            .as_bytes()
            .as_ptr_range()
            .contains(&metadata.signer_set_element().as_bytes().as_ptr())
    }

    fn open<'m>(&'m self, held: &'m Fragment, field: &'static str) -> crate::Result<Reader<'m>> {
        held.reader(self.parser)
            .map_err(|error| crate::Error::encoding(error, field))
    }
}

/// Attached content octets, replayed from the source the message was read from.
///
/// Every pass walks the original segments again, so constructed BER content
/// needs no list of them. A pass over a source that has changed since
/// [`Message::read`] fails, and so does one that ends early.
pub struct Payload<'a, S: RangeSource> {
    source: &'a S,
    parser: &'a Parser,
    stamp: Stamp<S::Document, S::Generation>,
    carrier: Carrier,
    page: NonZeroUsize,
}

impl<S: RangeSource> Payload<'_, S> {
    pub(crate) fn stamp(&self) -> Stamp<S::Document, S::Generation> {
        self.stamp
    }

    /// Acquires in reads of at most `page` octets instead of the page the
    /// message was read with. One page is held during a pass.
    #[must_use]
    pub fn paged(self, page: NonZeroUsize) -> Self {
        Self { page, ..self }
    }

    /// How many content octets there are, without tags and lengths.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.carrier.length
    }

    /// Whether the written content is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.carrier.length == 0
    }

    /// Original range of the carrying OCTET STRING, including its framing.
    #[must_use]
    pub fn span(&self) -> Span {
        self.carrier.span
    }
}

impl<S: RangeSource> AsyncSource for Payload<'_, S> {
    type Error = Error<S::Error>;

    async fn stream<'q, W: Work + 'q, R: Receiver + 'q>(
        &'q mut self,
        receiver: &'q mut R,
        execution: &'q W,
    ) -> Result<(), Self::Error> {
        let refused = |error| Error::acquisition(error, CONTENT);
        let work = execution.execution_for(self.parser);
        let span = self.carrier.span;
        let window =
            Window::paged(self.source, self.stamp, span, work, self.page).map_err(refused)?;
        let mut frames = FrameReader::replay(window, self.parser.encoding());
        let first = frames
            .next(CONTENT)
            .await?
            .ok_or(Error::Source(InputError::Contract { range: span }))?;
        let mut segments = Segments::begin(&frames, first);
        let mut length = 0;
        while let Some(segment) = segments.next(&mut frames).await? {
            let mut offset = segment.contents.start;
            let end = segment.contents.end();
            while offset < end {
                let chunk = frames
                    .window()
                    .chunk_at(offset, end)
                    .await
                    .map_err(refused)?;
                receiver.write(chunk).map_err(Error::Receiver)?;
                offset += chunk.len() as u64;
            }
            length += segment.contents.length;
            frames.skip(segment.frame).await?;
        }
        // The framing was read once already. Another answer under one stamp
        // means the source broke its promise, not that the message is broken.
        if length != self.carrier.length || frames.offset() != span.end() {
            return Err(Error::Source(InputError::Contract { range: span }));
        }
        frames.window().check(span).map_err(refused)
    }
}

/// One original range of the message, replayed octet for octet.
///
/// Every pass is made under the stamp of [`Message::read`], so a source that
/// has changed since, or ends early, fails the pass.
pub struct Original<'a, S: RangeSource> {
    source: &'a S,
    parser: &'a Parser,
    stamp: Stamp<S::Document, S::Generation>,
    span: Span,
    page: NonZeroUsize,
}

impl<S: RangeSource> Original<'_, S> {
    /// Acquires in reads of at most `page` octets instead of the page the
    /// message was read with. One page is held during a pass.
    #[must_use]
    pub fn paged(self, page: NonZeroUsize) -> Self {
        Self { page, ..self }
    }

    /// Where the range lies in the source.
    #[must_use]
    pub fn span(&self) -> Span {
        self.span
    }
}

impl<S: RangeSource> AsyncSource for Original<'_, S> {
    type Error = Error<S::Error>;

    async fn stream<'q, W: Work + 'q, R: Receiver + 'q>(
        &'q mut self,
        receiver: &'q mut R,
        execution: &'q W,
    ) -> Result<(), Self::Error> {
        let refused = |error| Error::acquisition(error, ENVELOPE);
        let work = execution.execution_for(self.parser);
        let span = self.span;
        let window =
            Window::paged(self.source, self.stamp, span, work, self.page).map_err(refused)?;
        OriginalBytes(window).stream(receiver, execution).await
    }
}

pub(crate) struct OriginalBytes<'a, S: RangeSource>(pub(crate) Window<'a, S>);

impl<S: RangeSource> AsyncSource for OriginalBytes<'_, S> {
    type Error = Error<S::Error>;

    async fn stream<'q, W: Work + 'q, R: Receiver + 'q>(
        &'q mut self,
        receiver: &'q mut R,
        _: &'q W,
    ) -> Result<(), Self::Error> {
        let refused = |error| Error::acquisition(error, ENVELOPE);
        let window = &mut self.0;
        let span = window.bounds();
        let mut offset = span.start;
        while offset < span.end() {
            let chunk = window.chunk_at(offset, span.end()).await.map_err(refused)?;
            receiver.write(chunk).map_err(Error::Receiver)?;
            offset += chunk.len() as u64;
        }
        window.check(span).map_err(refused)
    }
}

struct Segment {
    frame: Frame,
    contents: Span,
}

/// Walks the primitive segments of one OCTET STRING in logical order.
///
/// X.690 §8.7.3 builds a constructed string from further OCTET STRINGs, which
/// may be constructed themselves. DER requires the primitive form (§10.2).
/// <https://www.itu.int/rec/T-REC-X.690-202102-I/en>
struct Segments {
    base: usize,
    first: Option<Frame>,
}

impl Segments {
    fn begin<S: RangeSource>(frames: &FrameReader<'_, S>, first: Frame) -> Self {
        Self {
            base: frames.depth(),
            first: Some(first),
        }
    }

    /// The next segment. The caller skips it before asking for another.
    async fn next<S: RangeSource>(
        &mut self,
        frames: &mut FrameReader<'_, S>,
    ) -> Result<Option<Segment>, Error<S::Error>> {
        loop {
            let frame = if let Some(first) = self.first.take() {
                first
            } else if frames.depth() == self.base {
                return Ok(None);
            } else if let Some(frame) = frames.next(CONTENT).await? {
                frame
            } else {
                frames.leave(CONTENT).await?;
                continue;
            };
            if frame.tag() == Tag::primitive(universal::OCTET_STRING)
                && let Some(contents) = frame.contents()
            {
                return Ok(Some(Segment { frame, contents }));
            }
            if frame.tag() != Tag::constructed(universal::OCTET_STRING)
                || frames.encoding() == Encoding::Der
            {
                return Err(Error::schema(
                    ErrorCode::UnexpectedTag,
                    CONTENT,
                    frame.start(),
                ));
            }
            frames.enter(frame, CONTENT)?;
        }
    }
}

fn require_signed_data(kind: &Fragment, parser: &Parser, envelope: u64) -> crate::Result<()> {
    let encoding = |error| crate::Error::encoding(error, TYPE);
    let mut reader = kind.reader(parser).map_err(encoding)?;
    let kind = reader.read_oid().map_err(encoding)?;
    reader
        .execution()
        .charge_work(kind.as_bytes().len() as u64)
        .map_err(|reason| crate::Error::resource(reason, TYPE, envelope))?;
    if kind != oid::SIGNED_DATA {
        return Err(crate::Error::schema(
            ErrorCode::UnexpectedContentType,
            TYPE,
            envelope,
        ));
    }
    Ok(())
}

/// Requires the next field to be there and to carry `tag`.
async fn required<S: RangeSource>(
    frames: &mut FrameReader<'_, S>,
    tag: Tag,
    field: &'static str,
) -> Result<Frame, Error<S::Error>> {
    match frames.next(field).await? {
        Some(frame) if frame.tag() == tag => Ok(frame),
        Some(frame) => Err(Error::schema(
            ErrorCode::UnexpectedTag,
            field,
            frame.start(),
        )),
        None => Err(Error::schema(
            ErrorCode::MissingField,
            field,
            frames.offset(),
        )),
    }
}

/// Leaves a container, refusing anything still in it.
async fn close<S: RangeSource>(
    frames: &mut FrameReader<'_, S>,
    field: &'static str,
) -> Result<(), Error<S::Error>> {
    if frames.leave(field).await? {
        return Ok(());
    }
    Err(Error::schema(
        ErrorCode::TrailingData,
        field,
        frames.offset(),
    ))
}

async fn encapsulation<S: RangeSource>(
    frames: &mut FrameReader<'_, S>,
    element: Frame,
) -> Result<Encapsulation, Error<S::Error>> {
    let start = element.start();
    frames.enter(element, ENCAPSULATED)?;
    let kind = frames
        .expect(
            Tag::primitive(universal::OID),
            "signedData.encapContentInfo.eContentType",
        )
        .await?;
    let kind = frames.take(kind).await?;
    // RFC 5652 §5.2: an absent eContent is detached content.
    // https://www.rfc-editor.org/rfc/rfc5652#section-5.2
    let content = match frames.next(ENCAPSULATED).await? {
        Some(wrapper) => Some(attached(frames, wrapper).await?),
        None => None,
    };
    close(frames, ENCAPSULATED).await?;
    Ok(Encapsulation {
        kind,
        span: Span {
            start,
            length: frames.offset() - start,
        },
        content,
    })
}

async fn attached<S: RangeSource>(
    frames: &mut FrameReader<'_, S>,
    wrapper: Frame,
) -> Result<Carrier, Error<S::Error>> {
    let start = wrapper.start();
    if wrapper.tag() != Tag::context(true, 0) {
        return Err(Error::schema(ErrorCode::UnexpectedTag, CONTENT, start));
    }
    frames.enter(wrapper, CONTENT)?;
    let octets = frames
        .next(CONTENT)
        .await?
        .ok_or_else(|| Error::schema(ErrorCode::MissingField, CONTENT, start))?;
    let start = octets.start();
    let mut segments = Segments::begin(frames, octets);
    let mut length = 0;
    while let Some(segment) = segments.next(frames).await? {
        // Disjoint parts of one source, whose own length is a u64.
        length += segment.contents.length;
        frames.skip(segment.frame).await?;
    }
    let span = Span {
        start,
        length: frames.offset() - start,
    };
    close(frames, CONTENT).await?;
    Ok(Carrier { span, length })
}
