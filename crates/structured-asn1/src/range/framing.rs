//! ASN.1 framing over an original range source, without resident contents.

use super::{InputError, RangeSource, Window};
use crate::error::Path;
use crate::memory::{Execution, OwnedVec, Work};
use crate::reader::{Header, header_at};
use crate::{Encoding, Error, ErrorCode, Length, Limit, Parser, Reader, Span, Tag};

/// One original element, known by its header alone.
///
/// Reading a frame does not move past it: hand it to [`FrameReader::enter`] or
/// [`FrameReader::skip`], or read its contents through the window first.
#[derive(Debug)]
pub struct Frame {
    tag: Tag,
    start: u64,
    contents: u64,
    length: Length,
    context: &'static str,
}

impl Frame {
    /// What kind of element this is.
    #[must_use]
    pub fn tag(&self) -> Tag {
        self.tag
    }

    /// Original offset of the element's first octet.
    #[must_use]
    pub fn start(&self) -> u64 {
        self.start
    }

    /// Original range of the contents, or `None` for the indefinite form,
    /// whose end is known only once its contents have been walked.
    #[must_use]
    pub fn contents(&self) -> Option<Span> {
        match self.length {
            Length::Definite(length) => Some(Span {
                start: self.contents,
                length,
            }),
            Length::Indefinite => None,
        }
    }
}

/// Why framing could not continue.
#[derive(Debug)]
pub enum FrameError<E> {
    /// The source failed, changed or broke its contract. A resource refusal
    /// is never reported here: it is an [`Error`] like the slice reader's.
    Input(InputError<E>),
    /// Malformed framing or refused resources, at the original offset and
    /// path, with the context the caller gave for the element concerned.
    Encoding {
        /// The same diagnostic a resident reader gives.
        source: Error,
        /// Caller context of the read that met it.
        context: &'static str,
    },
}

/// The outermost container of an unbroken run of indefinite-length ones.
/// A resident reader measures that whole run while reading this container, so
/// a fault anywhere in the run belongs to the read that opened it.
#[derive(Debug, Clone, Copy)]
struct Measured {
    start: u64,
    contents: u64,
    // Path length of the container holding this one.
    outer: usize,
    context: &'static str,
}

#[derive(Debug)]
struct Level {
    end: u64,
    // Index of the element being read here, or of the one entered from here.
    index: u32,
    // Present exactly for an indefinite-length container.
    measured: Option<Measured>,
}

/// Walks the elements of a range source in order, holding headers only.
///
/// Offsets, element paths, depth and limits are those of a resident
/// [`Reader`] over the same bytes. Indefinite-length containers are entered
/// without measuring them first, so nested ones are walked once rather than
/// once per level. Faults are therefore met in document order. An error or a
/// dropped future ends the walk: its position is no longer meaningful.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use structured_asn1::memory::{Memory, MemoryAccount};
/// use structured_asn1::range::{FrameReader, RangeSource, Slice, Window};
/// use structured_asn1::source::Snapshot;
/// use structured_asn1::{Encoding, Parser, Span};
///
/// # async fn walk() -> Option<()> {
/// let parser = Parser::der(Memory::new(Arc::new(MemoryAccount::new(8192, 8192))));
/// let source = Slice::new(&[0x30, 3, 2, 1, 7], Snapshot { document: 1, generation: 1 });
/// let bounds = Span { start: 0, length: 5 };
/// let work = parser.execution_in(parser.memory());
/// let window = Window::new(&source, source.stamp(), bounds, work).ok()?;
/// let mut frames = FrameReader::new(window, Encoding::Der);
/// let sequence = frames.next("sequence").await.ok()??;
/// frames.enter(sequence, "sequence").ok()?;
/// let number = frames.next("number").await.ok()??;
/// let number = frames.take(number).await.ok()?;
/// assert!(frames.leave("sequence").await.ok()?);
/// assert_eq!(number.reader(&parser).ok()?.read_integer().ok()?.as_u64(), Some(7));
/// # Some(())
/// # }
/// # let future = std::pin::pin!(walk());
/// # let mut context = std::task::Context::from_waker(std::task::Waker::noop());
/// # assert!(matches!(future.poll(&mut context), std::task::Poll::Ready(Some(()))));
/// ```
pub struct FrameReader<'q, S: RangeSource> {
    window: Window<'q, S>,
    encoding: Encoding,
    offset: u64,
    outer: OwnedVec<Level, Execution<'q>>,
    current: Level,
    counted: bool,
}

impl<'q, S: RangeSource> FrameReader<'q, S> {
    /// Reads the window's whole region as a sequence of elements.
    #[must_use]
    pub fn new(window: Window<'q, S>, encoding: Encoding) -> Self {
        let bounds = window.bounds();
        Self {
            encoding,
            offset: bounds.start,
            outer: window.execution().vector(),
            current: Level {
                end: bounds.end(),
                index: 0,
                measured: None,
            },
            counted: true,
            window,
        }
    }

    /// Walks framing that was already read once, for another pass over the
    /// contents. It costs work, while the element budget stays unspent.
    #[must_use]
    pub fn replay(window: Window<'q, S>, encoding: Encoding) -> Self {
        Self {
            counted: false,
            ..Self::new(window, encoding)
        }
    }

    /// Offset of the next unread octet, or of an end-of-contents marker.
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// The encoding rules this walk holds the source to.
    #[must_use]
    pub fn encoding(&self) -> Encoding {
        self.encoding
    }

    /// How many containers have been entered and not left.
    #[must_use]
    pub fn depth(&self) -> usize {
        self.outer.len()
    }

    /// The window, for reading a frame's contents before moving past it.
    pub fn window(&mut self) -> &mut Window<'q, S> {
        &mut self.window
    }

    /// Reads the next header here, or `None` at the end of this container.
    /// The position does not change.
    ///
    /// # Errors
    /// Malformed framing, refused resources or a failed source.
    pub async fn next(
        &mut self,
        context: &'static str,
    ) -> Result<Option<Frame>, FrameError<S::Error>> {
        let start = self.offset;
        let context = self
            .current
            .measured
            .map_or(context, |measured| measured.context);
        if start == self.current.end {
            return match self.current.measured {
                Some(measured) => {
                    Err(self.fail(ErrorCode::UnterminatedContents, measured.contents, context))
                }
                None => Ok(None),
            };
        }
        let header = match self.header(start).await {
            Ok(header) => header,
            Err(HeaderError::Input(error)) => return Err(input(error, context)),
            Err(HeaderError::Syntax(code, offset)) => return Err(self.fail(code, offset, context)),
        };
        let contents = start + header.len as u64;
        if header.tag.is_end_of_contents() {
            // X.690 §8.1.5: exactly two zero octets, and only where an
            // indefinite-length container is open.
            // https://www.itu.int/rec/T-REC-X.690-202102-I/en
            let Some(measured) = self
                .current
                .measured
                .filter(|_| header.len == 2 && header.length == Length::Definite(0))
            else {
                return Err(self.fail(ErrorCode::MalformedEndOfContents, start, context));
            };
            if measured.outer + 1 != self.outer.len() {
                self.admit_measured(contents)?;
            }
            return Ok(None);
        }
        let stop = match header.length {
            Length::Definite(length) => {
                if let Err(limit) = self.window.execution().budget().length(length) {
                    return Err(self.fail(ErrorCode::LimitExceeded(limit), start, context));
                }
                if length > self.current.end - contents {
                    return Err(self.fail(ErrorCode::UnexpectedEnd, start, context));
                }
                contents + length
            }
            Length::Indefinite if !header.tag.is_constructed() => {
                return Err(self.fail(ErrorCode::WrongConstruction, start, context));
            }
            Length::Indefinite => contents,
        };
        self.admit_measured(stop)?;
        Ok(Some(Frame {
            tag: header.tag,
            start,
            contents,
            length: header.length,
            context,
        }))
    }

    /// Reads the next header and requires it to carry `tag`.
    ///
    /// # Errors
    /// Another tag, the end of the container, and what [`Self::next`] refuses.
    pub async fn expect(
        &mut self,
        tag: Tag,
        context: &'static str,
    ) -> Result<Frame, FrameError<S::Error>> {
        match self.next(context).await? {
            Some(frame) if frame.tag == tag => Ok(frame),
            Some(frame) => Err(self.fail_under(ErrorCode::UnexpectedTag, frame.start, context)),
            None => Err(self.fail(ErrorCode::UnexpectedEnd, self.offset, context)),
        }
    }

    /// Descends into a constructed element just read here.
    ///
    /// # Errors
    /// A primitive element, or the depth, element or memory budget.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "a frame is spent by moving past it, so it cannot be entered twice"
    )]
    pub fn enter(
        &mut self,
        frame: Frame,
        context: &'static str,
    ) -> Result<(), FrameError<S::Error>> {
        self.count(&frame)?;
        if !frame.tag.is_constructed() {
            return Err(self.fail_under(ErrorCode::WrongConstruction, frame.start, context));
        }
        self.open(&frame, context)
    }

    /// Moves past an element just read here, without acquiring its contents
    /// beyond the headers an indefinite length requires.
    ///
    /// # Errors
    /// Malformed framing inside an indefinite length, or refused resources.
    pub async fn skip(&mut self, frame: Frame) -> Result<(), FrameError<S::Error>> {
        self.count(&frame)?;
        self.measure(frame).await
    }

    /// Leaves this container if nothing remains in it, and says whether it did.
    /// The outermost region has nothing to return to and is only checked.
    ///
    /// # Errors
    /// Malformed framing or refused resources before an end-of-contents marker.
    pub async fn leave(&mut self, context: &'static str) -> Result<bool, FrameError<S::Error>> {
        let ended = if self.current.measured.is_some() {
            self.next(context).await?.is_none()
        } else {
            self.offset == self.current.end
        };
        if ended {
            self.close(context)?;
        }
        Ok(ended)
    }

    /// Moves past an element just read here and holds its original octets.
    ///
    /// The element is charged where a [`Fragment::reader`] reads it.
    ///
    /// # Errors
    /// Malformed framing, refused resources or a failed source.
    pub async fn take(&mut self, frame: Frame) -> Result<Fragment, FrameError<S::Error>> {
        let (start, index, context) = (frame.start, self.current.index, frame.context);
        self.measure(frame).await?;
        self.fragment(start, index, context).await
    }

    /// Holds everything that remains in this container as one run.
    ///
    /// # Errors
    /// Malformed framing, refused resources or a failed source.
    pub async fn take_rest(
        &mut self,
        context: &'static str,
    ) -> Result<Fragment, FrameError<S::Error>> {
        let (start, index) = (self.offset, self.current.index);
        if self.current.measured.is_some() {
            while let Some(frame) = self.next(context).await? {
                self.measure(frame).await?;
            }
        } else {
            // The reader of the fragment checks the framing inside it.
            self.offset = self.current.end;
        }
        self.fragment(start, index, context).await
    }

    async fn fragment(
        &mut self,
        start: u64,
        index: u32,
        context: &'static str,
    ) -> Result<Fragment, FrameError<S::Error>> {
        let end = self.offset;
        let work = self.window.execution();
        let refused = |cause| FrameError::Encoding {
            source: Error::resource(cause, start),
            context,
        };
        let length = usize::try_from(end - start)
            .map_err(|_| self.fail(ErrorCode::LengthTooLarge, start, context))?;
        let mut path = work.vector();
        path.try_reserve_exact(self.outer.len()).map_err(refused)?;
        for level in &self.outer {
            path.try_push(level.index).map_err(refused)?;
        }
        let mut bytes = work.vector();
        bytes.try_reserve_exact(length).map_err(refused)?;
        let mut at = start;
        while at < end {
            let chunk = self
                .window
                .chunk_at(at, end)
                .await
                .map_err(|error| input(error, context))?;
            bytes.try_extend_from_slice(chunk).map_err(refused)?;
            at += chunk.len() as u64;
        }
        Ok(Fragment {
            bytes: bytes.into_owned(),
            path: path.into_owned(),
            start,
            index,
        })
    }

    async fn header(&mut self, start: u64) -> Result<Header, HeaderError<S::Error>> {
        let end = self.current.end;
        let work = self.window.execution();
        let read =
            |bytes: &[u8]| header_at(bytes, self.encoding, start, work.budget(), work.memory());
        let first = self
            .window
            .chunk_at(start, end)
            .await
            .map_err(HeaderError::Input)?;
        let (code, offset) = match read(first) {
            Ok(header) => return Ok(header),
            Err(refusal) => refusal,
        };
        if code != ErrorCode::UnexpectedEnd || first.len() as u64 == end - start {
            return Err(HeaderError::Syntax(code, offset));
        }
        // The header straddles two chunks. An identifier that asks for more
        // takes under 17 octets here and a length under 127, so the joined
        // copy never outgrows this buffer.
        let mut bytes = [0; 144];
        let mut used = first.len();
        bytes[..used].copy_from_slice(first);
        loop {
            let at = start + used as u64;
            let chunk = self
                .window
                .chunk_at(at, end)
                .await
                .map_err(HeaderError::Input)?;
            // One octet at a time: the length's own size is not known until
            // its first octet has been read.
            bytes[used] = chunk[0];
            used += 1;
            match read(&bytes[..used]) {
                Err((ErrorCode::UnexpectedEnd, _))
                    if used < bytes.len() && (used as u64) < end - start => {}
                Err((code, offset)) => return Err(HeaderError::Syntax(code, offset)),
                Ok(header) => return Ok(header),
            }
        }
    }

    fn count(&self, frame: &Frame) -> Result<(), FrameError<S::Error>> {
        if self.counted
            && let Err(limit) = self.window.execution().budget().element()
        {
            return Err(self.fail(ErrorCode::LimitExceeded(limit), frame.start, frame.context));
        }
        Ok(())
    }

    fn open(&mut self, frame: &Frame, context: &'static str) -> Result<(), FrameError<S::Error>> {
        let context = match frame.length {
            Length::Definite(_) => context,
            Length::Indefinite => frame.context,
        };
        let allowed = u32::try_from(self.outer.len() + 1)
            .map_err(|_| Limit::Depth)
            .and_then(|depth| self.window.execution().budget().depth(depth));
        if let Err(limit) = allowed {
            return Err(self.fail_under(ErrorCode::LimitExceeded(limit), frame.contents, context));
        }
        let inside = match frame.length {
            Length::Definite(length) => Level {
                end: frame.contents + length,
                index: 0,
                measured: None,
            },
            Length::Indefinite => Level {
                end: self.current.end,
                index: 0,
                measured: self.current.measured.or(Some(Measured {
                    start: frame.start,
                    contents: frame.contents,
                    outer: self.outer.len(),
                    context,
                })),
            },
        };
        self.outer
            .try_push(core::mem::replace(&mut self.current, inside))
            .map_err(|cause| FrameError::Encoding {
                source: Error::resource(cause, frame.start),
                context,
            })?;
        self.offset = frame.contents;
        Ok(())
    }

    fn close(&mut self, context: &'static str) -> Result<(), FrameError<S::Error>> {
        if self.current.measured.is_some() {
            self.offset += 2;
        }
        if let Some(outer) = self.outer.pop() {
            self.current = outer;
            self.advance(context)?;
        }
        Ok(())
    }

    /// Moves past an element by its length, or by walking an indefinite one.
    async fn measure(&mut self, frame: Frame) -> Result<(), FrameError<S::Error>> {
        let base = self.outer.len();
        let mut frame = frame;
        loop {
            let context = frame.context;
            if let Some(contents) = frame.contents() {
                self.offset = contents.end();
                self.advance(context)?;
            } else {
                self.open(&frame, context)?;
            }
            loop {
                if self.outer.len() == base {
                    return Ok(());
                }
                if let Some(child) = self.next(context).await? {
                    frame = child;
                    break;
                }
                self.close(context)?;
            }
        }
    }

    fn advance(&mut self, context: &'static str) -> Result<(), FrameError<S::Error>> {
        match self.current.index.checked_add(1) {
            Some(index) => {
                self.current.index = index;
                Ok(())
            }
            None => Err(self.fail(
                ErrorCode::LimitExceeded(Limit::Elements),
                self.offset,
                context,
            )),
        }
    }

    /// X.690 §§8.1.3.6 and 8.1.5: child framing is part of an indefinite
    /// container's contents, while its own marker closes them.
    /// <https://www.itu.int/rec/T-REC-X.690-202102-I/en>
    fn admit_measured(&self, stop: u64) -> Result<(), FrameError<S::Error>> {
        if let Some(measured) = self.current.measured
            && stop - measured.contents > self.window.execution().budget().element_length_limit()
        {
            return Err(self.located(
                ErrorCode::LimitExceeded(Limit::ElementLength),
                measured.start,
                &self.outer[..measured.outer],
                None,
                measured.context,
            ));
        }
        Ok(())
    }

    /// Names the container being read.
    fn fail(&self, code: ErrorCode, offset: u64, context: &'static str) -> FrameError<S::Error> {
        self.located(code, offset, &self.outer, None, context)
    }

    /// Names the element being read in that container.
    fn fail_under(
        &self,
        code: ErrorCode,
        offset: u64,
        context: &'static str,
    ) -> FrameError<S::Error> {
        self.located(code, offset, &self.outer, Some(self.current.index), context)
    }

    fn located(
        &self,
        code: ErrorCode,
        offset: u64,
        outer: &[Level],
        element: Option<u32>,
        context: &'static str,
    ) -> FrameError<S::Error> {
        let work = self.window.execution();
        let indices = outer.iter().map(|level| level.index).chain(element);
        let count = outer.len() + usize::from(element.is_some());
        let source = match Path::collect(indices, count, work.budget(), work.memory()) {
            Ok(path) => Error::new(code, offset, path),
            Err(cause) => Error::resource(cause, offset),
        };
        FrameError::Encoding { source, context }
    }
}

enum HeaderError<E> {
    Input(InputError<E>),
    Syntax(ErrorCode, u64),
}

fn input<E>(error: InputError<E>, context: &'static str) -> FrameError<E> {
    match error {
        InputError::Resource { range, cause } => FrameError::Encoding {
            source: Error::resource(cause, range.start),
            context,
        },
        error => FrameError::Input(error),
    }
}

/// Consecutive original elements held apart from the rest of their document.
#[derive(Debug)]
pub struct Fragment {
    bytes: OwnedVec<u8>,
    path: OwnedVec<u32>,
    start: u64,
    index: u32,
}

impl Fragment {
    /// Where these octets sit in the original document.
    #[must_use]
    pub fn span(&self) -> Span {
        Span {
            start: self.start,
            length: self.bytes.len() as u64,
        }
    }

    /// The held octets, exactly as the source gave them.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Reads the elements at their original offsets, depth, path and indices,
    /// as if the reader had reached them through the whole document.
    ///
    /// # Errors
    /// The parser's own depth, work or memory ceiling.
    pub fn reader<'a>(&'a self, parser: &'a Parser) -> crate::Result<Reader<'a>> {
        parser.read_fragment(&self.bytes, self.start, &self.path, self.index)
    }
}
