//! RFC4998 Appendix A: change only deleted ER attributes and containing lengths.

use super::{View, syntax};
use crate::{Error, Result, preservation::Kind};
use structured_asn1::{
    Element, Encoding, Parser, Reader, Span,
    length::DerLength,
    memory::{OwnedVec, Work},
    range::RangeSource,
};
use structured_cms::{
    ErrorCode,
    attribute::{Attribute, Placement},
    content::ContentInfo,
    signed::{
        Metadata,
        ranged::{self, Envelope, Message},
    },
    stream::{AsyncSource, Receiver, Refused, Source},
};

const FIELD: &str = "cades.evidence.object";

/// Original tag and length octets, or a definite length the deletion changed.
enum Header<B> {
    Original(B),
    Definite { tag: u8, length: DerLength },
}
/// One container around a replaced child. `B` is where its octets are kept:
/// in memory, or as a range of the source.
struct Frame<B> {
    header: Header<B>,
    prefix: B,
    suffix: B,
    indefinite: bool,
    length: u64,
}
/// The container as written: its whole range, header and contents length.
struct Written<B> {
    at: Span,
    header: B,
    header_length: u64,
    contents_length: u64,
    indefinite: bool,
}
impl<B> Frame<B> {
    fn sized(written: Written<B>, tag: u8, prefix: B, suffix: B, length: u64) -> Result<Self> {
        let (header, header_length) = if written.indefinite || length == written.contents_length {
            (Header::Original(written.header), written.header_length)
        } else {
            let length = DerLength::new(length);
            let octets = 1 + length.as_bytes().len() as u64;
            (Header::Definite { tag, length }, octets)
        };
        let total = header_length
            .checked_add(length)
            .and_then(|value| value.checked_add(if written.indefinite { 2 } else { 0 }))
            .ok_or_else(|| syntax(ErrorCode::LengthOverflow, written.at))?;
        Ok(Self {
            header,
            prefix,
            suffix,
            indefinite: written.indefinite,
            length: total,
        })
    }
}
/// The octets on either side of `inner`, and the length with `replacement`.
fn split(outer: Span, inner: Span, replacement: u64) -> Result<(Span, Span, u64)> {
    if inner.start < outer.start || inner.end() > outer.end() {
        return Err(Error::Foreign { at: inner.start });
    }
    let prefix = Span {
        start: outer.start,
        length: inner.start - outer.start,
    };
    let suffix = Span {
        start: inner.end(),
        length: outer.end() - inner.end(),
    };
    let length = prefix
        .length
        .checked_add(replacement)
        .and_then(|value| value.checked_add(suffix.length))
        .ok_or_else(|| syntax(ErrorCode::LengthOverflow, outer))?;
    Ok((prefix, suffix, length))
}
impl<'d> Frame<&'d [u8]> {
    fn written(element: Element<'d>) -> Result<Written<&'d [u8]>> {
        let contents = element.contents_span();
        let header_length = contents.start - element.span().start;
        let end = usize::try_from(header_length)
            .map_err(|_| syntax(ErrorCode::LengthOverflow, element.span()))?;
        Ok(Written {
            at: element.span(),
            header: &element.as_bytes()[..end],
            header_length,
            contents_length: contents.length,
            indefinite: element.is_indefinite(),
        })
    }
    fn body(element: Element<'d>, tag: u8, length: u64) -> Result<Self> {
        Self::sized(Self::written(element)?, tag, &[], &[], length)
    }
    fn around(element: Element<'d>, tag: u8, child: Element<'d>, replacement: u64) -> Result<Self> {
        let inner = child.span();
        let (prefix, suffix, length) = split(element.contents_span(), inner, replacement)?;
        let overflow = |_| syntax(ErrorCode::LengthOverflow, inner);
        let contents = element.contents();
        let prefix = &contents[..usize::try_from(prefix.length).map_err(overflow)?];
        let suffix =
            &contents[contents.len() - usize::try_from(suffix.length).map_err(overflow)?..];
        Self::sized(Self::written(element)?, tag, prefix, suffix, length)
    }
    fn begin<W: Work>(
        &self,
        out: &mut impl Receiver,
        work: &W,
    ) -> core::result::Result<(), ObjectError> {
        work.charge_work(1).map_err(ObjectError::Resource)?;
        match &self.header {
            Header::Original(bytes) => out.write(bytes).map_err(ObjectError::Receiver)?,
            Header::Definite { tag, length } => definite(*tag, length, out)?,
        }
        out.write(self.prefix).map_err(ObjectError::Receiver)
    }
    fn end<W: Work>(
        &self,
        out: &mut impl Receiver,
        work: &W,
    ) -> core::result::Result<(), ObjectError> {
        work.charge_work(1).map_err(ObjectError::Resource)?;
        out.write(self.suffix).map_err(ObjectError::Receiver)?;
        if self.indefinite {
            out.write(&[0, 0]).map_err(ObjectError::Receiver)?;
        }
        Ok(())
    }
}
impl Frame<Span> {
    fn around_range(envelope: Envelope, tag: u8, child: Span, replacement: u64) -> Result<Self> {
        let (prefix, suffix, length) = split(envelope.contents, child, replacement)?;
        // RFC 5652 3 and 5.1: the wrapped value and signerInfos come last, and
        // the ranged reader refused anything after them.
        // https://www.rfc-editor.org/rfc/rfc5652#section-5.1
        debug_assert_eq!(suffix.length, 0);
        let written = Written {
            at: envelope.contents,
            header: envelope.header,
            header_length: envelope.header.length,
            contents_length: envelope.contents.length,
            indefinite: envelope.indefinite,
        };
        Self::sized(written, tag, prefix, suffix, length)
    }
}

fn definite(
    tag: u8,
    length: &DerLength,
    out: &mut impl Receiver,
) -> core::result::Result<(), ObjectError> {
    out.write(&[tag]).map_err(ObjectError::Receiver)?;
    out.write(length.as_bytes()).map_err(ObjectError::Receiver)
}

/// `ContentInfo`, its wrapper and the `SignedData` around a reduced signer set.
fn enclosing_frames<'d>(
    message: &Metadata<'d>,
    content: &ContentInfo<'d>,
    envelope: Element<'d>,
    signer_set: u64,
) -> Result<[Frame<&'d [u8]>; 3]> {
    let body = Frame::around(
        *content.content(),
        0x30,
        message.signer_set_element(),
        signer_set,
    )?;
    let explicit = Frame::around(
        content.content_wrapper(),
        0xa0,
        *content.content(),
        body.length,
    )?;
    let outer = Frame::around(envelope, 0x30, content.content_wrapper(), explicit.length)?;
    Ok([outer, explicit, body])
}

/// Actual source/dispatch refusal while streaming an original CMS projection.
#[derive(Debug)]
pub enum ObjectError {
    /// Current operation refused before a source-descriptor traversal.
    Resource(structured_asn1::memory::MemoryError),
    /// The common stream guard retains the original provider/sink cause.
    Receiver(Refused),
    /// Original snapshot source/depth/current-operation refusal.
    PriorProcessing(Error),
}

/// Refusal while streaming a projection whose octets stay in a source.
#[derive(Debug)]
pub enum RangedObjectError<E> {
    /// The fields held in memory, as for a message that is held whole.
    Object(ObjectError),
    /// The source failed, changed since the message was read, or ended early.
    Message(ranged::Error<E>),
}

/// Refusal keeps current and previous document coordinates distinct.
#[derive(Debug)]
pub enum SnapshotError {
    /// Current final-message selection/placement/operation refusal.
    Current(Error),
    /// Actual previous source/query refusal, in that source's coordinates.
    Prior(Error),
    /// Unchanged fields or exact prior attributes differ between the sources.
    Changed {
        /// Current selecting proof.
        current: structured_asn1::Span,
        /// Actual earlier whole CMS input.
        prior: structured_asn1::Span,
    },
}
/// Exact earlier whole CMS coding, captured from its own existing parsed
/// message. It is not a caller-created sequence of bytes or a claimed date.
/// Binding checks every unchanged source field and prior attribute before any
/// hashing; original BER length forms can then be replayed without guessing.
pub struct CmsSnapshot<'a, 'd> {
    envelope: Element<'d>,
    message: &'a structured_cms::SignedData<'d>,
    outer: [Frame<&'d [u8]>; 3],
    signers: [Frame<&'d [u8]>; 2],
    parser: &'d Parser,
    encoding: Encoding,
    depth: u32,
}
impl<'a, 'd> CmsSnapshot<'a, 'd> {
    /// Capture the actual full original container, without another CMS parse.
    pub fn capture(
        message: &'a structured_cms::SignedData<'d>,
        envelope: Element<'d>,
        operation: &Reader<'d>,
    ) -> Result<Self> {
        let content = container(message, envelope, operation)?;
        let first = message
            .signers()
            .first()
            .ok_or_else(|| syntax(ErrorCode::MissingField, envelope.span()))?;
        let signer = if let Some(unsigned) = first.unsigned_attributes() {
            Frame::around(
                *first.element(),
                0x30,
                *unsigned.element(),
                unsigned.element().as_bytes().len() as u64,
            )?
        } else {
            let mut frame = Frame::body(
                *first.element(),
                0x30,
                first.element().contents_span().length,
            )?;
            frame.prefix = first.element().contents();
            frame
        };
        let set = Frame::around(
            message.signer_set_element(),
            0x31,
            *first.element(),
            signer.length,
        )?;
        let outer = enclosing_frames(message.metadata(), &content, envelope, set.length)?;
        Ok(Self {
            envelope,
            message,
            outer,
            signers: [set, signer],
            parser: operation.parser(),
            encoding: operation.encoding(),
            depth: operation.depth(),
        })
    }
}
struct Original<'d> {
    element: Element<'d>,
    parser: &'d Parser,
    encoding: Encoding,
    depth: u32,
}

/// The signer set without the proof and later ER attributes. Every reading of a
/// message holds these fields, so both projections share them.
struct Signers<'a, 'd> {
    frames: [Frame<&'d [u8]>; 2],
    unsigned: Option<Frame<&'d [u8]>>,
    attributes: &'a [Attribute<'d>],
    keep: OwnedVec<bool>,
    target: usize,
}
impl<'d> Signers<'_, 'd> {
    fn length(&self) -> u64 {
        self.frames[0].length
    }
    fn write<W: Work>(
        &self,
        out: &mut impl Receiver,
        work: &W,
    ) -> core::result::Result<(), ObjectError> {
        for frame in &self.frames {
            frame.begin(out, work)?;
        }
        if let Some(unsigned) = &self.unsigned {
            unsigned.begin(out, work)?;
            for (index, attribute) in self.attributes.iter().enumerate() {
                work.charge_work(1).map_err(ObjectError::Resource)?;
                if self.keep[index] {
                    out.write(attribute.as_bytes())
                        .map_err(ObjectError::Receiver)?;
                }
            }
            unsigned.end(out, work)?;
        }
        for frame in self.frames.iter().rev() {
            frame.end(out, work)?;
        }
        Ok(())
    }
    fn coverage(
        &self,
        view: &View<'_, '_, 'd>,
        operation: &Reader<'d>,
    ) -> Result<OwnedVec<structured_asn1::Span>> {
        let work = operation.execution();
        let mut ranges = work.vector();
        let message = view.prepared.document().message();
        let fields = message.fields_before_signers();
        ranges
            .try_push(fields)
            .map_err(|cause| Error::resource(cause, FIELD, fields.start))?;
        let first = message
            .signers()
            .first()
            .expect("the projection admitted the first signer");
        let source = first.fields();
        ranges
            .try_push(structured_asn1::Span {
                start: source.identity[0].span().start,
                length: source.signature[1].span().end() - source.identity[0].span().start,
            })
            .map_err(|cause| Error::resource(cause, FIELD, first.span().start))?;
        for signer in message.signers().iter().skip(1) {
            ranges
                .try_push(signer.span())
                .map_err(|cause| Error::resource(cause, FIELD, signer.span().start))?;
        }
        for (ordinal, attribute) in self.attributes.iter().enumerate() {
            work.charge_work(1)
                .map_err(|cause| Error::resource(cause, FIELD, attribute.span().start))?;
            if self.keep[ordinal] {
                ranges
                    .try_push(attribute.span())
                    .map_err(|cause| Error::resource(cause, FIELD, attribute.span().start))?;
            }
        }
        Ok(ranges.into_owned())
    }
}

/// Closed whole-`ContentInfo` input for one original internal/external ER
/// attribute. Only self/later ER attributes and their containing lengths change.
/// Other fields, signature bytes and BER indefinite framing remain original.
pub struct CmsObject<'a, 'd> {
    outer: [Frame<&'d [u8]>; 3],
    signers: Signers<'a, 'd>,
    original: Option<Original<'d>>,
}
impl<'d> CmsObject<'_, 'd> {
    /// Wire occurrence among the first signer's actual ER attributes. Full
    /// record closure still checks their proven chronology; SET order/`genTime`
    /// alone is never an authenticated ordering receipt.
    #[must_use]
    pub fn occurrence(&self) -> usize {
        self.signers.target
    }
    pub(super) fn coverage(
        &self,
        view: &View<'_, '_, 'd>,
        operation: &Reader<'d>,
    ) -> Result<OwnedVec<structured_asn1::Span>> {
        self.signers.coverage(view, operation)
    }
}
impl Source for CmsObject<'_, '_> {
    type Error = ObjectError;
    fn stream<W: Work>(
        &mut self,
        out: &mut impl Receiver,
        work: &W,
    ) -> core::result::Result<(), ObjectError> {
        if let Some(original) = &self.original {
            // Obtaining a borrowed source slice is constant work. The common
            // selected provider pays the actual byte scan during hashing.
            let origin = work
                .read_scoped_source(
                    original.parser,
                    original.element.as_bytes(),
                    original.element.span().start,
                    original.encoding,
                    original.depth,
                )
                .map_err(|cause| ObjectError::PriorProcessing(Error::encoding(cause, FIELD)))?;
            origin
                .charge(1)
                .map_err(|cause| ObjectError::PriorProcessing(Error::encoding(cause, FIELD)))?;
            return out
                .write(original.element.as_bytes())
                .map_err(ObjectError::Receiver);
        }
        for frame in &self.outer {
            frame.begin(out, work)?;
        }
        self.signers.write(out, work)?;
        for frame in self.outer.iter().rev() {
            frame.end(out, work)?;
        }
        Ok(())
    }
}
/// Nothing here suspends: the object is in memory beside a source that does.
impl AsyncSource for CmsObject<'_, '_> {
    type Error = ObjectError;
    fn stream<'q, W: Work + 'q, R: Receiver + 'q>(
        &'q mut self,
        receiver: &'q mut R,
        execution: &'q W,
    ) -> impl Future<Output = core::result::Result<(), ObjectError>> + 'q {
        core::future::ready(Source::stream(self, receiver, execution))
    }
}

/// The same input as [`CmsObject`] over a message whose content stays in its
/// source. Everything before `signerInfos` is replayed from there, under the
/// stamp of the first reading.
pub struct RangedCmsObject<'s, 'f, 'a, 'd, F: RangeSource> {
    message: &'s Message<'f, F>,
    outer: [Frame<Span>; 3],
    signers: Signers<'a, 'd>,
}
impl<'d, F: RangeSource> RangedCmsObject<'_, '_, '_, 'd, F> {
    /// What [`CmsObject::occurrence`] names.
    #[must_use]
    pub fn occurrence(&self) -> usize {
        self.signers.target
    }
    pub(super) fn coverage(
        &self,
        view: &View<'_, '_, 'd>,
        operation: &Reader<'d>,
    ) -> Result<OwnedVec<structured_asn1::Span>> {
        self.signers.coverage(view, operation)
    }
    async fn replay<W: Work, R: Receiver>(
        &self,
        span: Span,
        receiver: &mut R,
        execution: &W,
    ) -> core::result::Result<(), RangedObjectError<F::Error>> {
        if span.length == 0 {
            return Ok(());
        }
        self.message
            .range(span)
            .expect("the message's own framing lies in its document")
            .stream(receiver, execution)
            .await
            .map_err(RangedObjectError::Message)
    }
}
impl<F: RangeSource> AsyncSource for RangedCmsObject<'_, '_, '_, '_, F> {
    type Error = RangedObjectError<F::Error>;
    async fn stream<'q, W: Work + 'q, R: Receiver + 'q>(
        &'q mut self,
        receiver: &'q mut R,
        execution: &'q W,
    ) -> core::result::Result<(), Self::Error> {
        let charge = || {
            execution
                .charge_work(1)
                .map_err(|cause| RangedObjectError::Object(ObjectError::Resource(cause)))
        };
        // Headers and the octets between them adjoin, so a run of unchanged
        // ones is one pass over the source.
        let mut run = Span {
            start: 0,
            length: 0,
        };
        for frame in &self.outer {
            charge()?;
            match &frame.header {
                Header::Original(header) => {
                    if run.length == 0 {
                        run.start = header.start;
                    }
                    run.length += header.length;
                }
                Header::Definite { tag, length } => {
                    self.replay(run, receiver, execution).await?;
                    definite(*tag, length, receiver).map_err(RangedObjectError::Object)?;
                    run = Span {
                        start: frame.prefix.start,
                        length: 0,
                    };
                }
            }
            debug_assert_eq!(run.end(), frame.prefix.start);
            run.length += frame.prefix.length;
        }
        self.replay(run, receiver, execution).await?;
        self.signers
            .write(receiver, execution)
            .map_err(RangedObjectError::Object)?;
        for frame in self.outer.iter().rev() {
            charge()?;
            if frame.indefinite {
                receiver
                    .write(&[0, 0])
                    .map_err(|cause| RangedObjectError::Object(ObjectError::Receiver(cause)))?;
            }
        }
        Ok(())
    }
}

impl<'a, 'd> View<'a, '_, 'd> {
    /// Selects the actual full CMS object for RFC4998 Appendix A. The supplied
    /// `ContentInfo` must contain this SAME parsed `SignedData`, not equal bytes
    /// from another parser/model. No serialization or second CMS parse occurs.
    pub fn cms_object(
        &self,
        envelope: Element<'d>,
        operation: &Reader<'d>,
    ) -> Result<CmsObject<'a, 'd>> {
        let message = self
            .prepared
            .document()
            .require_resident(self.entry.required.property.span().start)?;
        let content = container(message, envelope, operation)?;
        let signers = self.reduced_signers(operation)?;
        let outer = enclosing_frames(message.metadata(), &content, envelope, signers.length())?;
        Ok(CmsObject {
            outer,
            signers,
            original: None,
        })
    }

    /// Selects the same object over a message whose content stays in its
    /// source. `message` must be the one this preparation was read from.
    pub fn cms_object_ranged<'s, 'f, F: RangeSource>(
        &self,
        message: &'s Message<'f, F>,
        operation: &Reader<'d>,
    ) -> Result<RangedCmsObject<'s, 'f, 'a, 'd, F>> {
        let metadata = self.prepared.document().message();
        if !message.produced(metadata) {
            return Err(Error::Foreign {
                at: metadata.span().start,
            });
        }
        let signers = self.reduced_signers(operation)?;
        let [outer, explicit, body] = message.envelopes();
        let set = metadata.signer_set_element().span();
        let inner = Frame::around_range(body, 0x30, set, signers.length())?;
        let wrapper = Frame::around_range(explicit, 0xa0, message.span(), inner.length)?;
        // The wrapper's own range ends where the document's contents do.
        let replaced = Span {
            start: explicit.header.start,
            length: outer.contents.end() - explicit.header.start,
        };
        let whole = Frame::around_range(outer, 0x30, replaced, wrapper.length)?;
        Ok(RangedCmsObject {
            message,
            outer: [whole, wrapper, inner],
            signers,
        })
    }

    /// Removes this proof and every later ER attribute from the first signer.
    fn reduced_signers(&self, operation: &Reader<'d>) -> Result<Signers<'a, 'd>> {
        let required = self.entry.required;
        let message = self.prepared.document().message();
        message.require_session(operation, FIELD)?;
        operation
            .charge(12)
            .map_err(|cause| Error::encoding(cause, FIELD))?;
        if required.placement != Placement::Unsigned
            || !matches!(
                required.kind,
                Kind::EvidenceRecordInternal | Kind::EvidenceRecordExternal
            )
        {
            return Err(Error::Foreign {
                at: required.property.span().start,
            });
        }
        let first = message
            .signers()
            .first()
            .ok_or_else(|| syntax(ErrorCode::MissingField, message.span()))?;
        if first.span() != required.signature.span() {
            return Err(Error::Foreign {
                at: required.signature.span().start,
            });
        }
        let unsigned = first
            .unsigned_attributes()
            .ok_or_else(|| syntax(ErrorCode::MissingField, first.span()))?;
        let work = operation.execution();
        let mut keep = work.vector();
        keep.try_reserve_exact(unsigned.items().len())
            .map_err(|cause| Error::resource(cause, FIELD, unsigned.element().span().start))?;
        let mut target = None;
        let mut occurrence = 0;
        let mut retained = 0u64;
        for attribute in unsigned.items() {
            work.charge_work(1 + attribute.kind().as_bytes().len().min(11) as u64)
                .map_err(|cause| Error::resource(cause, FIELD, attribute.span().start))?;
            let evidence = matches!(
                Kind::from_oid(attribute.kind()),
                Some(Kind::EvidenceRecordInternal | Kind::EvidenceRecordExternal)
            );
            if evidence && attribute.values().len() != 1 {
                return Err(syntax(ErrorCode::AttributeCardinality, attribute.span()));
            }
            if attribute.span() == required.property.span() {
                target = Some(occurrence);
            }
            let selected = !evidence || target.is_none();
            if selected {
                retained = retained
                    .checked_add(attribute.as_bytes().len() as u64)
                    .ok_or_else(|| syntax(ErrorCode::LengthOverflow, attribute.span()))?;
            }
            keep.try_push(selected)
                .map_err(|cause| Error::resource(cause, FIELD, attribute.span().start))?;
            if evidence {
                occurrence += 1;
            }
        }
        let target = target.ok_or(Error::Foreign {
            at: required.property.span().start,
        })?;
        let modified = if retained == 0 {
            None
        } else {
            Some(Frame::body(*unsigned.element(), 0xa1, retained)?)
        };
        let signer = Frame::around(
            *first.element(),
            0x30,
            *unsigned.element(),
            modified.as_ref().map_or(0, |frame| frame.length),
        )?;
        let set = Frame::around(
            message.signer_set_element(),
            0x31,
            *first.element(),
            signer.length,
        )?;
        Ok(Signers {
            frames: [set, signer],
            unsigned: modified,
            attributes: unsigned.items(),
            keep: keep.into_owned(),
            target,
        })
    }

    /// Replay a genuine earlier whole CMS encoding. Only enclosing length
    /// spellings may differ from the final-message projection; all original
    /// signed fields, material, parallel signers and retained attributes must
    /// match exactly before a digest/provider/source callback is started.
    pub fn cms_object_snapshot(
        &self,
        envelope: Element<'d>,
        snapshot: &CmsSnapshot<'_, 'd>,
        operation: &Reader<'d>,
    ) -> core::result::Result<CmsObject<'a, 'd>, SnapshotError> {
        let mut selected = self
            .cms_object(envelope, operation)
            .map_err(SnapshotError::Current)?;
        let current = operation.execution();
        let origin = current
            .read_scoped_source(
                snapshot.parser,
                snapshot.envelope.as_bytes(),
                snapshot.envelope.span().start,
                snapshot.encoding,
                snapshot.depth,
            )
            .map_err(|cause| SnapshotError::Prior(Error::encoding(cause, FIELD)))?;
        let work = origin.execution();
        let current = self.required().property.span();
        let prior_span = snapshot.envelope.span();
        let changed = || SnapshotError::Changed {
            current,
            prior: prior_span,
        };
        let at = prior_span.start;
        let actual = selected.outer.iter().chain(&selected.signers.frames);
        for (actual, prior) in actual.zip(snapshot.outer.iter().chain(&snapshot.signers)) {
            if !same(actual.prefix, prior.prefix, &work, at).map_err(SnapshotError::Prior)?
                || !same(actual.suffix, prior.suffix, &work, at).map_err(SnapshotError::Prior)?
            {
                return Err(changed());
            }
        }
        let prior = snapshot.message.signers()[0]
            .unsigned_attributes()
            .map_or(&[][..], |attributes| attributes.items());
        let mut next = 0;
        for (ordinal, attribute) in selected.signers.attributes.iter().enumerate() {
            work.charge_work(1)
                .map_err(|cause| SnapshotError::Prior(Error::resource(cause, FIELD, at)))?;
            if !selected.signers.keep[ordinal] {
                continue;
            }
            let previous = prior.get(next).ok_or_else(changed)?;
            if !same(attribute.as_bytes(), previous.as_bytes(), &work, at)
                .map_err(SnapshotError::Prior)?
            {
                return Err(changed());
            }
            next += 1;
        }
        if next != prior.len() {
            return Err(changed());
        }
        selected.original = Some(Original {
            element: snapshot.envelope,
            parser: snapshot.parser,
            encoding: snapshot.encoding,
            depth: snapshot.depth,
        });
        Ok(selected)
    }
}

fn same<W: Work>(left: &[u8], right: &[u8], work: &W, at: u64) -> Result<bool> {
    work.charge_work(1)
        .map_err(|cause| Error::resource(cause, FIELD, at))?;
    if left.len() != right.len() {
        return Ok(false);
    }
    work.charge_work(left.len() as u64)
        .map_err(|cause| Error::resource(cause, FIELD, at))?;
    Ok(left == right)
}
fn container<'d>(
    message: &structured_cms::SignedData<'d>,
    envelope: Element<'d>,
    operation: &Reader<'d>,
) -> Result<ContentInfo<'d>> {
    message.require_session(operation, FIELD)?;
    let (content, _) = ContentInfo::read_element(operation, &envelope)?;
    operation
        .charge(1 + content.kind().as_bytes().len() as u64)
        .map_err(|cause| Error::encoding(cause, FIELD))?;
    if content.kind() != structured_cms::oid::SIGNED_DATA {
        return Err(syntax(ErrorCode::UnexpectedContentType, envelope.span()));
    }
    if content.content().span() != message.span()
        || !core::ptr::eq(
            content.content().as_bytes().as_ptr(),
            message.as_bytes().as_ptr(),
        )
    {
        return Err(Error::Foreign {
            at: envelope.span().start,
        });
    }
    Ok(content)
}
