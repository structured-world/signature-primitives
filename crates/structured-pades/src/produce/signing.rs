//! Finalize the append-only layout before any signing or TSA operation.
use super::{
    Error, PdfSigner, check,
    layout::{Id, Layout, Object, fixed},
    point,
};
use crate::{
    date::Date,
    document::{Document, Graph},
    fields::Fields,
    permissions::Permission,
    range::RangeSource,
    signature::{Coverage, CoveredError},
};
use structured_asn1::{
    Reader, Span,
    memory::{Execution, Work},
};
use structured_cms::{
    produce::{Prepared, Timestamp},
    provider::SignatureProvider,
    stream::{AsyncSource, Receiver},
};
use structured_pkix::{
    AlgorithmIdentifier, Certificate, algorithm::digest::AsnDigest, temporal::LeapTable,
};

/// New signature placement. A matching existing empty signature field is
/// filled in place. Otherwise a new, invisible top-level field is introduced.
pub struct SignatureOptions<'a> {
    /// Decoded fully qualified existing field or a new top-level name
    /// containing only ASCII letters, digits, underscores and hyphens.
    pub field: &'a str,
    /// Explicit UTC PDF date string including the D: prefix.
    pub claimed_time: &'a [u8],
    /// Maximum DER octets of the completed signature.
    pub reserve: usize,
}

/// Document timestamp placement and live request parameters.
pub struct TimestampOptions<'a> {
    /// New, unique top-level field name.
    pub field: &'a str,
    /// Reserved DER octets, before hexadecimal expansion.
    pub reserve: usize,
    /// Original timestamp imprint algorithm.
    pub algorithm: AlgorithmIdentifier<'a>,
    /// Fresh caller-generated nonce, unsigned magnitude.
    pub nonce: &'a [u8],
}

struct Draft<'q, 's, S: RangeSource> {
    layout: Layout<'q, 's, S>,
    start: usize,
    reserved: usize,
    ranges: [Span; 2],
}

impl<S: RangeSource> AsyncSource for Draft<'_, '_, S> {
    type Error = CoveredError<S::Error>;
    async fn stream<'q, W: Work + 'q, R: Receiver + 'q>(
        &'q mut self,
        receiver: &'q mut R,
        execution: &'q W,
    ) -> Result<(), Self::Error> {
        let doc = self.layout.doc;
        let work = self.layout.work;
        let reader = &mut self.layout.reader;
        let mut at = 0;
        while at < doc.stamp.length {
            let bytes = reader
                .chunk_at(at, doc.stamp.length)
                .await
                .map_err(CoveredError::Input)?;
            receiver.write(bytes).map_err(CoveredError::Receiver)?;
            at += bytes.len() as u64;
        }
        let end = self.start + 2 * self.reserved + 1;
        for bytes in [
            &self.layout.bytes[..self.start - 1],
            &self.layout.bytes[end..],
        ] {
            execution.charge_work(1).map_err(|cause| {
                CoveredError::Input(crate::range::InputError::Resource {
                    location: point(doc),
                    cause,
                })
            })?;
            receiver.write(bytes).map_err(CoveredError::Receiver)?;
        }
        doc.check(&work, point(doc)).map_err(CoveredError::Input)
    }
}

impl<S: RangeSource> Draft<'_, '_, S> {
    fn finish<P>(mut self, der: &[u8]) -> super::Output<S, P> {
        self.layout.write_contents(self.start, self.reserved, der)?;
        self.layout.complete(Some(self.ranges), Some(der.len()))
    }
}

/// A fixed PDF revision and the single detached CMS signing challenge.
pub struct PendingSignature<'q, 's, 'a, S: RangeSource> {
    draft: Draft<'q, 's, S>,
    cms: Prepared<'a, Execution<'q>>,
}

impl<S: RangeSource> PendingSignature<'_, '_, '_, S> {
    /// Exact universal DER SET supplied to the signing key.
    #[must_use]
    pub fn signing_input(&self) -> &[u8] {
        self.cms.signing_input()
    }
    /// Exact original and incremental byte ranges.
    #[must_use]
    pub fn byte_range(&self) -> [Span; 2] {
        self.draft.ranges
    }
    /// Verify the actual response before writing the reserved Contents.
    pub fn finish<P, E>(
        mut self,
        provider: &P,
        parent: &Reader<'_>,
        signature: &[u8],
    ) -> super::Output<S, E>
    where
        P: for<'scope> SignatureProvider<'scope, Error = E>,
    {
        check(self.draft.layout.doc, &self.draft.layout.work)?;
        // The excluded Contents region doubles as the DER destination. Expand
        // backwards so that every unread octet survives until its own turn.
        let draft = &mut self.draft;
        let start = draft.start;
        let reserved = draft.reserved;
        let output = &mut draft.layout.bytes[start..start + 2 * reserved];
        let len = self
            .cms
            .finish_into(provider, parent, signature, &mut output[..reserved])
            .map_err(|error| match error {
                structured_cms::produce::FinishError::Assembly(
                    structured_cms::produce::AssemblyError::ShortBuffer { required },
                ) => Error::ShortContents { reserved, required },
                other => Error::Signature(other),
            })?;
        draft.layout.work.charge_work(2 * len as u64)?;
        for i in (0..len).rev() {
            let pair = super::layout::hex(output[i]);
            output[2 * i..2 * i + 2].copy_from_slice(&pair);
        }
        self.draft
            .layout
            .complete(Some(self.draft.ranges), Some(len))
    }
}

/// A document timestamp request tied to the exact pending PDF revision.
pub struct PendingTimestamp<'q, 's, 'a, 'p, S: RangeSource, P: AsnDigest<'p>> {
    draft: Draft<'q, 's, S>,
    pending: Timestamp<'q, 'a, 'p, P>,
}

impl<'p, S: RangeSource, P: AsnDigest<'p>> PendingTimestamp<'_, '_, '_, 'p, S, P> {
    /// Exact DER request for the TSA.
    #[must_use]
    pub fn request(&self) -> &[u8] {
        self.pending.request()
    }
    /// Exact original and incremental byte ranges.
    #[must_use]
    pub fn byte_range(&self) -> [Span; 2] {
        self.draft.ranges
    }
}

impl<S: RangeSource, P, E> PendingTimestamp<'_, '_, '_, '_, S, P>
where
    P: for<'scope> SignatureProvider<'scope, Error = E>,
{
    /// Validate the original TSA response and embed only its token DER.
    pub fn finish(
        self,
        response: &structured_cms::timestamp::Response<'_>,
        certificate: &Certificate<'_>,
        utc: &LeapTable<'_>,
    ) -> super::Output<S, E> {
        check(self.draft.layout.doc, &self.draft.layout.work)?;
        let der = self
            .pending
            .check(response, certificate, utc)
            .map_err(Error::Response)?;
        self.draft.finish(der)
    }
}

impl<'s, S: RangeSource> Document<'s, S> {
    /// Prepare a detached `PAdES` signature over the final `ByteRange`. The
    /// original document is streamed, including any earlier signed updates.
    pub async fn prepare_signature<'q, 'a, 'p, P: AsnDigest<'p>, W: Work>(
        &'q self,
        options: SignatureOptions<'_>,
        signer: PdfSigner<'a>,
        provider: &'p P,
        operation: &'q W,
    ) -> Result<PendingSignature<'q, 's, 'a, S>, Error<S::Error, P::Error>> {
        let work = self.session.query(operation);
        let date = Date::read(options.claimed_time, point(self), &work)?;
        if date.offset_minutes() != 0 || !date.has_explicit_zone() || date.components() != 6 {
            return Err(Error::Placement);
        }
        let mut draft = self
            .draft(
                options.field,
                options.reserve,
                Some(options.claimed_time),
                work,
            )
            .await?;
        let cms = structured_cms::produce::prepare_pdf(signer, &mut draft, provider, &work)
            .await
            .map_err(Error::Cms)?;
        check(self, &work)?;
        Ok(PendingSignature { draft, cms })
    }

    /// Prepare a document timestamp after the signatures and validation
    /// material selected by the caller. Repeat against the next snapshot
    /// to renew the previous timestamp without rewriting its signed bytes.
    /// The algorithm and its reader must belong to this PDF session.
    pub async fn prepare_timestamp<'q, 'a, 'p, P: AsnDigest<'p>>(
        &'q self,
        options: TimestampOptions<'a>,
        provider: &'p P,
        parent: &'q Reader<'a>,
    ) -> Result<PendingTimestamp<'q, 's, 'a, 'p, S, P>, Error<S::Error, P::Error>> {
        if !self.session.owns(parent) || !options.algorithm.same_session(parent) {
            return Err(Error::Placement);
        }
        let mut draft = self
            .draft(options.field, options.reserve, None, parent.execution())
            .await?;
        let pending = Timestamp::prepare(
            parent,
            provider,
            options.algorithm,
            options.nonce,
            &mut draft,
        )
        .await
        .map_err(Error::Timestamp)?;
        check(self, &draft.layout.work)?;
        Ok(PendingTimestamp { draft, pending })
    }

    async fn draft<'q, P>(
        &'q self,
        name: &str,
        reserve: usize,
        date: Option<&[u8]>,
        work: Execution<'q>,
    ) -> Result<Draft<'q, 's, S>, Error<S::Error, P>> {
        if reserve == 0 || name.is_empty() {
            return Err(Error::Placement);
        }
        work.charge_work(1 + name.len() as u64)?;
        let revision = self.revisions() - 1;
        let graph = self.graph(revision, &work).await?;
        let fields = self.fields(&graph, &work).await?;
        let existing = fields.get(name, &work)?;
        if date.is_none() && existing.is_some() {
            return Err(Error::Placement);
        }
        if existing.is_none() && !valid_new_name(name) {
            return Err(Error::Placement);
        }
        self.permits(&graph, &fields, name, date.is_none(), &work)
            .await?;
        let mut layout = Layout::new(self, work, graph.root().identity())?;
        let signature = layout.next()?;
        let lock = if let Some(index) = existing {
            place_existing(&mut layout, &fields, index, signature).await?
        } else {
            add_field(&mut layout, &graph, name, signature).await?;
            None
        };
        layout.start(signature)?;
        if let Some(time) = date {
            layout.put(
                b"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /M (",
            )?;
            layout.put(time)?;
            layout.put(b")")?;
            if let Some(lock) = lock {
                write_lock(&mut layout, lock, graph.root().identity()).await?;
            }
        } else {
            layout.put(
                b"<< /Type /DocTimeStamp /Filter /Adobe.PPKLite /SubFilter /ETSI.RFC3161 /V 0",
            )?;
        }
        layout.put(b" /ByteRange [0 ")?;
        let at = layout.bytes.len();
        layout
            .put(b"00000000000000000000 00000000000000000000 00000000000000000000] /Contents <")?;
        let start = layout.bytes.len();
        let size = reserve
            .checked_mul(2)
            .ok_or(structured_asn1::memory::MemoryError::CapacityOverflow)?;
        layout.reserve_contents(size)?;
        let block = [b'0'; 1024];
        for _ in 0..size / block.len() {
            layout.put(&block)?;
        }
        layout.put(&block[..size % block.len()])?;
        layout.put(b"> >>")?;
        layout.end()?;
        layout.close().await?;
        let first = self.stamp.length + start as u64 - 1;
        let second = first + size as u64 + 2;
        let last = layout.offset()?;
        let ranges = [
            Span {
                start: 0,
                length: first,
            },
            Span {
                start: second,
                length: last - second,
            },
        ];
        work.charge_work(60)?;
        for (i, n) in [first, second, last - second].into_iter().enumerate() {
            let pos = at + 21 * i;
            layout.bytes[pos..pos + 20].copy_from_slice(&fixed::<20>(n).ok_or(Error::Unsupported)?);
        }
        Ok(Draft {
            layout,
            start,
            reserved: reserve,
            ranges,
        })
    }

    async fn permits<P>(
        &self,
        graph: &Graph<'s, S::Document, S::Generation>,
        fields: &Fields<'_, 's, S::Document, S::Generation>,
        name: &str,
        timestamp: bool,
        work: &impl Work,
    ) -> Result<(), Error<S::Error, P>> {
        let catalogue = self.catalogue(work).await?;
        if !catalogue.failures().is_empty() {
            return Err(Error::Placement);
        }
        let mut signed = false;
        for i in 0..catalogue.len() {
            work.charge_work(1)?;
            let signature = catalogue.get(i).ok_or(Error::Placement)?;
            let Coverage::Revision(revision) = signature.coverage() else {
                return Err(Error::Placement);
            };
            if !signature.is_document_timestamp() {
                signed = true;
            }
            // Both DocMDP and FieldMDP come from the original Reference
            // array. Without it there is no historical graph to inspect.
            if crate::model::get(
                &signature.owner().value.arena,
                signature.node(),
                b"Reference",
                work,
            )?
            .is_none()
            {
                continue;
            }
            let original;
            let source = if revision == graph.revision() {
                graph
            } else {
                original = self.graph(revision, work).await?;
                &original
            };
            let transforms = self.transforms(signature, source, work).await?;
            // EN 319 142-1 §5.4.3 exempts document timestamps from DocMDP.
            // https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.02.01_60/en_31914201v010201p.pdf
            // ISO 32000-1 §12.8.2 Table 256 still applies to the field value.
            if transforms.has_unsupported_transform()
                || !timestamp && transforms.permission() == Some(Permission::NoChanges)
            {
                return Err(Error::Permission);
            }
            for lock in transforms.locks() {
                if lock.protects(name, work)? {
                    return Err(Error::Permission);
                }
            }
            if revision != graph.revision()
                && (transforms.permission().is_some() || !transforms.locks().is_empty())
            {
                let before = self.fields(source, work).await?;
                let assessment = self
                    .inspect_permissions(signature, &before, fields, work)
                    .await
                    .map_err(Error::Assessment)?;
                if assessment.outcome() != crate::permissions::Outcome::Permitted {
                    return Err(Error::Permission);
                }
            }
        }
        if timestamp && !signed {
            return Err(Error::Placement);
        }
        Ok(())
    }
}

async fn place_existing<'g, 's, S: RangeSource, P>(
    layout: &mut Layout<'_, 's, S>,
    fields: &Fields<'g, 's, S::Document, S::Generation>,
    index: usize,
    signature: Id,
) -> Result<Option<Object<'g, 's, S>>, Error<S::Error, P>> {
    let field = &fields.values()[index];
    // Writing V on a group would also change inheriting children
    // outside the single field checked against FieldMDP.
    let work = layout.work;
    if !field.terminal || !field.is_signature() || fields.value(index, &work)?.is_some() {
        return Err(Error::Placement);
    }
    let object = field.object();
    let lock = field_constraints::<S, P>(object, &work)?;
    if object.graph.nodes[object.owner]
        .reading
        .as_ref()
        .is_none_or(|r| r.value.root.0 != object.node.0)
    {
        return Err(Error::Unsupported);
    }
    layout.start(object.identity())?;
    layout.dictionary(object, &[b"V"]).await?;
    layout.put(b" /V ")?;
    layout.reference(signature)?;
    layout.put(b" >>")?;
    layout.end()?;
    Ok(lock)
}

// ISO 32000-1 Tables 232-234. Mandatory seed constraints require a
// supported signing profile. Never silently discard them.
fn field_constraints<'g, 's, S: RangeSource, P>(
    field: Object<'g, 's, S>,
    work: &impl Work,
) -> Result<Option<Object<'g, 's, S>>, Error<S::Error, P>> {
    if let Some(seed) = field.direct().get(b"SV", work)? {
        if seed.reference().is_none() {
            return Err(Error::Placement);
        }
        let seed = field.get(b"SV", work)?.ok_or(Error::Placement)?;
        if seed.direct().kind() != crate::object::Type::Dictionary
            || !seed.direct().owner.faults().is_empty()
            || seed
                .get(b"Ff", work)?
                .map(|v| v.direct().unsigned(work))
                .transpose()?
                .unwrap_or(0)
                != 0
        {
            return Err(Error::Unsupported);
        }
        if let Some(kind) = seed.get(b"Type", work)?
            && !kind.direct().name_equals(b"SV", work)?
        {
            return Err(Error::Placement);
        }
    }
    let Some(value) = field.direct().get(b"Lock", work)? else {
        return Ok(None);
    };
    if value.reference().is_none() {
        return Err(Error::Placement);
    }
    let lock = field.get(b"Lock", work)?.ok_or(Error::Placement)?;
    if lock.direct().kind() != crate::object::Type::Dictionary
        || !lock.direct().owner.faults().is_empty()
    {
        return Err(Error::Placement);
    }
    if let Some(kind) = lock.get(b"Type", work)?
        && !kind.direct().name_equals(b"SigFieldLock", work)?
    {
        return Err(Error::Placement);
    }
    if lock.get(b"P", work)?.is_some() {
        return Err(Error::Unsupported);
    }
    Ok(Some(lock))
}

// ISO 32000-1 §12.8.2.4, Tables 233 and 256. Emit direct transform
// parameters and the original catalog reference before fixing ByteRange.
// https://opensource.adobe.com/dc-acrobat-sdk-docs/pdfstandards/PDF32000_2008.pdf
async fn write_lock<'s, S: RangeSource, P>(
    layout: &mut Layout<'_, 's, S>,
    lock: Object<'_, 's, S>,
    root: Id,
) -> Result<(), Error<S::Error, P>> {
    let work = layout.work;
    let action = lock
        .get(b"Action", &work)?
        .ok_or(Error::Placement)?
        .direct();
    let fields = lock.get(b"Fields", &work)?;
    layout.put(b" /Reference [<< /Type /SigRef /TransformMethod /FieldMDP /Data ")?;
    layout.reference(root)?;
    layout.put(b" /TransformParams << /Type /TransformParams /V /1.2 /Action ")?;
    if action.name_equals(b"All", &work)? {
        layout.put(b"/All")?;
    } else {
        if action.name_equals(b"Include", &work)? {
            layout.put(b"/Include")?;
        } else if action.name_equals(b"Exclude", &work)? {
            layout.put(b"/Exclude")?;
        } else {
            return Err(Error::Placement);
        }
        let fields = fields.ok_or(Error::Placement)?;
        if fields.direct().kind() != crate::object::Type::Array {
            return Err(Error::Placement);
        }
        layout.put(b" /Fields [")?;
        for item in fields.members(&work).ok_or(Error::Placement)? {
            let item = item?.resolved(&work)?.ok_or(Error::Placement)?;
            let node = item.direct();
            if node.kind() != crate::object::Type::String {
                return Err(Error::Placement);
            }
            let reading = item.graph.nodes[item.owner]
                .reading
                .as_ref()
                .ok_or(Error::Placement)?;
            let decoded = item.graph.decoded(item.owner);
            let bytes = layout
                .doc
                .string_in(reading, decoded, item.node, usize::MAX, &work)
                .await?;
            crate::text::read(&bytes, node.location(), &work)?;
            layout.copy(node.location(), decoded).await?;
            layout.put(b" ")?;
        }
        layout.put(b"]")?;
    }
    layout.put(b" >> >>]")?;
    Ok(())
}

// ISO 32000-1 §§7.9.2.2, 12.7.3.2. The index decodes existing
// names. Only a new top-level name is emitted as a PDF literal.
fn valid_new_name(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

async fn add_field<'s, S: RangeSource, P>(
    layout: &mut Layout<'_, 's, S>,
    graph: &Graph<'s, S::Document, S::Generation>,
    name: &str,
    signature: Id,
) -> Result<(), Error<S::Error, P>> {
    let root = graph.root();
    let form = root.get(b"AcroForm", &layout.work)?;
    let fields = if let Some(form) = form {
        form.get(b"Fields", &layout.work)?
    } else {
        None
    };
    let form_id = if let Some(form) = form.filter(|v| v.owner != root.owner) {
        form.identity()
    } else {
        layout.next()?
    };
    let field = layout.next()?;
    layout.start(field)?;
    layout.put(b"<< /FT /Sig /T (")?;
    layout.put(name.as_bytes())?;
    layout.put(b") /V ")?;
    layout.reference(signature)?;
    layout.put(b" >>")?;
    layout.end()?;
    layout.start(form_id)?;
    if let Some(form) = form {
        if form.get(b"XFA", &layout.work)?.is_some() {
            return Err(Error::Unsupported);
        }
        layout.dictionary(form, &[b"Fields", b"SigFlags"]).await?;
    } else {
        layout.put(b"<<")?;
    }
    layout.put(b" /SigFlags 3 /Fields [")?;
    if let Some(array) = fields {
        layout.array_body(array).await?;
        layout.put(b" ")?;
    }
    layout.reference(field)?;
    layout.put(b"] >>")?;
    layout.end()?;
    if form.is_none_or(|v| v.owner == root.owner) {
        layout.start(root.identity())?;
        layout.dictionary(root, &[b"AcroForm"]).await?;
        layout.put(b" /AcroForm ")?;
        layout.reference(form_id)?;
        layout.put(b" >>")?;
        layout.end()?;
    }
    Ok(())
}
