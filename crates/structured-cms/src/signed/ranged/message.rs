//! Original CMS envelope and bounded metadata acquisition.

use super::{Error, Payload};
use crate::oid;
use crate::signed::{self, CertificateChoice};
use crate::signer::SignerInfo;
use structured_asn1::{Element, Oid, Reader};
use structured_asn1::{
    Encoding, ErrorCode, Length, Parser, Span, Tag,
    memory::{OwnedVec, Work},
    range::{Frame, RangeSource, Window},
    universal,
};
use structured_pkix::{AlgorithmIdentifier, Certificate};

struct Parent {
    end: u64,
    indefinite: bool,
}

impl Parent {
    fn open<E>(frame: Frame, tag: Tag, end: u64) -> Result<Self, Error<E>> {
        if frame.tag != tag {
            return Err(Error::Content(ErrorCode::UnexpectedTag, frame.header.start));
        }
        Ok(match frame.length {
            Length::Definite(length) => Self {
                end: frame.header.end() + length,
                indefinite: false,
            },
            Length::Indefinite => Self {
                end,
                indefinite: true,
            },
        })
    }

    async fn close<S: RangeSource>(
        &self,
        window: &mut Window<'_, S>,
        offset: u64,
        encoding: Encoding,
        depth: u32,
    ) -> Result<u64, Error<S::Error>> {
        if self.indefinite {
            let marker = window
                .frame(offset, self.end, encoding, depth)
                .await
                .map_err(Error::Frame)?;
            if marker.tag.is_end_of_contents() {
                return Ok(marker.header.end());
            }
        } else if offset == self.end {
            return Ok(offset);
        }
        Err(Error::Content(ErrorCode::UnexpectedTag, offset))
    }
}

struct Encapsulation<'a, S: RangeSource> {
    kind: Field,
    payload: Option<Payload<'a, S>>,
    content: Span,
}

async fn encapsulation<'a, S: RangeSource>(
    source: &'a S,
    parser: &'a Parser,
    window: &mut Window<'_, S>,
    encap: Frame,
    end: u64,
    encoding: Encoding,
) -> Result<Encapsulation<'a, S>, Error<S::Error>> {
    let info = Parent::open(encap, Tag::constructed(universal::SEQUENCE), end)?;
    let kind = window
        .frame(encap.header.end(), info.end, encoding, 4)
        .await
        .map_err(Error::Frame)?;
    if kind.tag != Tag::primitive(universal::OID) {
        return Err(Error::Content(ErrorCode::UnexpectedTag, kind.header.start));
    }
    let kind = field(window, kind, info.end, encoding, 4).await?;
    let mut offset = kind.start + kind.bytes.len() as u64;
    let payload = if offset == info.end {
        None
    } else {
        let wrapper = window
            .frame(offset, info.end, encoding, 4)
            .await
            .map_err(Error::Frame)?;
        if wrapper.tag.is_end_of_contents() && info.indefinite {
            None
        } else {
            let inner = Parent::open(wrapper, Tag::context(true, 0), info.end)?;
            let start = wrapper.header.end();
            let value = Payload::scan(
                source,
                parser,
                window,
                Span {
                    start,
                    length: inner.end - start,
                },
                encoding,
                5,
            )
            .await?;
            offset = inner
                .close(window, value.carrier().end(), encoding, 5)
                .await?;
            Some(value)
        }
    };
    offset = info.close(window, offset, encoding, 4).await?;
    let content = Span {
        start: encap.header.start,
        length: offset - encap.header.start,
    };
    Ok(Encapsulation {
        kind,
        payload,
        content,
    })
}

async fn trailing_fields<S: RangeSource>(
    window: &mut Window<'_, S>,
    mut offset: u64,
    data: &Parent,
    encoding: Encoding,
) -> Result<(OwnedVec<Field>, u64), Error<S::Error>> {
    let mut suffix = window.execution().vector();
    loop {
        let next = window
            .frame(offset, data.end, encoding, 3)
            .await
            .map_err(Error::Frame)?;
        let last = next.tag == Tag::constructed(universal::SET);
        if !last && next.tag != Tag::context(true, 0) && next.tag != Tag::context(true, 1) {
            return Err(Error::Content(ErrorCode::UnexpectedTag, offset));
        }
        if suffix.len() >= 3 {
            return Err(Error::Content(ErrorCode::UnexpectedTag, offset));
        }
        let value = field(window, next, data.end, encoding, 3).await?;
        offset += value.bytes.len() as u64;
        suffix.try_push(value).map_err(Error::Resource)?;
        if last {
            break;
        }
    }
    Ok((suffix.into_owned(), offset))
}

struct Field {
    start: u64,
    bytes: OwnedVec<u8>,
}

async fn field<S: RangeSource>(
    window: &mut Window<'_, S>,
    frame: Frame,
    end: u64,
    encoding: Encoding,
    depth: u32,
) -> Result<Field, Error<S::Error>> {
    let start = frame.header.start;
    let mut offset = frame.header.end();
    let work = window.execution();
    if let Length::Definite(length) = frame.length {
        offset += length;
    } else {
        // Only indefinite metadata requires a scan. Definite children
        // are skipped by length and checked by the resident schema reader.
        let mut nesting = 1u32;
        while nesting != 0 {
            let level = depth
                .checked_add(nesting)
                .ok_or(Error::Content(ErrorCode::OffsetTooLarge, offset))?;
            let child = window
                .frame(offset, end, encoding, level)
                .await
                .map_err(Error::Frame)?;
            offset = child.header.end();
            if child.tag.is_end_of_contents() {
                nesting -= 1;
            } else if let Length::Definite(length) = child.length {
                offset += length;
            } else {
                nesting += 1;
            }
        }
    }
    let length = usize::try_from(offset - start)
        .map_err(|_| Error::Content(ErrorCode::LengthTooLarge, start))?;
    let mut bytes = work.vector();
    bytes.try_reserve_exact(length).map_err(Error::Resource)?;
    let mut at = start;
    while at < offset {
        let chunk = window.chunk_at(at, offset).await.map_err(Error::Input)?;
        bytes
            .try_extend_from_slice(chunk)
            .map_err(Error::Resource)?;
        at += chunk.len() as u64;
    }
    Ok(Field {
        start,
        bytes: bytes.into_owned(),
    })
}

/// One original CMS message, with metadata held independently of the payload.
pub struct Message<'a, S: RangeSource> {
    parser: &'a Parser,
    encoding: Encoding,
    prefix: [Field; 3],
    suffix: OwnedVec<Field>,
    content: Span,
    payload: Option<Payload<'a, S>>,
}

impl<'a, S: RangeSource> Message<'a, S> {
    /// Acquire a single original CMS envelope with bounded metadata storage.
    ///
    /// # Errors
    /// Returns source, framing or resource failure.
    pub async fn read(
        source: &'a S,
        parser: &'a Parser,
        work: &impl Work,
        encoding: Encoding,
    ) -> Result<Self, Error<S::Error>> {
        let stamp = source.stamp();
        let bounds = Span {
            start: 0,
            length: stamp.length,
        };
        let execution = work.execution_for(parser);
        let mut window = Window::new(source, stamp, bounds, execution).map_err(Error::Input)?;
        let sequence = Tag::constructed(universal::SEQUENCE);
        let explicit = Tag::context(true, 0);
        let root = window
            .frame(0, stamp.length, encoding, 0)
            .await
            .map_err(Error::Frame)?;
        let envelope = Parent::open(root, sequence, stamp.length)?;
        let kind = window
            .frame(root.header.end(), envelope.end, encoding, 1)
            .await
            .map_err(Error::Frame)?;
        if kind.tag != Tag::primitive(universal::OID)
            || kind.length != Length::Definite(oid::SIGNED_DATA.as_bytes().len() as u64)
        {
            return Err(Error::Content(ErrorCode::UnexpectedTag, kind.header.start));
        }
        let mut offset = kind.header.end();
        for &byte in oid::SIGNED_DATA.as_bytes() {
            if window.byte_at(offset).await.map_err(Error::Input)? != Some(byte) {
                return Err(Error::Content(ErrorCode::UnexpectedTag, offset));
            }
            offset += 1;
        }
        let wrapper = window
            .frame(offset, envelope.end, encoding, 1)
            .await
            .map_err(Error::Frame)?;
        let outer = Parent::open(wrapper, explicit, envelope.end)?;
        let signed = window
            .frame(wrapper.header.end(), outer.end, encoding, 2)
            .await
            .map_err(Error::Frame)?;
        let data = Parent::open(signed, sequence, outer.end)?;
        let version = window
            .frame(signed.header.end(), data.end, encoding, 3)
            .await
            .map_err(Error::Frame)?;
        let version = field(&mut window, version, data.end, encoding, 3).await?;
        let algorithms = window
            .frame(
                version.start + version.bytes.len() as u64,
                data.end,
                encoding,
                3,
            )
            .await
            .map_err(Error::Frame)?;
        let algorithms = field(&mut window, algorithms, data.end, encoding, 3).await?;
        let encap = window
            .frame(
                algorithms.start + algorithms.bytes.len() as u64,
                data.end,
                encoding,
                3,
            )
            .await
            .map_err(Error::Frame)?;
        let Encapsulation {
            kind,
            payload,
            content,
        } = encapsulation(source, parser, &mut window, encap, data.end, encoding).await?;
        offset = content.end();
        let (suffix, mut offset) = trailing_fields(&mut window, offset, &data, encoding).await?;
        offset = data.close(&mut window, offset, encoding, 3).await?;
        offset = outer.close(&mut window, offset, encoding, 2).await?;
        offset = envelope.close(&mut window, offset, encoding, 1).await?;
        if offset != stamp.length {
            return Err(Error::Content(ErrorCode::UnexpectedTag, offset));
        }
        window.check(bounds).map_err(Error::Input)?;
        Ok(Self {
            parser,
            encoding,
            prefix: [version, algorithms, kind],
            suffix,
            content,
            payload,
        })
    }

    /// Decode the original fields using the same schema readers as the
    /// contiguous path. The returned views borrow this message's storage.
    ///
    /// # Errors
    /// Returns malformed metadata or the original resource refusal.
    pub fn metadata<'m>(&'m self, work: &'m impl Work) -> crate::Result<Metadata<'m>> {
        let open = |field: &'m Field, depth, name| {
            work.read_nested(self.parser, &field.bytes, field.start, self.encoding, depth)
                .map_err(|error| crate::Error::encoding(error, name))
        };
        let mut reader = open(&self.prefix[0], 2, "signedData.version")?;
        let (version, original) = signed::read_version(&mut reader)?;
        let mut reader = open(&self.prefix[1], 2, "signedData.digestAlgorithms")?;
        let set = crate::signer::required(&mut reader, "signedData.digestAlgorithms")?;
        let algorithms = signed::catalogue(
            &reader,
            &set,
            Tag::constructed(universal::SET),
            "signedData.digestAlgorithms",
            |members, entry| {
                structured_pkix::algorithm::read(members, entry, "signedData.digestAlgorithms")
                    .map_err(crate::Error::pkix)
            },
        )?;
        let mut reader = open(
            &self.prefix[2],
            3,
            "signedData.encapContentInfo.eContentType",
        )?;
        let kind = reader.read_oid().map_err(|error| {
            crate::Error::encoding(error, "signedData.encapContentInfo.eContentType")
        })?;
        work.charge_work(kind.as_bytes().len() as u64)
            .map_err(|cause| {
                crate::Error::resource(
                    cause,
                    "signedData.encapContentInfo.eContentType",
                    self.content.start,
                )
            })?;
        let mut required = if kind == oid::DATA { 1 } else { 3 };
        let mut choices = work.memory().vector();
        let mut certificates = work.memory().vector();
        let mut revocations = work.memory().vector();
        let mut signers = work.memory().vector();
        let mut previous = 0;
        for field in &*self.suffix {
            let mut reader = open(field, 2, "signedData.signerInfos")?;
            let next = crate::signer::required(&mut reader, "signedData.signerInfos")?;
            if next.tag() == Tag::context(true, 0) && previous == 0 {
                previous = 1;
                (choices, certificates) = signed::read_certificates(
                    &reader,
                    &next,
                    &mut required,
                    "signedData.certificates",
                )?;
            } else if next.tag() == Tag::context(true, 1) && previous < 2 {
                previous = 2;
                revocations =
                    signed::read_revocations(&reader, &next, &mut required, "signedData.crls")?;
            } else {
                signers = signed::catalogue(
                    &reader,
                    &next,
                    Tag::constructed(universal::SET),
                    "signedData.signerInfos",
                    |members, entry| {
                        let signer = SignerInfo::read(members, entry)?;
                        if signer.version() == 3 {
                            required = required.max(3);
                        }
                        Ok(signer)
                    },
                )?;
            }
        }
        let faults = signed::version_fault(work, version, required, &original)?;
        Ok(Metadata {
            parser: self.parser,
            encoding: self.encoding,
            kind,
            detached: self.payload.is_none(),
            version,
            required_version: required,
            algorithms,
            choices,
            certificates,
            revocations,
            signers,
            faults,
        })
    }

    /// Complete original encapsulated content information, including its framing.
    #[must_use]
    pub fn content_span(&self) -> Span {
        self.content
    }

    /// The original payload source, absent only for detached content.
    pub fn payload(&self) -> Option<&Payload<'a, S>> {
        self.payload.as_ref()
    }
}

/// Borrowed original CMS catalogues. No payload bytes are materialized.
pub struct Metadata<'a> {
    parser: &'a Parser,
    encoding: Encoding,
    /// Encapsulated content type.
    pub kind: Oid<'a>,
    /// Whether the original wrapper was absent.
    pub detached: bool,
    /// Declared version.
    pub version: u64,
    /// Version required by the actual fields.
    pub required_version: u64,
    /// Advertised digest algorithms.
    pub algorithms: OwnedVec<AlgorithmIdentifier<'a>>,
    /// Original certificate choices.
    pub choices: OwnedVec<CertificateChoice<'a>>,
    /// Certificates in the original session.
    pub certificates: OwnedVec<Certificate<'a>>,
    /// Original revocation entries.
    pub revocations: OwnedVec<Element<'a>>,
    /// Original signer information.
    pub signers: OwnedVec<SignerInfo<'a>>,
    /// Located version faults.
    pub faults: OwnedVec<crate::Error>,
}

impl<'a> Metadata<'a> {
    /// The original declared encapsulated content type.
    #[must_use]
    pub fn kind(&self) -> Oid<'a> {
        self.kind
    }

    /// True only when the explicit content wrapper was absent.
    #[must_use]
    pub fn is_detached(&self) -> bool {
        self.detached
    }

    /// Signers in source order, preserving original indices and attributes.
    #[must_use]
    pub fn signers(&self) -> &[SignerInfo<'a>] {
        &self.signers
    }

    /// Original certificate catalogue.
    #[must_use]
    pub fn certificates(&self) -> &[Certificate<'a>] {
        &self.certificates
    }

    /// Original revocation entries.
    #[must_use]
    pub fn revocations(&self) -> &[Element<'a>] {
        &self.revocations
    }

    /// Located faults from the shared schema readers.
    #[must_use]
    pub fn faults(&self) -> &[crate::Error] {
        &self.faults
    }

    /// Open an original revocation entry under the current query.
    ///
    /// # Errors
    /// Returns the original reader or budget failure.
    pub fn revocation_reader_in<'q>(
        &self,
        query: &Reader<'q>,
        ordinal: usize,
    ) -> crate::Result<Option<Reader<'q>>>
    where
        'a: 'q,
    {
        let field = "signedData.crls";
        query
            .execution()
            .charge_work(1)
            .map_err(|cause| crate::Error::resource(cause, field, query.offset()))?;
        let Some(entry) = self.revocations.get(ordinal) else {
            return Ok(None);
        };
        self.parser
            .read_nested_query_in(
                query,
                entry.as_bytes(),
                entry.span().start,
                self.encoding,
                3,
            )
            .map(Some)
            .map_err(|error| crate::Error::encoding(error, field))
    }
}
