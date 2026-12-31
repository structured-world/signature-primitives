//! `SignedData` catalogues and version facts, without application trust decisions.

use crate::content::{ContentInfo, Encapsulated};
use crate::signer::{SignerInfo, required};
use crate::{Error, ErrorCode, Result, oid};
use structured_asn1::memory::{OwnedVec, Work};
use structured_asn1::{Element, Oid, Parser, Reader, Span, Tag, universal};
use structured_pkix::{AlgorithmIdentifier, Certificate};

mod metadata;
pub mod ranged;
pub mod revocation;

pub use metadata::Metadata;

/// One original certificate CHOICE (RFC5652 §10.2.2).
///
/// X.509 values live in one flat accounted catalogue, avoiding one Box
/// allocation per certificate and avoiding a large enum slot for opaque kinds.
#[derive(Debug, Clone, Copy)]
pub enum CertificateChoice<'a> {
    /// Index into this message's [`SignedData::certificates`] catalogue.
    X509(usize),
    /// Obsolete PKCS6 extended certificate, preserved without interpreting it.
    Extended(Element<'a>),
    /// Obsolete version-1 attribute certificate, preserved as encoded.
    AttributeV1(Element<'a>),
    /// Version-2 attribute certificate, preserved as encoded.
    AttributeV2(Element<'a>),
    /// Other format with its original format identifier and value.
    Other(Element<'a>),
}

impl<'a> CertificateChoice<'a> {
    pub(crate) fn bytes(self, message: &SignedData<'a>) -> &'a [u8] {
        match self {
            Self::X509(ordinal) => message.certificates()[ordinal].as_bytes(),
            Self::Extended(element)
            | Self::AttributeV1(element)
            | Self::AttributeV2(element)
            | Self::Other(element) => element.as_bytes(),
        }
    }
}

/// A schema-selected original `[0] IMPLICIT CertificateSet`, without a
/// fabricated `SignedData` envelope. The same field kernel handles `PoE` extras.
#[derive(Debug)]
pub struct CertificateSet<'a> {
    source: crate::signer::FieldsSource<'a>,
    choices: OwnedVec<CertificateChoice<'a>>,
    certificates: OwnedVec<Certificate<'a>>,
}
impl<'a> CertificateSet<'a> {
    /// Reads all choices with producing/current admission before growth.
    pub fn read(parent: &Reader<'a>, element: &Element<'a>, field: &'static str) -> Result<Self> {
        let mut version = 1;
        let (choices, certificates) = read_certificates(parent, element, &mut version, field)?;
        Ok(Self {
            source: crate::signer::FieldsSource::entered(parent, *element, field),
            choices,
            certificates,
        })
    }
    /// Every original choice; X509 indices select this set's certificate pool.
    #[must_use]
    pub fn choices(&self) -> &[CertificateChoice<'a>] {
        &self.choices
    }
    /// First-read X509 models, without cloning or reparsing certificate values.
    #[must_use]
    pub fn certificates(&self) -> &[Certificate<'a>] {
        &self.certificates
    }
    /// Original choice cursor/depth, reusable under current query Work.
    #[must_use]
    pub fn fields_source(&self) -> crate::signer::FieldsSource<'a> {
        self.source
    }
}

/// Original `[1] IMPLICIT RevocationInfoChoices` from a schema-selected field.
/// Framing/format validation is shared with `SignedData`; authentication and
/// decoding the real CRL/OCSP wire formats remain separate operations.
#[derive(Debug)]
pub struct RevocationSet<'a> {
    source: crate::signer::FieldsSource<'a>,
    values: OwnedVec<Element<'a>>,
}
impl<'a> RevocationSet<'a> {
    /// Reads the original complete choices without constructing an envelope.
    pub fn read(parent: &Reader<'a>, element: &Element<'a>, field: &'static str) -> Result<Self> {
        let mut version = 1;
        let values = read_revocations(parent, element, &mut version, field)?;
        Ok(Self {
            source: crate::signer::FieldsSource::entered(parent, *element, field),
            values,
        })
    }
    /// Whole untouched CRL/other-format values in original catalogue order.
    #[must_use]
    pub fn values(&self) -> &[Element<'a>] {
        &self.values
    }
    /// Original choice cursor/depth, reusable under current query Work.
    #[must_use]
    pub fn fields_source(&self) -> crate::signer::FieldsSource<'a> {
        self.source
    }
}

/// Original CMS other-revocation format and its untouched ANY value. Decoding
/// a recognized format establishes no signature, authorization or freshness.
#[derive(Debug)]
pub struct OtherRevocationInfo<'a> {
    reader: Reader<'a>,
    kind: Oid<'a>,
    value: Element<'a>,
}

impl<'a> OtherRevocationInfo<'a> {
    /// Reads an original context \[1\] IMPLICIT `OtherRevocationInfoFormat` using
    /// the same field kernel as `SignedData`'s structural catalogue validation.
    pub fn read(parent: &Reader<'a>, element: &Element<'a>) -> Result<Self> {
        const FIELD: &str = "signedData.crls.other";
        if element.tag() != Tag::context(true, 1) {
            return Err(Error::schema(
                ErrorCode::UnexpectedTag,
                FIELD,
                element.span().start,
            ));
        }
        let (reader, kind, value) = other_fields(parent, element, FIELD)?;
        Ok(Self {
            reader,
            kind,
            value,
        })
    }

    /// Original open-format identifier, without provider/default normalization.
    #[must_use]
    pub fn kind(&self) -> Oid<'a> {
        self.kind
    }

    /// Whole original ANY element, not its contents or a re-encoded value.
    #[must_use]
    pub fn value(&self) -> Element<'a> {
        self.value
    }

    /// Decodes the successful whole `OCSPResponse` required by RFC5940 §3.
    /// An unknown format returns None; a known malformed response or unsigned
    /// protocol failure returns an error. Unsupported inner response syntax is
    /// preserved by the shared envelope, rather than promoted to a basic body.
    /// <https://www.rfc-editor.org/rfc/rfc5940#section-3>
    pub fn ocsp(self) -> Result<Option<structured_pkix::ocsp::ResponseBytes<'a>>> {
        const FIELD: &str = "signedData.crls.other";
        self.reader
            .charge(9)
            .map_err(|error| Error::encoding(error, FIELD))?;
        if self.kind != oid::OCSP_RESPONSE {
            return Ok(None);
        }
        match structured_pkix::ocsp::Response::read_element(&self.reader, &self.value)
            .map_err(Error::pkix)?
        {
            structured_pkix::ocsp::Response::Successful(response) => Ok(Some(response)),
            structured_pkix::ocsp::Response::Failure { span, .. } => {
                Err(Error::schema(ErrorCode::MalformedValue, FIELD, span.start))
            }
        }
    }
}

/// Original CMS `SignedData` with independently accounted metadata and faults.
#[derive(Debug)]
pub struct SignedData<'a> {
    metadata: Metadata<'a>,
    content: Encapsulated<'a>,
    content_encoding: &'a [u8],
    element: Element<'a>,
}

impl<'a> SignedData<'a> {
    /// Reads one entire CMS `ContentInfo` and its `SignedData` using the same parser.
    pub fn read(parser: &'a Parser, encoded: &'a [u8], base: u64) -> Result<Self> {
        let mut root = parser
            .read(encoded, base)
            .map_err(|error| Error::encoding(error, "contentInfo"))?;
        let (envelope, parent) = ContentInfo::read(&mut root)?;
        parent
            .execution()
            .charge_work(envelope.kind().as_bytes().len() as u64)
            .map_err(|reason| {
                Error::resource(reason, "contentInfo.contentType", envelope.span().start)
            })?;
        if envelope.kind() != oid::SIGNED_DATA {
            return Err(Error::schema(
                ErrorCode::UnexpectedContentType,
                "contentInfo.contentType",
                envelope.span().start,
            ));
        }
        Self::read_element(&parent, envelope.content())
    }

    /// Reads an original embedded `SignedData`, preserving enclosing depth/work.
    pub fn read_element(parent: &Reader<'a>, element: &Element<'a>) -> Result<Self> {
        const FIELD: &str = "signedData";
        if element.tag() != Tag::constructed(universal::SEQUENCE) {
            return Err(Error::schema(
                ErrorCode::UnexpectedTag,
                FIELD,
                element.span().start,
            ));
        }
        let mut inside = parent
            .enter(element)
            .map_err(|error| Error::encoding(error, FIELD))?;
        let version = read_version(&mut inside)?;
        let prefix = metadata::Prefix::read(version, &mut inside)?;
        let content_element = required(&mut inside, "signedData.encapContentInfo")?;
        let content = Encapsulated::read(&inside, &content_element)?;
        let stated = metadata::Content {
            kind: content.kind(),
            kind_encoding: content.kind_encoding(),
            detached: content.is_detached(),
            span: content.span(),
        };
        Ok(Self {
            metadata: Metadata::read(prefix, stated, &mut inside, element.span())?,
            content,
            content_encoding: content_element.as_bytes(),
            element: *element,
        })
    }

    /// The catalogues, version facts and faults, as a ranged message gives them.
    #[must_use]
    pub fn metadata(&self) -> &Metadata<'a> {
        &self.metadata
    }
    /// Declared version.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.metadata.version()
    }
    /// Original complete `SignedData` fields, with their actual first-read
    /// depth and source identity. Opening applies current and original Work.
    #[must_use]
    pub fn fields_source(&self) -> crate::signer::FieldsSource<'a> {
        crate::signer::FieldsSource {
            parser: self.metadata.parser(),
            data: self.element.contents(),
            base: self.element.contents_span().start,
            encoding: self.metadata.encoding(),
            depth: self.metadata.depth(),
            field: "signedData",
        }
    }
    /// Version independently required by the encoded choices.
    #[must_use]
    pub fn required_version(&self) -> u64 {
        self.metadata.required_version()
    }
    /// Original advertised digest algorithms, see [`Metadata::digest_algorithms`].
    #[must_use]
    pub fn digest_algorithms(&self) -> &[AlgorithmIdentifier<'a>] {
        self.metadata.digest_algorithms()
    }

    pub(crate) fn algorithm_set_encoding(&self) -> &'a [u8] {
        self.metadata.algorithm_set_encoding()
    }
    /// First-read original `SignerInfos` SET, preserving BER lengths/EOC for
    /// complete-object evidence inputs. Its members remain this same model.
    #[must_use]
    pub fn signer_set_element(&self) -> Element<'a> {
        self.metadata.signer_set_element()
    }
    /// Original attached or absent content.
    #[must_use]
    pub fn content(&self) -> &Encapsulated<'a> {
        &self.content
    }
    /// Whole original `encapContentInfo` TLV, including BER framing/EOC.
    /// No element is reopened, normalized or copied. Historical archive inputs
    /// distinguish this from the logical eContent octets (RFC5126 §6.4.1).
    #[must_use]
    pub fn encap_content_encoding(&self) -> &'a [u8] {
        self.content_encoding
    }
    /// Certificate choices in their original order.
    #[must_use]
    pub fn certificate_choices(&self) -> &[CertificateChoice<'a>] {
        self.metadata.certificate_choices()
    }
    /// Parsed X.509 certificates, in the order referenced by X509 choices.
    #[must_use]
    pub fn certificates(&self) -> &[Certificate<'a>] {
        self.metadata.certificates()
    }
    /// Original presence of the certificate field, including an empty written set.
    #[must_use]
    pub fn certificate_field(&self) -> Option<Span> {
        self.metadata.certificate_field()
    }
    /// Whole original optional certificate field, including its context tag.
    /// An absent field differs from a written empty set; bytes are borrowed.
    #[must_use]
    pub fn certificate_encoding(&self) -> Option<&'a [u8]> {
        self.metadata.certificate_encoding()
    }
    /// Opens an original non-X.509 certificate CHOICE under the current query,
    /// see [`Metadata::certificate_choice_reader_in`].
    pub fn certificate_choice_reader_in<'query>(
        &self,
        query: &Reader<'query>,
        ordinal: usize,
    ) -> Result<Option<Reader<'query>>>
    where
        'a: 'query,
    {
        self.metadata.certificate_choice_reader_in(query, ordinal)
    }
    /// Original presence of the revocation field, including an empty written set.
    #[must_use]
    pub fn revocation_field(&self) -> Option<Span> {
        self.metadata.revocation_field()
    }
    /// Whole original optional revocation field, not assembled member bytes.
    #[must_use]
    pub fn revocation_encoding(&self) -> Option<&'a [u8]> {
        self.metadata.revocation_encoding()
    }
    /// Original revocation choices, not implicitly authenticated or fetched.
    #[must_use]
    pub fn revocations(&self) -> &[Element<'a>] {
        self.metadata.revocations()
    }
    /// Opens one original revocation CHOICE under the current query operation,
    /// see [`Metadata::revocation_reader_in`].
    pub fn revocation_reader_in<'query>(
        &self,
        query: &Reader<'query>,
        ordinal: usize,
    ) -> Result<Option<Reader<'query>>>
    where
        'a: 'query,
    {
        self.metadata.revocation_reader_in(query, ordinal)
    }
    /// Independent signers in their original order, without an all-signers verdict.
    #[must_use]
    pub fn signers(&self) -> &[SignerInfo<'a>] {
        self.metadata.signers()
    }
    /// Refuses a reader of another parser session.
    pub fn require_session(&self, parent: &Reader<'_>, field: &'static str) -> Result<()> {
        self.metadata.require_session(parent, field)
    }
    /// Refuses a `SignerInfo` that is not one of these signers, by identity.
    pub fn require_signer(&self, signer: &SignerInfo<'_>, field: &'static str) -> Result<()> {
        self.metadata.require_signer(signer, field)
    }
    /// Readable document faults, retaining their allocation lifetime.
    #[must_use]
    pub fn faults(&self) -> &[Error] {
        self.metadata.faults()
    }
    /// Original `SignedData` source range.
    #[must_use]
    pub fn span(&self) -> Span {
        self.element.span()
    }
    /// Original encoding without serialization.
    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.element.as_bytes()
    }
}

fn version_fault(
    execution: &impl Work,
    version: u64,
    required: u64,
    element: &Element<'_>,
) -> Result<OwnedVec<Error>> {
    let mut faults = execution.vector();
    if version != required {
        faults
            .try_push(Error::schema(
                ErrorCode::VersionMismatch,
                "signedData.version",
                element.span().start,
            ))
            .map_err(|reason| {
                Error::resource(reason, "signedData.version", element.span().start)
            })?;
    }
    Ok(faults.into_owned())
}

fn ordered<'a>(
    parent: &Reader<'a>,
    previous: &mut Option<&'a [u8]>,
    element: &Element<'a>,
    field: &'static str,
) -> Result<()> {
    if parent.encoding().is_der() {
        if let Some(earlier) = *previous
            && !structured_pkix::der::set_ordered(parent, earlier, element, field)
                .map_err(Error::pkix)?
        {
            return Err(Error::schema(
                ErrorCode::SetOrder,
                field,
                element.span().start,
            ));
        }
        *previous = Some(element.as_bytes());
    }
    Ok(())
}

fn other_format(parent: &Reader<'_>, element: &Element<'_>, field: &'static str) -> Result<()> {
    other_fields(parent, element, field).map(|_| ())
}

fn other_fields<'a>(
    parent: &Reader<'a>,
    element: &Element<'a>,
    field: &'static str,
) -> Result<(Reader<'a>, Oid<'a>, Element<'a>)> {
    let mut inside = parent
        .enter(element)
        .map_err(|error| Error::encoding(error, field))?;
    let kind = inside
        .read_oid()
        .map_err(|error| Error::encoding(error, field))?;
    let value = required(&mut inside, field)?;
    if !inside.is_empty() {
        return Err(Error::schema(
            ErrorCode::TrailingData,
            field,
            inside.offset(),
        ));
    }
    Ok((inside, kind, value))
}

pub(crate) fn catalogue<'a, T>(
    parent: &Reader<'a>,
    set: &Element<'a>,
    tag: Tag,
    field: &'static str,
    mut read: impl FnMut(&Reader<'a>, &Element<'a>) -> Result<T>,
) -> Result<OwnedVec<T>> {
    if set.tag() != tag {
        return Err(Error::schema(
            ErrorCode::UnexpectedTag,
            field,
            set.span().start,
        ));
    }
    let mut members = parent
        .enter(set)
        .map_err(|error| Error::encoding(error, field))?;
    let execution = parent.execution();
    let mut values = execution.vector();
    let mut previous = None;
    while let Some(entry) = members
        .next_element()
        .map_err(|error| Error::encoding(error, field))?
    {
        ordered(&members, &mut previous, &entry, field)?;
        values
            .try_reserve(1)
            .map_err(|reason| Error::resource(reason, field, entry.span().start))?;
        let value = read(&members, &entry)?;
        values
            .try_push(value)
            .map_err(|reason| Error::resource(reason, field, entry.span().start))?;
    }
    Ok(values.into_owned())
}

pub(crate) fn read_certificates<'a>(
    parent: &Reader<'a>,
    set: &Element<'a>,
    version: &mut u64,
    field: &'static str,
) -> Result<(OwnedVec<CertificateChoice<'a>>, OwnedVec<Certificate<'a>>)> {
    let execution = parent.execution();
    let mut certificates = execution.vector();
    let choices = catalogue(
        parent,
        set,
        Tag::context(true, 0),
        field,
        |members, entry| {
            Ok(match entry.tag() {
                tag if tag == Tag::constructed(universal::SEQUENCE) => {
                    certificates
                        .try_reserve(1)
                        .map_err(|reason| Error::resource(reason, field, entry.span().start))?;
                    let certificate =
                        Certificate::read_element(members, entry).map_err(Error::pkix)?;
                    let index = certificates.len();
                    certificates
                        .try_push(certificate)
                        .map_err(|reason| Error::resource(reason, field, entry.span().start))?;
                    CertificateChoice::X509(index)
                }
                tag if tag == Tag::context(true, 0) => CertificateChoice::Extended(*entry),
                tag if tag == Tag::context(true, 1) => {
                    *version = (*version).max(3);
                    CertificateChoice::AttributeV1(*entry)
                }
                tag if tag == Tag::context(true, 2) => {
                    *version = (*version).max(4);
                    CertificateChoice::AttributeV2(*entry)
                }
                tag if tag == Tag::context(true, 3) => {
                    other_format(members, entry, field)?;
                    *version = 5;
                    CertificateChoice::Other(*entry)
                }
                _ => {
                    return Err(Error::schema(
                        ErrorCode::UnexpectedTag,
                        field,
                        entry.span().start,
                    ));
                }
            })
        },
    )?;
    Ok((choices, certificates.into_owned()))
}

fn read_version<'a>(inside: &mut Reader<'a>) -> Result<(u64, Element<'a>)> {
    const FIELD: &str = "signedData.version";
    let element = inside
        .expect(Tag::primitive(universal::INTEGER))
        .map_err(|error| Error::encoding(error, FIELD))?;
    let version = inside
        .integer(&element)
        .map_err(|error| Error::encoding(error, FIELD))?
        .as_u64()
        .ok_or_else(|| Error::schema(ErrorCode::ValueTooLarge, FIELD, element.span().start))?;
    Ok((version, element))
}

pub(crate) fn read_revocations<'a>(
    parent: &Reader<'a>,
    set: &Element<'a>,
    version: &mut u64,
    field: &'static str,
) -> Result<OwnedVec<Element<'a>>> {
    catalogue(
        parent,
        set,
        Tag::context(true, 1),
        field,
        |members, entry| {
            if entry.tag() == Tag::context(true, 1) {
                other_format(members, entry, field)?;
                *version = 5;
            } else if entry.tag() != Tag::constructed(universal::SEQUENCE) {
                return Err(Error::schema(
                    ErrorCode::UnexpectedTag,
                    field,
                    entry.span().start,
                ));
            }
            Ok(*entry)
        },
    )
}
