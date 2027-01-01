//! Everything a `SignedData` states besides the octets of its content.

use super::{CertificateChoice, catalogue, read_certificates, read_revocations, version_fault};
use crate::signer::{FieldsSource, SignerInfo, required};
use crate::{Error, ErrorCode, Result, oid};
use structured_asn1::memory::{OwnedVec, Work};
use structured_asn1::{Element, Encoding, Oid, Parser, Reader, Span, Tag, universal};
use structured_pkix::{AlgorithmIdentifier, Certificate};

/// The catalogues, version facts and faults of one original `SignedData`.
///
/// [`SignedData`](super::SignedData) over a resident message and
/// [`Message`](super::ranged::Message) over a range source both produce this
/// type through the same field readers, so a check written against it serves
/// either. Content octets are not here: each reading exposes them its own way.
#[derive(Debug)]
pub struct Metadata<'a> {
    parser: &'a Parser,
    encoding: Encoding,
    depth: u32,
    span: Span,
    fields_start: u64,
    version: u64,
    required_version: u64,
    algorithms: OwnedVec<AlgorithmIdentifier<'a>>,
    algorithm_set: &'a [u8],
    content: Content<'a>,
    choices: OwnedVec<CertificateChoice<'a>>,
    certificates: OwnedVec<Certificate<'a>>,
    certificate_set: Option<Field<'a>>,
    revocations: OwnedVec<Element<'a>>,
    revocation_set: Option<Field<'a>>,
    signers: OwnedVec<SignerInfo<'a>>,
    signer_set: Element<'a>,
    faults: OwnedVec<Error>,
}

/// A written optional field: its place and whole encoding, less than an element.
#[derive(Debug, Clone, Copy)]
struct Field<'a> {
    start: u64,
    encoding: &'a [u8],
}

impl<'a> Field<'a> {
    fn new(element: &Element<'a>) -> Self {
        Self {
            start: element.span().start,
            encoding: element.as_bytes(),
        }
    }

    fn span(self) -> Span {
        Span {
            start: self.start,
            length: self.encoding.len() as u64,
        }
    }
}

/// What `encapContentInfo` says about content whose octets are held elsewhere.
#[derive(Debug, Clone, Copy)]
pub(super) struct Content<'a> {
    pub(super) kind: Oid<'a>,
    pub(super) kind_encoding: &'a [u8],
    pub(super) detached: bool,
    pub(super) span: Span,
}

/// The fields written before `encapContentInfo`.
pub(super) struct Prefix<'a> {
    version: u64,
    version_element: Element<'a>,
    algorithms: OwnedVec<AlgorithmIdentifier<'a>>,
    algorithm_set: &'a [u8],
}

impl<'a> Prefix<'a> {
    /// Reads the digest algorithms that follow an already read `version`.
    pub(super) fn read(
        (version, version_element): (u64, Element<'a>),
        inside: &mut Reader<'a>,
    ) -> Result<Self> {
        const FIELD: &str = "signedData.digestAlgorithms";
        let algorithm_set = required(inside, FIELD)?;
        let algorithms = catalogue(
            inside,
            &algorithm_set,
            Tag::constructed(universal::SET),
            FIELD,
            |members, entry| {
                structured_pkix::algorithm::read(members, entry, FIELD).map_err(Error::pkix)
            },
        )?;
        Ok(Self {
            version,
            version_element,
            algorithms,
            algorithm_set: algorithm_set.as_bytes(),
        })
    }
}

impl<'a> Metadata<'a> {
    /// Reads the fields after `encapContentInfo` and derives the version facts.
    /// `span` is the whole original `SignedData`.
    pub(super) fn read(
        prefix: Prefix<'a>,
        content: Content<'a>,
        inside: &mut Reader<'a>,
        span: Span,
    ) -> Result<Self> {
        const SIGNERS: &str = "signedData.signerInfos";
        inside
            .execution()
            .charge_work(content.kind.as_bytes().len() as u64)
            .map_err(|reason| {
                Error::resource(
                    reason,
                    "signedData.encapContentInfo.eContentType",
                    content.span.start,
                )
            })?;
        // RFC5652 §5.1 ladder, computed during the admitted schema traversal:
        // 5 (other), 4 (v2 AC), 3 (v1 AC/v3 signer/non-data), otherwise 1.
        // https://www.rfc-editor.org/rfc/rfc5652#section-5.1
        let mut required_version = if content.kind == oid::DATA { 1 } else { 3 };
        let mut choices = inside.memory().vector();
        let mut certificates = inside.memory().vector();
        let mut revocations = inside.memory().vector();
        let mut certificate_set = None;
        let mut revocation_set = None;
        let mut next = required(inside, SIGNERS)?;
        if next.tag() == Tag::context(true, 0) {
            certificate_set = Some(Field::new(&next));
            (choices, certificates) = read_certificates(
                inside,
                &next,
                &mut required_version,
                "signedData.certificates",
            )?;
            next = required(inside, SIGNERS)?;
        }
        if next.tag() == Tag::context(true, 1) {
            revocation_set = Some(Field::new(&next));
            revocations =
                read_revocations(inside, &next, &mut required_version, "signedData.crls")?;
            next = required(inside, SIGNERS)?;
        }
        let signers = catalogue(
            inside,
            &next,
            Tag::constructed(universal::SET),
            SIGNERS,
            |members, entry| {
                let signer = SignerInfo::read(members, entry)?;
                if signer.version() == 3 {
                    required_version = required_version.max(3);
                }
                Ok(signer)
            },
        )?;
        if !inside.is_empty() {
            return Err(Error::schema(
                ErrorCode::TrailingData,
                "signedData",
                inside.offset(),
            ));
        }
        let faults = version_fault(
            &inside.execution(),
            prefix.version,
            required_version,
            &prefix.version_element,
        )?;
        Ok(Self {
            parser: inside.parser(),
            encoding: inside.encoding(),
            depth: inside.depth(),
            span,
            fields_start: prefix.version_element.span().start,
            version: prefix.version,
            required_version,
            algorithms: prefix.algorithms,
            algorithm_set: prefix.algorithm_set,
            content,
            choices,
            certificates,
            certificate_set,
            revocations,
            revocation_set,
            signers,
            signer_set: next,
            faults,
        })
    }

    pub(super) fn parser(&self) -> &'a Parser {
        self.parser
    }

    /// Encoding rules of the envelope, not of the DER structures it carries.
    #[must_use]
    pub fn encoding(&self) -> Encoding {
        self.encoding
    }

    /// Depth of the `SignedData` fields in the original document.
    #[must_use]
    pub fn depth(&self) -> u32 {
        self.depth
    }

    /// Declared version.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Version independently required by the encoded choices.
    #[must_use]
    pub fn required_version(&self) -> u64 {
        self.required_version
    }

    /// Original advertised digest algorithms; provider resolution is separate.
    /// RFC5652 §§5.1, 5.3 permit zero entries and do not require recipients to
    /// refuse an unlisted signer digest. These advertisements never replace the
    /// original signer algorithm; stricter catalogue acceptance is caller policy.
    /// <https://www.rfc-editor.org/rfc/rfc5652#section-5.1>
    #[must_use]
    pub fn digest_algorithms(&self) -> &[AlgorithmIdentifier<'a>] {
        &self.algorithms
    }

    pub(crate) fn algorithm_set_encoding(&self) -> &'a [u8] {
        self.algorithm_set
    }

    /// The original `eContentType`.
    #[must_use]
    pub fn content_kind(&self) -> Oid<'a> {
        self.content.kind
    }

    /// The original `eContentType` encoding, including its tag and length octets.
    #[must_use]
    pub fn content_kind_encoding(&self) -> &'a [u8] {
        self.content.kind_encoding
    }

    /// Whether the envelope omitted `eContent`. Written empty content is
    /// attached, not detached (RFC 5652 §5.2).
    #[must_use]
    pub fn is_detached(&self) -> bool {
        self.content.detached
    }

    /// Original range of the whole `encapContentInfo`, including its header and
    /// any end-of-contents octets.
    #[must_use]
    pub fn content_span(&self) -> Span {
        self.content.span
    }

    /// Certificate choices in their original order.
    #[must_use]
    pub fn certificate_choices(&self) -> &[CertificateChoice<'a>] {
        &self.choices
    }

    /// Parsed X.509 certificates, in the order referenced by X509 choices.
    #[must_use]
    pub fn certificates(&self) -> &[Certificate<'a>] {
        &self.certificates
    }

    /// Original presence of the certificate field, including an empty written set.
    #[must_use]
    pub fn certificate_field(&self) -> Option<Span> {
        self.certificate_set.map(Field::span)
    }

    /// Whole original optional certificate field, including its context tag.
    /// An absent field differs from a written empty set; bytes are borrowed.
    #[must_use]
    pub fn certificate_encoding(&self) -> Option<&'a [u8]> {
        self.certificate_set.map(|field| field.encoding)
    }

    /// Opens an original non-X.509 certificate CHOICE under the current query.
    ///
    /// Preserves the original parser, encoding, location and certificate-set
    /// depth. The current operation funds new work while original ceilings
    /// remain active. An absent ordinal or X.509 index returns `None` after
    /// metadata admission; parsed X.509 certificates have their own accessors.
    /// No certificate is implicitly trusted or decoded by opening this reader.
    pub fn certificate_choice_reader_in<'query>(
        &self,
        query: &Reader<'query>,
        ordinal: usize,
    ) -> Result<Option<Reader<'query>>>
    where
        'a: 'query,
    {
        let entry = match self.choices.get(ordinal) {
            Some(
                CertificateChoice::Extended(entry)
                | CertificateChoice::AttributeV1(entry)
                | CertificateChoice::AttributeV2(entry)
                | CertificateChoice::Other(entry),
            ) => Some(entry),
            Some(CertificateChoice::X509(_)) | None => None,
        };
        self.member_reader_in(
            query,
            entry,
            self.certificate_field(),
            "signedData.certificates",
        )
    }

    /// Original presence of the revocation field, including an empty written set.
    #[must_use]
    pub fn revocation_field(&self) -> Option<Span> {
        self.revocation_set.map(Field::span)
    }

    /// Whole original optional revocation field, not assembled member bytes.
    #[must_use]
    pub fn revocation_encoding(&self) -> Option<&'a [u8]> {
        self.revocation_set.map(|field| field.encoding)
    }

    /// Original revocation choices, not implicitly authenticated or fetched.
    #[must_use]
    pub fn revocations(&self) -> &[Element<'a>] {
        &self.revocations
    }

    /// Opens one original revocation CHOICE under the current query operation.
    ///
    /// The reader contains the whole original CRL or other-format CHOICE, not
    /// its contents. Original parser, encoding, location and set-member depth
    /// are preserved; the query may come from another document and pays all
    /// new work/storage while both source and operation ceilings remain active.
    /// No bytes are copied and no new parser or authentication is introduced.
    /// An absent ordinal returns `None` only after paid metadata admission.
    pub fn revocation_reader_in<'query>(
        &self,
        query: &Reader<'query>,
        ordinal: usize,
    ) -> Result<Option<Reader<'query>>>
    where
        'a: 'query,
    {
        self.member_reader_in(
            query,
            self.revocations.get(ordinal),
            self.revocation_field(),
            "signedData.crls",
        )
    }

    fn member_reader_in<'query>(
        &self,
        query: &Reader<'query>,
        entry: Option<&Element<'a>>,
        set: Option<Span>,
        field: &'static str,
    ) -> Result<Option<Reader<'query>>>
    where
        'a: 'query,
    {
        query
            .execution()
            .charge_work(1)
            .map_err(|reason| Error::resource(reason, field, set.unwrap_or(self.span).start))?;
        let Some(entry) = entry else {
            return Ok(None);
        };
        self.parser
            .read_nested_query_in(
                query,
                entry.as_bytes(),
                entry.span().start,
                self.encoding,
                self.depth,
            )
            .map(Some)
            .map_err(|error| Error::encoding(error, field))
    }

    /// Independent signers in their original order, without an all-signers verdict.
    #[must_use]
    pub fn signers(&self) -> &[SignerInfo<'a>] {
        &self.signers
    }

    /// First-read original `SignerInfos` SET, preserving BER lengths/EOC for
    /// complete-object evidence inputs. Its members remain this same model.
    #[must_use]
    pub fn signer_set_element(&self) -> Element<'a> {
        self.signer_set
    }

    /// Original range of every field written before `signerInfos`, from the
    /// version through the optional certificate and revocation fields.
    #[must_use]
    pub fn fields_before_signers(&self) -> Span {
        Span {
            start: self.fields_start,
            length: self.signer_set.span().start - self.fields_start,
        }
    }

    /// The written certificate field, opened as the one element it is.
    #[must_use]
    pub fn certificate_source(&self) -> Option<FieldsSource<'a>> {
        self.field_source(self.certificate_set, "signedData.certificates")
    }

    /// The written revocation field, opened as the one element it is.
    #[must_use]
    pub fn revocation_source(&self) -> Option<FieldsSource<'a>> {
        self.field_source(self.revocation_set, "signedData.crls")
    }

    fn field_source(
        &self,
        written: Option<Field<'a>>,
        field: &'static str,
    ) -> Option<FieldsSource<'a>> {
        written.map(|written| FieldsSource {
            parser: self.parser,
            data: written.encoding,
            base: written.start,
            encoding: self.encoding,
            depth: self.depth,
            field,
        })
    }

    /// Refuses a reader of another parser session.
    pub fn require_session(&self, parent: &Reader<'_>, field: &'static str) -> Result<()> {
        if !core::ptr::eq(self.parser, parent.parser()) {
            return Err(Error::pkix(structured_pkix::Error::new(
                structured_pkix::ErrorCode::ForeignReader,
                field,
                self.span.start,
            )));
        }
        Ok(())
    }

    /// Refuses a `SignerInfo` that is not one of these signers, by identity.
    ///
    /// Constant work: a reference to one of these signers lies inside their
    /// storage, so an address range test replaces a scan of every signer.
    pub fn require_signer(&self, signer: &SignerInfo<'_>, field: &'static str) -> Result<()> {
        let storage = self.signers.as_ptr_range();
        let address = core::ptr::from_ref(signer).cast::<SignerInfo<'a>>();
        if !storage.contains(&address) {
            return Err(Error::schema(
                ErrorCode::InvalidLocation,
                field,
                signer.span().start,
            ));
        }
        Ok(())
    }

    /// Readable document faults, retaining their allocation lifetime.
    #[must_use]
    pub fn faults(&self) -> &[Error] {
        &self.faults
    }

    /// Original range of the whole `SignedData`.
    #[must_use]
    pub fn span(&self) -> Span {
        self.span
    }
}
