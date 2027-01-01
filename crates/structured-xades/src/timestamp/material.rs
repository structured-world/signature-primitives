//! Carried CMS revocation material, separate from XML material-pool ordinals.

use super::{TokenEntry, TokenView};
use crate::binary::Location;
use structured_asn1::{
    Element, Oid, Reader, Tag,
    memory::{MemoryError, OwnedVec, Work},
    universal,
};
use structured_cms::signed::OtherRevocationInfo;
use structured_ltv::material::CarriedOrigin;
use structured_pkix::{
    crl::CertificateList,
    ocsp::{BasicResponse, ResponseBytes},
};

/// One original carried artifact; availability is not authorization or status.
pub struct Carried<T> {
    /// Exact original token and choice, not a fingerprint or XML material index.
    pub origin: CarriedOrigin,
    /// Shared parsed original artifact, without normalization or copying.
    pub value: T,
}

/// Unsupported CMS revocation format, retained without claiming usable status.
pub struct OtherCarried<'source> {
    /// Original format identifier.
    pub kind: Oid<'source>,
    /// Whole original ANY element and its decoded-source location.
    pub value: Element<'source>,
}

/// Parsed known carried material, borrowing the frozen original token sources.
/// Embedded certificates remain available through each shared `BasicResponse`;
/// token certificates remain in the already parsed `SignedData` catalogue.
pub struct CarriedMaterial<'source, N, D, G> {
    pub(crate) view: TokenView<'source, N, D, G>,
    crls: OwnedVec<Carried<CertificateList<'source>>>,
    responses: OwnedVec<Carried<ResponseBytes<'source>>>,
    basic: OwnedVec<Carried<BasicResponse<'source>>>,
    other: OwnedVec<Carried<OtherCarried<'source>>>,
}

impl<'source, N, D, G> CarriedMaterial<'source, N, D, G> {
    /// Original complete and delta CRLs; pairing/authentication remain separate.
    #[must_use]
    pub fn crls(&self) -> &[Carried<CertificateList<'source>>] {
        &self.crls
    }
    /// Successful whole OCSP envelopes, including unsupported inner syntaxes.
    #[must_use]
    pub fn responses(&self) -> &[Carried<ResponseBytes<'source>>] {
        &self.responses
    }
    /// Known basic responses parsed once with their original embedded certificates.
    #[must_use]
    pub fn basic_responses(&self) -> &[Carried<BasicResponse<'source>>] {
        &self.basic
    }
    /// Original unsupported CMS formats, never counted as authenticated evidence.
    #[must_use]
    pub fn other(&self) -> &[Carried<OtherCarried<'source>>] {
        &self.other
    }
}

/// Original typed refusal; XML enclosure is physical identity, while inner
/// offsets refer to that token's retained decoded source, not physical XML.
#[derive(Debug)]
pub enum CarriedCause {
    /// Current operation's metadata traversal was refused.
    Encoding(structured_asn1::Error),
    /// Common CMS structural/format processing refused.
    Cms(structured_cms::Error),
    /// Shared CRL/basic-response syntax processing refused.
    Pkix(structured_pkix::Error),
    /// New catalogue metadata/capacity was refused before allocation.
    Resource(MemoryError),
}

/// Failure identifies the exact source pool and original XML enclosure even
/// after the scoped source buffers have been dropped.
#[derive(Debug)]
pub struct CarriedError<N, D, G> {
    /// Original encoded token XML enclosure and source generation.
    pub location: Location<N, D, G>,
    /// Actual token/choice; the choice may be the next not-yet-admitted item.
    pub origin: CarriedOrigin,
    /// Original cause, not converted to absent material or an untrusted status.
    pub cause: CarriedCause,
}

/// One original CMS choice, with no assertion about its trust or usability.
pub enum CarriedChoice<'a> {
    /// Complete or delta CRL.
    Crl(CertificateList<'a>),
    /// A successful OCSP envelope. Retain the envelope even if its known
    /// basic payload is malformed. An unsupported syntax gives `Ok(None)`.
    Ocsp {
        /// The original envelope.
        response: ResponseBytes<'a>,
        /// The independent payload reading.
        basic: Result<Option<BasicResponse<'a>>, structured_pkix::Error>,
    },
    /// An opaque format other than OCSP.
    Other(OtherCarried<'a>),
    /// A choice whose outer syntax or known value could not be read.
    Unreadable(CarriedCause),
}

fn terminal(cause: &structured_pkix::Error) -> bool {
    cause.is_resource() || cause.code() == structured_pkix::ErrorCode::ForeignReader
}

fn read_choice<'a>(
    operation: &Reader<'a>,
    reader: &Reader<'a>,
    entry: &Element<'a>,
) -> Result<CarriedChoice<'a>, CarriedCause> {
    // RFC 5652 §10.2.1 and RFC 5940 §3. Only a successful OCSP envelope
    // has a response payload. RFC 6960 §4.2.1 keeps unfamiliar types opaque.
    // https://www.rfc-editor.org/rfc/rfc5940#section-3
    if entry.tag() == Tag::constructed(universal::SEQUENCE) {
        return CertificateList::read_element(reader, entry)
            .map(CarriedChoice::Crl)
            .map_err(CarriedCause::Pkix);
    }
    let format = OtherRevocationInfo::read(reader, entry).map_err(CarriedCause::Cms)?;
    let other = OtherCarried {
        kind: format.kind(),
        value: format.value(),
    };
    let Some(response) = format.ocsp().map_err(CarriedCause::Cms)? else {
        return Ok(CarriedChoice::Other(other));
    };
    let basic = match response.basic_in(operation) {
        Err(cause) if terminal(&cause) => return Err(CarriedCause::Pkix(cause)),
        result => result,
    };
    Ok(CarriedChoice::Ocsp { response, basic })
}

impl<'source, N: Copy, D: Copy, G: Copy> TokenEntry<'_, 'source, N, D, G> {
    /// Inspect carried choices of this token independently of its siblings.
    /// Supply its zero-based position among all encapsulated tokens of the
    /// signature, counting unreadable tokens and excluding XML placeholders.
    /// This caller-supplied diagnostic ordinal does not establish coverage.
    ///
    /// Choices borrow the original decoded source and query, not the visit.
    /// Resource and visitor failures stop the walk at their original choice.
    pub fn inspect_material_in<'query>(
        &self,
        operation: &Reader<'query>,
        token: usize,
        mut visit: impl FnMut(
            Location<N, D, G>,
            CarriedOrigin,
            CarriedChoice<'query>,
        ) -> Result<(), MemoryError>,
    ) -> Result<(), CarriedError<N, D, G>>
    where
        'source: 'query,
    {
        operation.charge(1).map_err(|cause| CarriedError {
            location: self.source().location(),
            origin: CarriedOrigin { token, choice: 0 },
            cause: CarriedCause::Encoding(cause),
        })?;
        self.walk_choices(operation, token, |location, origin, choice| {
            visit(location, origin, choice).map_err(CarriedCause::Resource)
        })
    }

    fn walk_choices<'query>(
        &self,
        operation: &Reader<'query>,
        token: usize,
        mut visit: impl FnMut(
            Location<N, D, G>,
            CarriedOrigin,
            CarriedChoice<'query>,
        ) -> Result<(), CarriedCause>,
    ) -> Result<(), CarriedError<N, D, G>>
    where
        'source: 'query,
    {
        let message = self.reading().token().message();
        let location = self.source().location();
        let mut choice = 0;
        loop {
            let origin = CarriedOrigin { token, choice };
            let error = |cause| CarriedError {
                location,
                origin,
                cause,
            };
            let Some(reader) = message
                .revocation_reader_in(operation, choice)
                .map_err(|cause| error(CarriedCause::Cms(cause)))?
            else {
                return Ok(());
            };
            let value = match read_choice(operation, &reader, &message.revocations()[choice]) {
                Ok(value) => value,
                Err(CarriedCause::Cms(cause)) if !cause.is_terminal() => {
                    CarriedChoice::Unreadable(CarriedCause::Cms(cause))
                }
                Err(CarriedCause::Pkix(cause)) if !terminal(&cause) => {
                    CarriedChoice::Unreadable(CarriedCause::Pkix(cause))
                }
                Err(cause) => return Err(error(cause)),
            };
            visit(location, origin, value).map_err(error)?;
            choice += 1;
        }
    }
}

impl<'source, N: Copy, D: Copy, G: Copy> TokenView<'source, N, D, G> {
    /// Inspect each original revocation choice once, in token and choice
    /// order, without building a catalogue. A malformed choice does not
    /// suppress its siblings. The visitor is responsible for its own work
    /// and storage. Its earlier effects are retained on a later refusal.
    ///
    /// # Errors
    /// Source/query admission, resource errors and visitor refusal stop the
    /// walk at the original location. They never become unreadable evidence.
    pub fn inspect_material_in<'query>(
        &self,
        operation: &Reader<'query>,
        mut visit: impl FnMut(
            Location<N, D, G>,
            CarriedOrigin,
            CarriedChoice<'query>,
        ) -> Result<(), MemoryError>,
    ) -> Result<(), CarriedError<N, D, G>>
    where
        'source: 'query,
    {
        self.walk_material(operation, |location, origin, choice| {
            visit(location, origin, choice).map_err(CarriedCause::Resource)
        })
    }

    fn walk_material<'query>(
        &self,
        operation: &Reader<'query>,
        mut visit: impl FnMut(
            Location<N, D, G>,
            CarriedOrigin,
            CarriedChoice<'query>,
        ) -> Result<(), CarriedCause>,
    ) -> Result<(), CarriedError<N, D, G>>
    where
        'source: 'query,
    {
        if let Some(first) = self.sources().first() {
            operation
                .charge(self.sources().len() as u64)
                .map_err(|cause| CarriedError {
                    location: first.location(),
                    origin: CarriedOrigin {
                        token: 0,
                        choice: 0,
                    },
                    cause: CarriedCause::Encoding(cause),
                })?;
        }
        for (token, (source, reading)) in self.sources().iter().zip(self.readings()).enumerate() {
            TokenEntry { source, reading }.walk_choices(operation, token, &mut visit)?;
        }
        Ok(())
    }

    /// Decodes all known revocation choices before returning any catalogue.
    /// A partial result is dropped on failure; original source buffers remain
    /// intact. Current operation and original source ceilings both govern every
    /// shared decoder. No acquisition, crypto, actor selection or B-level claim.
    pub fn material_in<'query>(
        &self,
        operation: &Reader<'query>,
    ) -> Result<CarriedMaterial<'query, N, D, G>, CarriedError<N, D, G>>
    where
        'source: 'query,
    {
        let execution = operation.execution();
        let mut crls = execution.vector();
        let mut responses = execution.vector();
        let mut basic = execution.vector();
        let mut other = execution.vector();
        self.walk_material(operation, |_, origin, choice| {
            match choice {
                CarriedChoice::Crl(value) => crls.try_push(Carried { origin, value }),
                CarriedChoice::Ocsp {
                    response,
                    basic: payload,
                } => {
                    if let Some(value) = payload.map_err(CarriedCause::Pkix)? {
                        basic
                            .try_push(Carried { origin, value })
                            .map_err(CarriedCause::Resource)?;
                    }
                    responses.try_push(Carried {
                        origin,
                        value: response,
                    })
                }
                CarriedChoice::Other(value) => other.try_push(Carried { origin, value }),
                CarriedChoice::Unreadable(cause) => return Err(cause),
            }
            .map_err(CarriedCause::Resource)
        })?;
        Ok(CarriedMaterial {
            view: self.reborrow(),
            crls: crls.into_owned(),
            responses: responses.into_owned(),
            basic: basic.into_owned(),
            other: other.into_owned(),
        })
    }
}
