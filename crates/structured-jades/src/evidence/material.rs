use crate::{Error, cert, json::Value, octets};
use structured_asn1::{
    Encoding, Parser,
    memory::{OwnedVec, Work},
};
use structured_base64::STANDARD;

use super::properties::{Item, KindOf};

/// Kind of an original DER validation object carried by `JAdES`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaterialKind {
    /// X.509 certificate.
    Certificate,
    /// X.509 certificate revocation list, including any delta CRL.
    Crl,
    /// Full RFC 6960 `OCSPResponse`.
    Ocsp,
    /// X.509 attribute certificate.
    AttributeCertificate,
    /// Original RFC 3161 token whose signing path is a participant.
    Timestamp,
}

/// A decoded validation object retaining its producing storage charge.
pub struct Material<W: Work> {
    kind: MaterialKind,
    ordinal: Option<usize>,
    token: Option<usize>,
    bytes: OwnedVec<u8, W>,
}

impl<W: Work> Material<W> {
    /// Type of this validation object.
    #[must_use]
    pub const fn kind(&self) -> MaterialKind {
        self.kind
    }

    /// Original zero-based etsiU ordinal, or `None` for the protected chain.
    #[must_use]
    pub const fn ordinal(&self) -> Option<usize> {
        self.ordinal
    }

    /// Ordinal in an RFC 3161 token container, when this is a token.
    #[must_use]
    pub const fn token_ordinal(&self) -> Option<usize> {
        self.token
    }

    /// Original DER bytes, without reserialization.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.bytes
    }
}

pub(super) fn retained<W: Work>(
    kind: MaterialKind,
    ordinal: usize,
    bytes: OwnedVec<u8, W>,
) -> Material<W> {
    Material {
        kind,
        ordinal: Some(ordinal),
        token: None,
        bytes,
    }
}

pub(super) fn token<W: Work>(
    ordinal: Option<usize>,
    token: usize,
    bytes: OwnedVec<u8, W>,
) -> Material<W> {
    Material {
        kind: MaterialKind::Timestamp,
        ordinal,
        token: Some(token),
        bytes,
    }
}

pub(super) fn carried<W: Work>(
    header: Value<'_, '_>,
    work: &W,
) -> Result<OwnedVec<Material<W>, W>, Error> {
    let mut list = work.vector();
    if let Some(chain) = header.member("x5c", work)? {
        let parser = Parser::der(work.memory().clone());
        for value in chain.array()? {
            let text = value.string()?.text(work)?;
            let bytes = octets::decode(STANDARD, text.bytes(), "x5c", work)?;
            cert::read_cert(&bytes, &parser, work)?;
            list.try_push(Material {
                kind: MaterialKind::Certificate,
                ordinal: None,
                token: None,
                bytes,
            })?;
        }
    }
    Ok(list)
}

pub(super) fn add<W: Work>(
    item: &Item<'_, W>,
    ordinal: usize,
    list: &mut OwnedVec<Material<W>, W>,
    work: &W,
) -> Result<(), Error> {
    match item.kind {
        KindOf::Certificates | KindOf::AttributeCertificates => {
            item.with_value(work, |value| certificates(value, ordinal, list, work))
        }
        KindOf::Revocations | KindOf::AttributeRevocations => {
            item.with_value(work, |value| revocations(value, ordinal, list, work))
        }
        KindOf::TimestampMaterial | KindOf::AnyMaterial => {
            item.with_value(work, |value| validation_values(value, ordinal, list, work))
        }
        _ => Ok(()),
    }
}

fn validation_values<W: Work>(
    value: Value<'_, '_>,
    ordinal: usize,
    list: &mut OwnedVec<Material<W>, W>,
    work: &W,
) -> Result<(), Error> {
    let mut found = false;
    for (name, value) in value.object()? {
        if name.equals("xVals", work)? {
            certificates(value, ordinal, list, work)?;
        } else if name.equals("rVals", work)? {
            revocations(value, ordinal, list, work)?;
        } else {
            return Err(Error::Invalid("validationVals"));
        }
        found = true;
    }
    if !found {
        return Err(Error::Invalid("validationVals"));
    }
    Ok(())
}

fn certificates<W: Work>(
    values: Value<'_, '_>,
    ordinal: usize,
    list: &mut OwnedVec<Material<W>, W>,
    work: &W,
) -> Result<(), Error> {
    let parser = Parser::der(work.memory().clone());
    let before = list.len();
    for item in values.array()? {
        let mut fields = item.object()?;
        let (name, value) = fields.next().ok_or(Error::Invalid("xVals"))?;
        if fields.next().is_some() {
            return Err(Error::Invalid("xVals"));
        }
        if !name.equals("x509Cert", work)? {
            return Err(Error::Unsupported("otherCert"));
        }
        let bytes = pki_object(value, work)?;
        cert::read_cert(&bytes, &parser, work)?;
        list.try_push(Material {
            kind: MaterialKind::Certificate,
            ordinal: Some(ordinal),
            token: None,
            bytes,
        })?;
    }
    if list.len() == before {
        return Err(Error::Invalid("xVals"));
    }
    Ok(())
}

fn revocations<W: Work>(
    values: Value<'_, '_>,
    ordinal: usize,
    list: &mut OwnedVec<Material<W>, W>,
    work: &W,
) -> Result<(), Error> {
    let parser = Parser::der(work.memory().clone());
    let initial = list.len();
    for (name, array) in values.object()? {
        let kind = if name.equals("crlVals", work)? {
            MaterialKind::Crl
        } else if name.equals("ocspVals", work)? {
            MaterialKind::Ocsp
        } else if name.equals("otherVals", work)? {
            return Err(Error::Unsupported("otherVals"));
        } else {
            return Err(Error::Invalid("rVals"));
        };
        let before = list.len();
        for value in array.array()? {
            let bytes = pki_object(value, work)?;
            check_der(&bytes, kind, &parser, work)?;
            list.try_push(Material {
                kind,
                ordinal: Some(ordinal),
                token: None,
                bytes,
            })?;
        }
        if list.len() == before {
            return Err(Error::Invalid("empty revocation values"));
        }
    }
    if list.len() == initial {
        return Err(Error::Invalid("rVals"));
    }
    Ok(())
}

pub(super) fn check_der<'a, W: Work + 'a>(
    bytes: &'a [u8],
    kind: MaterialKind,
    parser: &'a Parser,
    work: &W,
) -> Result<(), Error> {
    let mut src = work.read_source(parser, bytes, 0, Encoding::Der, 0)?;
    let element = src
        .next_element()?
        .ok_or(Error::Invalid("empty PKI object"))?;
    if !src.is_empty() {
        return Err(Error::Invalid("trailing PKI object data"));
    }
    match kind {
        MaterialKind::Crl => {
            structured_pkix::crl::CertificateList::read_element(&src, &element)?;
        }
        MaterialKind::Ocsp => {
            structured_pkix::ocsp::Response::read_element(&src, &element)?;
        }
        MaterialKind::Certificate => {
            cert::read_cert(bytes, parser, work)?;
        }
        MaterialKind::AttributeCertificate => {
            structured_cms::attribute_certificate::AttributeCertificate::read_element(
                &src, &element,
            )?;
        }
        MaterialKind::Timestamp => return Err(Error::Invalid("timestamp in validation values")),
    }
    Ok(())
}

fn pki_object<W: Work>(value: Value<'_, '_>, work: &W) -> Result<OwnedVec<u8, W>, Error> {
    for (name, field) in value.object()? {
        if name.equals("encoding", work)? {
            if !field
                .string()?
                .equals("http://uri.etsi.org/01903/v1.2.2#DER", work)?
            {
                return Err(Error::Unsupported("PKI encoding"));
            }
        } else if name.equals("specRef", work)? {
            field.string()?;
        } else if !name.equals("val", work)? {
            return Err(Error::Invalid("pkiOb"));
        }
    }
    let text = value.required("val", work)?.string()?.text(work)?;
    octets::decode(STANDARD, text.bytes(), "pkiOb", work)
}
