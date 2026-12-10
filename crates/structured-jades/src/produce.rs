use crate::{
    Crypto, Detached, Error, Failure, Form, Input, InputError, Resolver, cert, detached,
    headers::Header,
    json::{Json, Text},
    jws::Wire,
    octets,
};
use structured_asn1::{
    Parser,
    memory::{OwnedVec, Work},
};

/// Caller-owned private signing operation, selected independently of the
/// document, over the same streamed input used by verification.
pub trait Signer<'a>: Crypto<'a> {
    /// Signature bytes in the selected JOSE algorithm's wire representation.
    type Signature: AsRef<[u8]>;

    /// Sign with the caller-selected key corresponding to this certificate.
    fn sign<W: Work>(
        &'a self,
        algorithm: &str,
        certificate: &[u8],
        input: &Input<'_>,
        work: &W,
    ) -> Result<Self::Signature, InputError<Self::Error>>;
}

/// Shared serialization payload for a newly created JWS.
#[derive(Clone, Copy)]
pub enum Content<'a> {
    /// Original attached payload bytes, before the protected b64 transform.
    Attached(&'a [u8]),
    /// Omit the payload slot from JSON or leave it empty in compact JWS.
    Detached,
}

/// Protected header and selected signing inputs for one new signature.
pub struct Create<'a, R> {
    /// Exact UTF-8 bytes to put into the protected header's Base64url value.
    pub protected_json: &'a str,
    /// Original DER certificate corresponding to the selected signing key.
    pub certificate: &'a [u8],
    /// Data supplied for detached signatures, or empty when attached.
    pub detached: Detached<'a, R>,
}

struct Parts<W: Work> {
    protected: OwnedVec<u8, W>,
    signed: OwnedVec<u8, W>,
}

/// Create compact, flattened or general `JAdES`. The protected header is encoded
/// exactly as supplied. The caller chooses the algorithms and private keys.
/// The returned owner accounts for its capacity until it is dropped.
pub fn create<'p, C: Signer<'p>, R: Resolver, W: Work>(
    form: Form,
    content: Content<'_>,
    requests: &[Create<'_, R>],
    crypto: &'p C,
    work: &W,
) -> Result<OwnedVec<u8, W>, Failure<C::Error, R::Error>> {
    if requests.is_empty() || (form != Form::General && requests.len() != 1) {
        return Err(Error::Invalid("signature count").into());
    }
    let b64 = preflight(requests, work)?;
    let encoded;
    let payload = match content {
        Content::Attached(payload) if b64 => {
            encoded = octets::url(payload, work)?;
            Some(octets::utf8(&encoded, "payload", work)?)
        }
        Content::Attached(payload) => {
            let text = octets::utf8(payload, "payload", work)?;
            if form == Form::Compact {
                work.charge_work(payload.len() as u64)?;
                if payload
                    .iter()
                    .any(|b| !(0x20..=0x7e).contains(b) || *b == b'.')
                {
                    return Err(Error::Invalid("compact payload").into());
                }
            }
            Some(text)
        }
        Content::Detached => None,
    };
    let mut signatures = work.vector();
    for request in requests {
        let json = Json::parse(request.protected_json, work)?;
        let header = Header::read(json.root(), work)?;
        let carried = cert::carried(header.root, work)?;
        let parser = Parser::der(work.memory().clone());
        cert::read_cert(request.certificate, &parser, work)?;
        if !cert::bind(
            header.root,
            request.certificate,
            carried.as_deref(),
            crypto,
            work,
        )? {
            return Err(Error::Invalid("signing certificate binding").into());
        }
        let (coverage, matched) = detached::cover(
            &header,
            payload.map(Wire::Compact),
            &request.detached,
            crypto,
            work,
        )?;
        if !matched {
            return Err(Error::Invalid("detached digest binding").into());
        }
        let protected = octets::url(request.protected_json.as_bytes(), work)?;
        let algorithm = header.alg.string()?.text(work)?;
        let signed = coverage.with_input(false, &[&protected, b"."], &[], |input| {
            crypto.sign(algorithm.str(), request.certificate, input, work)
        })?;
        if signed.as_ref().is_empty() {
            return Err(Error::Invalid("empty signature").into());
        }
        signatures.try_push(Parts {
            protected,
            signed: octets::url(signed.as_ref(), work)?,
        })?;
    }
    let mut output = work.vector();
    if form == Form::Compact {
        let first = &signatures[0];
        output.try_extend_from_slice(&first.protected)?;
        output.try_push(b'.')?;
        if let Some(payload) = payload {
            output.try_extend_from_slice(payload.as_bytes())?;
        }
        output.try_push(b'.')?;
        output.try_extend_from_slice(&first.signed)?;
        return Ok(output);
    }
    json_start(form, payload.map(str::as_bytes), &mut output, work)?;
    for (index, signature) in signatures.iter().enumerate() {
        json_entry_start(form, index, &mut output)?;
        json_signature(&signature.protected, &signature.signed, &mut output, work)?;
        json_entry_end(form, &mut output)?;
    }
    json_end(form, &mut output)?;
    Ok(output)
}

fn preflight<W: Work, R>(requests: &[Create<'_, R>], work: &W) -> Result<bool, Error> {
    let mut b64 = None;
    for request in requests {
        let json = Json::parse(request.protected_json, work)?;
        let header = Header::read(json.root(), work)?;
        header.for_creation(work)?;
        if b64
            .replace(header.b64)
            .is_some_and(|previous| previous != header.b64)
        {
            return Err(Error::Invalid("mixed b64"));
        }
    }
    b64.ok_or(Error::Missing("signatures"))
}

pub(crate) fn json_start<W: Work>(
    form: Form,
    payload: Option<&[u8]>,
    output: &mut OwnedVec<u8, W>,
    work: &W,
) -> Result<(), Error> {
    output.try_push(b'{')?;
    if let Some(payload) = payload {
        output.try_extend_from_slice(b"\"payload\":")?;
        quote(payload, output, work)?;
        output.try_push(b',')?;
    }
    if form == Form::General {
        output.try_extend_from_slice(b"\"signatures\":[")?;
    }
    Ok(())
}

pub(crate) fn json_entry_start<W: Work>(
    form: Form,
    index: usize,
    output: &mut OwnedVec<u8, W>,
) -> Result<(), Error> {
    if form == Form::General {
        if index != 0 {
            output.try_push(b',')?;
        }
        output.try_push(b'{')?;
    }
    Ok(())
}

pub(crate) fn json_signature<W: Work>(
    protected: &[u8],
    signature: &[u8],
    output: &mut OwnedVec<u8, W>,
    work: &W,
) -> Result<(), Error> {
    output.try_extend_from_slice(b"\"protected\":")?;
    quote(protected, output, work)?;
    output.try_extend_from_slice(b",\"signature\":")?;
    quote(signature, output, work)
}

pub(crate) fn json_entry_end<W: Work>(
    form: Form,
    output: &mut OwnedVec<u8, W>,
) -> Result<(), Error> {
    if form == Form::General {
        output.try_push(b'}')?;
    }
    Ok(())
}

pub(crate) fn json_end<W: Work>(form: Form, output: &mut OwnedVec<u8, W>) -> Result<(), Error> {
    if form == Form::General {
        output.try_push(b']')?;
    }
    output.try_push(b'}')?;
    Ok(())
}

pub(crate) fn payload_text<'a, W: Work>(
    data: Option<Wire<'a>>,
    work: &W,
) -> Result<Option<Text<'a, W>>, Error> {
    data.map(|data| data.text(work)).transpose()
}

pub(crate) fn quote<W: Work>(
    input: &[u8],
    out: &mut OwnedVec<u8, W>,
    work: &W,
) -> Result<(), Error> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    work.charge_work(input.len() as u64)?;
    out.try_push(b'"')?;
    let mut start = 0;
    for (offset, &byte) in input.iter().enumerate() {
        let escaped;
        let replacement = match byte {
            b'"' => &b"\\\""[..],
            b'\\' => &b"\\\\"[..],
            0..=0x1f => {
                escaped = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[usize::from(byte >> 4)],
                    HEX[usize::from(byte & 15)],
                ];
                &escaped
            }
            _ => continue,
        };
        out.try_extend_from_slice(&input[start..offset])?;
        out.try_extend_from_slice(replacement)?;
        start = offset + 1;
    }
    out.try_extend_from_slice(&input[start..])?;
    out.try_push(b'"')?;
    Ok(())
}
