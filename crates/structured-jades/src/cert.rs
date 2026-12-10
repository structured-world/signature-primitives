use crate::{Crypto, DigestRegistry, Error, Failure, Input, json::Value, octets, verify};
use structured_asn1::{
    Encoding, Parser,
    memory::{OwnedVec, Work},
};
use structured_base64::{STANDARD, URL_SAFE_NO_PAD};
use structured_pkix::Certificate;

pub(crate) fn read_cert<'a, W: Work + 'a>(
    bytes: &'a [u8],
    parser: &'a Parser,
    work: &W,
) -> Result<Certificate<'a>, Error> {
    let mut reader = work.read_source(parser, bytes, 0, Encoding::Der, 0)?;
    let original = reader
        .next_element()?
        .ok_or(Error::Invalid("certificate"))?;
    if !reader.is_empty() {
        return Err(Error::Invalid("trailing certificate data"));
    }
    Ok(Certificate::read_element(&reader, &original)?)
}

pub(crate) fn carried<W: Work>(
    header: Value<'_, '_>,
    work: &W,
) -> Result<Option<OwnedVec<u8, W>>, Error> {
    let Some(chain) = header.member("x5c", work)? else {
        return Ok(None);
    };
    let parser = Parser::der(work.memory().clone());
    let mut signer = None;
    for certificate in chain.array()? {
        let text = certificate.string()?.text(work)?;
        let bytes = octets::decode(STANDARD, text.bytes(), "x5c", work)?;
        read_cert(&bytes, &parser, work)?;
        if signer.is_none() {
            signer = Some(bytes);
        }
    }
    if signer.is_none() {
        return Err(Error::Invalid("x5c"));
    }
    Ok(signer)
}

pub(crate) fn bind<'p, C: Crypto<'p>, A, W: Work>(
    header: Value<'_, '_>,
    certificate: &[u8],
    carried: Option<&[u8]>,
    crypto: &'p C,
    work: &W,
) -> Result<bool, Failure<C::Error, A>> {
    let sha256 = header.member("x5t#S256", work)?;
    let other = header.member("x5t#o", work)?;
    let path = header.member("sigX5ts", work)?;
    if carried.is_none() && sha256.is_none() && other.is_none() && path.is_none() {
        return Err(Error::Missing("protected certificate binding").into());
    }
    let mut matched = true;
    if let Some(carried) = carried {
        work.charge_work(certificate.len().min(carried.len()) as u64)?;
        matched &= carried == certificate;
    }
    if let Some(expected) = sha256 {
        matched &= bind_hash(expected, "sha-256", certificate, crypto, work)?;
    }
    if let Some(expected) = other {
        matched &= bind_other(expected, false, certificate, crypto, work)?;
    }
    if let Some(path) = path {
        let mut path = path.array()?;
        let signer = path.next().ok_or(Error::Invalid("sigX5ts"))?;
        let first_ca = path.next().ok_or(Error::Invalid("sigX5ts"))?;
        matched &= bind_other(signer, true, certificate, crypto, work)?;
        for issuer in core::iter::once(first_ca).chain(path) {
            let (_, hash) = reference(issuer, work)?;
            let hash = hash.string()?.text(work)?;
            octets::validate_url(hash.bytes(), "digVal", work)?;
        }
    }
    Ok(matched)
}

fn reference<'d, 'a, W: Work>(
    object: Value<'d, 'a>,
    work: &W,
) -> Result<(Value<'d, 'a>, Value<'d, 'a>), Error> {
    for (name, _) in object.object()? {
        if !name.equals("digAlg", work)? && !name.equals("digVal", work)? {
            return Err(Error::Invalid("certificate reference"));
        }
    }
    let name = object.required("digAlg", work)?;
    name.string()?;
    Ok((name, object.required("digVal", work)?))
}

fn bind_other<'p, C: Crypto<'p>, A, W: Work>(
    object: Value<'_, '_>,
    allow_sha256: bool,
    certificate: &[u8],
    crypto: &'p C,
    work: &W,
) -> Result<bool, Failure<C::Error, A>> {
    let (name, value) = reference(object, work)?;
    let name = name.string()?.text(work)?;
    // ETSI TS 119 182-1 §§5.2.2.2–3 exclude SHA-256 for x5t#o only.
    if !allow_sha256 && name.bytes().eq_ignore_ascii_case(b"sha-256") {
        return Err(Error::Invalid("x5t#o").into());
    }
    work.charge_work(name.bytes().len() as u64)?;
    bind_hash(value, name.str(), certificate, crypto, work)
}

fn bind_hash<'p, C: Crypto<'p>, A, W: Work>(
    expected: Value<'_, '_>,
    name: &str,
    certificate: &[u8],
    crypto: &'p C,
    work: &W,
) -> Result<bool, Failure<C::Error, A>> {
    let raw = expected.string()?.text(work)?;
    let digest = octets::decode(URL_SAFE_NO_PAD, raw.bytes(), "certificate digest", work)?;
    let first = [certificate];
    let input = Input::ranges(&first, &[], false, &[]);
    verify::matches(
        crypto,
        DigestRegistry::NamedInformation,
        name,
        &digest,
        &input,
        work,
    )
}
