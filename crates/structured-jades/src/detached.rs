use crate::{
    Crypto, DigestRegistry, Error, Failure, Input,
    headers::Header,
    input::HttpRange,
    json::{Text, Value},
    jws::Wire,
    octets, verify,
};
use structured_asn1::memory::{OwnedVec, Work};
use structured_base64::{STANDARD, URL_SAFE_NO_PAD};

const URI: &str = "http://uri.etsi.org/19182/ObjectIdByURI";
const URI_HASH: &str = "http://uri.etsi.org/19182/ObjectIdByURIHash";
const HTTP: &str = "http://uri.etsi.org/19182/HttpHeaders";

/// Caller-owned reference acquisition. The library never dereferences a URL
/// itself. Each successful answer supplies the complete object for this
/// reference, in storage that remains borrowed throughout the operation.
pub trait Resolver {
    /// Original admission, I/O or lookup error.
    type Error;
    /// Retrieve an original referenced object by its signed URI reference.
    fn object<W: Work>(&self, reference: &str, work: &W) -> Result<Option<&[u8]>, Self::Error>;
}

/// The request or response metadata covered by synthetic HTTP sigD fields.
#[derive(Clone, Copy)]
pub enum HttpStartLine<'a> {
    /// A request with the original path and optional query.
    Request {
        /// HTTP method token.
        method: &'a str,
        /// The HTTP path-absolute and optional query, without fragment.
        target: &'a str,
    },
    /// The caller's original HTTP/1.x status line, excluding CRLF.
    Response(&'a str),
    /// An HTTP/2 status value, as carried by the pseudo-header.
    ResponseStatus(u16),
}

/// Original message components supplied by the caller, in wire order.
#[derive(Clone, Copy)]
pub struct HttpMessage<'a> {
    /// Optional request target or response status context.
    pub start: Option<HttpStartLine<'a>>,
    /// Header field occurrences in wire order, keeping repeated names.
    pub fields: &'a [(&'a str, &'a [u8])],
    /// Complete original body, where acquired. Empty and absent are distinct.
    pub body: Option<&'a [u8]>,
}

/// Original detached data capabilities supplied for one signature.
pub struct Detached<'a, R> {
    /// One detached payload for a signature without sigD.
    pub bytes: Option<&'a [u8]>,
    /// Resolver for the signed URI mode of sigD.
    pub resolver: &'a R,
    /// Original HTTP message for the `sigD` `HttpHeaders` mode.
    pub http: Option<HttpMessage<'a>>,
}

pub(crate) enum Coverage<'a, W: Work> {
    Encoded(Text<'a, W>),
    Bytes(&'a [u8], bool),
    Objects(OwnedVec<&'a [u8], W>, bool, bool),
    Http(OwnedVec<u8, W>, OwnedVec<HttpRange<'a>, W>),
}

impl<W: Work> Coverage<'_, W> {
    pub(crate) fn with_input<T>(
        &self,
        archive: bool,
        first: &[&[u8]],
        last: &[&[u8]],
        call: impl FnOnce(&Input<'_>) -> T,
    ) -> T {
        let single;
        let (objects, b64) = match self {
            Self::Encoded(wire) => {
                single = [wire.bytes()];
                (&single[..], false)
            }
            Self::Bytes(bytes, b64) => {
                single = [*bytes];
                (&single[..], *b64)
            }
            Self::Objects(_, _, true) if !archive => (&[][..], false),
            Self::Objects(objects, b64, _) => (&objects[..], *b64),
            Self::Http(signed, archived) => {
                if archive {
                    return call(&Input::http(first, signed, archived, last));
                }
                single = [&signed[..]];
                (&single[..], false)
            }
        };
        call(&Input::ranges(first, objects, b64, last))
    }
}

struct References<'d, 'a> {
    pars: Value<'d, 'a>,
    mechanism: Mechanism,
    hash: Option<(Value<'d, 'a>, Value<'d, 'a>)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mechanism {
    Uri,
    UriHash,
    Http,
}

impl<'d, 'a> References<'d, 'a> {
    fn read<W: Work>(value: Value<'d, 'a>, b64: bool, work: &W) -> Result<Self, Error> {
        let method = value.required("mId", work)?.string()?;
        let mechanism = if method.equals(URI, work)? {
            Mechanism::Uri
        } else if method.equals(URI_HASH, work)? {
            Mechanism::UriHash
        } else if method.equals(HTTP, work)? {
            Mechanism::Http
        } else {
            return Err(Error::Unsupported("sigD mId"));
        };
        for (name, _) in value.object()? {
            if !name.equals("mId", work)?
                && !name.equals("pars", work)?
                && !name.equals("hashM", work)?
                && !name.equals("hashV", work)?
                && !name.equals("ctys", work)?
            {
                return Err(Error::Invalid("sigD member"));
            }
        }
        let pars = value.required("pars", work)?;
        let mut count = 0;
        for name in pars.array()? {
            work.charge_work(1)?;
            let name = name.string()?.text(work)?;
            work.charge_work(name.bytes().len() as u64)?;
            let valid = if mechanism == Mechanism::Http {
                valid_http_name(name.bytes())
            } else {
                valid_locator(name.bytes())
            };
            if !valid {
                return Err(Error::Invalid("sigD pars"));
            }
            count += 1;
        }
        if count == 0 {
            return Err(Error::Invalid("sigD pars"));
        }
        if let Some(types) = value.member("ctys", work)?
            && (mechanism == Mechanism::Http || string_count(types, work)? != count)
        {
            return Err(Error::Invalid("sigD ctys"));
        }
        let method = value.member("hashM", work)?;
        let values = value.member("hashV", work)?;
        let hash = match (mechanism, method, values) {
            (Mechanism::UriHash, Some(method), Some(values)) => {
                method.string()?;
                if string_count(values, work)? != count {
                    return Err(Error::Invalid("sigD hashV"));
                }
                for digest in values.array()? {
                    let digest = digest.string()?.text(work)?;
                    if digest.bytes().is_empty() {
                        return Err(Error::Invalid("sigD hashV"));
                    }
                    octets::validate_url(digest.bytes(), "sigD hashV", work)?;
                }
                Some((method, values))
            }
            (Mechanism::Uri, None, None) => None,
            (Mechanism::Http, None, None) if !b64 => None,
            _ => return Err(Error::Invalid("sigD mechanism parameters")),
        };
        Ok(Self {
            pars,
            mechanism,
            hash,
        })
    }
}

fn string_count<W: Work>(values: Value<'_, '_>, work: &W) -> Result<usize, Error> {
    let mut count = 0;
    for value in values.array()? {
        work.charge_work(1)?;
        value.string()?;
        count += 1;
    }
    Ok(count)
}

fn valid_locator(input: &[u8]) -> bool {
    // RFC 3986 §2.1 requires two hex digits in every percent-encoded octet.
    // Scheme/base resolution and actual locator selection belong to the resolver.
    let mut remaining = input;
    while let Some((&byte, rest)) = remaining.split_first() {
        if byte == b'%' {
            let [a, b, tail @ ..] = rest else {
                return false;
            };
            if !a.is_ascii_hexdigit() || !b.is_ascii_hexdigit() {
                return false;
            }
            remaining = tail;
        } else {
            if !byte.is_ascii_alphanumeric() && !b"-._~:/?#[]@!$&'()*+,;=".contains(&byte) {
                return false;
            }
            remaining = rest;
        }
    }
    !input.is_empty()
}

fn token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&byte)
}

fn valid_http_name(input: &[u8]) -> bool {
    matches!(input, b"(request target)" | b"(response status)")
        || (!input.is_empty() && input.iter().all(|&b| token(b) && !b.is_ascii_uppercase()))
}

type Covered<'a, W, C, A> = Result<(Coverage<'a, W>, bool), Failure<C, A>>;

pub(crate) fn cover<'a, 'p, C: Crypto<'p>, R: Resolver, W: Work>(
    header: &Header<'_, '_>,
    wire: Option<Wire<'a>>,
    detached: &Detached<'a, R>,
    crypto: &'p C,
    work: &W,
) -> Covered<'a, W, C::Error, R::Error> {
    let Some(sigd) = header.sig_d else {
        return match (wire, detached.bytes) {
            (Some(wire), None) => Ok((Coverage::Encoded(wire.text(work)?), true)),
            (None, Some(bytes)) => Ok((Coverage::Bytes(bytes, header.b64), true)),
            (None, None) => Err(Error::Missing("detached payload").into()),
            (Some(_), Some(_)) => Err(Error::Invalid("detached payload with attached data").into()),
        };
    };
    if wire.is_some() || detached.bytes.is_some() {
        return Err(Error::Invalid("sigD payload placement").into());
    }
    let refs = References::read(sigd, header.b64, work)?;
    if refs.mechanism == Mechanism::Http {
        let http = detached.http.ok_or(Error::Missing("HTTP message"))?;
        return http_coverage(&refs, http, crypto, work);
    }
    let mut objects = work.vector();
    let mut matched = true;
    let hash = refs
        .hash
        .map(|(method, values)| Ok::<_, Error>((method.string()?.text(work)?, values.array()?)))
        .transpose()?;
    let mut values = hash;
    for reference in refs.pars.array()? {
        let reference = reference.string()?.text(work)?;
        work.charge_work(reference.bytes().len() as u64)?;
        let object = detached
            .resolver
            .object(reference.str(), work)
            .map_err(Failure::Acquisition)?
            .ok_or(Error::Missing("referenced data object"))?;
        if let Some((name, values)) = &mut values {
            let text = values
                .next()
                .expect("parallel sigD arrays")
                .string()?
                .text(work)?;
            let digest = octets::decode(URL_SAFE_NO_PAD, text.bytes(), "hashV", work)?;
            let objects = [object];
            let input = Input::ranges(&[], &objects, header.b64, &[]);
            matched &= verify::matches(
                crypto,
                DigestRegistry::Jose,
                name.str(),
                &digest,
                &input,
                work,
            )?;
        }
        objects.try_push(object)?;
    }
    Ok((
        Coverage::Objects(objects, header.b64, refs.mechanism == Mechanism::UriHash),
        matched,
    ))
}

fn http_coverage<'a, 'p, C: Crypto<'p>, A, W: Work>(
    refs: &References<'_, '_>,
    message: HttpMessage<'a>,
    crypto: &'p C,
    work: &W,
) -> Covered<'a, W, C::Error, A> {
    let mut signed = work.vector();
    let mut archived = work.vector();
    let mut matched = true;
    let mut first = true;
    for field in refs.pars.array()? {
        let field = field.string()?.text(work)?;
        let delimiter = signed.len();
        if !first {
            signed.try_push(b'\n')?;
        }
        first = false;
        let start = signed.len();
        let name = field.bytes();
        http_field(name, message, &mut signed, work)?;
        if name == b"digest" {
            // ETSI §5.3.6.2.3 inserts the HTTP body in place of its signed
            // Digest field into the archive preimage.
            let body = message.body.ok_or(Error::Missing("HTTP body"))?;
            matched &= http_digest(&signed[start + 8..], body, crypto, work)?;
            archived.try_push(HttpRange::Header(delimiter..start))?;
            archived.try_push(HttpRange::Body(body))?;
        } else {
            archived.try_push(HttpRange::Header(delimiter..signed.len()))?;
        }
    }
    Ok((Coverage::Http(signed, archived), matched))
}

fn http_field<W: Work>(
    name: &[u8],
    message: HttpMessage<'_>,
    output: &mut OwnedVec<u8, W>,
    work: &W,
) -> Result<(), Error> {
    match (name, message.start) {
        (b"(request target)", Some(HttpStartLine::Request { method, target })) => {
            work.charge_work(method.len() as u64 + target.len() as u64)?;
            if method.is_empty()
                || !method.bytes().all(token)
                || !target.starts_with('/')
                || !valid_locator(target.as_bytes())
                || target.contains('#')
            {
                return Err(Error::Invalid("HTTP request target"));
            }
            for byte in method.bytes() {
                output.try_push(byte.to_ascii_lowercase())?;
            }
            output.try_push(b' ')?;
            output.try_extend_from_slice(target.as_bytes())?;
            return Ok(());
        }
        (b"(response status)", Some(HttpStartLine::Response(line))) => {
            work.charge_work(line.len() as u64)?;
            if !line.starts_with("HTTP/1.") || line.bytes().any(|b| matches!(b, b'\r' | b'\n')) {
                return Err(Error::Invalid("HTTP status line"));
            }
            output.try_extend_from_slice(line.as_bytes())?;
            return Ok(());
        }
        (b"(response status)", Some(HttpStartLine::ResponseStatus(status @ 100..=599))) => {
            for digit in [status / 100, status / 10 % 10, status % 10] {
                output.try_push(b'0' + u8::try_from(digit).expect("decimal digit"))?;
            }
            return Ok(());
        }
        (b"(request target)" | b"(response status)", _) => {
            return Err(Error::Missing("HTTP start line"));
        }
        _ => {}
    }
    let mut found = false;
    for &(key, value) in message.fields {
        work.charge_work(1 + key.len().min(name.len()) as u64)?;
        if !name.eq_ignore_ascii_case(key.as_bytes()) {
            continue;
        }
        work.charge_work(value.len() as u64)?;
        if value.iter().any(|byte| matches!(byte, b'\r' | b'\n')) {
            return Err(Error::Invalid("HTTP field value"));
        }
        if found {
            output.try_extend_from_slice(b", ")?;
        } else {
            output.try_extend_from_slice(name)?;
            output.try_extend_from_slice(b": ")?;
            found = true;
        }
        let start = value
            .iter()
            .position(|byte| !matches!(byte, b' ' | b'\t'))
            .unwrap_or(value.len());
        let value = &value[start..];
        let end = value
            .iter()
            .rposition(|byte| !matches!(byte, b' ' | b'\t'))
            .map_or(0, |at| at + 1);
        output.try_extend_from_slice(&value[..end])?;
    }
    if !found {
        return Err(Error::Missing("HTTP field"));
    }
    Ok(())
}

fn http_digest<'p, C: Crypto<'p>, A, W: Work>(
    field: &[u8],
    body: &[u8],
    crypto: &'p C,
    work: &W,
) -> Result<bool, Failure<C::Error, A>> {
    let text = octets::utf8(field, "HTTP Digest", work)?;
    work.charge_work(text.len() as u64)?;
    let mut matched = true;
    for term in text.split(',') {
        let (name, value) = term
            .trim_ascii()
            .split_once('=')
            .ok_or(Error::Invalid("HTTP Digest"))?;
        let digest = octets::decode(STANDARD, value.as_bytes(), "HTTP Digest", work)?;
        let first = [body];
        let input = Input::ranges(&first, &[], false, &[]);
        matched &= verify::matches(crypto, DigestRegistry::Http, name, &digest, &input, work)?;
    }
    Ok(matched)
}
