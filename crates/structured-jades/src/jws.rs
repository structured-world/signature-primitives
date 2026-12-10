use crate::{
    Error,
    json::{Json, Kind, Str, Text, Value},
    octets,
};
use structured_asn1::memory::{OwnedVec, Work};
use structured_base64::URL_SAFE_NO_PAD;

/// The three serialization forms in RFC 7515 §7.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Form {
    /// Compact JWS with one signature and no unsigned properties.
    Compact,
    /// Flattened JSON JWS with one signature.
    Flattened,
    /// General JSON JWS with one or more signatures.
    General,
}

/// Interpretation of the JWS payload slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Payload {
    /// The JWS contains the payload, including an explicitly empty payload.
    Attached,
    /// Payload bytes are supplied by the caller or by the signed `sigD`.
    Detached,
}

/// A framed document, borrowing the original JWS input.
///
/// The producing Work domain remains attached to every signature view and all
/// subsequent operations. Document framing does not establish conformance or
/// cryptographic validity.
pub struct Document<'a, W: Work> {
    pub(crate) work: W,
    pub(crate) entries: OwnedVec<Entry<'a>, W>,
    pub(crate) data: Option<Wire<'a>>,
    pub(crate) form: Form,
}

#[derive(Clone, Copy)]
pub(crate) enum Wire<'a> {
    Compact(&'a str),
    Json(Str<'a>),
}

impl<'a> Wire<'a> {
    pub(crate) fn text<W: Work>(self, work: &W) -> Result<Text<'a, W>, Error> {
        match self {
            Self::Compact(text) => Ok(Text::Borrowed(text)),
            Self::Json(text) => text.text(work),
        }
    }
}

pub(crate) struct Entry<'a> {
    pub(crate) protected: Wire<'a>,
    pub(crate) signature: Wire<'a>,
    pub(crate) unsigned: Option<&'a str>,
}

/// A signature's original wire components and its ordinal in a document.
pub struct Signature<'d, 'a, W: Work> {
    pub(crate) document: &'d Document<'a, W>,
    pub(crate) index: usize,
}

impl<'a, W: Work> Document<'a, W> {
    /// Read compact JWS or either JSON serialization. In compact JWS the
    /// empty middle field is ambiguous, so the caller supplies its meaning.
    /// A JSON payload is determined by member presence, regardless of that flag.
    pub fn read(source: &'a str, compact_payload: Payload, work: &W) -> Result<Self, Error> {
        work.charge_work(source.len() as u64)?;
        let first = source.trim_ascii_start().as_bytes().first();
        let (form, data, entries) = if first == Some(&b'{') {
            json_document(source, work)?
        } else {
            let (protected, rest) = source
                .split_once('.')
                .ok_or(Error::Invalid("compact JWS"))?;
            let (data, signature) = rest.split_once('.').ok_or(Error::Invalid("compact JWS"))?;
            if signature.contains('.') || (compact_payload == Payload::Detached && !data.is_empty())
            {
                return Err(Error::Invalid("compact JWS"));
            }
            let mut entries = work.vector();
            entries.try_push(Entry {
                protected: Wire::Compact(protected),
                signature: Wire::Compact(signature),
                unsigned: None,
            })?;
            (
                Form::Compact,
                (compact_payload == Payload::Attached).then_some(Wire::Compact(data)),
                entries,
            )
        };
        let mut b64 = None;
        for entry in &entries {
            let protected = entry.protected.text(work)?;
            let decoded = octets::decode(URL_SAFE_NO_PAD, protected.bytes(), "protected", work)?;
            let header = Json::parse(octets::utf8(&decoded, "protected", work)?, work)?;
            let mode = payload_encoding(header.root(), work)?;
            // RFC 7797 §3 requires a common b64 value within a general JWS.
            if b64.replace(mode).is_some_and(|previous| previous != mode) {
                return Err(Error::Invalid("mixed b64"));
            }
        }
        let b64 = b64.ok_or(Error::Missing("signatures"))?;
        if let Some(data) = data {
            let text = data.text(work)?;
            if b64 {
                octets::validate_url(text.bytes(), "payload", work)?;
            } else if form == Form::Compact {
                work.charge_work(text.bytes().len() as u64)?;
                if text
                    .bytes()
                    .iter()
                    .any(|byte| !(0x20..=0x7e).contains(byte))
                {
                    return Err(Error::Invalid("compact payload"));
                }
            }
        }
        Ok(Self {
            work: work.clone(),
            entries,
            data,
            form,
        })
    }

    /// The original serialization.
    #[must_use]
    pub const fn form(&self) -> Form {
        self.form
    }

    /// Whether a payload actually appears in the document.
    #[must_use]
    pub const fn payload(&self) -> Payload {
        if self.data.is_some() {
            Payload::Attached
        } else {
            Payload::Detached
        }
    }

    /// Number of signature slots in serialization order.
    #[must_use]
    pub fn signature_count(&self) -> usize {
        self.entries.len()
    }

    /// Obtain a signature view by its original zero-based ordinal.
    #[must_use]
    pub fn signature(&self, index: usize) -> Option<Signature<'_, 'a, W>> {
        (index < self.entries.len()).then_some(Signature {
            document: self,
            index,
        })
    }
}

impl<'a, W: Work> Signature<'_, 'a, W> {
    /// The signature's original zero-based ordinal.
    #[must_use]
    pub const fn ordinal(&self) -> usize {
        self.index
    }

    pub(crate) fn entry(&self) -> &Entry<'a> {
        &self.document.entries[self.index]
    }

    pub(crate) fn with_header<T, E: From<Error>>(
        &self,
        call: impl FnOnce(crate::headers::Header<'_, '_>, &[u8]) -> Result<T, E>,
    ) -> Result<T, E> {
        let work = &self.document.work;
        let protected = self.entry().protected.text(work)?;
        let decoded = octets::decode(URL_SAFE_NO_PAD, protected.bytes(), "protected", work)?;
        let json = Json::parse(octets::utf8(&decoded, "protected", work)?, work)?;
        let header = crate::headers::Header::read(json.root(), work)?;
        call(header, protected.bytes())
    }
}

pub(crate) fn payload_encoding<W: Work>(header: Value<'_, '_>, work: &W) -> Result<bool, Error> {
    match header.member("b64", work)?.map(Value::raw) {
        Some("false") => Ok(false),
        Some("true") | None => Ok(true),
        Some(_) => Err(Error::Invalid("b64")),
    }
}

type Framing<'a, W> = (Form, Option<Wire<'a>>, OwnedVec<Entry<'a>, W>);

fn json_document<'a, W: Work>(source: &'a str, work: &W) -> Result<Framing<'a, W>, Error> {
    let json = Json::parse(source, work)?;
    let root = json.root();
    let payload = root
        .member("payload", work)?
        .map(Value::string)
        .transpose()?
        .map(Wire::Json);
    let mut entries = work.vector();
    let form = if let Some(general) = root.member("signatures", work)? {
        for name in ["protected", "signature", "header"] {
            if root.member(name, work)?.is_some() {
                return Err(Error::Invalid("mixed JWS JSON serialization"));
            }
        }
        for value in general.array()? {
            entries.try_push(json_entry(value, work)?)?;
        }
        Form::General
    } else {
        entries.try_push(json_entry(root, work)?)?;
        Form::Flattened
    };
    Ok((form, payload, entries))
}

fn json_entry<'a, W: Work>(root: Value<'_, 'a>, work: &W) -> Result<Entry<'a>, Error> {
    let mut unsigned = None;
    if let Some(header) = root.member("header", work)? {
        // ETSI TS 119 182-1 §4 confines the unprotected header to etsiU.
        for (name, value) in header.object()? {
            if !name.equals("etsiU", work)? || value.kind() != Kind::Array {
                return Err(Error::Invalid("unprotected header"));
            }
            if value.array()?.next().is_none() {
                return Err(Error::Invalid("etsiU"));
            }
            unsigned = Some(value.raw());
        }
    }
    Ok(Entry {
        protected: Wire::Json(root.required("protected", work)?.string()?),
        signature: Wire::Json(root.required("signature", work)?.string()?),
        unsigned,
    })
}
