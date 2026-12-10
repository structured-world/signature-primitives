use crate::{
    Error,
    json::{Json, Kind, Text, Value},
    octets,
};
use structured_asn1::memory::{OwnedVec, Work};
use structured_base64::URL_SAFE_NO_PAD;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KindOf {
    Signature,
    Archive,
    Certificates,
    Revocations,
    AttributeCertificates,
    AttributeRevocations,
    TimestampMaterial,
    AnyMaterial,
    Countersignature,
    Extended,
    Other,
}

pub(crate) struct Item<'a, W: Work> {
    wire: Text<'a, W>,
    decoded: Option<OwnedVec<u8, W>>,
    pub(crate) kind: KindOf,
}

impl<W: Work> Item<'_, W> {
    pub(crate) fn encoded(&self) -> bool {
        self.decoded.is_some()
    }

    pub(crate) fn wire(&self) -> &[u8] {
        self.wire.bytes()
    }

    pub(crate) fn clear(&self, work: &W) -> Result<&str, Error> {
        self.decoded.as_deref().map_or_else(
            || octets::utf8(self.wire(), "etsiU", work),
            |bytes| octets::utf8(bytes, "etsiU", work),
        )
    }

    pub(crate) fn with_value<T, E: From<Error>>(
        &self,
        work: &W,
        call: impl FnOnce(Value<'_, '_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let json = Json::parse(self.clear(work)?, work)?;
        let (_, value) = member(json.root())?;
        call(value)
    }
}

pub(crate) fn read<'a, W: Work>(
    unsigned: Option<&'a str>,
    work: &W,
) -> Result<OwnedVec<Item<'a, W>, W>, Error> {
    let mut list = work.vector();
    let Some(source) = unsigned else {
        return Ok(list);
    };
    let json = Json::parse(source, work)?;
    let mut mode = None;
    for value in json.root().array()? {
        let item = item(value, work)?;
        if mode
            .replace(item.encoded())
            .is_some_and(|previous| previous != item.encoded())
        {
            return Err(Error::Invalid("mixed etsiU incorporation"));
        }
        list.try_push(item)?;
    }
    Ok(list)
}

fn item<'a, W: Work>(value: Value<'_, 'a>, work: &W) -> Result<Item<'a, W>, Error> {
    let (wire, decoded, kind) = if value.kind() == Kind::String {
        let wire = value.string()?.text(work)?;
        let decoded = octets::decode(URL_SAFE_NO_PAD, wire.bytes(), "etsiU", work)?;
        let parsed = Json::parse(octets::utf8(&decoded, "etsiU", work)?, work)?;
        let kind = which(member(parsed.root())?.0, work)?;
        (wire, Some(decoded), kind)
    } else {
        let kind = which(member(value)?.0, work)?;
        (Text::Borrowed(value.raw()), None, kind)
    };
    Ok(Item {
        wire,
        decoded,
        kind,
    })
}

fn member<'d, 'a>(value: Value<'d, 'a>) -> Result<(crate::json::Str<'a>, Value<'d, 'a>), Error> {
    let mut entries = value.object()?;
    let entry = entries
        .next()
        .ok_or(Error::Invalid("empty etsiU element"))?;
    if entries.next().is_some() {
        return Err(Error::Invalid("compound etsiU element"));
    }
    Ok(entry)
}

fn which<W: Work>(name: crate::json::Str<'_>, work: &W) -> Result<KindOf, Error> {
    for (known, kind) in [
        ("sigTst", KindOf::Signature),
        ("arcTst", KindOf::Archive),
        ("xVals", KindOf::Certificates),
        ("rVals", KindOf::Revocations),
        ("axVals", KindOf::AttributeCertificates),
        ("arVals", KindOf::AttributeRevocations),
        ("tstVD", KindOf::TimestampMaterial),
        ("anyValData", KindOf::AnyMaterial),
        ("cSig", KindOf::Countersignature),
        ("xRefs", KindOf::Extended),
        ("rRefs", KindOf::Extended),
        ("axRefs", KindOf::Extended),
        ("arRefs", KindOf::Extended),
        ("rfsTst", KindOf::Extended),
        ("sigRTst", KindOf::Extended),
    ] {
        if name.equals(known, work)? {
            return Ok(kind);
        }
    }
    Ok(KindOf::Other)
}
