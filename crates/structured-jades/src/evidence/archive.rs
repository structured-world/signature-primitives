use crate::{Error, Input, detached::Coverage, json::Value, octets};
use structured_asn1::{
    Encoding, Parser,
    memory::{OwnedVec, Work},
};
use structured_base64::STANDARD;
use structured_cms::timestamp::Token;

use super::{CheckError, Purpose, Services, Timestamp, TimestampInput, properties::Item};

pub(super) struct Recipe<'a, 'data, W: Work> {
    pub coverage: &'a Coverage<'data, W>,
    pub protected: &'a [u8],
    pub signature: &'a [u8],
}

impl<W: Work> Recipe<'_, '_, W> {
    pub(super) fn tail<'a, S: Services, C, A>(
        earlier: &'a [Item<'_, W>],
        staged: &'a [OwnedVec<u8, W>],
        canon: Option<&str>,
        services: &S,
        work: &W,
    ) -> Result<Tail<'a, W>, CheckError<C, A, S::Error>> {
        if let Some(algorithm) = canon {
            let mut canonicalized = work.vector();
            for item in earlier {
                let clear = item.clear(work)?;
                let bytes = services
                    .canonicalize(algorithm, clear, work)
                    .map_err(CheckError::Service)?
                    .ok_or(Error::Unsupported("canonAlg"))?;
                canonicalized.try_push(bytes)?;
            }
            for item in staged {
                let clear = octets::utf8(item, "etsiU", work)?;
                let bytes = services
                    .canonicalize(algorithm, clear, work)
                    .map_err(CheckError::Service)?
                    .ok_or(Error::Unsupported("canonAlg"))?;
                canonicalized.try_push(bytes)?;
            }
            Ok(Tail::Canonical(canonicalized))
        } else {
            let mut raw = work.vector();
            for item in earlier {
                raw.try_push(item.wire())?;
            }
            for item in staged {
                raw.try_push(&item[..])?;
            }
            Ok(Tail::Raw(raw))
        }
    }

    pub(super) fn with_archive<T, E: From<structured_asn1::memory::MemoryError>>(
        &self,
        tail: &Tail<'_, W>,
        work: &W,
        call: impl FnOnce(&Input<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        // TS 119 182-1 §§5.3.6.2.3–4 use the payload first, then the original
        // encoded protected header and signature, then the ordered prefix.
        let mut last = work.vector();
        last.try_extend_from_slice(&[&b"."[..], self.protected, b".", self.signature, b"."])?;
        match tail {
            Tail::Canonical(values) => {
                for value in values {
                    last.try_push(&value[..])?;
                }
            }
            Tail::Raw(values) => last.try_extend_from_slice(values)?,
        }
        self.coverage.with_input(true, &[], &last, call)
    }
}

pub(super) enum Tail<'a, W: Work> {
    Canonical(OwnedVec<OwnedVec<u8, W>, W>),
    Raw(OwnedVec<&'a [u8], W>),
}

pub(super) fn canon<'a, W: Work>(
    value: Value<'_, 'a>,
    clear: bool,
    work: &W,
) -> Result<Option<crate::json::Text<'a, W>>, Error> {
    match (clear, value.member("canonAlg", work)?) {
        (true, Some(algorithm)) => Ok(Some(algorithm.string()?.text(work)?)),
        (false, None) => Ok(None),
        _ => Err(Error::Invalid("canonAlg")),
    }
}

pub(super) fn tokens<'d, 'a, W: Work>(
    value: Value<'d, 'a>,
    purpose: Purpose,
    work: &W,
) -> Result<crate::json::Children<'d, 'a>, Error> {
    for (name, field) in value.object()? {
        if name.equals("canonAlg", work)? {
            if purpose != Purpose::Archive {
                return Err(Error::Invalid("canonAlg"));
            }
            field.string()?;
        } else if !name.equals("tstTokens", work)? {
            return Err(Error::Invalid("tstContainer"));
        }
    }
    let list = value.required("tstTokens", work)?;
    let mut check = list.array()?;
    if check.next().is_none() || (purpose == Purpose::Signature && check.next().is_some()) {
        return Err(Error::Invalid("tstTokens cardinality"));
    }
    list.array()
}

type CheckedToken<W> = (Timestamp, OwnedVec<u8, W>);

pub(super) fn check<S: Services, C, A, W: Work>(
    value: Value<'_, '_>,
    purpose: Purpose,
    input: &Input<'_>,
    services: &S,
    work: &W,
) -> super::CheckResult<CheckedToken<W>, C, A, S::Error> {
    for (name, _) in value.object()? {
        if !name.equals("val", work)? {
            return Err(Error::Invalid("RFC 3161 token fields").into());
        }
    }
    let text = value.required("val", work)?.string()?.text(work)?;
    let der = octets::decode(STANDARD, text.bytes(), "timestamp val", work)?;
    let status = check_der(&der, purpose, input, services, work)?;
    Ok((status, der))
}

pub(super) fn check_der<S: Services, C, A, W: Work>(
    der: &[u8],
    purpose: Purpose,
    input: &Input<'_>,
    services: &S,
    work: &W,
) -> Result<Timestamp, CheckError<C, A, S::Error>> {
    let parser = Parser::der(work.memory().clone());
    let parent = work
        .read_source(&parser, der, 0, Encoding::Der, 0)
        .map_err(Error::from)?;
    let mut input_reader = work
        .read_source(&parser, der, 0, Encoding::Der, 0)
        .map_err(Error::from)?;
    let token = Token::read_from(&mut input_reader).map_err(Error::from)?;
    services
        .timestamp(
            TimestampInput {
                purpose,
                der,
                token: &token,
                parent: &parent,
                covered: input,
            },
            work,
        )
        .map_err(CheckError::Service)
}
