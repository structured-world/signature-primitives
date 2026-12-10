use crate::{
    Error,
    json::{Kind, Value},
    jws::payload_encoding,
};
use structured_asn1::memory::Work;

// RFC 7515 §4.1.11 requires every critical parameter to be understood and
// processed. Only include properties handled by both creation and verification.
// https://www.rfc-editor.org/rfc/rfc7515.html#section-4.1.11
const CRITICAL: &[&str] = &["b64", "sigD", "sigT", "iat", "x5t#o", "sigX5ts"];

pub(crate) struct Header<'d, 'a> {
    pub(crate) root: Value<'d, 'a>,
    pub(crate) alg: Value<'d, 'a>,
    pub(crate) b64: bool,
    pub(crate) sig_d: Option<Value<'d, 'a>>,
}

impl<'d, 'a> Header<'d, 'a> {
    pub(crate) fn read<W: Work>(root: Value<'d, 'a>, work: &W) -> Result<Self, Error> {
        let alg = root.required("alg", work)?;
        let name = alg.string()?.text(work)?;
        work.charge_work(name.bytes().len() as u64)?;
        if name.bytes().is_empty()
            || matches!(name.bytes(), b"none" | b"HS256" | b"HS384" | b"HS512")
        {
            return Err(Error::Invalid("alg"));
        }
        for forbidden in ["x5t", "etsiU"] {
            if root.member(forbidden, work)?.is_some() {
                return Err(Error::Invalid(forbidden));
            }
        }
        for field in ["cty", "typ", "kid", "x5u"] {
            if let Some(value) = root.member(field, work)? {
                value.string()?;
            }
        }
        let sig_d = root.member("sigD", work)?;
        let b64_present = root.member("b64", work)?.is_some();
        critical(root, b64_present, sig_d.is_some(), work)?;
        claimed_time(root, work)?;
        Ok(Self {
            root,
            alg,
            b64: payload_encoding(root, work)?,
            sig_d,
        })
    }

    pub(crate) fn for_creation<W: Work>(&self, work: &W) -> Result<(), Error> {
        // TS 119 182-1 §§5.1.11, 6.3(a) require iat for new signatures.
        self.root.required("iat", work)?;
        if self.root.member("sigT", work)?.is_some() {
            return Err(Error::Invalid("sigT in a new signature"));
        }
        Ok(())
    }
}

fn critical<W: Work>(root: Value<'_, '_>, b64: bool, sig_d: bool, work: &W) -> Result<(), Error> {
    let mut seen = 0u16;
    if let Some(list) = root.member("crit", work)? {
        for value in list.array()? {
            let key = value.string()?;
            let mut found = None;
            for (index, name) in CRITICAL.iter().enumerate() {
                if key.equals(name, work)? {
                    found = Some((index, *name));
                    break;
                }
            }
            let (index, name) = found.ok_or(Error::Unsupported("crit"))?;
            let bit = 1u16 << index;
            if seen & bit != 0 || root.member(name, work)?.is_none() {
                return Err(Error::Invalid("crit"));
            }
            seen |= bit;
        }
        if seen == 0 {
            return Err(Error::Invalid("crit"));
        }
    }
    // RFC 7797 §6 and ETSI TS 119 182-1 §5.1.9 require these to be critical.
    if (b64 && seen & 1 == 0) || (sig_d && seen & 2 == 0) {
        return Err(Error::Missing("crit"));
    }
    Ok(())
}

fn claimed_time<W: Work>(root: Value<'_, '_>, work: &W) -> Result<(), Error> {
    let iat = root.member("iat", work)?;
    let sig_t = root.member("sigT", work)?;
    if iat.is_none() && sig_t.is_none() {
        return Err(Error::Missing("iat or sigT"));
    }
    if let Some(iat) = iat {
        work.charge_work(iat.raw().len() as u64)?;
        if iat.kind() != Kind::Number || iat.raw().parse::<i64>().is_err() {
            return Err(Error::Invalid("iat"));
        }
    }
    if let Some(time) = sig_t {
        let decoded = time.string()?.text(work)?;
        work.charge_work(decoded.bytes().len() as u64)?;
        if !legacy_time(decoded.bytes(), work)? {
            return Err(Error::Invalid("sigT"));
        }
    }
    Ok(())
}

fn legacy_time<W: Work>(input: &[u8], work: &W) -> Result<bool, Error> {
    // TS 119 182-1 §5.2.1 requires RFC 3339, UTC and whole seconds.
    // https://www.rfc-editor.org/rfc/rfc3339.html#section-5.6
    let [
        y0,
        y1,
        y2,
        y3,
        b'-',
        m0,
        m1,
        b'-',
        d0,
        d1,
        b'T' | b't',
        h0,
        h1,
        b':',
        n0,
        n1,
        b':',
        s0,
        s1,
        zone @ ..,
    ] = input
    else {
        return Ok(false);
    };
    if !matches!(zone, b"Z" | b"z" | b"+00:00") {
        return Ok(false);
    }
    let pair = |a: u8, b: u8| {
        (a.is_ascii_digit() && b.is_ascii_digit()).then(|| (a - b'0') * 10 + b - b'0')
    };
    let fields = [
        pair(*y0, *y1),
        pair(*y2, *y3),
        pair(*m0, *m1),
        pair(*d0, *d1),
        pair(*h0, *h1),
        pair(*n0, *n1),
        pair(*s0, *s1),
    ];
    let [
        Some(century),
        Some(year),
        Some(month),
        Some(day),
        Some(hour),
        Some(minute),
        Some(second),
    ] = fields
    else {
        return Ok(false);
    };
    let value = structured_pkix::time::Calendar {
        year: i64::from(century) * 100 + i64::from(year),
        month,
        day,
        hour,
        minute,
        second,
        nanos: 0,
    };
    Ok(value.instant_at_minutes(0, work)?.is_some())
}
