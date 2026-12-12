use der::{
    Decode, DecodeValue, Encode, EncodeValue, FixedTag, Header, Length, Reader, Tag, Tagged,
    Writer,
    asn1::{AnyRef, BitStringRef, Null, ObjectIdentifier, OctetStringRef, SequenceRef, UintRef},
};
use pkcs8::{PrivateKeyInfo, PrivateKeyInfoRef, spki::AlgorithmIdentifier};
use structured_asn1::memory::Work;

use crate::personal::{Plaintext, Wiping};

use super::{Error, charge, key::DSA};

mod recover;

const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

/// Recover a two-prime RSA key from unsigned big-endian magnitudes and encode
/// it as PKCS#8 in accounted, wiping storage. `modulus_bits` can tighten the
/// shared RSA ceiling. Factor recovery is deterministic and bounded. This is
/// a variable-time key import operation for local key material.
pub fn rsa_from_exponents<W: Work>(
    n: &[u8],
    e: &[u8],
    d: &[u8],
    modulus_bits: usize,
    work: &W,
) -> Result<Plaintext, Error> {
    let n = magnitude(n, work)?;
    let e = magnitude(e, work)?;
    let d = magnitude(d, work)?;
    let (Some(first), Some(last)) = (n.first(), n.last()) else {
        return Err(Error::InvalidKey);
    };
    let limit = modulus_bits.min(structured_pkix::key::rsa::MAX_MODULUS_BITS);
    if n.len() > limit.div_ceil(8)
        || n.len() * 8 - first.leading_zeros() as usize > limit
        || e.len() > size_of::<u64>()
    {
        return Err(Error::RsaSize);
    }
    if last & 1 == 0 || !smaller(e, n) || !smaller(d, n) || d.last().is_none_or(|b| b & 1 == 0) {
        return Err(Error::InvalidKey);
    }
    let exponent = e.iter().fold(0u64, |v, &byte| (v << 8) | u64::from(byte));
    if exponent < 3 || exponent & 1 == 0 {
        return Err(Error::InvalidKey);
    }
    recover::encode(n, e, d, exponent, work)
}

fn magnitude<'a>(input: &'a [u8], work: &impl Work) -> Result<&'a [u8], Error> {
    charge(work, input.len())?;
    let first = input
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(input.len());
    Ok(&input[first..])
}

fn smaller(value: &[u8], n: &[u8]) -> bool {
    value.len() < n.len() || (value.len() == n.len() && value < n)
}

/// Extract the unsigned RSA private exponent or DSA private scalar from
/// PKCS#8. Unrelated algorithms return `None`. Known algorithms require a
/// structurally valid encoding. This operation does not validate key math.
pub fn private_component<W: Work>(pkcs8: &[u8], work: &W) -> Result<Option<Plaintext>, Error> {
    charge(work, pkcs8.len())?;
    let info = PrivateKeyInfoRef::from_der(pkcs8).map_err(|_| Error::InvalidKey)?;
    let key = info.private_key.as_bytes();
    let value = match info.algorithm.oid {
        RSA => {
            if info
                .algorithm
                .parameters
                .is_some_and(|p| p.tag() != Tag::Null || !p.value().is_empty())
            {
                return Err(Error::InvalidKey);
            }
            let rsa = RsaDer::from_der(key).map_err(|_| Error::InvalidKey)?;
            rsa.check_shape()?;
            rsa.d
        }
        DSA => UintRef::from_der(key).map_err(|_| Error::InvalidKey)?,
        _ => return Ok(None),
    };
    let bytes = value.as_bytes();
    if !positive(value) {
        return Err(Error::InvalidKey);
    }
    charge(work, bytes.len())?; // eventual wipe
    let mut output = Wiping::new(work);
    output.bytes().try_extend_from_slice(bytes)?;
    Ok(Some(output.into_owned()))
}

fn positive(value: UintRef<'_>) -> bool {
    value.as_bytes().first().is_some_and(|byte| *byte != 0)
}

// RFC 8017 Appendix A.1.2, including bounded, borrowed multiprime inspection.
#[derive(der::Sequence)]
struct RsaDer<'a> {
    version: u8,
    n: UintRef<'a>,
    e: UintRef<'a>,
    d: UintRef<'a>,
    p: UintRef<'a>,
    q: UintRef<'a>,
    dp: UintRef<'a>,
    dq: UintRef<'a>,
    inverse: UintRef<'a>,
    other: Option<AnyRef<'a>>,
}

impl RsaDer<'_> {
    fn check_shape(&self) -> Result<(), Error> {
        if ![
            self.n,
            self.e,
            self.d,
            self.p,
            self.q,
            self.dp,
            self.dq,
            self.inverse,
        ]
        .into_iter()
        .all(positive)
        {
            return Err(Error::InvalidKey);
        }
        match (self.version, self.other) {
            (0, None) => Ok(()),
            (1, Some(sequence)) => {
                let sequence = sequence
                    .decode_as::<&SequenceRef>()
                    .map_err(|_| Error::InvalidKey)?;
                check_other_primes(sequence).map_err(|_| Error::InvalidKey)
            }
            _ => Err(Error::InvalidKey),
        }
    }
}

fn check_other_primes(sequence: &SequenceRef) -> der::Result<()> {
    let invalid = || der::Error::from(der::ErrorKind::Value { tag: Tag::Sequence });
    let mut entries = der::SliceReader::new(sequence.as_bytes())?;
    if entries.is_finished() {
        return Err(invalid());
    }
    while !entries.is_finished() {
        let entry = <&SequenceRef>::decode(&mut entries)?;
        let mut fields = der::SliceReader::new(entry.as_bytes())?;
        for _ in 0..3 {
            if !positive(UintRef::decode(&mut fields)?) {
                return Err(invalid());
            }
        }
        fields.finish()?;
    }
    Ok(())
}

struct RsaOctets<'a>(RsaDer<'a>);

impl FixedTag for RsaOctets<'_> {
    const TAG: Tag = Tag::OctetString;
}

impl<'a> DecodeValue<'a> for RsaOctets<'a> {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, header: Header) -> der::Result<Self> {
        let bytes = <&OctetStringRef>::decode_value(reader, header)?;
        RsaDer::from_der(bytes.as_bytes()).map(Self)
    }
}

impl EncodeValue for RsaOctets<'_> {
    fn value_len(&self) -> der::Result<Length> {
        self.0.encoded_len()
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        self.0.encode(writer)
    }
}

fn write_rsa(key: RsaDer<'_>, work: &impl Work) -> Result<Plaintext, Error> {
    let info: PrivateKeyInfo<_, _, BitStringRef<'_>> = PrivateKeyInfo::new(
        AlgorithmIdentifier {
            oid: RSA,
            parameters: Some(Null),
        },
        RsaOctets(key),
    );
    let len = usize::try_from(info.encoded_len().map_err(|_| Error::InvalidKey)?)
        .map_err(|_| Error::InvalidKey)?;
    charge(work, len * 2)?; // encoding and eventual wipe
    let mut output = Wiping::new(work);
    let bytes = output.bytes();
    bytes.try_reserve_exact(len)?;
    // Initialize exactly the admitted output capacity without a staging DER copy.
    let zeros = [0; 256];
    for _ in 0..len / zeros.len() {
        bytes.try_extend_from_slice(&zeros)?;
    }
    bytes.try_extend_from_slice(&zeros[..len % zeros.len()])?;
    info.encode_to_slice(bytes).map_err(|_| Error::InvalidKey)?;
    Ok(output.into_owned())
}
