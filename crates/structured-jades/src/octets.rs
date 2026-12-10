use crate::Error;
use structured_asn1::memory::{MemoryError, OwnedVec, Work};
use structured_base64::{Profile, URL_SAFE_NO_PAD};

pub(crate) fn decode<W: Work>(
    profile: Profile,
    text: &[u8],
    field: &'static str,
    work: &W,
) -> Result<OwnedVec<u8, W>, Error> {
    work.charge_work(text.len() as u64)?;
    let capacity = text.len().div_ceil(4) * 3;
    let mut result = zeroes(capacity, work)?;
    let len = profile
        .decode_slice(text, &mut result)
        .map_err(|_| Error::Invalid(field))?;
    while result.len() > len {
        result.pop();
    }
    Ok(result)
}

pub(crate) fn validate_url<W: Work>(
    text: &[u8],
    field: &'static str,
    work: &W,
) -> Result<(), Error> {
    work.charge_work(text.len() as u64)?;
    let mut buffer = [0; 384];
    for chunk in text.chunks(512) {
        URL_SAFE_NO_PAD
            .decode_slice(chunk, &mut buffer)
            .map_err(|_| Error::Invalid(field))?;
    }
    Ok(())
}

pub(crate) fn utf8<'a, W: Work>(
    text: &'a [u8],
    field: &'static str,
    work: &W,
) -> Result<&'a str, Error> {
    work.charge_work(text.len() as u64)?;
    core::str::from_utf8(text).map_err(|_| Error::Invalid(field))
}

pub(crate) fn url<W: Work>(bytes: &[u8], work: &W) -> Result<OwnedVec<u8, W>, Error> {
    work.charge_work(bytes.len() as u64)?;
    let len = URL_SAFE_NO_PAD
        .encoded_len(bytes.len())
        .ok_or(MemoryError::CapacityOverflow)?;
    let mut output = zeroes(len, work)?;
    URL_SAFE_NO_PAD
        .encode_slice(bytes, &mut output)
        .expect("the exact Base64url output length was reserved");
    Ok(output)
}

fn zeroes<W: Work>(len: usize, work: &W) -> Result<OwnedVec<u8, W>, Error> {
    let mut output = work.vector();
    output.try_reserve_exact(len)?;
    let block = [0; 1024];
    let mut remaining = len;
    while remaining != 0 {
        let count = remaining.min(block.len());
        output.try_extend_from_slice(&block[..count])?;
        remaining -= count;
    }
    Ok(output)
}
