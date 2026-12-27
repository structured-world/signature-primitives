//! Exact-length DER framing. Only the producer's fixed schema nests plans;
//! original wire values remain opaque leaves, irrespective of their depth.

use structured_asn1::{
    length::DerLength,
    memory::{MemoryError, OwnedVec, Work},
};

pub(crate) fn add(a: usize, b: usize) -> Result<usize, MemoryError> {
    a.checked_add(b).ok_or(MemoryError::CapacityOverflow)
}

pub(crate) fn size(len: usize) -> Result<usize, MemoryError> {
    add(len, 1 + DerLength::new(len as u64).as_bytes().len())
}

pub(crate) fn header<W: Work>(
    out: &mut OwnedVec<u8, W>,
    tag: u8,
    len: usize,
) -> Result<(), MemoryError> {
    out.try_push(tag)?;
    out.try_extend_from_slice(DerLength::new(len as u64).as_bytes())
}

pub(crate) fn reserve<W: Work>(work: &W, len: usize) -> Result<OwnedVec<u8, W>, MemoryError> {
    let mut out = work.vector();
    out.try_reserve_exact(len)?;
    Ok(out)
}

pub(crate) trait Output {
    fn append(&mut self, bytes: &[u8]) -> Result<(), MemoryError>;
}

impl<W: Work> Output for OwnedVec<u8, W> {
    fn append(&mut self, bytes: &[u8]) -> Result<(), MemoryError> {
        self.try_extend_from_slice(bytes)
    }
}

impl Output for &mut [u8] {
    fn append(&mut self, bytes: &[u8]) -> Result<(), MemoryError> {
        // The entire plan was admitted before writing the first octet.
        let (prefix, tail) = core::mem::take(self).split_at_mut(bytes.len());
        prefix.copy_from_slice(bytes);
        *self = tail;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Body<'a> {
    Bytes(&'a [u8]),
    Fields(&'a [Field<'a>]),
    Set(&'a [&'a [u8]]),
}

#[derive(Clone, Copy)]
pub(crate) struct Field<'a> {
    tag: Option<u8>,
    body: Body<'a>,
    len: usize,
}

impl<'a> Field<'a> {
    pub(super) fn attribute_key(self) -> (usize, usize, &'a [u8]) {
        let Body::Fields(parts) = self.body else {
            unreachable!("generated attribute")
        };
        let Body::Bytes(oid) = parts[0].body else {
            unreachable!("generated OID")
        };
        (self.len, oid.len(), oid)
    }
    pub(crate) fn raw(bytes: &'a [u8]) -> Self {
        Self {
            tag: None,
            body: Body::Bytes(bytes),
            len: bytes.len(),
        }
    }
    pub(crate) fn bytes(tag: u8, bytes: &'a [u8]) -> Self {
        Self {
            tag: Some(tag),
            ..Self::raw(bytes)
        }
    }
    pub(crate) fn fields(tag: u8, fields: &'a [Self]) -> Result<Self, MemoryError> {
        let len = fields.iter().try_fold(0, |n, f| add(n, f.total()?))?;
        Ok(Self {
            tag: Some(tag),
            body: Body::Fields(fields),
            len,
        })
    }
    pub(super) fn set<W: Work>(
        tag: u8,
        values: &'a [&'a [u8]],
        work: &W,
    ) -> Result<Self, MemoryError> {
        work.charge_work(values.len() as u64)?;
        let len = values.iter().try_fold(0, |n, v| add(n, v.len()))?;
        Ok(Self {
            tag: Some(tag),
            body: Body::Set(values),
            len,
        })
    }
    pub(crate) fn total(self) -> Result<usize, MemoryError> {
        if self.tag.is_some() {
            size(self.len)
        } else {
            Ok(self.len)
        }
    }
    pub(crate) fn write(self, out: &mut impl Output) -> Result<(), MemoryError> {
        if let Some(tag) = self.tag {
            out.append(&[tag])?;
            out.append(DerLength::new(self.len as u64).as_bytes())?;
        }
        match self.body {
            Body::Bytes(bytes) => out.append(bytes),
            Body::Fields(fields) => {
                for field in fields {
                    field.write(out)?;
                }
                Ok(())
            }
            Body::Set(values) => {
                for bytes in values {
                    out.append(bytes)?;
                }
                Ok(())
            }
        }
    }
    pub(super) fn encode<W: Work>(self, work: &W) -> Result<OwnedVec<u8, W>, MemoryError> {
        let mut out = reserve(work, self.total()?)?;
        self.write(&mut out)?;
        Ok(out)
    }
}

pub(super) fn attribute_parts<'a>(
    kind: &'a [u8],
    values: &'a [Field<'a>],
) -> Result<[Field<'a>; 2], MemoryError> {
    Ok([Field::bytes(6, kind), Field::fields(0x31, values)?])
}

pub(super) fn attribute<W: Work>(
    kind: &[u8],
    field: Field<'_>,
    work: &W,
) -> Result<OwnedVec<u8, W>, MemoryError> {
    let values = [field];
    let parts = attribute_parts(kind, &values)?;
    Field::fields(0x30, &parts)?.encode(work)
}

pub(super) fn order<W: Work>(items: &mut OwnedVec<&[u8], W>, work: &W) -> Result<(), MemoryError> {
    items
        .try_sort_unstable_by(|a, b| {
            work.charge_work(1 + a.len().min(b.len()) as u64)?;
            Ok::<_, MemoryError>(a.cmp(b))
        })
        .map_err(MemoryError::from)
}
