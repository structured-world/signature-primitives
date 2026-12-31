//! Write only new indirect definitions. Dictionary values that survive the
//! update are copied from their original coordinates, including object streams.
use super::{Error, Increment, check};
use crate::{
    arena::Kind,
    document::{Document, GraphObject},
    model,
    range::{RangeReader, RangeSource},
    source::{Location, Source},
};
use structured_asn1::{
    Span,
    memory::{Execution, MemoryError, OwnedVec, Work},
};

pub(super) type Object<'g, 's, S> =
    GraphObject<'g, 's, <S as RangeSource>::Document, <S as RangeSource>::Generation>;
pub(super) type Id = (u64, u16);

pub(super) struct Layout<'q, 's, S: RangeSource> {
    pub doc: &'q Document<'s, S>,
    pub work: Execution<'q>,
    pub bytes: OwnedVec<u8, Execution<'q>>,
    pub reader: RangeReader<'q, S>,
    entries: OwnedVec<(Id, u64), Execution<'q>>,
    next: u64,
    root: Id,
    previous: u64,
}

fn decimal(mut value: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut at = buf.len();
    loop {
        at -= 1;
        buf[at] = b'0' + u8::try_from(value % 10).expect("digit");
        value /= 10;
        if value == 0 {
            return &buf[at..];
        }
    }
}

impl<'q, 's, S: RangeSource> Layout<'q, 's, S> {
    pub fn new<P>(
        doc: &'q Document<'s, S>,
        work: Execution<'q>,
        root: Id,
    ) -> Result<Self, Error<S::Error, P>> {
        check(doc, &work)?;
        let (arena, trailer) = doc.trailer();
        if model::get(arena, trailer, b"Encrypt", &work)?.is_some() || !arena.faults.is_empty() {
            return Err(Error::Unsupported);
        }
        let size = model::unsigned(
            arena,
            model::required(arena, trailer, b"Size", &work)?,
            &work,
        )?;
        if size <= root.0 {
            return Err(Error::Placement);
        }
        let previous = doc
            .revision(doc.revisions() - 1)
            .expect("original revision")
            .xref;
        let reader = RangeReader::with_execution(
            doc.source,
            doc.session,
            work,
            Source::File,
            doc.stamp,
            Span {
                start: 0,
                length: doc.stamp.length,
            },
        )?;
        let mut bytes = work.vector();
        bytes.try_push(b'\n')?;
        Ok(Self {
            doc,
            work,
            bytes,
            reader,
            entries: work.vector(),
            next: size,
            root,
            previous,
        })
    }

    pub fn next(&mut self) -> Result<Id, MemoryError> {
        let number = self.next;
        self.next = number.checked_add(1).ok_or(MemoryError::CapacityOverflow)?;
        Ok((number, 0))
    }

    pub fn put(&mut self, bytes: &[u8]) -> Result<(), MemoryError> {
        self.bytes.try_extend_from_slice(bytes)
    }
    pub fn number(&mut self, value: u64) -> Result<(), MemoryError> {
        self.put(decimal(value, &mut [0; 20]))
    }
    pub fn reference(&mut self, id: Id) -> Result<(), MemoryError> {
        self.number(id.0)?;
        self.put(b" ")?;
        self.number(u64::from(id.1))?;
        self.put(b" R")
    }
    pub fn offset(&self) -> Result<u64, MemoryError> {
        self.doc
            .stamp
            .length
            .checked_add(self.bytes.len() as u64)
            .ok_or(MemoryError::CapacityOverflow)
    }
    pub fn start(&mut self, id: Id) -> Result<(), MemoryError> {
        self.entries.try_push((id, self.offset()?))?;
        self.number(id.0)?;
        self.put(b" ")?;
        self.number(u64::from(id.1))?;
        self.put(b" obj\n")
    }
    pub fn end(&mut self) -> Result<(), MemoryError> {
        self.put(b"\nendobj\n")
    }

    pub async fn copy<P>(
        &mut self,
        location: Location,
        decoded: Option<&[u8]>,
    ) -> Result<(), Error<S::Error, P>> {
        let span = location.span();
        if location.source() != Source::File {
            let bytes = decoded.ok_or(Error::Placement)?;
            let start = usize::try_from(span.start).map_err(|_| Error::Placement)?;
            let end = usize::try_from(location.end()).map_err(|_| Error::Placement)?;
            self.put(bytes.get(start..end).ok_or(Error::Placement)?)?;
            return Ok(());
        }
        let mut at = span.start;
        while at < location.end() {
            self.work.charge_work(1)?;
            let chunk = self.reader.chunk_at(at, location.end()).await?;
            self.bytes.try_extend_from_slice(chunk)?;
            at += chunk.len() as u64;
        }
        Ok(())
    }

    pub async fn dictionary<P>(
        &mut self,
        object: Object<'_, 's, S>,
        skip: &[&[u8]],
    ) -> Result<(), Error<S::Error, P>> {
        let node = object.direct();
        let arena = &node.owner.arena;
        let Kind::Dictionary(_, fields) = arena.nodes[node.node.0].kind else {
            return Err(Error::Placement);
        };
        let decoded = object.graph.decoded(object.owner);
        self.put(b"<<")?;
        for entry in &arena.fields[fields.start..fields.start + fields.length] {
            self.work.charge_work(1)?;
            let mut replace = false;
            for key in skip {
                if model::named(arena, entry.key, key, &self.work)? {
                    replace = true;
                    break;
                }
            }
            if replace {
                continue;
            }
            self.put(b" ")?;
            self.copy(arena.nodes[entry.key.0].location, decoded)
                .await?;
            self.put(b" ")?;
            self.copy(arena.nodes[entry.value.0].location, decoded)
                .await?;
        }
        Ok(())
    }

    pub async fn array_body<P>(
        &mut self,
        object: Object<'_, 's, S>,
    ) -> Result<(), Error<S::Error, P>> {
        let value = object.direct();
        if value.kind() != crate::object::Type::Array {
            return Err(Error::Placement);
        }
        let location = value.location();
        let span = location.span();
        let body = Location::new(location.source(), span.start + 1, span.length - 2)
            .ok_or(Error::Placement)?;
        self.copy(body, object.graph.decoded(object.owner)).await
    }

    // Reserve room for the xref and trailer with the large placeholder.
    // This avoids moving the entire Contents allocation for its final suffix.
    pub fn reserve_contents<P>(&mut self, size: usize) -> Result<(), Error<S::Error, P>> {
        let (arena, trailer) = self.doc.trailer();
        // One subsection per object, 20 decimal digits, " 1\n" and a
        // 20-byte entry. The fixed trailer also has five numeric fields.
        let mut tail = self
            .entries
            .len()
            .checked_mul(43)
            .and_then(|n| n.checked_add(256))
            .ok_or(MemoryError::CapacityOverflow)?;
        for key in [b"Info".as_slice(), b"ID"] {
            if let Some(value) = model::get(arena, trailer, key, &self.work)? {
                let len = usize::try_from(arena.nodes[value.0].location.span().length)
                    .map_err(|_| MemoryError::CapacityOverflow)?;
                tail = tail.checked_add(len).ok_or(MemoryError::CapacityOverflow)?;
            }
        }
        self.bytes.try_reserve_exact(
            size.checked_add(tail)
                .ok_or(MemoryError::CapacityOverflow)?,
        )?;
        Ok(())
    }

    // ISO 32000-1 §§7.5.4, 7.5.6. A sparse update leaves earlier entries
    // and the free chain intact. Preserve original Info and file identifiers.
    pub async fn close<P>(&mut self) -> Result<(), Error<S::Error, P>> {
        let xref = self.offset()?;
        self.entries
            .try_sort_unstable_by(|a, b| Ok::<_, MemoryError>(a.0.cmp(&b.0)))
            .map_err(MemoryError::from)?;
        self.put(b"xref\n")?;
        let mut previous = None;
        for i in 0..self.entries.len() {
            self.work.charge_work(1)?;
            let ((number, generation), offset) = self.entries[i];
            if previous == Some(number) {
                return Err(Error::Placement);
            }
            previous = Some(number);
            self.number(number)?;
            self.put(b" 1\n")?;
            self.put(&fixed::<10>(offset).ok_or(Error::Unsupported)?)?;
            self.put(b" ")?;
            self.put(&fixed::<5>(u64::from(generation)).ok_or(Error::Unsupported)?)?;
            self.put(b" n \n")?;
        }
        self.put(b"trailer\n<< /Size ")?;
        self.number(self.next)?;
        self.put(b" /Root ")?;
        self.reference(self.root)?;
        self.put(b" /Prev ")?;
        self.number(self.previous)?;
        let (arena, trailer) = self.doc.trailer();
        for key in [b"Info".as_slice(), b"ID"] {
            if let Some(value) = model::get(arena, trailer, key, &self.work)? {
                self.put(b" /")?;
                self.put(key)?;
                self.put(b" ")?;
                self.copy(arena.nodes[value.0].location, None).await?;
            }
        }
        self.put(b" >>\nstartxref\n")?;
        self.number(xref)?;
        self.put(b"\n%%EOF\n")?;
        check(self.doc, &self.work)
    }

    pub fn complete<P>(
        self,
        ranges: Option<[Span; 2]>,
        length: Option<usize>,
    ) -> super::Output<S, P> {
        check(self.doc, &self.work)?;
        Ok(Increment {
            stamp: self.doc.stamp,
            bytes: self.bytes.into_owned(),
            ranges,
            length,
        })
    }

    pub fn write_contents<P>(
        &mut self,
        start: usize,
        reserved: usize,
        der: &[u8],
    ) -> Result<(), Error<S::Error, P>> {
        if der.len() > reserved {
            return Err(Error::ShortContents {
                reserved,
                required: der.len(),
            });
        }
        check(self.doc, &self.work)?;
        self.work.charge_work(2 * der.len() as u64)?;
        let output = &mut self.bytes[start..start + der.len() * 2];
        for (pair, byte) in output.as_chunks_mut::<2>().0.iter_mut().zip(der) {
            *pair = hex(*byte);
        }
        Ok(())
    }
}

pub(super) fn hex(byte: u8) -> [u8; 2] {
    let digits = b"0123456789ABCDEF";
    [
        digits[usize::from(byte >> 4)],
        digits[usize::from(byte & 15)],
    ]
}

pub(super) fn fixed<const N: usize>(mut value: u64) -> Option<[u8; N]> {
    let mut out = [b'0'; N];
    for digit in out.iter_mut().rev() {
        *digit = b'0' + u8::try_from(value % 10).expect("digit");
        value /= 10;
    }
    if value == 0 { Some(out) } else { None }
}
