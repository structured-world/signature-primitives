//! A bounded JSON tape. Nodes retain ranges in the original UTF-8 input.

use crate::Error;
use core::ops::Range;
use structured_asn1::memory::{OwnedVec, Work};

const MAX_DEPTH: u8 = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Object,
    Array,
    String,
    Number,
    Bool,
    Null,
}

struct Node {
    start: usize,
    end: usize,
    after: usize,
    kind: Kind,
    escaped: bool,
}

pub(crate) struct Json<'a, W: Work> {
    source: &'a str,
    nodes: OwnedVec<Node, W>,
}

impl<'a, W: Work> Json<'a, W> {
    pub(crate) fn parse(source: &'a str, work: &W) -> Result<Self, Error> {
        // Every input octet is admitted before the scan. Duplicate-name checks
        // and any subsequent use of a value have their own work admission.
        work.charge_work(source.len() as u64)?;
        let mut parser = Parser {
            source,
            at: 0,
            nodes: work.vector(),
            work,
        };
        parser.value(0)?;
        parser.space();
        if parser.at != source.len() {
            return Err(Error::Json(parser.at));
        }
        Ok(Self {
            source,
            nodes: parser.nodes,
        })
    }

    pub(crate) fn root(&self) -> Value<'_, 'a> {
        Value {
            source: self.source,
            nodes: &self.nodes,
            at: 0,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Value<'d, 'a> {
    source: &'a str,
    nodes: &'d [Node],
    at: usize,
}

impl<'d, 'a> Value<'d, 'a> {
    pub(crate) fn kind(self) -> Kind {
        self.nodes[self.at].kind
    }

    pub(crate) fn range(self) -> Range<usize> {
        let node = &self.nodes[self.at];
        node.start..node.end
    }

    pub(crate) fn raw(self) -> &'a str {
        &self.source[self.range()]
    }

    pub(crate) fn array(self) -> Result<Children<'d, 'a>, Error> {
        self.children(Kind::Array)
    }

    pub(crate) fn object(self) -> Result<Members<'d, 'a>, Error> {
        self.children(Kind::Object).map(Members)
    }

    fn children(self, kind: Kind) -> Result<Children<'d, 'a>, Error> {
        if self.kind() != kind {
            return Err(Error::Json(self.range().start));
        }
        Ok(Children {
            next: self.at + 1,
            after: self.nodes[self.at].after,
            parent: self,
        })
    }

    pub(crate) fn string(self) -> Result<Str<'a>, Error> {
        if self.kind() != Kind::String {
            return Err(Error::Json(self.range().start));
        }
        Ok(Str {
            encoded: &self.raw()[1..self.raw().len() - 1],
            escaped: self.nodes[self.at].escaped,
        })
    }

    pub(crate) fn member<W: Work>(self, name: &str, work: &W) -> Result<Option<Self>, Error> {
        for (key, value) in self.object()? {
            if key.equals(name, work)? {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }

    pub(crate) fn required<W: Work>(self, name: &'static str, work: &W) -> Result<Self, Error> {
        self.member(name, work)?.ok_or(Error::Missing(name))
    }
}

pub(crate) struct Children<'d, 'a> {
    parent: Value<'d, 'a>,
    next: usize,
    after: usize,
}

impl<'d, 'a> Iterator for Children<'d, 'a> {
    type Item = Value<'d, 'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next == self.after {
            return None;
        }
        let at = self.next;
        self.next = self.parent.nodes[at].after;
        Some(Value { at, ..self.parent })
    }
}

pub(crate) struct Members<'d, 'a>(Children<'d, 'a>);

impl<'d, 'a> Iterator for Members<'d, 'a> {
    type Item = (Str<'a>, Value<'d, 'a>);

    fn next(&mut self) -> Option<Self::Item> {
        let name = self.0.next()?.string().expect("object key is a string");
        let value = self.0.next().expect("object key has a value");
        Some((name, value))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Str<'a> {
    encoded: &'a str,
    escaped: bool,
}

impl<'a> Str<'a> {
    pub(crate) fn plain(self) -> Option<&'a str> {
        (!self.escaped).then_some(self.encoded)
    }

    pub(crate) fn equals<W: Work>(self, other: &str, work: &W) -> Result<bool, Error> {
        work.charge_work(1 + self.encoded.len().min(other.len()) as u64)?;
        if let Some(plain) = self.plain() {
            return Ok(plain == other);
        }
        work.charge_work(self.encoded.len() as u64)?;
        Ok(self.bytes().eq(other.bytes()))
    }

    pub(crate) fn text<W: Work>(self, work: &W) -> Result<Text<'a, W>, Error> {
        let Some(plain) = self.plain() else {
            work.charge_work(self.encoded.len() as u64)?;
            let mut decoded = work.vector();
            decoded.try_reserve_exact(self.encoded.len())?;
            for byte in self.bytes() {
                decoded.try_push(byte)?;
            }
            return Ok(Text::Decoded(decoded));
        };
        Ok(Text::Borrowed(plain))
    }

    fn bytes(self) -> StringBytes<'a> {
        StringBytes {
            source: self.encoded.as_bytes(),
            pending: [0; 4],
            next: 0,
            end: 0,
        }
    }
}

pub(crate) enum Text<'a, W: Work> {
    Borrowed(&'a str),
    Decoded(OwnedVec<u8, W>),
}

impl<W: Work> Text<'_, W> {
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(text) => text.as_bytes(),
            Self::Decoded(bytes) => bytes,
        }
    }

    pub(crate) fn str(&self) -> &str {
        core::str::from_utf8(self.bytes()).expect("validated JSON Unicode string")
    }
}

struct StringBytes<'a> {
    source: &'a [u8],
    pending: [u8; 4],
    next: usize,
    end: usize,
}

impl Iterator for StringBytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next < self.end {
            let byte = self.pending[self.next];
            self.next += 1;
            return Some(byte);
        }
        let (&first, rest) = self.source.split_first()?;
        self.source = rest;
        if first != b'\\' {
            return Some(first);
        }
        let (character, width) = escape(rest).expect("validated JSON string escape");
        self.source = &rest[width..];
        self.end = character.encode_utf8(&mut self.pending).len();
        self.next = 1;
        Some(self.pending[0])
    }
}

fn hex4(input: &[u8]) -> Option<u16> {
    let [a, b, c, d, ..] = input else { return None };
    [a, b, c, d].into_iter().try_fold(0, |acc, &digit| {
        let digit = char::from(digit).to_digit(16)?;
        Some((acc << 4) | u16::try_from(digit).ok()?)
    })
}

fn escape(input: &[u8]) -> Option<(char, usize)> {
    let (&first, rest) = input.split_first()?;
    let plain = match first {
        b'"' | b'\\' | b'/' => char::from(first),
        b'b' => '\u{0008}',
        b'f' => '\u{000c}',
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        b'u' => {
            let high = hex4(rest)?;
            if (0xd800..=0xdbff).contains(&high) {
                let low = hex4(rest.get(4..)?.strip_prefix(b"\\u")?)?;
                if !(0xdc00..=0xdfff).contains(&low) {
                    return None;
                }
                let scalar = 0x10000 + (u32::from(high - 0xd800) << 10) + u32::from(low - 0xdc00);
                return Some((char::from_u32(scalar)?, 11));
            }
            return Some((char::from_u32(u32::from(high))?, 5));
        }
        _ => return None,
    };
    Some((plain, 1))
}

struct Parser<'a, 'w, W: Work> {
    source: &'a str,
    at: usize,
    nodes: OwnedVec<Node, W>,
    work: &'w W,
}

impl<W: Work> Parser<'_, '_, W> {
    fn peek(&self) -> Option<u8> {
        self.source.as_bytes().get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\r' | b'\n' | b'\t')) {
            self.at += 1;
        }
    }

    fn take(&mut self, byte: u8) -> bool {
        if self.peek() != Some(byte) {
            return false;
        }
        self.at += 1;
        true
    }

    fn value(&mut self, depth: u8) -> Result<(), Error> {
        self.space();
        let start = self.at;
        let kind = match self.peek() {
            Some(b'{') => Kind::Object,
            Some(b'[') => Kind::Array,
            Some(b'"') => Kind::String,
            Some(b'-' | b'0'..=b'9') => Kind::Number,
            Some(b't' | b'f') => Kind::Bool,
            Some(b'n') => Kind::Null,
            _ => return Err(Error::Json(start)),
        };
        let index = self.nodes.len();
        self.nodes.try_push(Node {
            start,
            end: start,
            after: index + 1,
            kind,
            escaped: false,
        })?;
        let mut escaped = false;
        match kind {
            Kind::Object | Kind::Array => self.container(index, kind, depth)?,
            Kind::String => escaped = self.string()?,
            Kind::Number => self.number()?,
            Kind::Bool if self.peek() == Some(b't') => self.literal(b"true")?,
            Kind::Bool => self.literal(b"false")?,
            Kind::Null => self.literal(b"null")?,
        }
        let after = self.nodes.len();
        let node = &mut self.nodes[index];
        node.after = after;
        node.end = self.at;
        node.escaped = escaped;
        Ok(())
    }

    fn container(&mut self, index: usize, kind: Kind, depth: u8) -> Result<(), Error> {
        if depth == MAX_DEPTH {
            return Err(Error::Depth(self.at));
        }
        self.at += 1;
        let object = kind == Kind::Object;
        let close = if object { b'}' } else { b']' };
        self.space();
        if self.take(close) {
            return Ok(());
        }
        loop {
            if object {
                if self.peek() != Some(b'"') {
                    return Err(Error::Json(self.at));
                }
                let key = self.nodes.len();
                self.value(depth + 1)?;
                self.reject_duplicate(index, key)?;
                self.space();
                if !self.take(b':') {
                    return Err(Error::Json(self.at));
                }
            }
            self.value(depth + 1)?;
            self.space();
            if self.take(close) {
                return Ok(());
            }
            if !self.take(b',') {
                return Err(Error::Json(self.at));
            }
            self.space();
        }
    }

    fn reject_duplicate(&self, parent: usize, key: usize) -> Result<(), Error> {
        let current = &self.nodes[key];
        let mut previous = parent + 1;
        let name = self.key(current);
        while previous < key {
            let node = &self.nodes[previous];
            let other = self.key(node);
            self.work
                .charge_work(1 + name.encoded.len().min(other.encoded.len()) as u64)?;
            let same = if name.escaped || other.escaped {
                self.work
                    .charge_work(name.encoded.len() as u64 + other.encoded.len() as u64)?;
                name.bytes().eq(other.bytes())
            } else {
                name.encoded == other.encoded
            };
            if same {
                return Err(Error::Duplicate(current.start));
            }
            previous = self.nodes[node.after].after;
        }
        Ok(())
    }

    fn key(&self, node: &Node) -> Str<'_> {
        // The parent input is UTF-8 and ranges start/end at ASCII quotes.
        let encoded = &self.source[node.start + 1..node.end - 1];
        Str {
            encoded,
            escaped: node.escaped,
        }
    }

    fn string(&mut self) -> Result<bool, Error> {
        self.at += 1;
        let mut escaped = false;
        loop {
            match self.peek() {
                Some(b'"') => {
                    self.at += 1;
                    return Ok(escaped);
                }
                Some(b'\\') => {
                    let (_, len) = escape(&self.source.as_bytes()[self.at + 1..])
                        .ok_or(Error::Json(self.at))?;
                    self.at += len + 1;
                    escaped = true;
                }
                Some(0..=0x1f) | None => return Err(Error::Json(self.at)),
                _ => self.at += 1,
            }
        }
    }

    fn literal(&mut self, literal: &[u8]) -> Result<(), Error> {
        if !self.source.as_bytes()[self.at..].starts_with(literal) {
            return Err(Error::Json(self.at));
        }
        self.at += literal.len();
        Ok(())
    }

    fn digits(&mut self) -> Result<(), Error> {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        if self.at == start {
            return Err(Error::Json(start));
        }
        Ok(())
    }

    fn number(&mut self) -> Result<(), Error> {
        self.take(b'-');
        if !self.take(b'0') {
            self.digits()?;
        }
        if self.take(b'.') {
            self.digits()?;
        }
        if self.take(b'e') || self.take(b'E') {
            if !self.take(b'+') {
                self.take(b'-');
            }
            self.digits()?;
        }
        Ok(())
    }
}
