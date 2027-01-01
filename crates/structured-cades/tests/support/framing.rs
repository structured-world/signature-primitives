//! One message in every framing BER gives its three envelopes and its content.
use crate::support::{memory, tlv};
use structured_asn1::Parser;
use structured_cms::{SignedData, oid};

/// How the same message is framed: bits 0 to 2 give `ContentInfo`, its wrapper
/// and the `SignedData` indefinite lengths, bit 3 splits the content.
#[derive(Clone, Copy, Debug)]
pub struct Shape(pub u8);
impl Shape {
    pub const DER: Self = Self(0);
    pub const BER: Self = Self(15);

    fn frame(self, bit: u8, tag: u8, contents: &[u8]) -> Vec<u8> {
        if self.0 & (1 << bit) == 0 {
            return tlv(tag, contents);
        }
        [&[tag, 0x80], contents, &[0, 0]].concat()
    }

    /// Reframes a DER message over `data` content.
    pub fn apply(self, bytes: &[u8]) -> Vec<u8> {
        let parser = Parser::ber(memory());
        let message = SignedData::read(&parser, bytes, 0).unwrap();
        let encapsulated = message.metadata().content_span();
        let at = usize::try_from(encapsulated.start).unwrap();
        let end = usize::try_from(encapsulated.end()).unwrap();
        // The content type of either ContentInfo takes eleven octets.
        let before = opened(opened(&opened(bytes)[11..]));
        let before = &before[..before.len() - (bytes.len() - at)];
        let attached = &opened(&bytes[at..end])[11..];
        let middle = match attached {
            [_, ..] if self.0 & 8 != 0 => {
                let content = opened(opened(attached));
                let pieces = content
                    .chunks(content.len().div_ceil(3).max(1))
                    .flat_map(|piece| tlv(4, piece))
                    .collect::<Vec<_>>();
                let octets = [&[0x24, 0x80], &pieces[..], &[0, 0]].concat();
                tlv(
                    0x30,
                    &[tlv(6, oid::DATA.as_bytes()), tlv(0xa0, &octets)].concat(),
                )
            }
            _ => bytes[at..end].to_vec(),
        };
        let signed = self.frame(2, 0x30, &[before, &middle, &bytes[end..]].concat());
        let wrapper = self.frame(1, 0xa0, &signed);
        self.frame(
            0,
            0x30,
            &[tlv(6, oid::SIGNED_DATA.as_bytes()), wrapper].concat(),
        )
    }
}

/// The octets after one DER header, to the end of the input.
fn opened(bytes: &[u8]) -> &[u8] {
    &bytes[match bytes[1] {
        0..128 => 2,
        long => 2 + usize::from(long & 0x7f),
    }..]
}
