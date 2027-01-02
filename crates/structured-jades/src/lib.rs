#![doc = include_str!("../README.md")]
#![cfg_attr(not(feature = "std"), no_std)]

use core::fmt;
use structured_asn1::memory::MemoryError;

mod cert;
mod detached;
pub mod evidence;
mod headers;
mod input;
mod json;
mod jws;
mod octets;
mod produce;
mod provider;
mod verify;

pub use detached::{Detached, HttpMessage, HttpStartLine, Resolver};
pub use input::{Input, InputError};
pub use jws::{Document, Form, Payload, Signature};
pub use produce::{Content, Create, Signer, create};
pub use provider::{JwsProvider, JwsProviderError};
pub use verify::{Crypto, DigestRegistry, Failure, Verification};

/// A located format or resource refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Invalid JSON syntax, type or framing at the given byte offset.
    Json(usize),
    /// A duplicate JSON member at the given byte offset.
    Duplicate(usize),
    /// The fixed JSON nesting ceiling was exceeded at this byte offset.
    Depth(usize),
    /// A required JWS member is absent.
    Missing(&'static str),
    /// A JWS member violates its format or profile rule.
    Invalid(&'static str),
    /// Unsupported critical header, transform or format profile.
    Unsupported(&'static str),
    /// Explicit depth, allocation or work refusal.
    Resource(MemoryError),
    /// Original ASN.1 refusal while reading one carried DER value.
    Asn1 {
        /// ASN.1 processing error code.
        code: structured_asn1::ErrorCode,
        /// Original decoded value's byte offset.
        offset: u64,
    },
    /// PKIX certificate refusal with the original field and offset.
    Pkix {
        /// PKIX processing error code.
        code: structured_pkix::error::ErrorCode,
        /// Original decoded value's byte offset.
        offset: u64,
    },
    /// RFC 3161 token envelope refusal.
    Timestamp {
        /// CMS processing error code.
        code: structured_cms::ErrorCode,
        /// Original decoded value's byte offset.
        offset: u64,
    },
}

impl From<MemoryError> for Error {
    fn from(error: MemoryError) -> Self {
        Self::Resource(error)
    }
}

impl Error {
    /// Whether a limit or allocator refusal stopped processing.
    #[must_use]
    pub fn is_resource(self) -> bool {
        use structured_asn1::ErrorCode as Asn;
        use structured_cms::ErrorCode as Cms;
        use structured_pkix::error::ErrorCode as Pkix;
        match self {
            Self::Resource(_) | Self::Depth(_) => true,
            Self::Asn1 { code, .. }
            | Self::Pkix {
                code: Pkix::Encoding(code),
                ..
            }
            | Self::Timestamp {
                code: Cms::Pkix(Pkix::Encoding(code)),
                ..
            }
            | Self::Timestamp {
                code: Cms::Encoding(code),
                ..
            } => {
                matches!(
                    code,
                    Asn::LimitExceeded(_)
                        | Asn::TagTooLarge
                        | Asn::AllocatorExhausted
                        | Asn::CapacityOverflow
                )
            }
            _ => false,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(offset) => write!(out, "invalid JSON at byte {offset}"),
            Self::Duplicate(offset) => write!(out, "duplicate JSON member at byte {offset}"),
            Self::Depth(offset) => write!(out, "JSON nesting limit at byte {offset}"),
            Self::Missing(field) => write!(out, "missing JAdES field {field}"),
            Self::Invalid(field) => write!(out, "invalid JAdES field {field}"),
            Self::Unsupported(field) => write!(out, "unsupported JAdES field {field}"),
            Self::Resource(error) => error.fmt(out),
            Self::Asn1 { code, offset } => write!(out, "invalid ASN.1 at {offset}: {code}"),
            Self::Pkix { code, offset } => write!(out, "invalid PKIX at {offset}: {code}"),
            Self::Timestamp { code, offset } => {
                write!(out, "invalid timestamp at {offset}: {code:?}")
            }
        }
    }
}

impl From<structured_asn1::Error> for Error {
    fn from(error: structured_asn1::Error) -> Self {
        Self::Asn1 {
            code: error.code(),
            offset: error.offset(),
        }
    }
}

impl From<structured_pkix::error::Error> for Error {
    fn from(error: structured_pkix::error::Error) -> Self {
        Self::Pkix {
            code: error.code(),
            offset: error.offset(),
        }
    }
}

impl From<structured_cms::Error> for Error {
    fn from(error: structured_cms::Error) -> Self {
        Self::Timestamp {
            code: error.code(),
            offset: error.offset(),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Resource(error) => Some(error),
            _ => None,
        }
    }
}
