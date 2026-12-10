use crate::{Detached, Error, Input, InputError, Resolver, Signature, cert, detached, octets};
use structured_asn1::Parser;
use structured_asn1::{
    digest::{Digest, Resolution},
    memory::{MemoryError, Work},
};
use structured_base64::URL_SAFE_NO_PAD;
use structured_cms::stream::Sink;

/// Caller-owned cryptographic capability. Resolving names remains separate
/// from the incremental digest implementation shared by CMS and timestamp code.
pub trait Crypto<'a>: Digest<'a> {
    /// Resolve a digest by its name in the specified registry.
    fn resolve_named<W: Work>(
        &'a self,
        registry: DigestRegistry,
        name: &str,
        work: &W,
    ) -> Result<Resolution<Self::Identity>, Self::Error>;

    /// Verify the original JWS input with the selected certificate and JOSE
    /// signature representation. No signing-input reconstruction is needed.
    fn verify<W: Work>(
        &'a self,
        algorithm: &str,
        certificate: &[u8],
        signature: &[u8],
        input: &Input<'_>,
        work: &W,
    ) -> Result<bool, InputError<Self::Error>>;
}

/// Registry used to interpret a digest name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DigestRegistry {
    /// JOSE names used by sigD.
    Jose,
    /// IANA Named Information Hash Algorithm Registry used by certificate references.
    NamedInformation,
    /// Instance digests in the HTTP Digest field.
    Http,
}

/// Failure of inspection, acquisition or a provider callback.
#[derive(Debug)]
pub enum Failure<C, A> {
    /// Typed malformed, unsupported or resource outcome from shared processing.
    Format(Error),
    /// Caller-owned crypto or trust callback failure.
    Crypto(C),
    /// Original detached data acquisition failure.
    Acquisition(A),
}

impl<C, A> From<Error> for Failure<C, A> {
    fn from(error: Error) -> Self {
        Self::Format(error)
    }
}

impl<C, A> From<MemoryError> for Failure<C, A> {
    fn from(error: MemoryError) -> Self {
        Self::Format(error.into())
    }
}

impl<C, A> From<InputError<C>> for Failure<C, A> {
    fn from(error: InputError<C>) -> Self {
        match error {
            InputError::Resource(cause) => cause.into(),
            InputError::Sink(cause) => Self::Crypto(cause),
        }
    }
}

/// Independent integrity facts for one signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Verification {
    pub(crate) signature: bool,
    pub(crate) certificate: bool,
    pub(crate) detached: bool,
}

impl Verification {
    /// Whether the cryptographic calculation over the JWS input matched.
    #[must_use]
    pub const fn signature_valid(self) -> bool {
        self.signature
    }

    /// Whether the selected certificate matched all applicable protected
    /// references to the signer.
    #[must_use]
    pub const fn certificate_bound(self) -> bool {
        self.certificate
    }

    /// Whether indirect references matched the supplied bytes. For data that
    /// is directly signed, consult the signature calculation as well.
    #[must_use]
    pub const fn indirect_data_bound(self) -> bool {
        self.detached
    }

    /// Successful integrity checks, independent of path trust or legal status.
    #[must_use]
    pub const fn valid(self) -> bool {
        self.signature && self.certificate && self.detached
    }
}

impl<W: Work> Signature<'_, '_, W> {
    /// Verify the original JWS signing input and the selected certificate's
    /// signed references. If no certificate is supplied, use the protected
    /// x5c signer. The caller separately determines certificate path trust.
    pub fn verify<'p, C: Crypto<'p>, R: Resolver>(
        &self,
        certificate: Option<&[u8]>,
        detached: &Detached<'_, R>,
        crypto: &'p C,
    ) -> Result<Verification, Failure<C::Error, R::Error>> {
        self.with_verified(certificate, detached, crypto, |verified, _| Ok(verified))
    }

    pub(crate) fn with_verified<'p, C: Crypto<'p>, R: Resolver, T, E>(
        &self,
        certificate: Option<&[u8]>,
        detached: &Detached<'_, R>,
        crypto: &'p C,
        call: impl FnOnce(Verification, CheckedInput<'_, '_, W>) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<Failure<C::Error, R::Error>> + From<Error>,
    {
        self.with_header(|header, protected| {
            let work = &self.document.work;
            let carried = cert::carried(header.root, work)?;
            let certificate = certificate
                .or(carried.as_deref())
                .ok_or(Error::Missing("signing certificate"))?;
            if !carried
                .as_deref()
                .is_some_and(|bytes| core::ptr::eq(bytes, certificate))
            {
                let parser = Parser::der(work.memory().clone());
                cert::read_cert(certificate, &parser, work)?;
            }
            let encoded = self.entry().signature.text(work)?;
            let signature = octets::decode(URL_SAFE_NO_PAD, encoded.bytes(), "signature", work)?;
            if signature.is_empty() {
                return Err(Error::Invalid("signature").into());
            }
            let algorithm = header.alg.string()?.text(work)?;
            let cert_match = cert::bind::<C, R::Error, _>(
                header.root,
                certificate,
                carried.as_deref(),
                crypto,
                work,
            )?;
            let (coverage, data_match) =
                detached::cover(&header, self.document.data, detached, crypto, work)?;
            let matched = coverage
                .with_input(false, &[protected, b"."], &[], |input| {
                    crypto.verify(algorithm.str(), certificate, &signature, input, work)
                })
                .map_err(Failure::<C::Error, R::Error>::from)?;
            call(
                Verification {
                    signature: matched,
                    certificate: cert_match,
                    detached: data_match,
                },
                CheckedInput {
                    header: header.root,
                    protected,
                    certificate,
                    signature: encoded.bytes(),
                    coverage: &coverage,
                },
            )
        })
    }
}

pub(crate) struct CheckedInput<'a, 'data, W: Work> {
    pub(crate) header: crate::json::Value<'a, 'a>,
    pub(crate) protected: &'a [u8],
    pub(crate) certificate: &'a [u8],
    pub(crate) signature: &'a [u8],
    pub(crate) coverage: &'a detached::Coverage<'data, W>,
}

struct DigestSink<'a, 'p, C: Digest<'p>> {
    crypto: &'p C,
    state: &'a mut C::State,
}

impl<'p, C: Digest<'p>> Sink for DigestSink<'_, 'p, C> {
    type Error = C::Error;

    fn write<W: Work>(&mut self, bytes: &[u8], work: &W) -> Result<(), Self::Error> {
        self.crypto.update(self.state, bytes, work)
    }
}

pub(crate) fn matches<'p, C: Crypto<'p>, A, W: Work>(
    crypto: &'p C,
    registry: DigestRegistry,
    name: &str,
    expected: &[u8],
    input: &Input<'_>,
    work: &W,
) -> Result<bool, Failure<C::Error, A>> {
    let Resolution::Supported(identity) = crypto
        .resolve_named(registry, name, work)
        .map_err(Failure::Crypto)?
    else {
        return Err(Error::Unsupported("digest").into());
    };
    if crypto
        .width(&identity)
        .is_some_and(|width| expected.len() != width)
    {
        return Ok(false);
    }
    let Resolution::Supported(mut state) =
        crypto.start(&identity, work).map_err(Failure::Crypto)?
    else {
        return Err(Error::Unsupported("digest").into());
    };
    input.write(
        &mut DigestSink {
            crypto,
            state: &mut state,
        },
        work,
    )?;
    let output = crypto.finish(state, work).map_err(Failure::Crypto)?;
    if crypto
        .width(&identity)
        .is_some_and(|width| output.as_ref().len() != width)
    {
        return Err(Error::Invalid("provider digest width").into());
    }
    crypto
        .matches(&identity, &output, expected, work)
        .map_err(Failure::Crypto)
}
