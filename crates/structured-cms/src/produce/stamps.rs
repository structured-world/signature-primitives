//! RFC 3161 requests bound to the exact original signer and archive index.

use super::{
    Augmentation,
    der::{self, Field},
};
use crate::{
    archive,
    binding::{self, Binding, DigestBinding, Scope},
    digest::{DigestBatch, DigestError, DigestOutput, SingleDigest},
    oid,
    stream::StreamError,
    timestamp::{self, NewRequest, RequestEncodingError, Response},
};
use structured_asn1::{
    Reader,
    digest::Resolution,
    memory::{MemoryError, OwnedVec, Work},
};
use structured_pkix::{
    AlgorithmIdentifier,
    algorithm::digest::{self, AsnDigest},
};
const FIELD: &str = "signedData.timestamp";

/// A failed producer operation. No partial envelope is returned.
#[derive(Debug)]
pub enum StampError<E, S = crate::stream::RangesError> {
    /// Original CMS error.
    Cms(crate::Error),
    /// Original PKIX error.
    Pkix(structured_pkix::Error),
    /// Selected provider or digest processing refusal.
    Digest(DigestError<E>),
    /// Error constructing the request.
    Request(RequestEncodingError),
    /// Original timestamp verification error, including both source maps.
    Verification(
        timestamp::ProfileCheckError<E, E, core::convert::Infallible, core::convert::Infallible>,
    ),
    /// Storage or work refusal.
    Resource(MemoryError),
    /// A source failed before EOF.
    Source(crate::octets::SourceError),
    /// A caller-supplied detached source could not be consumed.
    Detached(S),
    /// A range of the original archive imprint could not be consumed.
    Range(crate::stream::RangesError),
    /// The selected algorithm is unsupported or malformed.
    Algorithm,
    /// The selected content or material is unavailable or inconsistent.
    Input,
    /// Response status, imprint, nonce or envelope disagrees with the request.
    Response,
    /// Digest comparison failed.
    Comparison(binding::BindError<E>),
}
impl<E, S> From<MemoryError> for StampError<E, S> {
    fn from(error: MemoryError) -> Self {
        Self::Resource(error)
    }
}

/// One pending request. It retains the exact signer and computed imprint.
/// A verified response is still subject to the caller's trust and time policy.
pub struct Stamp<'m, 'a, 'p, P: AsnDigest<'p>> {
    target: Augmentation<'m, 'a>,
    pending: Timestamp<'m, 'a, 'p, P>,
    index: Option<OwnedVec<u8>>,
}

/// A pending RFC 3161 request bound to one complete source and provider.
pub struct Timestamp<'m, 'a, 'p, P: AsnDigest<'p>> {
    parent: &'m Reader<'a>,
    provider: &'p P,
    imprint: DigestOutput<'p, P>,
    request: OwnedVec<u8>,
}

impl<'m, 'a> Augmentation<'m, 'a> {
    /// Request a signature timestamp over the logical signature octets.
    #[expect(
        clippy::result_large_err,
        reason = "Retain source maps and provider failures without an allocation on refusal."
    )]
    pub fn signature_timestamp<'p, P: AsnDigest<'p>>(
        self,
        provider: &'p P,
        algorithm: AlgorithmIdentifier<'a>,
        nonce: &[u8],
    ) -> Result<Stamp<'m, 'a, 'p, P>, StampError<P::Error>> {
        if nonce.is_empty() || self.signer.signature().pieces().is_empty() {
            return Err(StampError::Input);
        }
        let work = self.parent.execution();
        let identity = resolve(provider, algorithm, self.parent)?;
        let mut source = self.signer.signature();
        let imprint =
            SingleDigest::prepare(provider, identity, &work, FIELD, self.signer.span().start)
                .map_err(StampError::Digest)?
                .run(&mut source, &work)
                .map_err(source_error)?;
        Stamp::new(self, provider, algorithm, nonce, imprint, None)
    }

    /// Request an archive timestamp over the current material, signed fields
    /// and every earlier unsigned attribute value. Supply detached content
    /// exactly when eContent is absent. A second renewal includes the first.
    #[expect(
        clippy::result_large_err,
        reason = "Retain the complete timestamp error without an allocation on refusal."
    )]
    pub fn archive_timestamp<'p, P: AsnDigest<'p>>(
        self,
        provider: &'p P,
        algorithm: AlgorithmIdentifier<'a>,
        nonce: &[u8],
        detached: Option<&[u8]>,
    ) -> Result<Stamp<'m, 'a, 'p, P>, StampError<P::Error>> {
        match (self.message.content().content(), detached) {
            (Some(mut carried), None) => {
                self.archive_source(provider, algorithm, nonce, &mut carried, source_error)
            }
            (None, Some(bytes)) => {
                self.archive_timestamp_detached(provider, algorithm, nonce, &mut [bytes])
            }
            _ => Err(StampError::Input),
        }
    }

    /// Stream one complete detached payload once, including when the archive
    /// and original signer use different algorithms. An incomplete source
    /// never yields a request.
    #[expect(
        clippy::result_large_err,
        reason = "Retain source and provider causes without allocating on refusal."
    )]
    pub fn archive_timestamp_detached<'p, P: AsnDigest<'p>, S: crate::stream::Source>(
        self,
        provider: &'p P,
        algorithm: AlgorithmIdentifier<'a>,
        nonce: &[u8],
        source: &mut S,
    ) -> Result<Stamp<'m, 'a, 'p, P>, StampError<P::Error, S::Error>> {
        if self.message.content().content().is_some() {
            return Err(StampError::Input);
        }
        self.archive_source(provider, algorithm, nonce, source, |e| match e {
            StreamError::Callback(e) => StampError::Digest(e),
            StreamError::Processing(e) => StampError::Cms(e),
            StreamError::Source(e) => StampError::Detached(e),
        })
    }

    #[expect(
        clippy::result_large_err,
        reason = "Retain source and provider causes without allocating on refusal."
    )]
    fn archive_source<'p, P: AsnDigest<'p>, S: crate::stream::Source, E>(
        self,
        provider: &'p P,
        algorithm: AlgorithmIdentifier<'a>,
        nonce: &[u8],
        source: &mut S,
        error: impl FnOnce(crate::digest::PassError<S::Error, P::Error>) -> StampError<P::Error, E>,
    ) -> Result<Stamp<'m, 'a, 'p, P>, StampError<P::Error, E>> {
        if nonce.is_empty() {
            return Err(StampError::Input);
        }
        let work = self.parent.execution();
        let message = self.message;
        let signer = self.signer;
        let content = message.content();
        let Binding::Attributes {
            digest,
            digest_span,
            ..
        } = binding::inspect(signer, self.parent, Scope::Content(content.kind()))
            .map_err(StampError::Cms)?
        else {
            return Err(StampError::Input);
        };
        let original = signer
            .digest_algorithm()
            .require_identifier()
            .map_err(StampError::Pkix)?;
        let identity = resolve(provider, algorithm, self.parent)?;
        let original = resolve(provider, original, self.parent)?;
        let same = provider
            .compare(&original, &identity, &work)
            .map_err(|e| StampError::Digest(DigestError::Callback(e)))?
            == core::cmp::Ordering::Equal;
        let single;
        let memo;
        let (payload, hash) = if same {
            single = SingleDigest::prepare(provider, identity, &work, FIELD, signer.span().start)
                .map_err(StampError::Digest)?
                .run(source, &work)
                .map_err(error)?;
            (&single, &single)
        } else {
            let mut identities = work.memory().vector();
            identities.try_reserve_exact(2)?;
            identities.try_push(original)?;
            identities.try_push(identity)?;
            memo = DigestBatch::prepare(provider, identities, &work, FIELD, signer.span().start)
                .map_err(StampError::Digest)?
                .run(source, &work)
                .map_err(error)?;
            (
                memo.for_request(0, &work)
                    .map_err(StampError::Digest)?
                    .ok_or(StampError::Input)?,
                memo.for_request(1, &work)
                    .map_err(StampError::Digest)?
                    .ok_or(StampError::Input)?,
            )
        };
        if !matches!(
            binding::matches_digest(
                provider,
                payload.finished(),
                digest,
                &work,
                FIELD,
                digest_span
            )
            .map_err(StampError::Comparison)?,
            DigestBinding::Matches
        ) {
            return Err(StampError::Input);
        }
        let index = archive::build_index(
            message.metadata(),
            signer,
            provider,
            hash.identity(),
            algorithm,
            self.parent,
        )
        .map_err(StampError::Digest)?;
        // EN 319 122-1 §5.5.3: the hash is over content, then the imprint
        // covers the eContentType TLV, hash octets, signer fields and index.
        let mut parts = [
            content.kind_encoding(),
            hash.as_bytes(),
            signer.signed_fields(),
            &index[..],
        ];
        let imprint = SingleDigest::prepare(
            provider,
            resolve(provider, algorithm, self.parent)?,
            &work,
            FIELD,
            signer.span().start,
        )
        .map_err(StampError::Digest)?
        .run(&mut parts, &work)
        .map_err(range_error)?;
        Stamp::new(self, provider, algorithm, nonce, imprint, Some(index))
    }
}

#[expect(
    clippy::result_large_err,
    reason = "Use the same unboxed error as timestamp construction."
)]
fn resolve<'p, P: AsnDigest<'p>, S>(
    provider: &'p P,
    algorithm: AlgorithmIdentifier<'_>,
    parent: &Reader<'_>,
) -> Result<P::Identity, StampError<P::Error, S>> {
    if !algorithm.same_session(parent) {
        return Err(StampError::Input);
    }
    match digest::resolve(provider, &algorithm, &parent.execution()).map_err(StampError::Pkix)? {
        Resolution::Supported(identity) => Ok(identity),
        _ => Err(StampError::Algorithm),
    }
}

fn source_error<E, S>(
    error: StreamError<crate::octets::SourceError, DigestError<E>>,
) -> StampError<E, S> {
    match error {
        StreamError::Callback(e) => StampError::Digest(e),
        StreamError::Processing(e) => StampError::Cms(e),
        StreamError::Source(e) => StampError::Source(e),
    }
}
fn range_error<E, S>(
    error: StreamError<crate::stream::RangesError, DigestError<E>>,
) -> StampError<E, S> {
    match error {
        StreamError::Callback(e) => StampError::Digest(e),
        StreamError::Processing(e) => StampError::Cms(e),
        StreamError::Source(e) => StampError::Range(e),
    }
}

impl<'m, 'a, 'p, P: AsnDigest<'p>> Stamp<'m, 'a, 'p, P> {
    #[expect(
        clippy::result_large_err,
        reason = "Use the same unboxed error as timestamp construction."
    )]
    fn new<S>(
        target: Augmentation<'m, 'a>,
        provider: &'p P,
        algorithm: AlgorithmIdentifier<'a>,
        nonce: &[u8],
        imprint: DigestOutput<'p, P>,
        index: Option<OwnedVec<u8>>,
    ) -> Result<Self, StampError<P::Error, S>> {
        let pending = Timestamp::new(target.parent, provider, algorithm, nonce, imprint)?;
        Ok(Self {
            target,
            pending,
            index,
        })
    }

    /// Exact DER request to send to the caller-selected TSA.
    #[must_use]
    pub fn request(&self) -> &[u8] {
        self.pending.request()
    }
}

impl<'m, 'a, 'p, P: AsnDigest<'p>> Timestamp<'m, 'a, 'p, P> {
    /// Bind an RFC 3161 request to a completed asynchronous input.
    #[expect(
        clippy::result_large_err,
        reason = "Retain original errors and source maps on refusal."
    )]
    pub async fn prepare<S: crate::stream::AsyncSource>(
        parent: &'m Reader<'a>,
        provider: &'p P,
        algorithm: AlgorithmIdentifier<'a>,
        nonce: &[u8],
        source: &mut S,
    ) -> Result<Self, StampError<P::Error, S::Error>> {
        if nonce.is_empty() {
            return Err(StampError::Input);
        }
        let work = parent.execution();
        let identity = resolve(provider, algorithm, parent)?;
        let imprint = SingleDigest::prepare(provider, identity, &work, FIELD, algorithm.offset())
            .map_err(StampError::Digest)?
            .run_async(source, &work)
            .await
            .map_err(|e| match e {
                StreamError::Processing(e) => StampError::Cms(e),
                StreamError::Callback(e) => StampError::Digest(e),
                StreamError::Source(e) => StampError::Detached(e),
            })?;
        Self::new(parent, provider, algorithm, nonce, imprint)
    }

    #[expect(
        clippy::result_large_err,
        reason = "Retain original errors and source maps on refusal."
    )]
    fn new<S>(
        parent: &'m Reader<'a>,
        provider: &'p P,
        algorithm: AlgorithmIdentifier<'a>,
        nonce: &[u8],
        imprint: DigestOutput<'p, P>,
    ) -> Result<Self, StampError<P::Error, S>> {
        let request = NewRequest {
            algorithm,
            hashed_message: imprint.as_bytes(),
            policy: None,
            nonce: Some(nonce),
            cert_req: true,
            extensions: &[],
        }
        .encode_der(parent)
        .map_err(StampError::Request)?;
        Ok(Self {
            parent,
            provider,
            imprint,
            request,
        })
    }

    /// Exact DER request to send to the caller-selected TSA.
    #[must_use]
    pub fn request(&self) -> &[u8] {
        &self.request
    }
}

struct PreparedImprint<F>(F);

impl<P, E, F> timestamp::ComputedInput<P, E> for PreparedImprint<F>
where
    F: Fn(&[u8], &structured_asn1::memory::Execution<'_>) -> Result<bool, E>,
{
    type Error = E;

    fn compute<'context, 'reader, 'document>(
        &mut self,
        context: &'context timestamp::ImprintContext<'reader, 'document, P, Self::Error>,
    ) -> Result<timestamp::ImprintProof<'context>, timestamp::InputFailure<Self::Error>>
    where
        P: AsnDigest<'document, Error = E>,
    {
        // The common live request check independently requires semantic
        // algorithm agreement. Compare the original output without rehashing.
        Ok(context.compare_derived(&self.0)?)
    }
}

impl<P, E> Stamp<'_, '_, '_, P>
where
    P: for<'scope> crate::provider::SignatureProvider<'scope, Error = E>,
{
    /// Check the granted token against this exact request, including its
    /// signer, ESS binding, TSA purpose, content, nonce and imprint. The
    /// caller selects a carried certificate and supplies UTC corrections.
    /// Trust, path restrictions and clock policy remain independent decisions.
    #[expect(
        clippy::result_large_err,
        reason = "Retain original timestamp and provider failures without an allocation on refusal."
    )]
    pub fn finish(
        self,
        response: &Response<'_>,
        certificate: &structured_pkix::Certificate<'_>,
        utc: &structured_pkix::temporal::LeapTable<'_>,
    ) -> Result<OwnedVec<u8>, StampError<E>> {
        let reader = self.pending.verified(response, certificate, utc)?;
        let token = response.token().ok_or(StampError::Response)?;
        let original = response.token_element().ok_or(StampError::Response)?;
        let work = reader.execution();
        self.attach(token, original, &reader, &work)
    }

    #[expect(
        clippy::result_large_err,
        reason = "Retain original errors and source maps on refusal."
    )]
    fn attach(
        self,
        token: &timestamp::Token<'_>,
        original: &structured_asn1::Element<'_>,
        reader: &Reader<'_>,
        work: &structured_asn1::memory::Execution<'_>,
    ) -> Result<OwnedVec<u8>, StampError<E>> {
        let attribute = if let Some(index) = self.index {
            let tsa = Augmentation::new(token.message(), token.signer(), reader)
                .map_err(StampError::Cms)?;
            if let Some(set) = token.signer().unsigned_attributes()
                && set
                    .unique_in(oid::ATS_HASH_INDEX_V3, reader)
                    .map_err(StampError::Cms)?
                    .is_some()
            {
                return Err(StampError::Response);
            }
            let value =
                der::attribute(oid::ATS_HASH_INDEX_V3.as_bytes(), Field::raw(&index), work)?;
            let updated = tsa.append(&value).map_err(StampError::Cms)?;
            der::attribute(
                oid::ARCHIVE_TIMESTAMP_V3.as_bytes(),
                Field::raw(&updated),
                work,
            )?
        } else {
            der::attribute(
                oid::SIGNATURE_TIMESTAMP.as_bytes(),
                Field::raw(original.as_bytes()),
                work,
            )?
        };
        self.target.append(&attribute).map_err(StampError::Cms)
    }
}

impl<'a, 'p, P, E> Timestamp<'_, 'a, 'p, P>
where
    P: for<'scope> crate::provider::SignatureProvider<'scope, Error = E>,
{
    /// Check the live request and return the original token DER on success.
    #[expect(
        clippy::result_large_err,
        reason = "Retain original errors and source maps on refusal."
    )]
    pub fn check<'r>(
        &self,
        response: &Response<'r>,
        certificate: &structured_pkix::Certificate<'_>,
        utc: &structured_pkix::temporal::LeapTable<'_>,
    ) -> Result<&'r [u8], StampError<E>> {
        self.verified(response, certificate, utc)?;
        Ok(response
            .token_element()
            .ok_or(StampError::Response)?
            .as_bytes())
    }

    #[expect(
        clippy::result_large_err,
        reason = "Preserve the complete TSA failure."
    )]
    fn verified<'r>(
        &self,
        response: &'r Response<'_>,
        certificate: &structured_pkix::Certificate<'_>,
        utc: &structured_pkix::temporal::LeapTable<'_>,
    ) -> Result<Reader<'r>, StampError<E>>
    where
        'a: 'r,
    {
        let token = response.token().ok_or(StampError::Response)?;
        let original = response.token_element().ok_or(StampError::Response)?;
        let reader = response
            .token_reader_in(self.parent)
            .map_err(StampError::Cms)?
            .ok_or(StampError::Response)?;
        let work = reader.execution();
        if !response.status().status().granted() || token.message().certificates().is_empty() {
            return Err(StampError::Response);
        }
        let mut request_reader = self
            .parent
            .parser()
            .read_query_in(
                self.parent,
                &self.request,
                0,
                structured_asn1::Encoding::Der,
                0,
            )
            .map_err(|e| StampError::Cms(crate::Error::encoding(e, FIELD)))?;
        let element =
            crate::signer::required(&mut request_reader, FIELD).map_err(StampError::Cms)?;
        let request =
            timestamp::Request::read(&request_reader, &element).map_err(StampError::Cms)?;
        let context = timestamp::CheckContext {
            certificate,
            certificate_parent: &reader,
            key: structured_pkix::path::EffectiveKey::standing(certificate.tbs().public_key()),
            requested: Some(timestamp::Requested {
                request: &request,
                parent: &request_reader,
            }),
            utc,
            reference: None,
            window: None,
            policy_accuracy: None,
        };
        let finished = self.imprint.finished();
        let mut input = PreparedImprint(
            |expected: &[u8], work: &structured_asn1::memory::Execution<'_>| {
                <P as structured_asn1::digest::Digest<'p>>::matches(
                    self.provider,
                    finished.identity(),
                    finished.output(),
                    expected,
                    work,
                )
            },
        );
        let checked = token
            .check_input_with_profile(
                self.provider,
                &reader,
                &context,
                &mut input,
                |_, _| Ok::<_, core::convert::Infallible>(false),
                |_| Ok::<_, timestamp::ProfileFailure<core::convert::Infallible>>(()),
            )
            .map_err(StampError::Verification)?;
        if checked.evidence().is_none() {
            return Err(StampError::Response);
        }
        drop(checked);
        structured_pkix::der::conforms(&reader, original, FIELD).map_err(StampError::Pkix)?;
        work.charge_work(original.as_bytes().len() as u64)?;
        Ok(reader)
    }
}
