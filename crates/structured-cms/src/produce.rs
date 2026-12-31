//! Produce CMS `SignedData` with a caller-selected signer over exact DER.
//!
//! The signing input is the universal SET, while the envelope carries its
//! context-specific form. No private key, clock or implicit I/O is required.
//! The caller selects a conforming signature algorithm and signs the supplied
//! input with the corresponding key. This is construction, not verification.

use crate::{
    digest::{PassError, SingleDigest},
    oid,
    stream::{RangesError, Source},
};
use structured_asn1::{
    Element, Encoding, Reader,
    digest::{OnceError, Resolution, hash_once},
    memory::{MemoryError, OwnedVec, Work},
};
use structured_pkix::{
    AlgorithmIdentifier, Certificate,
    algorithm::digest::{Algorithm, AsnDigest},
};
mod checked;
pub(crate) mod der;
pub use checked::FinishError;
mod stamps;
pub use stamps::{Stamp, StampError, Timestamp};
mod augment;
pub use augment::{Augmentation, Material};
use der::Field;

const FIELD: &str = "signedData.production";

/// A failed preparation, distinct from an external signing refusal.
#[derive(Debug)]
pub enum Error<P, S = RangesError> {
    /// Original PKIX validation error.
    Pkix(structured_pkix::Error),
    /// A digest or source could not finish.
    Pass(PassError<S, P>),
    /// The selected provider refused an individual digest.
    Digest(OnceError<P>),
    /// The provider does not implement the chosen digest.
    Unsupported,
    /// The chosen digest and the resulting width disagree.
    DigestWidth,
    /// The selected input cannot be represented in this profile.
    InvalidInput,
    /// Scoped work, storage or size limit.
    Resource(MemoryError),
}

impl<P, S> From<MemoryError> for Error<P, S> {
    fn from(error: MemoryError) -> Self {
        Self::Resource(error)
    }
}

/// Complete DER signing-time attribute value, checked under its original reader.
#[derive(Clone, Copy)]
pub struct SigningTime<'a> {
    bytes: &'a [u8],
    parser: &'a structured_asn1::Parser,
}

impl<'a> SigningTime<'a> {
    /// Validate calendar, DER and CMS year choice before using this label.
    pub fn read(parent: &Reader<'a>, value: &Element<'a>) -> crate::Result<Self> {
        const TIME: &str = "signingTime";
        let mut strict = parent
            .reread(value, Encoding::Der)
            .map_err(|e| crate::Error::encoding(e, TIME))?;
        let original = crate::signer::required(&mut strict, TIME)?;
        structured_pkix::der::conforms(&strict, &original, TIME).map_err(crate::Error::pkix)?;
        crate::binding::signing_time(&original, &strict)?;
        Ok(Self {
            bytes: original.as_bytes(),
            parser: parent.parser(),
        })
    }
}

/// The certificate and algorithm selected by the owner of the signing key.
#[derive(Clone, Copy)]
pub struct Signer<'a> {
    /// Original DER certificate of the signer.
    pub certificate: &'a Certificate<'a>,
    /// Digest for the original content and the signed attributes.
    pub digest: Algorithm,
    /// Original signature algorithm, including its parameters.
    pub signature: AlgorithmIdentifier<'a>,
    /// Caller-supplied signing time, required for `CAdES`.
    pub signing_time: Option<SigningTime<'a>>,
}

/// How id-data is carried in the output.
#[derive(Clone, Copy)]
pub enum Content<'a> {
    /// Include these exact bytes as eContent.
    Attached(&'a [u8]),
    /// Hash these bytes without embedding them.
    Detached(&'a [u8]),
}

/// Prepared DER SET and its exact envelope inputs.
pub struct Prepared<'a, W: Work> {
    work: W,
    content: Option<&'a [u8]>,
    signer: Signer<'a>,
    attributes: OwnedVec<u8, W>,
}

/// Construct the exact signed attributes for an external signer.
/// Attached payloads are borrowed until assembly. No clock or signer is invoked.
pub fn prepare<'a, 'p, P: AsnDigest<'p>, W: Work>(
    signer: Signer<'a>,
    content: Content<'a>,
    provider: &'p P,
    work: &W,
) -> Result<Prepared<'a, W>, Error<P::Error>> {
    let (attached, bytes) = match content {
        Content::Attached(data) => (Some(data), data),
        Content::Detached(data) => (None, data),
    };
    prepare_source(signer, attached, &mut [bytes], provider, work)
}

/// Prepare a detached message by consuming one complete stream, without
/// materializing the payload. A failed or partial stream issues no signing input.
pub fn prepare_detached<'a, 'p, P: AsnDigest<'p>, W: Work, S: Source>(
    signer: Signer<'a>,
    source: &mut S,
    provider: &'p P,
    work: &W,
) -> Result<Prepared<'a, W>, Error<P::Error, S::Error>> {
    prepare_source(signer, None, source, provider, work)
}

fn prepare_source<'a, 'p, P: AsnDigest<'p>, W: Work, S: Source>(
    signer: Signer<'a>,
    content: Option<&'a [u8]>,
    source: &mut S,
    provider: &'p P,
    work: &W,
) -> Result<Prepared<'a, W>, Error<P::Error, S::Error>> {
    admit(signer, work)?;
    let identity = provider.identity(signer.digest).ok_or(Error::Unsupported)?;
    let hash = SingleDigest::prepare(
        provider,
        identity,
        work,
        FIELD,
        signer.certificate.span().start,
    )
    .map_err(|e| Error::Pass(crate::stream::StreamError::Callback(e)))?
    .run(source, work)
    .map_err(Error::Pass)?;
    complete(signer, content, provider, work, &hash, Profile::Cms)
}

/// `PAdES` selects its profile before reading the PDF byte ranges.
pub struct PdfSigner<'a> {
    /// Original signer certificate.
    pub certificate: &'a Certificate<'a>,
    /// Digest for the original content and ESS binding.
    pub digest: Algorithm,
    /// Original signature algorithm, including its parameters.
    pub signature: AlgorithmIdentifier<'a>,
}

#[derive(Clone, Copy)]
enum Profile {
    Cms,
    Pdf,
}

/// Prepare detached `PAdES` attributes in one asynchronous pass.
/// The PDF dictionary supplies the claimed time. The CMS carries no
/// signing-time or additional profile attributes (EN 319 142-1 §6.3).
pub async fn prepare_pdf<'a, 'p, P: AsnDigest<'p>, W: Work, S: crate::stream::AsyncSource>(
    signer: PdfSigner<'a>,
    source: &mut S,
    provider: &'p P,
    work: &W,
) -> Result<Prepared<'a, W>, Error<P::Error, S::Error>> {
    let signer = Signer {
        certificate: signer.certificate,
        digest: signer.digest,
        signature: signer.signature,
        signing_time: None,
    };
    admit(signer, work)?;
    let identity = provider.identity(signer.digest).ok_or(Error::Unsupported)?;
    let hash = SingleDigest::prepare(
        provider,
        identity,
        work,
        FIELD,
        signer.certificate.span().start,
    )
    .map_err(|e| Error::Pass(crate::stream::StreamError::Callback(e)))?
    .run_async(source, work)
    .await
    .map_err(Error::Pass)?;
    complete(signer, None, provider, work, &hash, Profile::Pdf)
}

fn admit<P, S>(signer: Signer<'_>, work: &impl Work) -> Result<(), Error<P, S>> {
    let cert = signer.certificate;
    let signature = signer.signature;
    if signature.encoding() != Encoding::Der {
        return Err(Error::InvalidInput);
    }
    if !check_signature_algorithm(signature, signer.digest, work).map_err(Error::Pkix)? {
        return Err(Error::InvalidInput);
    }
    let origin = signature.execution_origin();
    origin.charge_work_in(work, signature.as_bytes().len() as u64)?;
    if let Some(time) = signer.signing_time {
        work.execution_for(time.parser)
            .charge_work(time.bytes.len() as u64)?;
    }
    let cert_work = cert.execution_in(work);
    let issuer = cert.tbs().issuer().as_bytes();
    let serial = cert.tbs().serial().as_bytes();
    cert_work
        .charge_work(issuer.len() as u64 + serial.len() as u64 + cert.as_bytes().len() as u64)?;
    Ok(())
}

fn complete<'a, 'p, P: AsnDigest<'p>, W: Work, S>(
    signer: Signer<'a>,
    content: Option<&'a [u8]>,
    provider: &'p P,
    work: &W,
    hash: &crate::digest::DigestOutput<'p, P>,
    profile: Profile,
) -> Result<Prepared<'a, W>, Error<P::Error, S>> {
    let cert = signer.certificate;
    let cert_work = cert.execution_in(work);
    if hash.as_bytes().len() != signer.digest.width() {
        return Err(Error::DigestWidth);
    }
    let Resolution::Supported(cert_hash) =
        hash_once(provider, hash.identity(), cert.as_bytes(), &cert_work).map_err(Error::Digest)?
    else {
        return Err(Error::Unsupported);
    };
    if cert_hash.as_ref().len() != signer.digest.width() {
        return Err(Error::DigestWidth);
    }
    let attributes = attributes(
        signer.digest,
        signer.signature.as_bytes(),
        hash.as_bytes(),
        cert_hash.as_ref(),
        signer.signing_time,
        profile,
        work,
    )?;
    Ok(Prepared {
        work: work.clone(),
        content,
        signer,
        attributes,
    })
}

fn check_signature_algorithm(
    id: AlgorithmIdentifier<'_>,
    digest: Algorithm,
    work: &impl Work,
) -> structured_pkix::Result<bool> {
    use structured_pkix::algorithm::signature::{self, Algorithm as Scheme};
    // RFC 3370 §3.2 uses rsaEncryption with NULL parameters, with the
    // digest supplied separately by SignerInfo.digestAlgorithm.
    let rsa = structured_pkix::oid::RSA_ENCRYPTION;
    id.execution_origin()
        .charge_work_in(work, rsa.as_bytes().len() as u64)
        .map_err(|e| structured_pkix::Error::resource(e, FIELD, id.offset()))?;
    if id.algorithm() == rsa {
        return Ok(id.has_null_parameter());
    }
    signature::with_algorithm(id, work, |scheme| {
        Ok(match scheme {
            Some(Scheme::Ecdsa(hash) | Scheme::Dsa(hash) | Scheme::RsaPkcs1v15(hash)) => {
                hash == digest
            }
            Some(Scheme::RsaPss(params)) => {
                matches!(params.profile(work)?,Resolution::Supported(p) if p.hash()==digest)
            }
            Some(Scheme::Dstu4145(profile)) => profile.digest() == digest,
            // RFC 8419 §3.2 and RFC 9882 §3.2 use SHA-512 with
            // Ed25519 and as the common ML-DSA digest, respectively.
            Some(Scheme::Ed25519) => digest == Algorithm::Sha512,
            Some(Scheme::MlDsa(_)) => matches!(digest, Algorithm::Sha512 | Algorithm::Sha3_512),
            _ => false,
        })
    })?
}

fn attributes<W: Work>(
    algorithm: Algorithm,
    signature: &[u8],
    content_hash: &[u8],
    cert_hash: &[u8],
    time: Option<SigningTime<'_>>,
    profile: Profile,
    work: &W,
) -> Result<OwnedVec<u8, W>, MemoryError> {
    let content = [Field::bytes(6, oid::DATA.as_bytes())];
    let message = [Field::bytes(4, content_hash)];
    let identifier = [Field::bytes(6, algorithm.identifier().as_bytes())];
    let digest = Field::fields(0x30, &identifier)?;
    // RFC 6211 §2: the signature algorithm is [1] IMPLICIT, not EXPLICIT.
    let protection = [digest, Field::raw(&[0xa1]), Field::raw(&signature[1..])];
    let protected = [Field::fields(0x30, &protection)?];
    // EN 319 122-1 §6.3 h/i and RFC 5035 §4. Omit the SHA-256 DEFAULT.
    let id = if algorithm == Algorithm::Sha1 {
        oid::SIGNING_CERTIFICATE
    } else {
        oid::SIGNING_CERTIFICATE_V2
    };
    let alg = if matches!(algorithm, Algorithm::Sha1 | Algorithm::Sha256) {
        Field::raw(&[])
    } else {
        digest
    };
    let value = [alg, Field::bytes(4, cert_hash)];
    let certs = [Field::fields(0x30, &value)?];
    let signing = [Field::fields(0x30, &certs)?];
    let ess = [Field::fields(0x30, &signing)?];
    let time_value = [Field::raw(time.map_or(&[], |t| t.bytes))];
    let content = der::attribute_parts(oid::CONTENT_TYPE.as_bytes(), &content)?;
    let message = der::attribute_parts(oid::MESSAGE_DIGEST.as_bytes(), &message)?;
    let protected = der::attribute_parts(oid::ALGORITHM_PROTECTION.as_bytes(), &protected)?;
    let ess = der::attribute_parts(id.as_bytes(), &ess)?;
    let time_parts = der::attribute_parts(oid::SIGNING_TIME.as_bytes(), &time_value)?;
    let mut items = [
        Field::fields(0x30, &content)?,
        Field::fields(0x30, &message)?,
        Field::fields(0x30, &ess)?,
        Field::fields(0x30, &protected)?,
        Field::fields(0x30, &time_parts)?,
    ];
    let count = match profile {
        Profile::Pdf => 3,
        Profile::Cms => 4 + usize::from(time.is_some()),
    };
    let fields = &mut items[..count];
    // X.690 §11.6: DER lengths order numerically. These five distinct
    // attribute OIDs break all ties before the value's first octet.
    for i in 1..fields.len() {
        for j in (1..=i).rev() {
            if fields[j - 1].attribute_key() <= fields[j].attribute_key() {
                break;
            }
            fields.swap(j - 1, j);
        }
    }
    Field::fields(0x31, fields)?.encode(work)
}

/// A signature was missing or the final output could not be funded.
#[derive(Debug)]
pub enum AssemblyError {
    /// A zero-length signature cannot represent a signing result.
    EmptySignature,
    /// The caller's output is too short. No bytes were written.
    ShortBuffer {
        /// Exact required byte count.
        required: usize,
    },
    /// Work, capacity or allocation refusal.
    Resource(MemoryError),
}

impl From<MemoryError> for AssemblyError {
    fn from(error: MemoryError) -> Self {
        Self::Resource(error)
    }
}

impl<W: Work> Prepared<'_, W> {
    /// Exact DER SET OF bytes to sign, including the universal SET tag.
    #[must_use]
    pub fn signing_input(&self) -> &[u8] {
        &self.attributes
    }

    /// Assemble the result of signing this input. The supplied signature is
    /// already in the selected algorithm's CMS representation.
    pub fn assemble(self, signature: &[u8]) -> Result<OwnedVec<u8, W>, AssemblyError> {
        self.plan(signature, |root| Ok(root.encode(&self.work)?))
    }

    /// Write into already admitted caller storage, without an output allocation.
    /// The output remains untouched on a short buffer or work refusal. Only the
    /// returned prefix is used. The caller owns its storage budget.
    pub fn assemble_into(
        &self,
        signature: &[u8],
        mut output: &mut [u8],
    ) -> Result<usize, AssemblyError> {
        self.plan(signature, |root| {
            let required = root.total()?;
            if output.len() < required {
                return Err(AssemblyError::ShortBuffer { required });
            }
            self.work.charge_work(required as u64)?;
            root.write(&mut output)?;
            Ok(required)
        })
    }

    fn plan<T>(
        &self,
        signature: &[u8],
        emit: impl FnOnce(Field<'_>) -> Result<T, AssemblyError>,
    ) -> Result<T, AssemblyError> {
        if signature.is_empty() {
            return Err(AssemblyError::EmptySignature);
        }
        let identifier = [Field::bytes(6, self.signer.digest.identifier().as_bytes())];
        let digest = [Field::fields(0x30, &identifier)?];
        let cert = self.signer.certificate;
        let sid = [
            Field::raw(cert.tbs().issuer().as_bytes()),
            Field::bytes(2, cert.tbs().serial().as_bytes()),
        ];
        let signer = [
            Field::raw(&[2, 1, 1]),
            Field::fields(0x30, &sid)?,
            digest[0],
            // RFC 5652 §5.4: only the tag changes between signing and carriage.
            Field::raw(&[0xa0]),
            Field::raw(&self.attributes[1..]),
            Field::raw(self.signer.signature.as_bytes()),
            Field::bytes(4, signature),
        ];
        let signers = [Field::fields(0x30, &signer)?];
        let octets = [Field::bytes(4, self.content.unwrap_or_default())];
        let content = [
            Field::bytes(6, oid::DATA.as_bytes()),
            Field::fields(0xa0, &octets)?,
        ];
        let encap = Field::fields(0x30, &content[..=usize::from(self.content.is_some())])?;
        let body = [
            Field::raw(&[2, 1, 1]),
            Field::fields(0x31, &digest)?,
            encap,
            Field::bytes(0xa0, cert.as_bytes()),
            Field::fields(0x31, &signers)?,
        ];
        envelope(&body, emit)
    }
}

fn envelope<T, E: From<MemoryError>>(
    body: &[Field<'_>],
    emit: impl FnOnce(Field<'_>) -> Result<T, E>,
) -> Result<T, E> {
    let signed = [Field::fields(0x30, body)?];
    let root = [
        Field::bytes(6, oid::SIGNED_DATA.as_bytes()),
        Field::fields(0xa0, &signed)?,
    ];
    emit(Field::fields(0x30, &root)?)
}
