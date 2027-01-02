use core::cmp::Ordering;
use sha2::{Digest as _, Sha256, Sha512};
use std::{
    convert::Infallible,
    io::Write as _,
    path::PathBuf,
    process::{Command, Stdio},
    sync::Arc,
};
use structured_asn1::{
    digest::{Digest, Resolution},
    memory::{Memory, MemoryAccount, MemoryError, Work},
};
use structured_cms::stream::Sink;
use structured_jades::{Crypto, DigestRegistry, Input, InputError, Resolver, Signer};
use structured_pkix::algorithm::digest::{Algorithm, AsnDigest};

pub fn memory() -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(16 << 20, 128 << 20)))
}

pub struct Objects<'a>(pub &'a [(&'a str, &'a [u8])]);

impl Resolver for Objects<'_> {
    type Error = MemoryError;

    fn object<W: Work>(&self, reference: &str, work: &W) -> Result<Option<&[u8]>, Self::Error> {
        for &(name, bytes) in self.0 {
            work.charge_work(1 + reference.len().min(name.len()) as u64)?;
            if name == reference {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }
}

pub struct Unavailable;

impl Resolver for Unavailable {
    type Error = Infallible;

    fn object<W: Work>(&self, _reference: &str, _work: &W) -> Result<Option<&[u8]>, Self::Error> {
        Ok(None)
    }
}

#[derive(Default)]
pub struct Hashes {
    pub raw: bool,
    pub rsa_signer: Option<PathBuf>,
}

pub enum State {
    Sha256(Sha256),
    Sha512(Sha512),
}

pub struct HashOutput {
    bytes: [u8; 64],
    len: usize,
}

impl AsRef<[u8]> for HashOutput {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Digest<'_> for Hashes {
    type Identity = Algorithm;
    type State = State;
    type Output = HashOutput;
    type Error = MemoryError;

    fn width(&self, identity: &Algorithm) -> Option<usize> {
        Some(identity.width())
    }

    fn compare<W: Work>(
        &self,
        left: &Algorithm,
        right: &Algorithm,
        work: &W,
    ) -> Result<Ordering, MemoryError> {
        work.charge_work(1)?;
        Ok(left
            .identifier()
            .as_bytes()
            .cmp(right.identifier().as_bytes()))
    }

    fn start<W: Work>(
        &self,
        algorithm: &Algorithm,
        work: &W,
    ) -> Result<Resolution<State>, MemoryError> {
        work.charge_work(1)?;
        Ok(match algorithm {
            Algorithm::Sha256 => Resolution::Supported(State::Sha256(Sha256::new())),
            Algorithm::Sha512 => Resolution::Supported(State::Sha512(Sha512::new())),
            _ => Resolution::Unsupported,
        })
    }

    fn update<W: Work>(
        &self,
        state: &mut State,
        bytes: &[u8],
        work: &W,
    ) -> Result<(), MemoryError> {
        work.charge_work(bytes.len() as u64)?;
        match state {
            State::Sha256(inner) => inner.update(bytes),
            State::Sha512(inner) => inner.update(bytes),
        }
        Ok(())
    }

    fn finish<W: Work>(&self, state: State, work: &W) -> Result<HashOutput, MemoryError> {
        work.charge_work(1)?;
        let mut bytes = [0; 64];
        let len = match state {
            State::Sha256(inner) => {
                bytes[..32].copy_from_slice(&inner.finalize());
                32
            }
            State::Sha512(inner) => {
                bytes.copy_from_slice(&inner.finalize());
                64
            }
        };
        Ok(HashOutput { bytes, len })
    }

    fn matches<W: Work>(
        &self,
        _identity: &Algorithm,
        output: &HashOutput,
        expected: &[u8],
        work: &W,
    ) -> Result<bool, MemoryError> {
        work.charge_work(output.len.min(expected.len()) as u64)?;
        Ok(output.as_ref() == expected)
    }
}

impl AsnDigest<'_> for Hashes {
    fn identity(&self, algorithm: Algorithm) -> Option<Algorithm> {
        matches!(algorithm, Algorithm::Sha256 | Algorithm::Sha512).then_some(algorithm)
    }
}

impl Crypto<'_> for Hashes {
    fn resolve_named<W: Work>(
        &self,
        registry: DigestRegistry,
        name: &str,
        work: &W,
    ) -> Result<Resolution<Algorithm>, MemoryError> {
        work.charge_work(name.len() as u64)?;
        Ok(match (registry, name) {
            (DigestRegistry::Jose, "S256")
            | (DigestRegistry::NamedInformation | DigestRegistry::Http, "sha-256" | "SHA-256") => {
                Resolution::Supported(Algorithm::Sha256)
            }
            (DigestRegistry::Jose, "S512")
            | (DigestRegistry::NamedInformation | DigestRegistry::Http, "sha-512" | "SHA-512") => {
                Resolution::Supported(Algorithm::Sha512)
            }
            _ => Resolution::Unsupported,
        })
    }

    fn verify<W: Work>(
        &self,
        algorithm: &str,
        certificate: &[u8],
        signature: &[u8],
        input: &Input<'_>,
        work: &W,
    ) -> Result<bool, InputError<MemoryError>> {
        use structured_pkix::{Certificate, key, rsa};
        if algorithm != "RS256" {
            return Ok(false);
        }
        let digest = hash_input(input, work)?;
        if self.rsa_signer.is_none() {
            return Ok(signature == digest);
        }
        let parser = structured_asn1::Parser::der(work.memory().clone());
        let parsed = Certificate::read(&parser, certificate, 0).unwrap();
        let key = key::rsa::read(parsed.tbs().public_key(), work).unwrap();
        match rsa::verify_prehash(
            key,
            rsa::Scheme::Pkcs1v15(Algorithm::Sha256),
            &digest,
            signature,
            work,
        ) {
            Ok(valid) => Ok(valid),
            Err(rsa::Error::Resource(cause)) => Err(InputError::Resource(cause)),
            Err(error) => panic!("test key must be admissible: {error}"),
        }
    }
}

impl Signer<'_> for Hashes {
    type Signature = Vec<u8>;

    fn sign<W: Work>(
        &self,
        algorithm: &str,
        _certificate: &[u8],
        input: &Input<'_>,
        work: &W,
    ) -> Result<Self::Signature, InputError<Self::Error>> {
        assert_eq!(algorithm, "RS256");
        let digest = hash_input(input, work)?;
        let Some(key) = &self.rsa_signer else {
            return Ok(digest.to_vec());
        };
        let mut signer = Command::new("openssl")
            .args(["pkeyutl", "-sign", "-keyform", "DER", "-inkey"])
            .arg(key)
            .args(["-pkeyopt", "digest:sha256"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        signer.stdin.take().unwrap().write_all(&digest).unwrap();
        let output = signer.wait_with_output().unwrap();
        assert!(output.status.success());
        Ok(output.stdout)
    }
}

pub fn hash_input<W: Work>(
    input: &Input<'_>,
    work: &W,
) -> Result<[u8; 32], InputError<MemoryError>> {
    let mut sink = ShaSink(Sha256::new());
    input.write(&mut sink, work)?;
    Ok(sink.0.finalize().into())
}

struct ShaSink(Sha256);

impl Sink for ShaSink {
    type Error = MemoryError;

    fn write<W: Work>(&mut self, data: &[u8], work: &W) -> Result<(), MemoryError> {
        work.charge_work(data.len() as u64)?;
        self.0.update(data);
        Ok(())
    }
}

pub fn collect<W: Work>(
    input: &Input<'_>,
    work: &W,
) -> Result<structured_asn1::memory::OwnedVec<u8, W>, InputError<MemoryError>> {
    struct Writer<W: Work>(structured_asn1::memory::OwnedVec<u8, W>);
    impl<W: Work> Sink for Writer<W> {
        type Error = MemoryError;
        fn write<T: Work>(&mut self, data: &[u8], _work: &T) -> Result<(), MemoryError> {
            self.0.try_extend_from_slice(data)
        }
    }
    let mut sink = Writer(work.vector());
    input.write(&mut sink, work)?;
    Ok(sink.0)
}

pub fn base64(profile: structured_base64::Profile, bytes: &[u8]) -> String {
    let mut output = vec![0; profile.encoded_len(bytes.len()).unwrap()];
    assert_eq!(
        profile.encode_slice(bytes, &mut output).unwrap(),
        output.len()
    );
    String::from_utf8(output).unwrap()
}
