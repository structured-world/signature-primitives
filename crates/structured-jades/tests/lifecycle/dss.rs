use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};
use structured_asn1::memory::{Memory, MemoryError, OwnedVec, Work};
use structured_base64::{STANDARD, URL_SAFE_NO_PAD};
use structured_cms::timestamp::ImprintAgreement;
use structured_jades::{
    Content, Create, Detached, Document, Form, Input, Payload, create,
    evidence::{
        Augment, Augmenter, CheckError, Completeness, Incorporation, Level, Material,
        MaterialInput, MaterialKind, MaterialStatus, Purpose, Report, Services, Timestamp,
        TimestampFact, TimestampInput, Trust, augment,
    },
};

use super::support::{Hashes, Objects, base64, collect, memory};

const TIME: i64 = 1_755_000_000;

struct Oracle {
    dir: PathBuf,
    date: Cell<i64>,
    crypto: Hashes,
    trust: bool,
    archive_material: bool,
}

fn run(command: &mut Command) -> Output {
    let result = command.output().unwrap();
    assert!(
        result.status.success(),
        "oracle command failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    result
}

impl Oracle {
    fn new() -> Self {
        let dir = PathBuf::from(std::env::var_os("JADES_DSS_FIXTURES").unwrap());
        Self {
            crypto: Hashes {
                rsa_signer: Some(dir.join("leaf.key")),
                ..Hashes::default()
            },
            dir,
            date: Cell::new(TIME + 60),
            trust: true,
            archive_material: true,
        }
    }

    fn java(&self, action: &str) -> Command {
        let mut command = Command::new(std::env::var_os("JADES_DSS_JAVA").unwrap());
        command
            .arg("-cp")
            .arg(std::env::var_os("JADES_DSS_CLASSPATH").unwrap())
            .arg("JadesOracle")
            .arg(action)
            .arg(&self.dir);
        command
    }

    fn classify(&self, name: &Path, payload: Option<&Path>, trust: bool) -> Vec<Vec<String>> {
        let mut command = self.java("verify");
        command.arg(name).arg(if trust { "true" } else { "false" });
        if let Some(payload) = payload {
            command.arg(payload);
        }
        let output = run(&mut command);
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| line.split('\t').map(str::to_owned).collect())
            .collect()
    }

    fn dss_level(&self, name: &Path, payload: Option<&Path>, level: &str, count: usize) {
        let rows = self.classify(name, payload, true);
        assert_eq!(rows.len(), count, "{}: {rows:?}", name.display());
        for row in rows {
            assert_eq!(
                row[0],
                format!("JAdES-BASELINE-{level}"),
                "{}: {row:?}",
                name.display()
            );
            assert_eq!(&row[1..3], ["true", "true"], "{}: {row:?}", name.display());
        }
    }

    fn upgrade(&self, source: &Path, output: &Path, level: &str, payload: Option<&Path>) {
        let mut command = self.java("extend");
        command
            .arg(source)
            .arg(output)
            .arg(level)
            .arg(self.advance().to_string());
        if let Some(payload) = payload {
            command.arg(payload);
        }
        run(&mut command);
    }

    fn advance(&self) -> i64 {
        let time = self.date.get();
        self.date.set(time + 60);
        time
    }

    fn report(
        &self,
        name: &Path,
        payload: Payload,
        detached: &Detached<'_, Objects<'_>>,
        expected: Level,
        count: usize,
    ) -> Report<Memory> {
        let document = fs::read_to_string(name).unwrap();
        let work = memory();
        let doc = Document::read(&document, payload, &work).unwrap();
        assert_eq!(doc.signature_count(), count);
        let mut report = None;
        for index in 0..doc.signature_count() {
            let result = doc
                .signature(index)
                .unwrap()
                .validate(None, detached, &self.crypto, self)
                .unwrap();
            assert!(
                result.verification.valid(),
                "{} signature {index}: {:?}",
                name.display(),
                result.verification
            );
            assert_eq!(
                result.level,
                Some(expected),
                "{} signature {index}: {:?}",
                name.display(),
                result.faults
            );
            report = Some(result);
        }
        report.unwrap()
    }
}

impl Services for Oracle {
    type Error = MemoryError;

    fn timestamp<W: Work>(
        &self,
        input: TimestampInput<'_, '_>,
        work: &W,
    ) -> Result<Timestamp, Self::Error> {
        let (imprint, time) = input
            .token
            .with_info(input.parent, |info, parent, _| {
                let mut covered = input.covered;
                let answer = info
                    .imprint()
                    .check_content(&self.crypto, parent, &mut covered)
                    .unwrap();
                Ok::<_, MemoryError>((answer, info.gen_time().start().seconds()))
            })
            .unwrap();
        let name = self.dir.join("verify.tst");
        work.charge_work(input.der.len() as u64)?;
        fs::write(&name, input.der).unwrap();
        let cms = Command::new("openssl")
            .args(["cms", "-verify", "-inform", "DER", "-noverify", "-in"])
            .arg(&name)
            .output()
            .unwrap()
            .status
            .success();
        let integrity = cms && matches!(imprint, ImprintAgreement::Matches);
        let trust = if self.trust && integrity {
            let covered = collect(input.covered, work).unwrap();
            let data = self.dir.join("covered.bin");
            fs::write(&data, &*covered).unwrap();
            let trusted = Command::new("openssl")
                .args([
                    "ts",
                    "-verify",
                    "-token_in",
                    "-attime",
                    &time.to_string(),
                    "-data",
                ])
                .arg(&data)
                .arg("-in")
                .arg(&name)
                .arg("-CAfile")
                .arg(self.dir.join("root.pem"))
                .output()
                .unwrap()
                .status
                .success();
            if trusted {
                Trust::Trusted
            } else {
                Trust::Untrusted
            }
        } else {
            Trust::Unchecked
        };
        Ok(Timestamp {
            integrity,
            in_signer_validity: (1_700_000_000..2_050_000_000).contains(&time),
            trust,
        })
    }

    fn material<W: Work>(
        &self,
        signer: &[u8],
        catalogue: &[Material<W>],
        participants: &[TimestampFact],
        work: &W,
    ) -> Result<MaterialStatus, Self::Error> {
        // The fixed fixture has one CA and a CRL covering both leaf and TSA.
        // Required material must occur inside the supplied catalogue prefix.
        let root = fs::read(self.dir.join("root.der")).unwrap();
        let crl = fs::read(self.dir.join("root.crl")).unwrap();
        let mut have_root = false;
        let mut have_crl = false;
        for item in catalogue {
            work.charge_work(item.der().len() as u64)?;
            have_root |= item.kind() == MaterialKind::Certificate && item.der() == root;
            have_crl |= item.kind() == MaterialKind::Crl && item.der() == crl;
        }
        let complete = have_root
            && have_crl
            && !participants.is_empty()
            && participants.iter().all(|fact| {
                fact.result.is_ok_and(|token| token.integrity)
                    && (fact.purpose != Purpose::Archive || self.archive_material)
            });
        let leaf = self.dir.join("verify-leaf.der");
        fs::write(&leaf, signer).unwrap();
        let path_valid = Command::new("openssl")
            .args(["verify", "-attime", &TIME.to_string(), "-CAfile"])
            .arg(self.dir.join("root.pem"))
            .arg(&leaf)
            .output()
            .unwrap()
            .status
            .success();
        Ok(MaterialStatus {
            completeness: if complete {
                Completeness::Complete
            } else {
                Completeness::Missing
            },
            trust: if self.trust && path_valid {
                Trust::Trusted
            } else {
                Trust::Unchecked
            },
        })
    }

    fn canonicalize<W: Work>(
        &self,
        _algorithm: &str,
        _value: &str,
        _work: &W,
    ) -> Result<Option<OwnedVec<u8, W>>, Self::Error> {
        Ok(None)
    }
}

impl Augmenter for Oracle {
    type Issued = Vec<u8>;

    fn issue<W: Work>(
        &mut self,
        _purpose: Purpose,
        input: &Input<'_>,
        work: &W,
    ) -> Result<Vec<u8>, Self::Error> {
        let input = collect(input, work).unwrap();
        let original = self.dir.join("issuance.bin");
        let token = self.dir.join("issued.tst");
        fs::write(&original, &*input).unwrap();
        run(self
            .java("issue")
            .arg(&original)
            .arg(&token)
            .arg(self.advance().to_string()));
        Ok(fs::read(token).unwrap())
    }
}

fn rust_sign(
    oracle: &Oracle,
    path: &Path,
    content: &[u8],
    packing: Form,
    count: usize,
    detached: bool,
) {
    let certificate = fs::read(oracle.dir.join("leaf.der")).unwrap();
    let binding = base64(STANDARD, &certificate);
    let thumbprint = base64(URL_SAFE_NO_PAD, &Sha256::digest(&certificate));
    let headers: Vec<_> = (0..count)
        .map(|i| {
            let iat = TIME + i64::try_from(i).unwrap();
            format!(r#"{{"alg":"RS256","x5c":["{binding}"],"x5t#S256":"{thumbprint}","iat":{iat},"cty":"octet-stream","typ":"jose+json"}}"#)
        })
        .collect();
    let empty = Objects(&[]);
    let signers: Vec<_> = headers
        .iter()
        .map(|header| Create {
            protected_json: header,
            certificate: &certificate,
            detached: Detached {
                bytes: detached.then_some(content),
                resolver: &empty,
                http: None,
            },
        })
        .collect();
    let data = if detached {
        Content::Detached
    } else {
        Content::Attached(content)
    };
    fs::write(
        path,
        &*create(packing, data, &signers, &oracle.crypto, &memory()).unwrap(),
    )
    .unwrap();
}

fn rust_extend(
    oracle: &mut Oracle,
    source: &Path,
    destination: &Path,
    target: Level,
    material: &[MaterialInput<'_>],
    payload: Payload,
    detached: &Detached<'_, Objects<'_>>,
) {
    let original = fs::read_to_string(source).unwrap();
    let document = Document::read(&original, payload, &memory()).unwrap();
    let crypto = Hashes {
        rsa_signer: Some(oracle.dir.join("leaf.key")),
        ..Hashes::default()
    };
    let request = Augment {
        signature: 0,
        target,
        incorporation: Incorporation::Base64url,
        material,
    };
    let output = augment(&document, &request, None, detached, &crypto, oracle).unwrap();
    fs::write(destination, &*output).unwrap();
}

fn requires_new_archive_material(oracle: &mut Oracle, source: &Path) {
    let original = fs::read_to_string(source).unwrap();
    let document = Document::read(&original, Payload::Attached, &memory()).unwrap();
    let request = Augment {
        signature: 0,
        target: Level::Lta,
        incorporation: Incorporation::Base64url,
        material: &[],
    };
    let empty = Objects(&[]);
    let detached = Detached {
        bytes: None,
        resolver: &empty,
        http: None,
    };
    let crypto = Hashes {
        rsa_signer: Some(oracle.dir.join("leaf.key")),
        ..Hashes::default()
    };
    // The existing signer and signature timestamp have complete material.
    // The same service refuses completeness only when the new TSA participates.
    oracle.archive_material = false;
    let result = augment(&document, &request, None, &detached, &crypto, oracle);
    assert!(
        matches!(
            &result,
            Err(CheckError::Format(structured_jades::Error::Missing(
                "validation material"
            )))
        ),
        "unexpected augmentation status: {:?}",
        result.as_ref().map(|bytes| bytes.len())
    );
    oracle.archive_material = true;
}

#[test]
#[ignore = "requires the pinned, offline EU DSS 6.5.1 oracle"]
fn dss_round_trip_qualification() {
    let mut oracle = Oracle::new();
    let content = b"original detached/embedded bytes\0\n";
    let data = oracle.dir.join("content.bin");
    fs::write(&data, content).unwrap();
    embedded_lifecycle(&mut oracle, &data);
    detached_lifecycle(&mut oracle, &data, content);
}

fn embedded_lifecycle(oracle: &mut Oracle, data: &Path) {
    let empty = Objects(&[]);
    let attached = Detached {
        bytes: None,
        resolver: &empty,
        http: None,
    };
    let embedded_b = oracle.dir.join("dss-compact-b.jws");
    run(oracle.java("sign").arg(data).arg(&embedded_b).args([
        "COMPACT_SERIALIZATION",
        "ENVELOPING",
        "NO_SIG_D",
        "true",
    ]));
    oracle.report(&embedded_b, Payload::Attached, &attached, Level::B, 1);
    let rust_t = oracle.dir.join("rust-t.json");
    rust_extend(
        oracle,
        &embedded_b,
        &rust_t,
        Level::T,
        &[],
        Payload::Attached,
        &attached,
    );
    oracle.dss_level(&rust_t, None, "T", 1);
    // DSS defaults to a tstVD after unrelated material. ETSI §5.3.6.1
    // requires adjacency to the timestamp whose validation data it holds.
    let dss_default_lt = oracle.dir.join("dss-default-lt.json");
    oracle.upgrade(&rust_t, &dss_default_lt, "LT-default", None);
    let default = oracle.report(&dss_default_lt, Payload::Attached, &attached, Level::T, 1);
    assert!(
        default
            .faults
            .iter()
            .any(|(_, cause)| *cause == structured_jades::Error::Invalid("tstVD placement"))
    );
    let dss_lt = oracle.dir.join("dss-lt.json");
    oracle.upgrade(&rust_t, &dss_lt, "LT", None);
    oracle.report(&dss_lt, Payload::Attached, &attached, Level::Lt, 1);
    requires_new_archive_material(oracle, &dss_lt);
    let rust_lta = oracle.dir.join("rust-lta.json");
    rust_extend(
        oracle,
        &dss_lt,
        &rust_lta,
        Level::Lta,
        &[],
        Payload::Attached,
        &attached,
    );
    oracle.dss_level(&rust_lta, None, "LTA", 1);
    let renewed = oracle.dir.join("dss-renewal.json");
    oracle.upgrade(&rust_lta, &renewed, "LTA", None);
    let report = oracle.report(&renewed, Payload::Attached, &attached, Level::Lta, 1);
    assert_eq!(
        report
            .timestamps
            .iter()
            .filter(|fact| fact.purpose == Purpose::Archive)
            .count(),
        2
    );
    assert_eq!(report.material.trust, Trust::Trusted);
    oracle.trust = false;
    let report = oracle.report(&renewed, Payload::Attached, &attached, Level::Lta, 1);
    assert_eq!(report.material.trust, Trust::Unchecked);
    oracle.trust = true;
}

fn detached_lifecycle(oracle: &mut Oracle, data: &Path, content: &[u8]) {
    let empty = Objects(&[]);
    let detached = Detached {
        bytes: Some(content),
        resolver: &empty,
        http: None,
    };
    detached_signatures(oracle, data, content, &detached);
    let root = fs::read(oracle.dir.join("root.der")).unwrap();
    let crl = fs::read(oracle.dir.join("root.crl")).unwrap();
    let foreign_b = oracle.dir.join("rust-flat.json");
    let dss_t = oracle.dir.join("dss-detached-t.json");
    oracle.upgrade(&foreign_b, &dss_t, "T", Some(data));
    oracle.report(&dss_t, Payload::Detached, &detached, Level::T, 1);
    let rust_lt = oracle.dir.join("rust-detached-lt.json");
    rust_extend(
        oracle,
        &dss_t,
        &rust_lt,
        Level::Lt,
        &[
            MaterialInput {
                kind: MaterialKind::Certificate,
                der: &root,
            },
            MaterialInput {
                kind: MaterialKind::Crl,
                der: &crl,
            },
        ],
        Payload::Detached,
        &detached,
    );
    oracle.dss_level(&rust_lt, Some(data), "LT", 1);
    let dss_lta = oracle.dir.join("dss-detached-lta.json");
    oracle.upgrade(&rust_lt, &dss_lta, "LTA", Some(data));
    let final_lta = oracle.dir.join("rust-detached-renewed.json");
    rust_extend(
        oracle,
        &dss_lta,
        &final_lta,
        Level::Lta,
        &[],
        Payload::Detached,
        &detached,
    );
    oracle.dss_level(&final_lta, Some(data), "LTA", 1);
    oracle.report(&final_lta, Payload::Detached, &detached, Level::Lta, 1);
    reject_malformed_evidence(oracle, &final_lta, &detached);
}

fn detached_signatures(
    oracle: &Oracle,
    data: &Path,
    content: &[u8],
    detached: &Detached<'_, Objects<'_>>,
) {
    for (form, count, label) in [(Form::Flattened, 1, "flat"), (Form::General, 2, "general")] {
        let path = oracle.dir.join(format!("rust-{label}.json"));
        rust_sign(oracle, &path, content, form, count, true);
        oracle.dss_level(&path, Some(data), "B", count);
        oracle.report(&path, Payload::Detached, detached, Level::B, count);
        let altered = oracle.dir.join("altered.bin");
        fs::write(&altered, b"changed").unwrap();
        assert!(
            oracle
                .classify(&path, Some(&altered), true)
                .iter()
                .all(|row| row[1] == "false")
        );
    }

    let hashdoc = oracle.dir.join("dss-detached-by-hash.json");
    run(oracle.java("sign").arg(data).arg(&hashdoc).args([
        "FLATTENED_JSON_SERIALIZATION",
        "DETACHED",
        "OBJECT_ID_BY_URI_HASH",
        "true",
    ]));
    let resolver = Objects(&[("content.bin", content)]);
    let by_hash = Detached {
        bytes: None,
        resolver: &resolver,
        http: None,
    };
    oracle.report(&hashdoc, Payload::Detached, &by_hash, Level::B, 1);
}

fn reject_malformed_evidence(
    oracle: &Oracle,
    final_lta: &Path,
    detached: &Detached<'_, Objects<'_>>,
) {
    let original = fs::read_to_string(final_lta).unwrap();
    let array_end = original.rfind(']').unwrap();
    let tail = original[..array_end].rfind(',').unwrap();
    let malformed = base64(
        URL_SAFE_NO_PAD,
        br#"{"arcTst":{"tstTokens":[{"val":"AA=="}]}}"#,
    );
    let changed = format!(
        "{}\"{malformed}\"{}",
        &original[..=tail],
        &original[array_end..]
    );
    let path = oracle.dir.join("malformed-evidence.json");
    fs::write(&path, changed).unwrap();
    let report = oracle.report(&path, Payload::Detached, detached, Level::T, 1);
    assert!(report.timestamps.last().unwrap().result.is_err());
}
