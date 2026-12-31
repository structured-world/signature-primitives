use structured_ltv::{
    report::{
        Digest, Identification, Kind, Object, Reference, Representation, Role, Signature, Source,
    },
    source::Snapshot,
    validation::long_term::Decision,
};

pub const fn source(document: usize, generation: usize, node: usize) -> Source {
    Source {
        snapshot: Snapshot {
            document,
            generation,
        },
        node,
    }
}

pub const CERT: Source = source(1, 1, 1);
pub const CRL: Source = source(1, 1, 2);
pub const SIG: Source = source(1, 1, 3);
pub const SECOND: Source = source(2, 1, 3);
pub const STAMP: Source = source(2, 1, 4);
pub const DIGEST: Digest<'static> = Digest {
    algorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
    value: &[1; 32],
};
pub const SIGNATURE: Signature<'static> = Signature {
    source: SIG,
    identification: Some(Identification {
        dtbsr: DIGEST,
        hash_only: false,
        doc_hash_only: false,
        value: Some(b"signature"),
        application_id: None,
    }),
    decision: Decision::Passed,
    additional: &[],
    best: None,
    nested_object: None,
};
pub const CERTIFICATE: Object<'static> = Object {
    source: CERT,
    kind: Kind::Certificate,
    signed: true,
    representations: &[Representation::Direct(b"certificate")],
    proofs: &[],
};
pub const LIST: Object<'static> = Object {
    source: CRL,
    kind: Kind::Crl,
    signed: true,
    representations: &[Representation::Base64(b"list")],
    proofs: &[],
};
pub const TOKEN: Object<'static> = Object {
    source: STAMP,
    kind: Kind::Timestamp,
    signed: true,
    representations: &[Representation::Digest(DIGEST)],
    proofs: &[],
};
pub const LINK: Reference<'static> = Reference {
    from: SIG,
    role: Role::Signer,
    targets: &[CERT],
};
