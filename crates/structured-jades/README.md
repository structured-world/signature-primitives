# structured-jades

`JAdES` baseline processing over original JWS octets and caller-owned
cryptographic, timestamp and data capabilities. The format is specified by
[ETSI TS 119 182-1 V1.2.1](https://www.etsi.org/deliver/etsi_ts/119100_119199/11918201/01.02.01_60/ts_11918201v010201p.pdf).

## Signing and verification

`create` writes compact, flattened or general JWS. Each signature uses the
exact supplied protected JSON and its own selected certificate. `Document::read`
retains the original source and provides a per-signature view. Compact JWS
requires explicit interpretation of the ambiguous empty payload segment.

`Signature::verify` reports signature integrity, signer certificate binding
and indirect data binding independently. Embedded data follow RFC 7515 and
RFC 7797. Detached inputs can be a single payload or use the signed
`sigD` mechanism: `ObjectIdByURI`, `ObjectIdByURIHash` or `HttpHeaders`.
The resolver supplies complete, stable byte slices. The signing input streams
through bounded Base64url scratch; the library performs no network I/O.

## Timestamps and long-term evidence

`Signature::validate` reports B-B, B-T, B-LT and B-LTA with the original
timestamp ordinals, material faults and the caller's independent trust decision.
`evidence::augment` appends a signature time-stamp, validation material or an
archive time-stamp. Compact JWS becomes flattened JSON for unsigned evidence.
Archive checks use the prefix before each original archive time-stamp, including
the actual detached bytes. A JSON-clear archive requires the caller's named
canonicalization capability. Base64url archives use the original encoded values.

The caller selects cryptographic algorithms, supplies the PKI/trust policy and
owns any external requests. `evidence::TimestampInput` provides the parsed
RFC 3161 token, its original reader and a CMS stream source for the preimage.
Certificate, CRL and OCSP parsing reuse PKIX; RFC 3161 parsing uses CMS.
The reported baseline level is a format and evidence result independent of
qualification under a legal regime. Extended-profile properties and nested
countersignature validation are outside this baseline API.

The core supports `no_std + alloc`. Variable-size storage and document-driven
work use the original `structured_asn1::memory::Work` domain. Resource refusals
are separate from format faults and integrity mismatches.

## Independent interoperability check

Run `bash scripts/qualify-jades-dss.sh` from the workspace with Maven, Java 17
or later, OpenSSL and Cargo nextest. It pins EU DSS 6.5.1 and uses offline
test certificates, CRL material, a fixed validation time and original binary
payloads. It tests creation and augmentation both ways, including a second
archive time-stamp, multiple signatures, detached data and malformed evidence.
DSS's default non-adjacent `tstVD` is classified separately under ETSI
§5.3.6.1. Positive LT/LTA cases use its `anyValData` strategy.
