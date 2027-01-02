# structured-cms

## Producing signed data

`produce::prepare` takes a parsed signer certificate, a DER signature
identifier, a digest and optional signing time. It hashes attached or
detached id-data and the complete certificate. For a detached stream use
`prepare_detached`. It reads to EOF once and retains no payload bytes.
Pass `Prepared::signing_input()` to the external signer. It returns the
universal DER SET over which the signature is made. Use `Prepared::finish`
or `finish_into` with the selected provider and the original signature
identifier's reader to verify the response before assembly. The provider
receives the SET or its prehash, according to its signature mode. A mismatch
leaves the destination untouched. No detached source is read again. The
caller associates the response with its request when signing inputs coincide.
For explicitly unchecked assembly, `Prepared::assemble`
consumes the result and writes the implicit signed-attributes tag, original
certificate and any attached content into one accounted output.
For a reusable, caller-funded buffer use `Prepared::assemble_into`. On a
short buffer it reports the exact required length without changing the
buffer or consuming the prepared input. Retry without hashing again.
The caller supplies the corresponding key and CMS signature encoding.

`produce::Augmentation` selects an actual signer of an original message.
It preserves the original signed fields, parallel signers and each existing
material occurrence. `signature_timestamp` and `archive_timestamp` return
a pending `Stamp`. For an archive with a detached stream use
`archive_timestamp_detached`. Send `request()` to the TSA and parse the
reply as a `timestamp::Response`. `finish` checks the original request,
selected TSA certificate, ESS, purpose, signature and imprint before
insertion. It uses the retained provider output, without hashing the
original payload again. The caller chooses a fresh nonce and handles
trust, path restrictions, clock policy and validation-material selection.

## Reading signed data without holding its content

`signed::ranged::Message::read` reads one message from an asynchronous
`structured_asn1::range::RangeSource`, such as a browser `File` or a remote
object. It holds the version, algorithms, certificates, revocations and signers,
and reads only the headers of the content, so memory follows the metadata and
not the file. `metadata` returns the `signed::Metadata` that `SignedData` also
gives for a resident message: the same signer models, faults, original offsets
and limits. `reader` is the same-session reader that the checks over it take.

`payload` is absent for detached content. Otherwise it is an `AsyncSource` that
replays the content octets into a digest or verification batch. Choose the read
size with `paged`. The source's stamp is pinned by `Message::read`: a source that
has changed since fails both the read and every replay. `Error` separates source
failures, malformed messages with resource refusals, and a stopped receiver.
Dropping a future cancels it and releases what it held.

`verify::DocumentBatch` checks the selected signers over `Metadata` and computes the
further content digests the caller names, all in one pass: `run_carried` over a
resident message, `run_ranged` over a ranged one, `run_detached` and
`run_detached_async` over separate content. It returns `DocumentChecks` and
`ContentDigests`. The digests belong to that message and provider instance; using
them with another is an error. A later check that has to read detached content again
takes it through `ContentDigests::reread`, which refuses octets other than those of
the first pass. An interrupted pass returns neither.

For a detached signature, hash each candidate file once with
`DigestBatch::run` or `run_async`. Select a file and borrow its single memo
with `ContentDigests::detached`. Keep all needed identities in that pass.
Separate memos have no common source identity, and `run_requests` can hash
different inputs. For carried content, retain the original `ContentDigests`
from `run_carried` or `run_ranged`, even when the initial signer list is empty.

When another signer arrives later or a work ceiling requires splitting hashes,
keep a list of `RangeDigest` receipts from the start. Give each immutable file
a unique document identity and change its generation whenever the bytes change.

* For external files, call `DigestBatch::run_file` with the original stamp
  and a bounded page size. Supply the read and hash budgets separately or
  share one execution. Bind the list with `ContentDigests::detached_passes`
  using the stamp of the selected file.
* For carried content, call `DigestBatch::run_payload` on each fresh
  `Message::payload()` and bind with `ContentDigests::ranged_passes`.
  This hashes logical content octets, excluding BER framing.

Binding checks the complete stamp, input kind, payload span and provider.
It borrows outputs and stores one reference per nonempty pass when several
are needed. Lookup searches in pass order by full identity. Request ordinals
remain local to each `RangeDigest::memo()`. A receipt describes its recorded
snapshot. Check the current handle before presenting it as the latest file.

Payload receipts can outlive the original message and its reader. Reopen
the same snapshot and pass the new message together with its own metadata.
Binding checks the stored payload span without reading the payload again.
Repeated identities are allowed. An empty slice has no provider to bind.
Use `Error::is_missing_digest()` to distinguish that missing input from a
foreign source or a missing field in the document. For a nonempty list,
`find` returns `None` if an identity is absent.

`DocumentBatch::check_digests` accepts fresh resolved signer requests and
the retained receipt. It checks full identities under the same provider,
without starting a payload hash or acquiring the file. It still verifies
the original signed attributes. `ReuseError::MissingDigest` and
`ReuseError::RawPayload` mean the pass cannot serve a signer. Neither
is a negative signature result.

## Constructing timestamp requests

`timestamp::NewRequest::encode_der` encodes an RFC3161 request over an original
selected `AlgorithmIdentifier` and explicit caller-provided finished digest,
policy, nonce magnitude, certificate-carriage request and extensions. It uses
the identifier's producing reader with current Work, retains actual output
capacity charges and refuses duplicate extensions or opaque non-DER parameters.
Outer BER identifier framing is regenerated as DER without changing its payload.
Nonces are unsigned arbitrary-width magnitudes; no truncation, entropy source,
clock, network transport or implicit algorithm selection is introduced.

Keep the generated request and its parsed `Request` alive through response
checking. Existing `Response::read`/`check_with_profile`, `CheckContext::requested`
and the token request-comparison APIs provide correlation and mathematical
checking. A granted status or nonce match alone is not timestamp evidence.

## Computing an ASN.1 signature-policy digest

`signature_policy::Asn1Policy` reads a complete policy digest envelope under a
producing reader. It hashes the adjacent original DER encodings of
`signPolicyHashAlg` and `signPolicyInfo` in one update and checks an optional
stored hash against that same output. The caller selects the digest provider
and the enclosing CAdES or XAdES digest method. Policy selection and trust belong
to the caller.
[ETSI TR 102 272 §6.1](https://www.etsi.org/deliver/etsi_tr/102200_102299/102272/01.01.01_60/tr_102272v010101p.pdf)

## Processing personal key containers

`personal::Pfx` reads PKCS#12 v3 over the same borrowed BER/DER readers as CMS.
`personal::process` first asks the selected `Backend` to authenticate the entire
original safe, then processes all plaintext, password-encrypted and public-key
enveloped members. It visits all six standard bag alternatives, unknown open
bags and nested SafeContents in source order. Public-key integrity uses the
existing original `SignedData` model; no new signature or cipher engine is added.

The module also reads PKCS#8/RFC 5958 keys and shrouded keys, PBES1/PBES2,
PBKDF2, PBMAC1 and legacy PKCS#12 protection parameters. Wide iteration/key-length
integers and written/default provenance remain explicit. RFC 9879's PBMAC1
key-length requirement and ignored outer legacy fields are handled before
provider work. `legacy_password` provides the paid BMP conversion only where
that legacy layer calls for it; PBMAC1/PBES2 use UTF-8 instead.

`PrivateKey::with_dh` exposes X9.42 `dhpublicnumber` parameters and the private
INTEGER through `structured_pkix::key::dh`, for both PKCS#8 and RFC 5958 v2.
Pass the current reader and container `Source` (including a decryption boundary
when applicable). DER secrets remain borrowed. Fragmented BER secrets use the
existing accounted, wiping scoped buffer; callbacks and failures preserve the
fragment source chain. Group validity, private-value range and DH arithmetic
belong to the selected backend. PKCS#3 `dhKeyAgreement` is a different format.

The backend owns password acquisition, supported algorithms, KDF/cipher costs,
key selection and trust. A missing MAC needs its explicit acceptance and never
becomes proof of authentication merely by parsing. Every returned `Plaintext`
retains its actual capacity charge and wipes initialized bytes before release;
scoped models cannot borrow a temporary plaintext buffer after the callback.
After a successful `Backend::key` inspection, `Backend::retain_key` receives
the original unpadded wiping buffer by value. A backend can retain that allocation
beyond `process` without copying or duplicating its capacity charge; one that
does not retain it drops it explicitly. Unencrypted KeyBag values stay borrowed.
Carried fragment maps and decrypted coordinate boundaries remain separate in
callback sources and retained errors. A refusal yields no completed import;
callers stage their own visitor side effects until completion.

### Opening password-protected containers

Enable `password-protection` for password MAC verification and decryption
of PKCS#12 safes and shrouded keys, and for encrypted PKCS#8. The engine
supports legacy SHA-based PKCS#12 MAC and 2-key/3-key Triple DES, PBMAC1,
and PBES2 with PBKDF2 or scrypt and AES-CBC or Triple DES-CBC.

Prepare a `personal::password::Authentication` or `Decryption` plan from
the parsed model. Check `cost` before requesting the password, then check
`password_cost` for the actual password octets. The caller applies policy
using `kdf_cost` for structural quantities such as PBKDF2 iteration and
block counts or scrypt's N, r and p. Use `cost` for engine work and buffers.
Supply accounted scratch. Decryption can write into caller storage
or return the accounted wiping `personal::Plaintext` expected by
`personal::Backend`. CBC padding alone provides no authentication.

### Importing traditional OpenSSL keys

For key files that carry separate components, `openssl::rsa_from_exponents`
recovers a two-prime RSA key from unsigned `n`, `e`, and `d` (including small
public exponents). The caller can tighten the modulus size limit. Recovery is
deterministic, bounded and variable-time. It reports an exhausted search
separately from an inconsistent key or a resource refusal. The implementation
uses fixed-width arithmetic and writes directly into one accounted wiping
PKCS#8 buffer.

`Key::from_dsa_components` accepts unsigned `p`, `q`, `g`, `y`, and `x` and
uses the same validation, sizing and output path as traditional DSA DER.
`openssl::private_component` reads PKCS#8 and returns RSA `d` or DSA `x`
in accounted wiping storage, or absence for an unrelated algorithm.

Enable the optional `openssl` feature for traditional PEM password envelopes
and DER conversion of SEC1 EC and OpenSSL DSA keys to PKCS#8. Give
`openssl::Envelope::read` the PEM headers and decrypt the decoded body in
caller-owned wiping storage. CBC padding alone provides no authentication.
An encrypted candidate that fails subsequent key validation remains a protected
container failure.

`openssl::Key::read` validates the DER and returns a borrowing plan with an
exact `encoded_len`. Reserve that length in your wiping output storage and
call `write`. The module uses no heap allocation, takes explicit work accounts,
and lets callers tighten the fixed DSA component ceiling. Keep algorithm
policy, password acquisition, and key inventory in the application.

CMS SignedData, digital-envelope and RFC 3161 timestamp mechanisms over borrowed ASN.1 ranges,
explicit resource accounts and injected cryptographic providers. Applications
supply content and own trust, policy, acquisition and reporting. The library
performs no implicit I/O. Optional compatibility modules use RustCrypto.

Use the coordinated ASN.1/PKIX/CMS API family. The encrypted-attribute APIs
described below are new workspace source; registry availability follows release.

The snippets below target the coordinated 0.8 API family; see the
[current registry version](https://crates.io/crates/structured-cms).

```toml
[dependencies]
structured-asn1 = "0.20"
structured-pkix = "0.20"
structured-cms = "0.20"
```

- `enveloped::EnvelopedData` reads the entire RFC5652 digital-envelope schema:
  key transport, key agreement, pre-distributed KEK, password and open recipient
  formats, original originator material and unprotected attributes. Version
  rules are checked before return; BER ciphertext and key fragments retain
  original ranges. Detached and attached-empty ciphertext remain distinct.
  Original algorithm parameter readers and `reader_in` retain source encoding,
  depth and current/original budgets. Open recipient values, sender bits and
  optional key metadata expose the same source-bound `EncodedValue::reader_in`.
  An envelope does not authenticate its
  originator or select a key, algorithm policy or cryptographic engine.
- `attribute_certificate::encrypted::Encrypted::read` preflights every original
  RFC5755 encAttrs ContentInfo before decryption. `decrypt_all` requires the
  actual AC's `usage::Checked` receipt and invokes the explicitly selected
  provider with original envelope metadata/current execution. Decrypted output
  uses that same accounted domain; unsupported, not-recipient, rejected and
  processing failures remain distinct. No engine fallback or key acquisition
  occurs. `ClearAttrs::read` enforces DER independently of the outer encoding.
  The core binds the full serial and semantic issuer DN before exposing a
  `Bound` plaintext to its scoped visitor, then records the existing AA-control
  result for every attribute. Duplicate types across plaintext/encrypted sets
  remain separate, without an implicit merge or authorization grant. Temporary
  plaintext cannot escape the callback; explicitly retained outputs own their
  charges. Errors distinguish original encrypted-source coordinates from
  zero-based plaintext coordinates; encryption supplies no invertible offset map.
- `ContentInfo` and `SignedData` preserve original BER encodings, signer
  identifiers, certificate/revocation choices and signed attributes.
  `SignerInfo::digest_algorithm()` and `signature_algorithm()` return PKIX
  `AlgorithmReading` views: original fields and uniquely bounded malformed
  parameters remain inspectable with located faults. Only `identifier()` yields
  validated provider input. `prepare::resolve` checks both readings before any
  provider callback; inspection recovery never grants cryptographic acceptance.
  Present-empty signed or unsigned attribute sets likewise remain inspectable
  with `EmptyAttributes` faults and original ranges. `Attributes::read` remains
  strict; `read_inspection` exposes this uniquely bounded schema violation.
  Binding and preparation reject it before provider callbacks or payload work.
  Registered CMS singleton repeats and forbidden signed/unsigned placements
  retain diagnostics even without a selected certificate. For inspection,
  `Attributes::singleton_inspection_in` selects the first byte-identical instance
  and reports its repeat count under the current producing reader; conflicts
  refuse. `DuplicateAttribute` names instance repetition, while
  `AttributeCardinality` names value cardinality, including in ESS. Strict
  binding never becomes a conforming operation through this recovery.
  `SignerInfo::element()` preserves original container-local provenance.
- `prepare`, `verify` and `provider` support explicit raw-message and prehashed
  verification, full algorithm identities and a shared payload pass. Digests run
  through the provider's `structured_asn1::digest::Digest` implementation, and
  written digest identifiers resolve through `structured_pkix::algorithm::digest`
  under the encoding of the message they came from. Provider and input failures
  remain distinct from invalid or unsupported signatures.
- `ess` checks independent signing-certificate attributes; `counter` walks
  countersignatures using original parent signature content.
- `timestamp::Response` reads a complete DER RFC3161 `TimeStampResp`: all six
  statuses, original UTF-8 status strings, every defined failure bit and the
  mandatory status/token association. Unknown values and malformed named-bit
  encodings refuse. `token_reader_in` preserves the actual nested token range,
  depth and current/source ceilings, without a replacement parser.
  `Response::check` and `check_with_profile` require an actual parsed request in
  `CheckContext::requested` and reuse the complete timestamp kernel for CMS,
  ESS, certificate purpose/name, imprint/nonce/policy/certReq, covered content
  and supplied timeliness facts. Read the returned timestamp's `evidence()`;
  an `Ok` result and granted status alone do not mean acceptance. Status text
  and failure flags are unauthenticated. Negative statuses invoke no provider,
  profile, extension recognizer or content source. Trust, transport, polling,
  replay history, clocks and application acceptance remain caller-owned.
- `attribute_certificate::AttributeCertificate` reads the complete v2 structure,
  retaining Holder/Issuer alternatives, attributes, extensions and the exact
  original `acinfo` signature input. `SignedData::certificate_choice_reader_in`
  opens CMS's original `[2]` CHOICE under the current operation budget. This is
  structural inspection, not RFC5755 profile validation or authorization: the
  caller checks holder binding, algorithm agreement, signature, AA trust,
  targeting, validity, critical extensions and revocation before using attributes.
- `attribute_certificate::validation` checks the AC's static profile and all
  RFC5755 §4.3 extension values, preserving audit identity, targeting/proxying
  obligations and explicit revocation requirements. `bind_holder` uses an
  explicitly selected baseCertificateID or entityName and a supplied PKC;
  `bind_authority` checks issuer DN/UID and the AA's signature-use/non-CA rules.
  `validation::aa_path::AaPath` collects every AAControls restriction below an
  explicitly selected AA CA, checks path distance and intersects attribute
  permissions without discarding original attributes. These checks retain
  original ranges and current/source limits. They do not authenticate paths,
  verify signatures, select trust or establish authorization.
- `validation::aa_path::validate` validates a complete caller-supplied AA path
  through an explicitly trusted AA CA. It combines the existing PKIX processor
  with the complete `AAControls` census and critical-extension handling, retaining
  policy results, the actual authority key and the evaluation interval. The
  terminal AA CA must be the separately selected trusted object; it is the local
  trust anchor, outside the prospective PKIX path;
  a one-certificate direct-AA trust input is deliberately a separate operation.
  `validate_with_key` also preserves effective inherited anchor parameters.
  `ValidatedPath::authenticate` uses that authority key and interval for the AC,
  without repeating path signatures. `Issued::allows` intersects every control
  for cleartext and caller-decrypted attribute types, preserving the excluding
  certificate and source. Exclusion means ignore that attribute for authorization,
  not discard other permitted attributes. Holder proof, target/proxy effects,
  revocation, decryption and application authorization remain caller obligations.
- `AttributeCertificate::authenticate` composes the static profile, supplied AA
  identity/purpose, actual effective-key binding, inclusive AC/AA validity and
  signature checks. The selected verifier implements `validation::authentication::AlgorithmAgreement`
  and the existing PKIX `path::Verify` for scoped execution. Original `acinfo`
  and `SignatureValue` reach that same verifier without re-encoding; algorithm
  syntax/mismatch, unsupported capabilities and callback/resource failures stay
  distinct. Returned facts retain profile storage, the authority, effective key
  and evaluation interval. Holder/path/direct-AA trust, target/proxy effects,
  revocation and authorization remain explicit caller obligations; AKI is a hint.
- Checked AC `Profile` implements PKIX `revocation::RevocationTarget`: use the same
  authenticated CRL scope, entry, complete/delta evaluation and reason coverage
  operations as for PKC. Facts retain the actual profile and original AC, without
  constructing a public-key certificate or copying its identity. `NoRevAvail`
  remains a distinct written scheme; status evidence does not discharge other
  profile, trust, targeting or authorization obligations.
  The same profile is an OCSP target for `CertId`/lookup and
  `ScopedResponse::evaluate_with_target`; the returned binding retains this
  actual profile, not a fabricated PKC. Original issuer DER/serial and the real
  AA key identify it. Direct AA and explicit configured-responder authority are
  supported; PKC delegation cannot confer AC authority under RFC5755 §4.5.
  Nonce, time, critical demand and `NoRevAvail` outcomes stay distinct.
- `attribute_certificate::validation::usage` composes authenticated issuance
  with explicit direct-AA trust or an authenticated constrained AA path,
  a checked holder PKC path or original object-digest receipt, targeting,
  complete proxy-set checks and original CRL/OCSP evidence. `HolderPath::validate`
  reuses the PKIX core; `direct` and `issued` do not repeat path/AC signatures
  or status identity hashes. The returned `Checked` retains every original
  input and a complete accounted catalogue of per-attribute AA-control results.
  Written controls apply on the directly trusted route too. Excluded attributes
  remain inspectable, while unrelated permitted types stay usable.
  Status is bound to the same original AC and exact evaluation label; missing
  evidence, incomplete reason coverage, adverse/unknown OCSP status, unsuitable
  update windows and nonce failures do not produce a checked result.
  `NoStatus` completes only an authenticated `NoRevAvail` profile. An OCSP
  response without `nextUpdate` retains an explicit unqualified window rather
  than acquiring a default expiry. The caller supplies protocol authentication,
  proof of possession, trust and revocation of PKC/status authorities, UTC facts
  and additional recency/recipient policy. Decryption and application permission
  are separate; `Checked::allows` applies the same controls to decrypted types
  without claiming their `ACClearAttrs` issuer/serial binding was checked.
- `AttributeCertificate::bind_holder_digest` checks an explicitly selected whole
  certificate or effective public key against Holder `objectDigestInfo`.
  `validation::digest::ObjectDigestProvider` uses the existing incremental digest
  contract plus a required algorithm-specific key-encoding gate. Key hashing
  includes effective inherited parameters; certificate hashing includes its
  signature. Unsupported capabilities, malformed assertions, mismatches and
  processing/provider failures remain distinct. A bound receipt retains the
  original AC and selected object; it proves neither key possession nor trust.
- `attribute_certificate::clearance` reads current and historical Clearance
  encodings, preserving default classification, policy-specific bits and opaque
  security categories. Both registered OIDs are supported without assigning
  clearance levels or permissions. `attribute_certificate::controls::AaControls`
  reads the PKC extension and checks its attribute restrictions and supplied
  path distance; trust-anchor selection and complete path validation stay with
  the caller. `attribute_certificate::proxy::ProxyInfo` checks the authenticated
  sender, recipient and supplied complete forwarding path against one common
  proxy set, with unknown group membership and processing errors kept distinct.
- `attribute_certificate::target` reads RFC5755 TargetInformation and checks
  recipient names or caller-supplied group membership. Multiple Targets groups
  form one union; noncritical extensions and forbidden targetCert alternatives
  cannot produce a match. Original ranges and current/source work admission are
  preserved. Unknown membership or opaque name semantics remain unproven; this
  predicate does not authenticate the AC or authorize attribute use.
- `attribute_certificate::ietf::IetfAttrSyntax` decodes group and chargingIdentity
  assertions with their original policyAuthority and homogeneous borrowed octet,
  OID or UTF-8 values. Registered-attribute reads enforce outer singleton
  cardinality; an empty inner sequence stays empty. Short current queries retain
  original source/depth and independently owned metadata accounting. Decoding
  does not establish membership, authority trust or charging permission.
- `attribute_certificate::role::RoleSyntax` decodes the original role URI and
  optional roleAuthority names. Registered `id-at-role` reads check every value
  and preserve multiple assertions in source order, with DER and source/current
  resource admission. Authority trust, role allocation and permissions remain
  application decisions; decoding never dereferences the URI.
- `attribute_certificate::service::SvceAuthInfo` decodes service/holder names
  and optional borrowed authentication bytes. Registered authenticationInfo and
  accessIdentity reads preserve every original value; accessIdentity rejects
  authInfo even when empty. Source/current resource admission and DER apply,
  while authentication and authorization remain with the application. Debug
  formatting shows source ranges only, without credential contents.
- `timestamp::Request` reads original TimeStampReq. `timestamp::Token` separates
  readable inspection from complete signature, ESS, TSA, imprint, request and
  time checking. The caller supplies UTC information and request windows.
- `evidence` reads original RFC 4998 records, flat timestamp chains and reduced
  hash trees. The verifier checks exact object/group membership, the declared
  digest union, both timestamp and hash-tree renewals and actual chronology.
  One selected provider streams each object once across needed digest requests.
  History validates every TSA at the following proof and algorithm suitability
  through the next chain, with an explicit current reference for the final TSA.
  Unprotected CryptoInfos and encryption metadata never supply those facts.
  Hash-tree renewal follows §5.2's numbered step 4: unsorted
  `H(dataHash || priorSequenceHash)`. Figure 4 conflicts; reported erratum 7411
  is not an accepted correction and no alternative-success fallback exists.
  The prior input is the DER encoding of ALL preceding chains, including its
  outer sequence. A metadata projection preserves borrowed payloads, uses the
  shared string/BIT STRING and PSS field kernels, and canonicalizes known schema
  sets/defaults. An open value needing an unavailable canonical codec yields
  `UnsupportedEncoding`, distinct from malformed input or resource refusal.
  Unknown timestamp formats remain inspectable but cannot yield evidence.
- `archive` reads the CAdES `ats-hash-index-v3` of an `archive-time-stamp-v3`
  (ETSI EN 319 122-1 §5.5). `check_index` matches every index entry against the
  root SignedData certificate and revocation choices and the signer's unsigned
  attribute values, hashed over their original encodings; an entry without its
  element invalidates the index, an element without an entry is reported as
  unprotected. `imprint_input` yields the §5.5.3 ranges the token's imprint is
  checked over, and `same_algorithm` the required index/imprint agreement.
- `cades::profile_faults` reports where a SignerInfo uses the freedom of the
  generic CMS and ESS schemas against the CAdES profile (EN 319 122-1
  §§5.2-5.5): an attribute in the wrong set, a single-valued attribute with
  another value count, a repeated ESS content attribute (RFC 2634 §1.3.4),
  content-hints or mime-type inside a countersignature, an `ats-hash-index-v3`
  outside an archive time-stamp token's signer,
  ESS `policies` and an implied signature policy. Level requirements and
  verdicts stay with the application.

Borrowed views keep original document ranges. Independently retained results use
accounted storage that remains charged until its capacity is freed. Fallible
copies reserve additional storage; moving a result does not copy it. Producing
reader operations enforce both local and aggregate work ceilings. Lazy queries
preserve original provenance and fund work through the current operation.

Constructed content can have several physical ranges. `SourceMap` retains that
mapping independently of temporary joins. Nested timestamp checking preserves
separate CMS-envelope and TSTInfo coordinate contexts. A foreign-reader refusal
occurs before map admission; it is caller misuse, not malformed document data.
`timestamp::CheckContext::policy_accuracy` accepts explicit caller-authenticated
accuracy bound to the selected TSA and signed policy OID (RFC 3161 §2.4.2).
Policy mismatch refuses before profile, cryptographic and content callbacks.
Token accuracy takes precedence; malformed accuracy is never replaced, and no
accuracy is inferred when neither source provides it. `RetainedFacts::accuracy`
preserves the signed field's absence; `effective_accuracy` reports the value and
its `Token` or `CallerPolicy` origin through retention and independent copying.
Both synchronous and asynchronous checks use this same resolution.
Initialize `policy_accuracy` to `None` in timestamp/ERS selection contexts when
no authenticated external accuracy is available; existing behavior is preserved.

Timestamp inspection preserves a uniquely readable TSTInfo followed by trailing
carried bytes, with a located `TrailingData` fault and the original source map.
Fault retention is fallible and uses the producing execution's resource limits.

`timestamp::Evidence` records successful common checks, not a trust decision.
Applications must validate the TSA certification path and status, enforce signed
ESS path restrictions and apply their algorithm/security policy. Malformed
inspection faults do not produce evidence. Content discovery, replay history,
networking, clocks and product timelines remain outside this crate.

The repository's `scripts/qualify-cades-corpus.py` checks SHA256-pinned public
DSS CAdES fixtures with an independent DER walker: a conforming archive
time-stamp whose imprint is recomputed, indexes naming a certificate or
revocation the signature does not hold, and a TS 101 733 index that is not read
as v3. The `archive` results must agree with it entry by entry. Upstream
payloads and their licence notice remain outside packages in `target/`.

The optional `hmac` feature exposes `structured_cms::hmac` for incremental
HMAC with SHA-1 and SHA-2. It uses fixed storage for the running state and
full-width tag. `verify_truncated` checks a nonempty leftmost bit prefix
in constant time with respect to tag contents. Callers enforce key
and tag length policy. The `legacy-hmac` feature adds MD5 and RIPEMD-160.

The runtime supports `no_std + alloc`; `std` is optional. Cryptographic test
adapters are development-only oracles, not qualified production providers or
proof of their internal resource accounting.
