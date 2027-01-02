# structured-ltv

Format-neutral long-term validation facts for `AdES` signatures, with explicit
memory and work accounting. The crate supports `no_std + alloc` and performs no
implicit I/O.

EN 319 102-1 defines path validation at a time, revocation material bound to
path members, timestamp generation intervals and archive coverage of validation
material once for every `AdES` format. This crate implements those facts over
the `structured-pkix` and `structured-cms` processors. A format layer
(`structured-xades` today) states only where material and timestamps were
written; no XML or PDF type crosses this boundary, and no fact is a trust
verdict.

## Source identity

`source::Source` is implemented by a document owner over its own stable node
identities: XML elements, CMS attributes or PDF objects. `source::Query` is one
current operation over an expected snapshot of that source; `source::Scope`
implements it for any `Source`, and a format's own access guard can implement
it so that its checks and these share one admission path. A generation change
is a processing failure, never a malformed-property finding. Every check runs
under the query that performs it; retained facts are never prepaid work.

## Facts

- `report::build` maps established validation facts under [ETSI TS 119 102-2 V1.4.1 clause 4](https://www.etsi.org/deliver/etsi_ts/119100_119199/11910202/01.04.01_60/ts_11910202v010401p.pdf#page=16).
  Use the original document, generation and node ordinal for each occurrence.
  Supply the entire set used by the main and nested reports. The catalogue
  shares same-kind objects with identical original bytes, keeps all occurrences
  and assigns distinct identifiers to each signature. Retrieval URIs and
  digests alone do not establish equality. Use the same report for all views.
  The caller owns evidence acquisition, URI interpretation, disclosure and XML
  serialization. `Id` display produces report-local XML identifiers. Use
  `targets` to preserve the order of each reference group. Measure the public
  operations with `cargo bench -p structured-ltv --bench pipelines`.

- `validation::validate` implements the basic and with-time indication process
  of ETSI EN 319 102-1 V1.4.1 clauses 5.3.4 and 5.5.4 over caller-established
  format, cryptographic, path, revocation, anchor-recognition and time facts.
  `Requirements` supplies the already selected cryptographic constraints,
  mandatory signature elements and timestamp delay. The named
  `ETSI_TS_119_312_V2_1_1` catalogue is optional data, never an implicit policy.
  For ECDSA, [TS 119 312 §7.3 Table 4](https://www.etsi.org/deliver/etsi_ts/119300_119399/119312/02.01.01_60/ts_119312v020101p.pdf#page=19)
  lists SHA-2 and SHA-3 at 256, 384 and 512 bits. The catalogue accepts each
  for the curve sizes in Table 3, including P-521. For historical assessment
  it also accepts these hashes with 224-bit ECDSA strictly before 2021-10-01
  ([Table D.2](https://www.etsi.org/deliver/etsi_ts/119300_119399/119312/02.01.01_60/ts_119312v020101p.pdf#page=36)).
  Callers verify the named
  curve separately and can enforce the equal-width recommendation through
  their own `SuiteRule::key_bits` restrictions.
  SHA3-224, the contextual and prehashed EdDSA variants, pure ML-DSA and
  pure SLH-DSA SHA2 parameter sets have distinct identities. These additions
  require explicit rules. Use `bits: 0` and `hash: None` for the fixed variants.
  Evaluation allocates nothing and admits its bounded traversal through caller
  `Work`. It returns the standard indication, located fact index, unmet
  constraint and independent integrity/time/revocation/trust/change axes.
  Tables 5 to 7 include retry conditions and `CUSTOM` diagnostics.
  Individual `SignatureTimestamp` results and path-specific
  `RevocationRetry` facts retain required-token failures, freshness and
  suspension bounds, and any evidence-supplied retry time. Use
  `validate_with_findings` to visit all unmet cryptographic constraints for
  the deciding material group under the caller's work budget.
  Policy selection, policy identity in reports and trusted-list processing
  belong to the caller.
  `Chain::DirectTrust` is the explicit route for an active trust anchor that
  is itself the signer. A sunset anchor can fall through to an ordinary path.
  `Signer` holds the shared certificate validity. Each `Path` supplies its
  own `signer_revocation` and `expiry_evidence`. The result names the original
  path and reports its status, including when a finding stops the search.
- `pki::status::assess` evaluates supplied CRLs and OCSP responses for an
  original member of a checked path. It authenticates source signatures with
  caller-supplied capabilities, binds the original issuer or responder,
  validates compatible base/delta pairs, and joins the resulting statements
  across revocation reasons and the caller's signature interval. An assessment
  retains source indices, negative findings and the status's deciding basis.
  Use `pki::status::assess_with_ocsp_digests` with
  `OcspDigests { responder_key, cert_id }` to permit SHA-1 for
  [ResponderID.byKey](https://www.rfc-editor.org/rfc/rfc6960.html#section-4.2.1)
  independently of issuer hashes and signature verification. Both providers
  use the same error type. A callback failure terminates the assessment.
  Without a sent request, two matching assertions remain ambiguous and an
  unsupported candidate hash remains visible.
  An unusable CRL with a noncritical issuing distribution point does not
  discard other sources. `Assessment::expiry_evidence` reports whether the
  deciding post-expiry assertions cover every revocation reason.
  `Assessment::deciding` yields distinct indices into `statements()` without
  rescanning the catalogue. Use each statement's primary and base source
  indices to bind its material. `Assessment::disagreeing` lists the statements that contradict the deciding
  ones, including those that a proven revocation leaves out of the status.
  Trust anchors, configured responders, acquisition and freshness policy
  remain explicit caller inputs.
- `validation::long_term` runs EN 319 102-1 clause 5.6 over proof-of-existence
  bounds for original objects and caller-established timestamp, Evidence
  Record, revocation and historical path facts. It keeps the with-time
  result, past certificate and signature results, timestamp decisions and
  final indication independently visible. Proofs are collected newest first
  for timestamps in the producer's established processing order, with
  explicit validity and algorithm sunset boundaries. RFC 3161 accuracy
  upper bounds are used for proofs. An optional lower bound can establish
  future generation. Historical members distinguish a policy waiver from
  missing revocation data and keep their certificate and crypto obligations.
  The report and temporary proof store use accounted, fallible memory.
  `validate_past_signature` can also operate on provisional next-token
  proofs within a format's Evidence Record validation.
  Supply `Signature::current` in original path order, with gaps for
  unavailable history. Historical candidates have their own order. A
  timestamp or standalone past input carries its original `current_path`.
  Use `validate_past_certificate` to obtain a certificate limit without a
  signature. For a separate issuer, attach `Delegated` candidates to the
  primary or base record. They are checked against the proofs available at
  that processing step. More than eight nested delegations exhaust work.
  Pass the original reason coverage on every historical record, including
  superseded records. A clear answer requires all eight reasons after
  filtering for historical eligibility.
- `validation::trusted_list` implements [ETSI TS 119 615 V1.3.1 clauses 4.3 to 4.5](https://www.etsi.org/deliver/etsi_ts/119600_119699/119615/01.03.01_60/ts_119615v010301p.pdf#page=16).
  Supply a single authenticated publication with original service histories,
  certificate-specific path or direct identity comparisons and issuer
  evidence. A failed authentication must remain a failure outside this input.
  State in `List::territories` the country codes for which you run the
  procedure. Clause 4.3.4 names the EU Member States, GB and UK; the crate
  ships no membership list, and a publication of any other territory ends with
  `Failure::Country`.
  `CertificateFacts::read` extracts subscriber claims under the original and
  current budgets. `services` retains all matching entries and their applicable
  states. `determine` uses the final `Lookup` and compares the complete purpose
  results at both instants. Pass its `service`, `qc` and `qscd` fields to the
  applicability process. Keep the two evaluations for diagnostics, including
  the distinction between an empty search and unavailable evidence.
- `validation::qualified::assess` applies [ETSI TS 119 172-4 V1.2.1 clause 4](https://www.etsi.org/deliver/etsi_ts/119100_119199/11917204/01.02.01_60/ts_11917204v010201p.pdf)
  to one signer's established facts. Select the real-time or deferred profile
  before requesting status information. Supply the authenticated CA/QC service
  at certificate issuance (NotBefore), the certificate and device results at
  the final best-signature-time, and the applicable CRL or OCSP evidence.
  The caller owns trust, the selected regional rules and the presentation of
  the borrowed reporting facts. Include the `SCOPE` statement, signer identity,
  signed data, attributes, timing evidence and any warnings in the report.
  A successful result distinguishes QES from QSeal. An unsupported suite,
  missing evidence or an inconclusive device result cannot establish either.
  The status age is signed and includes UTC corrections. Run
  `cargo bench -p structured-ltv --bench pipelines` to measure the operations.
  When the history lookup depends on the validation result, call
  `qualified::prepare` with the original certificate ordinal. Use
  `Prepared::lookup` to select the service, QC and QSCD evidence from the
  same authenticated history. The returned coordinates distinguish current
  paths from historical candidates. If the signer is unknown, skip the
  lookup. `Prepared::finish` consumes the prepared result and borrows the
  evidence for the report. Both entry points run validation once and use
  the same work budget.
- `timestamp` retains a completed CMS token check as `Verified`, with the
  original token, signature, property and `Purpose` (content, signature,
  validation data or archive). It derives complete generation intervals from
  the retained effective accuracy (signed token or explicit caller-authenticated
  TSA policy), associates a signature timestamp with the
  signer's checked path (`signature_time`) and holds the complete token
  obligations of one scope (`TimestampRequirements`, `TimestampPaths`).
- `pki` runs the common PKIX path processor for actor paths, binds CRL and
  OCSP results to actual path members, closes the validation-authority graph
  and derives the complete participant census (`participants`) from the
  format's receipts: `SignerReceipt`, `CounterReceipts` and
  `CredentialReceipts`. Later facts require those very receipts, not equal
  identities. `pki::check_direct_anchor` binds a signer to the exact certificate
  already trusted by the caller. The result exposes the original signer via
  `CheckedPath::target` and has no non-anchor revocation obligations.
  `pki::check_path_with_validity` carries the selected Shell or Chain model
  into member status assessment. For Chain, a known noncompromise revocation
  of an issuing CA after its subordinate's issuance remains visible in the
  assessment without invalidating that issuance.
  For historical validation, attach the authenticated complete CRL to a
  delta-based status through `validation::long_term::RevocationData::base`.
  The complete CRL has its own proof, issuer validity, and applicable
  cryptographic and delegated-path bounds.
- `material` indexes every incorporated certificate, CRL and OCSP value with
  the format's placement of each occurrence, attributes artifact uses to
  actors, reports incorporation, and checks each archive input's `Coverage`
  against its checked token.
- `baseline` joins a format's stage reports through `BasicStage`,
  `X509Material`, `CredentialMaterial` and `ArchiveCensus`: `timestamped`,
  `long_term`, `archive_material` and `archives`. The format layer keeps its
  own level assessment.

Reports keep detailed negative findings. Material presence does not establish
usable revocation status, historical trust, timestamp chronology or algorithm
longevity. Source, generation, resource and callback failures remain processing
errors, separate from missing or mismatching evidence.

## Implementing a format

A format layer implements `Source` (or `Query` over its access guard) and the
receipt traits on its own checked results, builds `TimestampRequirements` from
every original timestamp in source order, failed and unsupported ones included,
and builds a `material::Index` and one `Coverage` per archive input.

These receipts carry the format's issuer type, and constructing one takes a
value of it. A format defines that type with a private field, so its callers
cannot relabel checked timestamp evidence, associate it with another signer or
supply a fabricated census, index or coverage. The participant census is derived
by `pki::participants`, which takes the issuer value too, so it comes only from
the format's own signer, counter and credential receipts. Receipts of different
issuers do not combine. The
integration test `tests/cms_source.rs` drives the participant census and
archive coverage over CMS `SignerInfo` attributes identified by ordinal.

Cryptographic test adapters are development-only oracles, not qualified
production providers.
