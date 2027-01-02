# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.38.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.38.1...structured-asn1-v0.38.2) - 2027-01-02

### Fixed

- *(cms)* distinguish missing digest passes ([#524](https://github.com/structured-world/signature-primitives/pull/524))

## [0.38.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.38.0...structured-asn1-v0.38.1) - 2027-01-02

### Added

- *(cms)* reuse source-bound digest passes ([#521](https://github.com/structured-world/signature-primitives/pull/521))

## [0.38.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.37.6...structured-asn1-v0.38.0) - 2027-01-02

### Added

- *(cades)* [**breaking**] reuse digests and check counters ([#518](https://github.com/structured-world/signature-primitives/pull/518))

## [0.37.6](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.37.5...structured-asn1-v0.37.6) - 2027-01-02

### Fixed

- *(ltv)* apply the historical ECDSA cutoff ([#514](https://github.com/structured-world/signature-primitives/pull/514))

## [0.37.5](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.37.4...structured-asn1-v0.37.5) - 2027-01-02

### Fixed

- *(jades)* expose JWS provider error sources ([#511](https://github.com/structured-world/signature-primitives/pull/511))

## [0.37.4](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.37.3...structured-asn1-v0.37.4) - 2027-01-02

### Fixed

- *(ltv)* align ECDSA suites with ETSI table 4 ([#508](https://github.com/structured-world/signature-primitives/pull/508))

## [0.37.3](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.37.2...structured-asn1-v0.37.3) - 2027-01-02

### Added

- *(jades)* verify JWS with the CMS provider ([#505](https://github.com/structured-world/signature-primitives/pull/505))

## [0.37.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.37.1...structured-asn1-v0.37.2) - 2027-01-02

### Added

- *(ocsp)* separate responder and certificate digest policies ([#502](https://github.com/structured-world/signature-primitives/pull/502))

## [0.37.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.37.0...structured-asn1-v0.37.1) - 2027-01-01

### Added

- *(xades)* check timestamps independently ([#499](https://github.com/structured-world/signature-primitives/pull/499))

## [0.37.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.36.2...structured-asn1-v0.37.0) - 2027-01-01

### Added

- *(xades)* inspect carried material from individual timestamp tokens ([#496](https://github.com/structured-world/signature-primitives/pull/496))
- *(cades)* [**breaking**] check documents whose content stays in its source ([#495](https://github.com/structured-world/signature-primitives/pull/495))

## [0.36.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.36.1...structured-asn1-v0.36.2) - 2027-01-01

### Added

- *(xades)* inspect timestamp properties and tokens ([#492](https://github.com/structured-world/signature-primitives/pull/492))

## [0.36.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.36.0...structured-asn1-v0.36.1) - 2027-01-01

### Added

- *(xades)* inspect carried revocation choices ([#487](https://github.com/structured-world/signature-primitives/pull/487))

### Other

- *(ltv)* isolate exact report work from probes ([#490](https://github.com/structured-world/signature-primitives/pull/490))

## [0.36.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.35.9...structured-asn1-v0.36.0) - 2027-01-01

### Added

- *(ltv)* [**breaking**] identify modern signature variants ([#484](https://github.com/structured-world/signature-primitives/pull/484))
- *(ltv)* [**breaking**] bind revocation evidence to paths ([#483](https://github.com/structured-world/signature-primitives/pull/483))

## [0.35.9](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.35.8...structured-asn1-v0.35.9) - 2027-01-01

### Fixed

- *(ltv)* retry paths with unresolved status ([#479](https://github.com/structured-world/signature-primitives/pull/479))

## [0.35.8](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.35.7...structured-asn1-v0.35.8) - 2027-01-01

### Added

- *(ltv)* report disagreeing revocation statements ([#475](https://github.com/structured-world/signature-primitives/pull/475))

## [0.35.7](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.35.6...structured-asn1-v0.35.7) - 2026-12-31

### Added

- *(cms)* read attached SignedData by range ([#471](https://github.com/structured-world/signature-primitives/pull/471))

## [0.35.6](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.35.5...structured-asn1-v0.35.6) - 2026-12-28

### Fixed

- *(ltv)* select current service at a tied start ([#468](https://github.com/structured-world/signature-primitives/pull/468))

## [0.35.5](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.35.4...structured-asn1-v0.35.5) - 2026-12-28

### Added

- *(ltv)* determine QC and QSCD status ([#465](https://github.com/structured-world/signature-primitives/pull/465))

## [0.35.4](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.35.3...structured-asn1-v0.35.4) - 2026-12-28

### Added

- *(ltv)* map validation report objects ([#462](https://github.com/structured-world/signature-primitives/pull/462))

## [0.35.3](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.35.2...structured-asn1-v0.35.3) - 2026-12-28

### Added

- *(xades)* project trusted-list criteria ([#459](https://github.com/structured-world/signature-primitives/pull/459))

## [0.35.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.35.1...structured-asn1-v0.35.2) - 2026-12-27

### Added

- *(ltv)* prepare qualified evidence lookup ([#456](https://github.com/structured-world/signature-primitives/pull/456))

## [0.35.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.35.0...structured-asn1-v0.35.1) - 2026-12-27

### Added

- *(ltv)* assess qualified signatures and seals ([#453](https://github.com/structured-world/signature-primitives/pull/453))

## [0.35.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.34.9...structured-asn1-v0.35.0) - 2026-12-27

### Added

- *(pades)* sign and renew PDF revisions ([#450](https://github.com/structured-world/signature-primitives/pull/450))

## [0.34.9](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.34.8...structured-asn1-v0.34.9) - 2026-12-27

### Added

- *(cades)* produce and renew CMS signatures ([#447](https://github.com/structured-world/signature-primitives/pull/447))

## [0.34.8](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.34.7...structured-asn1-v0.34.8) - 2026-12-27

### Added

- *(pkix)* expose the delta CRL base number ([#440](https://github.com/structured-world/signature-primitives/pull/440))

## [0.34.7](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.34.6...structured-asn1-v0.34.7) - 2026-12-27

### Added

- *(asn1)* protect temporary records ([#437](https://github.com/structured-world/signature-primitives/pull/437))

## [0.34.6](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.34.5...structured-asn1-v0.34.6) - 2026-12-27

### Added

- *(asn1)* stream single-tag AEAD messages ([#434](https://github.com/structured-world/signature-primitives/pull/434))

## [0.34.5](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.34.4...structured-asn1-v0.34.5) - 2026-12-13

### Added

- *(xades)* check trusted-list signature profile ([#429](https://github.com/structured-world/signature-primitives/pull/429))

## [0.34.4](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.34.3...structured-asn1-v0.34.4) - 2026-12-13

### Added

- *(xades)* read authenticated trusted lists ([#425](https://github.com/structured-world/signature-primitives/pull/425))

## [0.34.3](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.34.2...structured-asn1-v0.34.3) - 2026-12-12

### Added

- *(cms)* import RSA and DSA key components ([#422](https://github.com/structured-world/signature-primitives/pull/422))

## [0.34.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.34.1...structured-asn1-v0.34.2) - 2026-12-10

### Fixed

- *(deps)* refresh workspace dependencies ([#419](https://github.com/structured-world/signature-primitives/pull/419))

## [0.34.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.34.0...structured-asn1-v0.34.1) - 2026-12-10

### Added

- *(jades)* add baseline signing and validation ([#417](https://github.com/structured-world/signature-primitives/pull/417))

## [0.34.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.33.2...structured-asn1-v0.34.0) - 2026-12-08

### Added

- *(pkix)* [**breaking**] support absent RSA digest parameters ([#415](https://github.com/structured-world/signature-primitives/pull/415))

## [0.33.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.33.1...structured-asn1-v0.33.2) - 2026-12-08

### Added

- *(asn1)* add unsigned magnitude conversion ([#412](https://github.com/structured-world/signature-primitives/pull/412))

## [0.33.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.33.0...structured-asn1-v0.33.1) - 2026-12-04

### Added

- *(pkix)* add fixed-length RSA key recovery ([#406](https://github.com/structured-world/signature-primitives/pull/406))

## [0.33.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.32.0...structured-asn1-v0.33.0) - 2026-11-29

### Added

- *(pkix)* verify bounded RSA signatures ([#400](https://github.com/structured-world/signature-primitives/pull/400))

## [0.32.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.31.3...structured-asn1-v0.32.0) - 2026-11-27

### Added

- *(xades)* [**breaking**] report historical TSA material ([#397](https://github.com/structured-world/signature-primitives/pull/397))

## [0.31.3](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.31.2...structured-asn1-v0.31.3) - 2026-11-27

### Fixed

- *(xades)* bind compact XMLERS groups ([#395](https://github.com/structured-world/signature-primitives/pull/395))

## [0.31.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.31.1...structured-asn1-v0.31.2) - 2026-11-27

### Added

- *(xades)* retain historical validation inputs ([#393](https://github.com/structured-world/signature-primitives/pull/393))

### Fixed

- *(xades)* prepare extended validation stages ([#388](https://github.com/structured-world/signature-primitives/pull/388))
- *(xades)* retain extended timestamp tokens ([#385](https://github.com/structured-world/signature-primitives/pull/385))

## [0.31.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.31.0...structured-asn1-v0.31.1) - 2026-11-26

### Added

- *(xades)* add direct evidence records ([#389](https://github.com/structured-world/signature-primitives/pull/389))

## [0.31.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.30.4...structured-asn1-v0.31.0) - 2026-11-26

### Added

- *(xades)* [**breaking**] support historical profiles ([#383](https://github.com/structured-world/signature-primitives/pull/383))

## [0.30.4](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.30.3...structured-asn1-v0.30.4) - 2026-11-26

### Added

- *(xades)* support extended signatures ([#380](https://github.com/structured-world/signature-primitives/pull/380))

## [0.30.3](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.30.2...structured-asn1-v0.30.3) - 2026-11-26

### Added

- *(policy)* support supplied and DER digests ([#377](https://github.com/structured-world/signature-primitives/pull/377))

## [0.30.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.30.1...structured-asn1-v0.30.2) - 2026-11-26

### Added

- *(xades)* produce qualifying properties ([#374](https://github.com/structured-world/signature-primitives/pull/374))

## [0.30.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.30.0...structured-asn1-v0.30.1) - 2026-11-26

### Added

- *(pkix)* share chain revocation effect ([#371](https://github.com/structured-world/signature-primitives/pull/371))

## [0.30.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.29.0...structured-asn1-v0.30.0) - 2026-11-25

### Added

- [**breaking**] add prospective paths and delta CRL proofs ([#369](https://github.com/structured-world/signature-primitives/pull/369))

## [0.29.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.28.0...structured-asn1-v0.29.0) - 2026-11-25

### Added

- *(xades)* expose pooled timestamp check facts ([#366](https://github.com/structured-world/signature-primitives/pull/366))

### Fixed

- *(xades)* [**breaking**] validate legacy certificate serials ([#365](https://github.com/structured-world/signature-primitives/pull/365))

### Other

- *(xades)* stabilize CRL catalogue work check ([#367](https://github.com/structured-world/signature-primitives/pull/367))

## [0.28.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.27.1...structured-asn1-v0.28.0) - 2026-11-24

### Added

- *(pkix)* add chain validity model ([#364](https://github.com/structured-world/signature-primitives/pull/364))

### Other

- accelerate archive and path processing ([#362](https://github.com/structured-world/signature-primitives/pull/362))

## [0.27.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.27.0...structured-asn1-v0.27.1) - 2026-11-24

### Added

- *(pkix)* share path signature answers ([#360](https://github.com/structured-world/signature-primitives/pull/360))
- *(xades)* admit legacy V1.2.2 properties ([#361](https://github.com/structured-world/signature-primitives/pull/361))

### Other

- reuse CRL metadata and singleton digests ([#353](https://github.com/structured-world/signature-primitives/pull/353))
- accelerate short PDF and ZIP comparisons ([#359](https://github.com/structured-world/signature-primitives/pull/359))
- *(pades)* reuse decoded VRI object streams ([#358](https://github.com/structured-world/signature-primitives/pull/358))
- *(asic)* scan ZIP end markers by word ([#356](https://github.com/structured-world/signature-primitives/pull/356))

## [0.27.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.26.0...structured-asn1-v0.27.0) - 2026-11-24

### Fixed

- *(pkix)* [**breaking**] scope OCSP nonce binding failures ([#349](https://github.com/structured-world/signature-primitives/pull/349))

### Other

- *(asn1)* reserve diagnostic paths once ([#350](https://github.com/structured-world/signature-primitives/pull/350))
- reuse signature validation inputs ([#346](https://github.com/structured-world/signature-primitives/pull/346))
- reduce XAdES and DSTU verification work ([#352](https://github.com/structured-world/signature-primitives/pull/352))
- *(cades)* merge archive ranges in wire order ([#355](https://github.com/structured-world/signature-primitives/pull/355))
- *(pades)* compare original stream windows ([#351](https://github.com/structured-world/signature-primitives/pull/351))
- *(base64)* accelerate long AArch64 streams ([#354](https://github.com/structured-world/signature-primitives/pull/354))
- *(base64)* decode short MIME tails in quartets ([#347](https://github.com/structured-world/signature-primitives/pull/347))

## [0.26.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.25.1...structured-asn1-v0.26.0) - 2026-11-24

### Fixed

- *(ltv)* [**breaking**] handle direct signer trust and CRLs ([#343](https://github.com/structured-world/signature-primitives/pull/343))

### Other

- remove repeated validation and decoding work ([#345](https://github.com/structured-world/signature-primitives/pull/345))

## [0.25.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.25.0...structured-asn1-v0.25.1) - 2026-11-23

### Other

- *(base64)* reduce strict decode packing cost ([#340](https://github.com/structured-world/signature-primitives/pull/340))

## [0.25.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.24.0...structured-asn1-v0.25.0) - 2026-11-23

### Added

- *(base64)* [**breaking**] add located decoding and faster strict profiles ([#338](https://github.com/structured-world/signature-primitives/pull/338))

## [0.24.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.23.2...structured-asn1-v0.24.0) - 2026-11-23

### Added

- *(ltv)* assess supplied revocation evidence ([#336](https://github.com/structured-world/signature-primitives/pull/336))
- *(ltv)* validate signatures with archival proof ([#330](https://github.com/structured-world/signature-primitives/pull/330))
- *(ltv)* add ETSI validation process ([#328](https://github.com/structured-world/signature-primitives/pull/328))
- *(asic)* probe physical formats ([#334](https://github.com/structured-world/signature-primitives/pull/334))

### Fixed

- retain retry origin and enforce BER limits ([#332](https://github.com/structured-world/signature-primitives/pull/332))
- *(ltv)* [**breaking**] reconcile ETSI validation procedures ([#331](https://github.com/structured-world/signature-primitives/pull/331))

## [0.23.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.23.1...structured-asn1-v0.23.2) - 2026-11-21

### Added

- *(pkix)* read X9.42 DH key containers ([#321](https://github.com/structured-world/signature-primitives/pull/321))

### Fixed

- *(pkix)* validate classical-only hybrid targets ([#323](https://github.com/structured-world/signature-primitives/pull/323))

## [0.23.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.23.0...structured-asn1-v0.23.1) - 2026-11-15

### Fixed

- *(base64)* align streaming buffer boundaries ([#316](https://github.com/structured-world/signature-primitives/pull/316))

## [0.23.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.22.2...structured-asn1-v0.23.0) - 2026-11-14

### Other

- *(hmac)* move implementation to foundation ([#313](https://github.com/structured-world/signature-primitives/pull/313))

## [0.22.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.22.1...structured-asn1-v0.22.2) - 2026-11-14

### Added

- *(cms)* expose OpenSSL envelope KDF cost ([#311](https://github.com/structured-world/signature-primitives/pull/311))

## [0.22.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.22.0...structured-asn1-v0.22.1) - 2026-11-14

### Added

- *(cms)* expose structural KDF costs ([#309](https://github.com/structured-world/signature-primitives/pull/309))

## [0.22.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.21.5...structured-asn1-v0.22.0) - 2026-11-13

### Added

- *(cms)* open password-protected containers ([#308](https://github.com/structured-world/signature-primitives/pull/308))
- *(cms)* import traditional OpenSSL keys ([#307](https://github.com/structured-world/signature-primitives/pull/307))
- *(base64)* add strict JOSE profiles ([#304](https://github.com/structured-world/signature-primitives/pull/304))

### Other

- *(pkix)* [**breaking**] rename the effective path key ([#305](https://github.com/structured-world/signature-primitives/pull/305))

## [0.21.5](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.21.4...structured-asn1-v0.21.5) - 2026-11-13

### Added

- *(cms)* add incremental HMAC ([#299](https://github.com/structured-world/signature-primitives/pull/299))

## [0.21.4](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.21.3...structured-asn1-v0.21.4) - 2026-11-09

### Added

- *(base64)* add resumable codec ([#296](https://github.com/structured-world/signature-primitives/pull/296))

## [0.21.3](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.21.2...structured-asn1-v0.21.3) - 2026-11-08

### Fixed

- *(asn1)* allow compatible resource dependencies ([#293](https://github.com/structured-world/signature-primitives/pull/293))

## [0.21.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.21.1...structured-asn1-v0.21.2) - 2026-11-08

### Fixed

- *(deps)* allow compatible registry versions ([#291](https://github.com/structured-world/signature-primitives/pull/291))

### Other

- *(deps)* bump ml-dsa from 0.1.1 to 0.1.2 ([#286](https://github.com/structured-world/signature-primitives/pull/286))
- *(deps)* bump aes from 0.9.3 to 0.9.4 ([#287](https://github.com/structured-world/signature-primitives/pull/287))

## [0.21.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.21.0...structured-asn1-v0.21.1) - 2026-11-07

### Fixed

- *(xades)* reuse pooled root timestamp tokens ([#282](https://github.com/structured-world/signature-primitives/pull/282))

## [0.21.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.20.3...structured-asn1-v0.21.0) - 2026-11-06

### Fixed

- *(xades)* [**breaking**] construct new renewal methods ([#279](https://github.com/structured-world/signature-primitives/pull/279))

## [0.20.3](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.20.2...structured-asn1-v0.20.3) - 2026-11-05

### Added

- *(xades)* add signature lifecycle construction ([#276](https://github.com/structured-world/signature-primitives/pull/276))

## [0.20.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.20.1...structured-asn1-v0.20.2) - 2026-11-02

### Added

- *(hash)* add seeded table hashing ([#273](https://github.com/structured-world/signature-primitives/pull/273))

## [0.20.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.20.0...structured-asn1-v0.20.1) - 2026-10-31

### Other

- streamline release and dependency workflows ([#269](https://github.com/structured-world/signature-primitives/pull/269))

## [0.20.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.19.0...structured-asn1-v0.20.0) - 2026-10-31

### Added

- *(xades)* [**breaking**] separate token encoding profiles ([#266](https://github.com/structured-world/signature-primitives/pull/266))

## [0.19.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.18.2...structured-asn1-v0.19.0) - 2026-10-31

### Added

- *(timestamp)* [**breaking**] accept TSA policy accuracy ([#263](https://github.com/structured-world/signature-primitives/pull/263))

## [0.18.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.18.1...structured-asn1-v0.18.2) - 2026-10-31

### Added

- *(pkix)* compare bound delta CRL numbers ([#260](https://github.com/structured-world/signature-primitives/pull/260))

## [0.18.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.18.0...structured-asn1-v0.18.1) - 2026-10-30

### Other

- *(release)* document published OIDC crates ([#257](https://github.com/structured-world/signature-primitives/pull/257))

## [0.18.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.17.1...structured-asn1-v0.18.0) - 2026-10-30

### Added

- *(dstu4145)* add bounded Ukrainian verification ([#253](https://github.com/structured-world/signature-primitives/pull/253))
- *(pkix)* read dstu 4145 structures ([#250](https://github.com/structured-world/signature-primitives/pull/250))

### Other

- *(dstu4145)* optimize ONB and add RustCrypto traits ([#255](https://github.com/structured-world/signature-primitives/pull/255))

## [0.17.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.17.0...structured-asn1-v0.17.1) - 2026-10-28

### Fixed

- expose core error traits without std ([#247](https://github.com/structured-world/signature-primitives/pull/247))

## [0.17.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.16.1...structured-asn1-v0.17.0) - 2026-10-28

### Fixed

- *(pkix)* [**breaking**] retain EC parameter execution source ([#244](https://github.com/structured-world/signature-primitives/pull/244))

## [0.16.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.16.0...structured-asn1-v0.16.1) - 2026-10-27

### Added

- *(pkix)* expose signature profile inspection ([#241](https://github.com/structured-world/signature-primitives/pull/241))

## [0.16.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.15.2...structured-asn1-v0.16.0) - 2026-10-27

### Other

- *(cms)* [**breaking**] transfer decrypted key ownership ([#236](https://github.com/structured-world/signature-primitives/pull/236))

## [0.15.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.15.1...structured-asn1-v0.15.2) - 2026-10-26

### Added

- *(pkix)* verify alternative X.509 signatures ([#234](https://github.com/structured-world/signature-primitives/pull/234))

### Other

- *(deps)* bump structured-email-address from 0.0.21 to 0.0.22 ([#231](https://github.com/structured-world/signature-primitives/pull/231))

## [0.15.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.15.0...structured-asn1-v0.15.1) - 2026-10-24

### Other

- *(release)* enable trusted container releases ([#226](https://github.com/structured-world/signature-primitives/pull/226))

## [0.15.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.14.0...structured-asn1-v0.15.0) - 2026-10-24

### Added

- *(asic)* [**breaking**] add source-bound ASiC validation ([#223](https://github.com/structured-world/signature-primitives/pull/223))

## [0.14.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.13.0...structured-asn1-v0.14.0) - 2026-10-24

### Added

- *(pades)* [**breaking**] add PDF signature baselines ([#220](https://github.com/structured-world/signature-primitives/pull/220))

## [0.13.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.12.0...structured-asn1-v0.13.0) - 2026-10-23

### Added

- *(cms)* [**breaking**] verify ers and cades preservation ([#216](https://github.com/structured-world/signature-primitives/pull/216))

## [0.12.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.11.0...structured-asn1-v0.12.0) - 2026-10-22

### Added

- *(cades)* verify reference timestamps ([#213](https://github.com/structured-world/signature-primitives/pull/213))
- *(cades)* [**breaking**] verify historical archives ([#211](https://github.com/structured-world/signature-primitives/pull/211))
- *(cades)* compose baseline levels ([#174](https://github.com/structured-world/signature-primitives/pull/174))

### Other

- release v0.11.0 ([#192](https://github.com/structured-world/signature-primitives/pull/192))
- release v0.10.0 ([#158](https://github.com/structured-world/signature-primitives/pull/158))

## [0.11.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.10.0...structured-asn1-v0.11.0) - 2026-10-22

### Added

- *(cades)* [**breaking**] verify historical archives ([#211](https://github.com/structured-world/signature-primitives/pull/211))
- *(cms)* process protected key containers ([#209](https://github.com/structured-world/signature-primitives/pull/209))
- *(ocsp)* process original request batches ([#207](https://github.com/structured-world/signature-primitives/pull/207))
- *(cms)* validate attribute-certificate use ([#201](https://github.com/structured-world/signature-primitives/pull/201))
- *(cms)* authenticate constrained AA paths ([#199](https://github.com/structured-world/signature-primitives/pull/199))
- *(ocsp)* [**breaking**] support attribute certificate status ([#197](https://github.com/structured-world/signature-primitives/pull/197))
- *(pkix)* [**breaking**] support AC CRL evidence ([#195](https://github.com/structured-world/signature-primitives/pull/195))
- *(cms)* authenticate attribute certificates ([#193](https://github.com/structured-world/signature-primitives/pull/193))
- *(cms)* bind holder object digests ([#190](https://github.com/structured-world/signature-primitives/pull/190))
- *(tsp)* check complete timestamp responses ([#205](https://github.com/structured-world/signature-primitives/pull/205))
- *(cms)* process encrypted AC attributes ([#203](https://github.com/structured-world/signature-primitives/pull/203))

## [0.10.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.9.2...structured-asn1-v0.10.0) - 2026-10-21

### Added

- *(pkix)* read RFC 8410 public key structure ([#157](https://github.com/structured-world/signature-primitives/pull/157))
- *(cms)* check attribute certificate inputs ([#188](https://github.com/structured-world/signature-primitives/pull/188))
- *(cms)* check AC recipient targeting ([#178](https://github.com/structured-world/signature-primitives/pull/178))
- *(cms)* read v2 attribute certificates ([#176](https://github.com/structured-world/signature-primitives/pull/176))
- *(cades)* compose baseline levels ([#174](https://github.com/structured-world/signature-primitives/pull/174))
- *(pkix)* share ml-dsa public structure ([#172](https://github.com/structured-world/signature-primitives/pull/172))
- *(pkix)* interpret PSS key restrictions ([#168](https://github.com/structured-world/signature-primitives/pull/168))
- *(pkix)* read signature algorithm structure ([#166](https://github.com/structured-world/signature-primitives/pull/166))
- *(pkix)* read retained PSS parameters ([#162](https://github.com/structured-world/signature-primitives/pull/162))
- *(pkix)* [**breaking**] retain signature source context ([#160](https://github.com/structured-world/signature-primitives/pull/160))
- *(cms)* complete ac clearance and controls ([#186](https://github.com/structured-world/signature-primitives/pull/186))
- *(cms)* read service and access identities ([#184](https://github.com/structured-world/signature-primitives/pull/184))
- *(cms)* decode original AC role assertions ([#182](https://github.com/structured-world/signature-primitives/pull/182))
- *(cms)* read IETF AC attribute values ([#180](https://github.com/structured-world/signature-primitives/pull/180))

### Fixed

- *(pkix)* preserve key source work limits ([#170](https://github.com/structured-world/signature-primitives/pull/170))
- *(pkix)* preserve digest source work limits ([#164](https://github.com/structured-world/signature-primitives/pull/164))

## [0.9.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.9.1...structured-asn1-v0.9.2) - 2026-10-20

### Added

- *(pkix)* decode DSA public key structure ([#155](https://github.com/structured-world/signature-primitives/pull/155))
- *(pkix)* decode DSS signature values ([#152](https://github.com/structured-world/signature-primitives/pull/152))

## [0.9.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.9.0...structured-asn1-v0.9.1) - 2026-10-20

### Added

- *(pkix)* resolve SHA3 digest identifiers ([#149](https://github.com/structured-world/signature-primitives/pull/149))

## [0.9.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.8.1...structured-asn1-v0.9.0) - 2026-10-20

### Added

- *(cms)* add CAdES archive-time-stamp-v3 coverage ([#146](https://github.com/structured-world/signature-primitives/pull/146))
- *(pkix)* [**breaking**] read revocation retention and not-issued status ([#147](https://github.com/structured-world/signature-primitives/pull/147))

### Other

- describe structured-ltv and the 0.8 API family ([#143](https://github.com/structured-world/signature-primitives/pull/143))

## [0.8.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.8.0...structured-asn1-v0.8.1) - 2026-10-19

### Added

- *(asn1)* expose remaining work through Work ([#141](https://github.com/structured-world/signature-primitives/pull/141))

## [0.8.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.7.0...structured-asn1-v0.8.0) - 2026-10-19

### Added

- *(ltv)* [**breaking**] move format-neutral long-term validation into structured-ltv ([#136](https://github.com/structured-world/signature-primitives/pull/136))

### Other

- *(pkix)* measure SAN lookup work independently of the seed ([#138](https://github.com/structured-world/signature-primitives/pull/138))

## [0.7.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.6.3...structured-asn1-v0.7.0) - 2026-10-18

### Added

- [**breaking**] share one incremental digest contract ([#131](https://github.com/structured-world/signature-primitives/pull/131))
- *(xades)* assess baseline levels and qualify against independent fixtures ([#129](https://github.com/structured-world/signature-primitives/pull/129))

## [0.6.3](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.6.2...structured-asn1-v0.6.3) - 2026-10-18

### Added

- *(pkix)* read RSA and EC public keys structurally ([#125](https://github.com/structured-world/signature-primitives/pull/125))

### Other

- qualify published crates from the registry ([#122](https://github.com/structured-world/signature-primitives/pull/122))

## [0.6.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.6.1...structured-asn1-v0.6.2) - 2026-10-17

### Added

- *(asn1)* finish and rebind OwnedMap without copying ([#118](https://github.com/structured-world/signature-primitives/pull/118))

## [0.6.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.6.0...structured-asn1-v0.6.1) - 2026-10-17

### Added

- *(pkix)* extract borrowed PSS parameters ([#115](https://github.com/structured-world/signature-primitives/pull/115))

## [0.6.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.5.0...structured-asn1-v0.6.0) - 2026-10-17

### Fixed

- *(cms)* [**breaking**] retain attribute inspection faults ([#110](https://github.com/structured-world/signature-primitives/pull/110))

## [0.5.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.4.5...structured-asn1-v0.5.0) - 2026-10-17

### Fixed

- *(pkix)* scope attribute folding work ([#105](https://github.com/structured-world/signature-primitives/pull/105))
- *(cms)* [**breaking**] retain malformed signer algorithms ([#103](https://github.com/structured-world/signature-primitives/pull/103))
- *(cms)* retain empty attribute inspection ([#108](https://github.com/structured-world/signature-primitives/pull/108))

## [0.4.5](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.4.4...structured-asn1-v0.4.5) - 2026-10-16

### Added

- *(memory)* mutate maps with borrowed queries ([#99](https://github.com/structured-world/signature-primitives/pull/99))

## [0.4.4](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.4.3...structured-asn1-v0.4.4) - 2026-10-16

### Added

- *(memory)* reserve validated text capacity ([#97](https://github.com/structured-world/signature-primitives/pull/97))
- *(memory)* drain reusable accounted buffers ([#94](https://github.com/structured-world/signature-primitives/pull/94))
- *(memory)* append validated UTF-8 text ([#92](https://github.com/structured-world/signature-primitives/pull/92))

## [0.4.3](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.4.2...structured-asn1-v0.4.3) - 2026-10-16

### Added

- *(memory)* add immutable owned text ([#89](https://github.com/structured-world/signature-primitives/pull/89))

## [0.4.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.4.1...structured-asn1-v0.4.2) - 2026-10-16

### Added

- *(memory)* add borrowed map lookup ([#86](https://github.com/structured-world/signature-primitives/pull/86))
- *(memory)* add shared immutable strings ([#84](https://github.com/structured-world/signature-primitives/pull/84))

## [0.4.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.4.0...structured-asn1-v0.4.1) - 2026-10-16

### Added

- *(memory)* add fallible map filtering ([#79](https://github.com/structured-world/signature-primitives/pull/79))

## [0.4.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.3.0...structured-asn1-v0.4.0) - 2026-10-16

### Added

- *(xades)* add baseline validation mechanisms ([#74](https://github.com/structured-world/signature-primitives/pull/74))

## [0.3.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.2.4...structured-asn1-v0.3.0) - 2026-10-15

### Fixed

- *(pkix)* retain scoped execution and provenance ([#72](https://github.com/structured-world/signature-primitives/pull/72))

## [0.2.4](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.2.3...structured-asn1-v0.2.4) - 2026-10-14

### Fixed

- *(tsp)* retain carried trailing-data faults ([#69](https://github.com/structured-world/signature-primitives/pull/69))

## [0.2.3](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.2.2...structured-asn1-v0.2.3) - 2026-10-14

### Fixed

- *(tsp)* preserve unique recovery readings ([#66](https://github.com/structured-world/signature-primitives/pull/66))

## [0.2.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.2.1...structured-asn1-v0.2.2) - 2026-10-14

### Fixed

- *(cms)* preserve duplicate timestamp identity ([#63](https://github.com/structured-world/signature-primitives/pull/63))

## [0.2.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.2.0...structured-asn1-v0.2.1) - 2026-10-14

### Added

- *(pkix)* add algorithm inspection readings ([#60](https://github.com/structured-world/signature-primitives/pull/60))

## [0.2.0](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.1.6...structured-asn1-v0.2.0) - 2026-10-14

### Added

- *(cms)* add bounded CMS and timestamp checks ([#47](https://github.com/structured-world/signature-primitives/pull/47))
- *(pkix)* add bounded value queries ([#49](https://github.com/structured-world/signature-primitives/pull/49))

### Fixed

- *(cms)* share duplicate digest identity ([#56](https://github.com/structured-world/signature-primitives/pull/56))

### Other

- document coordinated CMS consumption ([#54](https://github.com/structured-world/signature-primitives/pull/54))

## [0.1.6](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.1.5...structured-asn1-v0.1.6) - 2026-10-13

### Fixed

- *(pkix)* bound name catalogue construction ([#45](https://github.com/structured-world/signature-primitives/pull/45))

## [0.1.5](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.1.4...structured-asn1-v0.1.5) - 2026-10-13

### Added

- compare names with shared work ceilings ([#42](https://github.com/structured-world/signature-primitives/pull/42))

## [0.1.4](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.1.3...structured-asn1-v0.1.4) - 2026-10-13

### Added

- *(asn1)* recover integers with diagnostics ([#35](https://github.com/structured-world/signature-primitives/pull/35))

## [0.1.3](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.1.2...structured-asn1-v0.1.3) - 2026-10-13

### Added

- *(pkix)* add CRL and OCSP evidence ([#30](https://github.com/structured-world/signature-primitives/pull/30))

### Other

- update audited allocation dependencies ([#32](https://github.com/structured-world/signature-primitives/pull/32))

## [0.1.2](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.1.1...structured-asn1-v0.1.2) - 2026-10-12

### Fixed

- *(time)* read constructed GeneralizedTime ([#28](https://github.com/structured-world/signature-primitives/pull/28))

## [0.1.1](https://github.com/structured-world/signature-primitives/compare/structured-asn1-v0.1.0...structured-asn1-v0.1.1) - 2026-10-12

### Added

- *(pkix)* add rfc4514 name selectors ([#19](https://github.com/structured-world/signature-primitives/pull/19))
- *(pkix)* expose policy qualifier validation ([#23](https://github.com/structured-world/signature-primitives/pull/23))
- *(pkix)* check supplied certificate paths ([#17](https://github.com/structured-world/signature-primitives/pull/17))

### Other

- improve crate discovery and quick starts ([#15](https://github.com/structured-world/signature-primitives/pull/15))
- *(pkix)* make policy exhaustion deterministic ([#21](https://github.com/structured-world/signature-primitives/pull/21))
