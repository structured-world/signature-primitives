# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.38.2](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.38.1...structured-jades-v0.38.2) - 2027-01-02

### Fixed

- *(cms)* distinguish missing digest passes ([#524](https://github.com/structured-world/signature-primitives/pull/524))

## [0.38.1](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.38.0...structured-jades-v0.38.1) - 2027-01-02

### Added

- *(cms)* reuse source-bound digest passes ([#521](https://github.com/structured-world/signature-primitives/pull/521))

## [0.38.0](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.37.6...structured-jades-v0.38.0) - 2027-01-02

### Added

- *(cades)* [**breaking**] reuse digests and check counters ([#518](https://github.com/structured-world/signature-primitives/pull/518))

## [0.37.6](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.37.5...structured-jades-v0.37.6) - 2027-01-02

### Fixed

- *(ltv)* apply the historical ECDSA cutoff ([#514](https://github.com/structured-world/signature-primitives/pull/514))

## [0.37.5](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.37.4...structured-jades-v0.37.5) - 2027-01-02

### Fixed

- *(jades)* expose JWS provider error sources ([#511](https://github.com/structured-world/signature-primitives/pull/511))

## [0.37.4](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.37.3...structured-jades-v0.37.4) - 2027-01-02

### Fixed

- *(ltv)* align ECDSA suites with ETSI table 4 ([#508](https://github.com/structured-world/signature-primitives/pull/508))

## [0.37.3](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.37.2...structured-jades-v0.37.3) - 2027-01-02

### Added

- *(jades)* verify JWS with the CMS provider ([#505](https://github.com/structured-world/signature-primitives/pull/505))

## [0.37.2](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.37.1...structured-jades-v0.37.2) - 2027-01-02

### Added

- *(ocsp)* separate responder and certificate digest policies ([#502](https://github.com/structured-world/signature-primitives/pull/502))

## [0.37.1](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.37.0...structured-jades-v0.37.1) - 2027-01-01

### Added

- *(xades)* check timestamps independently ([#499](https://github.com/structured-world/signature-primitives/pull/499))

## [0.37.0](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.36.2...structured-jades-v0.37.0) - 2027-01-01

### Added

- *(xades)* inspect carried material from individual timestamp tokens ([#496](https://github.com/structured-world/signature-primitives/pull/496))
- *(cades)* [**breaking**] check documents whose content stays in its source ([#495](https://github.com/structured-world/signature-primitives/pull/495))

## [0.36.2](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.36.1...structured-jades-v0.36.2) - 2027-01-01

### Added

- *(xades)* inspect timestamp properties and tokens ([#492](https://github.com/structured-world/signature-primitives/pull/492))

## [0.36.1](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.36.0...structured-jades-v0.36.1) - 2027-01-01

### Added

- *(xades)* inspect carried revocation choices ([#487](https://github.com/structured-world/signature-primitives/pull/487))

### Other

- *(ltv)* isolate exact report work from probes ([#490](https://github.com/structured-world/signature-primitives/pull/490))

## [0.36.0](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.35.9...structured-jades-v0.36.0) - 2027-01-01

### Added

- *(ltv)* [**breaking**] identify modern signature variants ([#484](https://github.com/structured-world/signature-primitives/pull/484))
- *(ltv)* [**breaking**] bind revocation evidence to paths ([#483](https://github.com/structured-world/signature-primitives/pull/483))

## [0.35.9](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.35.8...structured-jades-v0.35.9) - 2027-01-01

### Fixed

- *(ltv)* retry paths with unresolved status ([#479](https://github.com/structured-world/signature-primitives/pull/479))

## [0.35.8](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.35.7...structured-jades-v0.35.8) - 2027-01-01

### Added

- *(ltv)* report disagreeing revocation statements ([#475](https://github.com/structured-world/signature-primitives/pull/475))

## [0.35.7](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.35.6...structured-jades-v0.35.7) - 2026-12-31

### Added

- *(cms)* read attached SignedData by range ([#471](https://github.com/structured-world/signature-primitives/pull/471))

## [0.35.6](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.35.5...structured-jades-v0.35.6) - 2026-12-28

### Fixed

- *(ltv)* select current service at a tied start ([#468](https://github.com/structured-world/signature-primitives/pull/468))

## [0.35.5](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.35.4...structured-jades-v0.35.5) - 2026-12-28

### Added

- *(ltv)* determine QC and QSCD status ([#465](https://github.com/structured-world/signature-primitives/pull/465))

## [0.35.4](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.35.3...structured-jades-v0.35.4) - 2026-12-28

### Added

- *(ltv)* map validation report objects ([#462](https://github.com/structured-world/signature-primitives/pull/462))

## [0.35.3](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.35.2...structured-jades-v0.35.3) - 2026-12-28

### Added

- *(xades)* project trusted-list criteria ([#459](https://github.com/structured-world/signature-primitives/pull/459))

## [0.35.2](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.35.1...structured-jades-v0.35.2) - 2026-12-27

### Added

- *(ltv)* prepare qualified evidence lookup ([#456](https://github.com/structured-world/signature-primitives/pull/456))

## [0.35.1](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.35.0...structured-jades-v0.35.1) - 2026-12-27

### Added

- *(ltv)* assess qualified signatures and seals ([#453](https://github.com/structured-world/signature-primitives/pull/453))

## [0.35.0](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.34.9...structured-jades-v0.35.0) - 2026-12-27

### Added

- *(pades)* sign and renew PDF revisions ([#450](https://github.com/structured-world/signature-primitives/pull/450))

## [0.34.9](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.34.8...structured-jades-v0.34.9) - 2026-12-27

### Added

- *(cades)* produce and renew CMS signatures ([#447](https://github.com/structured-world/signature-primitives/pull/447))

## [0.34.8](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.34.7...structured-jades-v0.34.8) - 2026-12-27

### Added

- *(pkix)* expose the delta CRL base number ([#440](https://github.com/structured-world/signature-primitives/pull/440))

## [0.34.7](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.34.6...structured-jades-v0.34.7) - 2026-12-27

### Added

- *(asn1)* protect temporary records ([#437](https://github.com/structured-world/signature-primitives/pull/437))

## [0.34.6](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.34.5...structured-jades-v0.34.6) - 2026-12-27

### Added

- *(asn1)* stream single-tag AEAD messages ([#434](https://github.com/structured-world/signature-primitives/pull/434))

## [0.34.5](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.34.4...structured-jades-v0.34.5) - 2026-12-13

### Added

- *(xades)* check trusted-list signature profile ([#429](https://github.com/structured-world/signature-primitives/pull/429))

## [0.34.4](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.34.3...structured-jades-v0.34.4) - 2026-12-13

### Added

- *(xades)* read authenticated trusted lists ([#425](https://github.com/structured-world/signature-primitives/pull/425))

## [0.34.3](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.34.2...structured-jades-v0.34.3) - 2026-12-12

### Added

- *(cms)* import RSA and DSA key components ([#422](https://github.com/structured-world/signature-primitives/pull/422))

## [0.34.2](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.34.1...structured-jades-v0.34.2) - 2026-12-10

### Fixed

- *(deps)* refresh workspace dependencies ([#419](https://github.com/structured-world/signature-primitives/pull/419))

## [0.34.1](https://github.com/structured-world/signature-primitives/compare/structured-jades-v0.34.0...structured-jades-v0.34.1) - 2026-12-10

### Added

- *(jades)* add baseline signing and validation ([#417](https://github.com/structured-world/signature-primitives/pull/417))
