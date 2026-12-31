//! Exact ETSI report vocabulary. Table 2 does not provide identifiers for
//! every later EN 319 102-1 finding. Preserve their original reason and
//! use CUSTOM for those without a named entry in this edition.

use crate::validation::{Indication, Retry, SubIndication, long_term::Decision};
use structured_pkix::crl::Reason;

/// Report status without losing the underlying decision or retry condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// Main indication URI.
    pub main: &'static str,
    /// Primary sub-indication URI when applicable.
    pub sub: Option<&'static str>,
    /// Original validation decision, including any specific custom reason.
    pub decision: Decision,
    /// Condition that could change the decision.
    pub retry: Option<Retry>,
}

/// Map a completed decision. Section 4.3.4.2 uses the total indications
/// only for a signature, and the shorter forms for an object or constraint.
#[must_use]
pub const fn status(decision: Decision, nested: bool) -> Status {
    let main = match (decision.indication(), nested) {
        (Indication::TotalPassed, false) => "urn:etsi:019102:mainindication:total-passed",
        (Indication::TotalFailed, false) => "urn:etsi:019102:mainindication:total-failed",
        (Indication::TotalPassed, true) => "urn:etsi:019102:mainindication:passed",
        (Indication::TotalFailed, true) => "urn:etsi:019102:mainindication:failed",
        (Indication::Indeterminate, _) => "urn:etsi:019102:mainindication:indeterminate",
    };
    let sub = match decision {
        Decision::Passed => None,
        Decision::Finding(finding) => Some(sub_indication(finding)),
    };
    Status {
        main,
        sub,
        decision,
        retry: decision.retry(),
    }
}

/// Table 2 URI for a primary or additional reason.
#[must_use]
pub const fn sub_indication(finding: SubIndication) -> &'static str {
    use SubIndication as Sub;
    // §4.3.4.3 Table 2: whitespace in the printed URNs is typographic.
    // https://www.etsi.org/deliver/etsi_ts/119100_119199/11910202/01.04.01_60/ts_11910202v010401p.pdf#page=21
    macro_rules! uri {
        ($name:literal) => {
            concat!("urn:etsi:019102:subindication:", $name)
        };
    }
    match finding {
        Sub::FormatFailure => uri!("FORMAT_FAILURE"),
        Sub::HashFailure => uri!("HASH_FAILURE"),
        Sub::SigCryptoFailure => uri!("SIG_CRYPTO_FAILURE"),
        Sub::Revoked => uri!("REVOKED"),
        Sub::Expired => uri!("EXPIRED"),
        Sub::NotYetValid => uri!("NOT_YET_VALID"),
        Sub::SigConstraintsFailure => uri!("SIG_CONSTRAINTS_FAILURE"),
        Sub::ChainConstraintsFailure => uri!("CHAIN_CONSTRAINTS_FAILURE"),
        Sub::CertificateChainGeneralFailure => uri!("CERTIFICATE_CHAIN_GENERAL_FAILURE"),
        Sub::CryptoConstraintsFailure => uri!("CRYPTO_CONSTRAINTS_FAILURE"),
        Sub::PolicyProcessingError => uri!("POLICY_PROCESSING_ERROR"),
        Sub::SignaturePolicyNotAvailable => uri!("SIGNATURE_POLICY_NOT_AVAILABLE"),
        Sub::TimestampOrderFailure => uri!("TIMESTAMP_ORDER_FAILURE"),
        Sub::NoSigningCertificateFound => uri!("NO_SIGNING_CERTIFICATE_FOUND"),
        Sub::NoCertificateChainFound => uri!("NO_CERTIFICATE_CHAIN_FOUND"),
        Sub::RevokedNoPoe => uri!("REVOKED_NO_POE"),
        Sub::RevokedCaNoPoe => uri!("REVOKED_CA_NO_POE"),
        Sub::OutOfBoundsNoPoe => uri!("OUT_OF_BOUNDS_NO_POE"),
        Sub::RevocationOutOfBoundsNoPoe => uri!("REVOCATION_OUT_OF_BOUNDS_NO_POE"),
        Sub::CryptoConstraintsFailureNoPoe => uri!("CRYPTO_CONSTRAINTS_FAILURE_NO_POE"),
        Sub::NoPoe => uri!("NO_POE"),
        Sub::TryLater => uri!("TRY_LATER"),
        Sub::SignedDataNotFound => uri!("SIGNED_DATA_NOT_FOUND"),
        Sub::Custom(_) | Sub::NoCertificateChainFoundNoPoe | Sub::OutOfBoundsNotRevoked => {
            uri!("CUSTOM")
        }
    }
}

/// Revocation reason URI (§4.3.12.6.2), preserving the exact case.
#[must_use]
pub const fn revocation_reason(reason: Reason) -> &'static str {
    match reason {
        Reason::Unspecified => "urn:etsi:019102:revocationReason:unspecified",
        Reason::KeyCompromise => "urn:etsi:019102:revocationReason:keyCompromise",
        Reason::AuthorityCompromise => "urn:etsi:019102:revocationReason:cACompromise",
        Reason::AffiliationChanged => "urn:etsi:019102:revocationReason:affiliationChanged",
        Reason::Superseded => "urn:etsi:019102:revocationReason:superseded",
        Reason::CessationOfOperation => "urn:etsi:019102:revocationReason:cessationOfOperation",
        Reason::CertificateHold => "urn:etsi:019102:revocationReason:certificateHold",
        Reason::RemoveFromCrl => "urn:etsi:019102:revocationReason:removeFromCRL",
        Reason::PrivilegeWithdrawn => "urn:etsi:019102:revocationReason:privilegeWithdrawn",
        Reason::AttributeAuthorityCompromise => "urn:etsi:019102:revocationReason:aACompromise",
    }
}
