//! Certificate facts for the TS 119 615 tables, without deriving trust
//! from an issuer's statements.

use super::Object;
use structured_asn1::{
    Oid,
    memory::{MemoryError, OwnedVec, Work},
};
use structured_pkix::{Certificate, Error, oid, qualified::QualifiedType, temporal::Instant};

/// Established subscriber facts. An empty OID set means no matching
/// identifiers. The `KeyUsage` extension's absence is distinct from zero bits.
#[derive(Clone, Copy)]
pub struct Facts<'a> {
    /// Original certificate ordinal.
    pub certificate: Object,
    /// Issuer countryName, before the GB and GR substitutions.
    pub country: &'a str,
    /// Original issuance boundary.
    pub not_before: Instant,
    /// Whether the issuer has an organizationName.
    pub organization: bool,
    /// RFC 5280 key usage mask.
    pub key_usage: Option<u16>,
    /// Certificate policies.
    pub policies: &'a [Oid<'a>],
    /// Extended key purposes.
    pub extended_usage: &'a [Oid<'a>],
    /// Subject attribute types.
    pub subject: &'a [Oid<'a>],
    /// `QcCompliance` statement.
    pub compliance: bool,
    /// `QcType` identifiers recognized by the shared PKIX decoder.
    pub types: &'a [QualifiedType],
    /// Number of `QcType` identifiers outside the recognized set.
    pub unrecognized_types: usize,
    /// `QcSSCD` statement.
    pub device: bool,
}

/// Accounted facts read from the original signing certificate.
pub struct CertificateFacts<'a> {
    certificate: Object,
    country: &'a str,
    not_before: Instant,
    organization: bool,
    key_usage: Option<u16>,
    policies: OwnedVec<Oid<'a>>,
    extended_usage: OwnedVec<Oid<'a>>,
    subject: OwnedVec<Oid<'a>>,
    compliance: bool,
    types: OwnedVec<QualifiedType>,
    unrecognized_types: usize,
    device: bool,
}

impl<'a> CertificateFacts<'a> {
    /// Decode the relevant certificate fields once, under the producing
    /// and current execution limits. Missing country is reported as an
    /// empty code, which the national list procedure rejects.
    ///
    /// # Errors
    /// Propagates malformed PKIX evidence or resource refusal.
    pub fn read(
        certificate: Object,
        cert: &'a Certificate<'a>,
        work: &impl Work,
    ) -> Result<Self, Error> {
        let execution = cert.execution_in(work);
        let tbs = cert.tbs();
        let resource = |cause: MemoryError| {
            Error::resource(cause, "trustedList.certificate", cert.span().start)
        };
        let mut countries = tbs.issuer().attributes_of(oid::COUNTRY, &execution);
        let country = match countries.next().transpose()? {
            Some(attribute) => {
                let bytes = attribute.value().contents();
                if bytes.len() == 2 && countries.next().transpose()?.is_none() {
                    core::str::from_utf8(bytes).unwrap_or("")
                } else {
                    ""
                }
            }
            None => "",
        };
        let organization = tbs
            .issuer()
            .attribute(oid::ORGANIZATION, &execution)?
            .is_some();
        let extensions = tbs.extensions();
        let key_usage = extensions.key_usage(&execution)?.map(|usage| {
            let mut mask = 0;
            for index in 0..9 {
                if usage.bits().bit(index) {
                    mask |= 1 << index;
                }
            }
            mask
        });
        let mut policies = execution.vector();
        if let Some(values) = extensions.certificate_policies(&execution)? {
            for policy in values.policies() {
                policies.try_push(policy.policy()).map_err(resource)?;
            }
        }
        let mut extended_usage = execution.vector();
        if let Some(values) = extensions.extended_key_usage(&execution)? {
            extended_usage
                .try_extend_from_slice(values.purposes())
                .map_err(resource)?;
        }
        let mut subject = execution.vector();
        for attribute in tbs.subject().attributes() {
            subject.try_push(attribute.kind()).map_err(resource)?;
        }
        let mut compliance = false;
        let mut device = false;
        let mut types = execution.memory().vector();
        let mut unrecognized_types = 0;
        if let Some(statements) = extensions.qc_statements(&execution)? {
            compliance = statements.claims_compliance(&execution)?;
            device = statements.claims_qualified_device(&execution)?;
            let (recognized, count) = statements.types_with_count(&execution)?;
            unrecognized_types = count - recognized.len();
            types = recognized;
        }
        Ok(Self {
            certificate,
            country,
            not_before: tbs.validity().not_before().instant(),
            organization,
            key_usage,
            policies: policies.into_owned(),
            extended_usage: extended_usage.into_owned(),
            subject: subject.into_owned(),
            compliance,
            types,
            unrecognized_types,
            device,
        })
    }

    /// Borrow the decoded claims without re-reading the certificate.
    #[must_use]
    pub fn facts(&self) -> Facts<'_> {
        Facts {
            certificate: self.certificate,
            country: self.country,
            not_before: self.not_before,
            organization: self.organization,
            key_usage: self.key_usage,
            policies: &self.policies,
            extended_usage: &self.extended_usage,
            subject: &self.subject,
            compliance: self.compliance,
            types: &self.types,
            unrecognized_types: self.unrecognized_types,
            device: self.device,
        }
    }
}
