//! Assemble a new envelope around original signed fields and evidence.

use super::{
    der::{self, Field},
    envelope,
};
use crate::{Error, ErrorCode, SignedData, oid, signer::SignerInfo};
use structured_asn1::{
    Encoding, Reader,
    memory::{MemoryError, OwnedVec, Work},
};
use structured_pkix::{Certificate, crl::CertificateList, ocsp::ResponseBytes};

const FIELD: &str = "signedData.augmentation";

/// The caller's selected validation material. The caller establishes the
/// complete validation set, including any base and delta CRLs needed together.
#[derive(Default)]
pub struct Material<'a> {
    /// Certificates used to validate all relevant participants.
    pub certificates: &'a [Certificate<'a>],
    /// Original complete and delta CRLs.
    pub crls: &'a [CertificateList<'a>],
    /// Whole successful OCSP responses, including the response envelope.
    pub ocsp: &'a [ResponseBytes<'a>],
}

/// An original message and its selected signer, bound to the producing reader.
#[derive(Clone, Copy)]
pub struct Augmentation<'m, 'a> {
    pub(super) message: &'m SignedData<'a>,
    pub(super) signer: &'m SignerInfo<'a>,
    pub(super) parent: &'m Reader<'a>,
}

impl<'m, 'a> Augmentation<'m, 'a> {
    /// Select one actual signer. Preserve every other `SignerInfo` unmodified.
    pub fn new(
        message: &'m SignedData<'a>,
        signer: &'m SignerInfo<'a>,
        parent: &'m Reader<'a>,
    ) -> crate::Result<Self> {
        message.require_session(parent, FIELD)?;
        message.require_signer(signer, FIELD)?;
        parent
            .execution()
            .charge_work(1)
            .map_err(|e| Error::resource(e, FIELD, signer.span().start))?;
        if !message.faults().is_empty()
            || !signer.faults().is_empty()
            || signer.signed_attributes().is_none()
        {
            return Err(Error::schema(
                ErrorCode::MalformedValue,
                FIELD,
                signer.span().start,
            ));
        }
        Ok(Self {
            message,
            signer,
            parent,
        })
    }

    /// Append the supplied root validation material, using RFC 5940 §3 for
    /// OCSP. Preserve original multiplicities and omit redundant additions.
    /// The caller must establish
    /// that root material may be modified under its selected archive profile.
    pub fn with_material(self, material: &Material<'_>) -> crate::Result<OwnedVec<u8>> {
        let execution = self.parent.execution();
        let at = self.message.span().start;
        let failure = |reason| Error::resource(reason, FIELD, at);
        let mut certs = execution.vector();
        let mut wrapped = execution.vector();
        let mut revocations = execution.vector();
        let count = der::add(
            self.message.certificate_choices().len(),
            material.certificates.len(),
        )
        .map_err(failure)?;
        certs.try_reserve_exact(count).map_err(failure)?;
        for choice in self.message.certificate_choices() {
            certs
                .try_push((choice.bytes(self.message.metadata()), false))
                .map_err(failure)?;
        }
        for cert in material.certificates {
            cert.execution_in(&execution)
                .charge_work(cert.as_bytes().len() as u64)
                .map_err(failure)?;
            certs.try_push((cert.as_bytes(), true)).map_err(failure)?;
        }
        let count = der::add(self.message.revocations().len(), material.crls.len())
            .and_then(|n| der::add(n, material.ocsp.len()))
            .map_err(failure)?;
        revocations.try_reserve_exact(count).map_err(failure)?;
        for element in self.message.revocations() {
            revocations
                .try_push((element.as_bytes(), false))
                .map_err(failure)?;
        }
        for crl in material.crls {
            crl.execution_in(&execution)
                .charge_work(crl.as_bytes().len() as u64)
                .map_err(failure)?;
            revocations
                .try_push((crl.as_bytes(), true))
                .map_err(failure)?;
        }
        wrapped
            .try_reserve_exact(material.ocsp.len())
            .map_err(failure)?;
        for response in material.ocsp {
            response
                .execution_in(&execution)
                .charge_work(response.as_bytes().len() as u64)
                .map_err(failure)?;
            if response
                .basic_in(self.parent)
                .map_err(Error::pkix)?
                .is_none()
            {
                return Err(Error::schema(
                    ErrorCode::MalformedValue,
                    FIELD,
                    response.span().start,
                ));
            }
            let fields = [
                Field::bytes(6, oid::OCSP_RESPONSE.as_bytes()),
                Field::raw(response.as_bytes()),
            ];
            let encoded = Field::fields(0xa1, &fields)
                .and_then(|f| f.encode(&execution))
                .map_err(failure)?;
            wrapped.try_push(encoded).map_err(failure)?;
        }
        for response in &wrapped {
            revocations
                .try_push((&response[..], true))
                .map_err(failure)?;
        }
        let certs = unique(&mut certs, &execution).map_err(failure)?;
        let revocations = unique(&mut revocations, &execution).map_err(failure)?;
        let version = if material.ocsp.is_empty() {
            self.message.version()
        } else {
            5
        };
        let certs = optional(0xa0, &certs, &execution).map_err(failure)?;
        let revocations = optional(0xa1, &revocations, &execution).map_err(failure)?;
        self.emit(
            version,
            certs,
            revocations,
            Field::raw(self.message.signer_set_element().as_bytes()),
        )
    }

    pub(super) fn append(self, attribute: &[u8]) -> crate::Result<OwnedVec<u8>> {
        let work = self.parent.execution();
        let fail = |reason| Error::resource(reason, FIELD, self.signer.span().start);
        let mut values = work.vector();
        if let Some(set) = self.signer.unsigned_attributes() {
            values
                .try_reserve_exact(der::add(set.items().len(), 1).map_err(fail)?)
                .map_err(fail)?;
            for item in set.items() {
                values.try_push(item.as_bytes()).map_err(fail)?;
            }
        }
        values.try_push(attribute).map_err(fail)?;
        if self.signer.encoding() == Encoding::Der {
            der::order(&mut values, &work).map_err(fail)?;
        }
        let fields = [
            Field::raw(self.signer.signed_fields()),
            Field::set(0xa1, &values, &work).map_err(fail)?,
        ];
        let updated = Field::fields(0x30, &fields).map_err(fail)?;
        let certs = Field::raw(self.message.certificate_encoding().unwrap_or_default());
        let revocations = Field::raw(self.message.revocation_encoding().unwrap_or_default());
        if self.message.signers().len() == 1 {
            let single = [updated];
            return self.emit(
                self.message.version(),
                certs,
                revocations,
                Field::fields(0x31, &single).map_err(fail)?,
            );
        }
        let updated = updated.encode(&work).map_err(fail)?;
        let mut signers = work.vector();
        signers
            .try_reserve_exact(self.message.signers().len())
            .map_err(fail)?;
        for signer in self.message.signers() {
            signers
                .try_push(if core::ptr::eq(signer, self.signer) {
                    &updated[..]
                } else {
                    signer.as_bytes()
                })
                .map_err(fail)?;
        }
        if self.parent.encoding().is_der() {
            der::order(&mut signers, &work).map_err(fail)?;
        }
        self.emit(
            self.message.version(),
            certs,
            revocations,
            Field::set(0x31, &signers, &work).map_err(fail)?,
        )
    }

    fn emit(
        self,
        version: u64,
        certs: Field<'_>,
        revocations: Field<'_>,
        signers: Field<'_>,
    ) -> crate::Result<OwnedVec<u8>> {
        let work = self.parent.execution();
        let fail = |reason| Error::resource(reason, FIELD, self.message.span().start);
        let version = [
            2,
            1,
            u8::try_from(version).map_err(|_| {
                Error::schema(
                    ErrorCode::UnsupportedVersion,
                    FIELD,
                    self.message.span().start,
                )
            })?,
        ];
        let parts = [
            Field::raw(&version),
            Field::raw(self.message.algorithm_set_encoding()),
            Field::raw(self.message.encap_content_encoding()),
            certs,
            revocations,
            signers,
        ];
        envelope(&parts, |root| root.encode(&work))
            .map(OwnedVec::into_owned)
            .map_err(fail)
    }
}

fn optional<'a, W: Work>(
    tag: u8,
    values: &'a [&'a [u8]],
    work: &W,
) -> Result<Field<'a>, MemoryError> {
    if values.is_empty() {
        return Ok(Field::raw(&[]));
    }
    Field::set(tag, values, work)
}

fn unique<'a, W: Work>(
    items: &mut OwnedVec<(&'a [u8], bool), W>,
    work: &W,
) -> Result<OwnedVec<&'a [u8], W>, MemoryError> {
    // Original entries sort before additions with the same encoding. Removing
    // even one original occurrence would invalidate its archive index.
    items
        .try_sort_unstable_by(|a, b| {
            work.charge_work(1 + a.0.len().min(b.0.len()) as u64)?;
            Ok::<_, MemoryError>(a.cmp(b))
        })
        .map_err(MemoryError::from)?;
    let mut result = work.vector::<&[u8]>();
    result.try_reserve_exact(items.len())?;
    for &(bytes, added) in items.iter() {
        if added && let Some(previous) = result.last() {
            work.charge_work(1 + bytes.len().min(previous.len()) as u64)?;
            if *previous == bytes {
                continue;
            }
        }
        result.try_push(bytes)?;
    }
    Ok(result)
}
