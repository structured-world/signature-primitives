use crate::{
    Detached, Document, Error, Form, Input, Resolver, octets, produce, verify::CheckedInput,
};
use structured_asn1::{
    Parser,
    memory::{OwnedVec, Work},
};
use structured_base64::STANDARD;

use super::{
    CheckError, CheckResult, Completeness, Level, MaterialKind, Purpose, Services, archive,
    material, properties, report,
};

/// Representation of unsigned values, fixed once the first is written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Incorporation<'a> {
    /// Encode each complete unsigned JSON value as Base64url.
    Base64url,
    /// Write clear JSON and use this named algorithm to canonicalize an
    /// archive timestamp's preceding values.
    Clear(&'a str),
}

/// Original DER validation data to incorporate.
#[derive(Clone, Copy)]
pub struct MaterialInput<'a> {
    /// The original certificate, CRL or OCSP type.
    pub kind: MaterialKind,
    /// Complete original DER bytes.
    pub der: &'a [u8],
}

/// Augmentation target for a single existing signature.
pub struct Augment<'a> {
    /// Original zero-based signature ordinal.
    pub signature: usize,
    /// Target B-T, B-LT or B-LTA. B-LTA appends an archive renewal.
    pub target: Level,
    /// Unsigned value representation.
    pub incorporation: Incorporation<'a>,
    /// Additional in-document material required by the selected policies.
    pub material: &'a [MaterialInput<'a>],
}

/// A checked timestamp issuer layered over the same verification service.
pub trait Augmenter: Services {
    /// Complete DER RFC 3161 token, after transport or request-bound processing.
    type Issued: AsRef<[u8]>;

    /// Request a timestamp over the exact `JAdES` preimage.
    fn issue<W: Work>(
        &mut self,
        purpose: Purpose,
        input: &Input<'_>,
        work: &W,
    ) -> Result<Self::Issued, Self::Error>;
}

/// Add long-term evidence to a chosen signature. Unsigned components are
/// appended in order. Compact input is converted to flattened JSON, retaining
/// the same protected, signature and payload octets. No output escapes if the
/// input fails integrity, material is incomplete, or a new timestamp fails.
pub fn augment<'p, C, R, S, W>(
    document: &Document<'_, W>,
    request: &Augment<'_>,
    certificate: Option<&[u8]>,
    detached: &Detached<'_, R>,
    crypto: &'p C,
    services: &mut S,
) -> CheckResult<OwnedVec<u8, W>, C::Error, R::Error, S::Error>
where
    C: crate::Crypto<'p>,
    R: Resolver,
    S: Augmenter,
    W: Work,
{
    if request.target == Level::B || (request.target == Level::T && !request.material.is_empty()) {
        return Err(Error::Invalid("augmentation target").into());
    }
    let signature = document
        .signature(request.signature)
        .ok_or(Error::Invalid("signature ordinal"))?;
    signature.with_verified(certificate, detached, crypto, |verified, checked| {
        if !verified.valid() {
            return Err(Error::Invalid("original signature integrity").into());
        }
        let work = &document.work;
        let entries = properties::read(signature.entry().unsigned, work)?;
        let base64 = request.incorporation == Incorporation::Base64url;
        if entries
            .first()
            .is_some_and(|entry| entry.encoded() != base64)
        {
            return Err(Error::Invalid("etsiU incorporation").into());
        }
        let staged =
            prepare::<C::Error, R::Error, _, _>(&checked, &entries, request, services, work)?;
        Ok(render(document, request.signature, base64, &staged)?)
    })
}

type Staged<W> = OwnedVec<OwnedVec<u8, W>, W>;

fn prepare<C, A, S: Augmenter, W: Work>(
    checked: &CheckedInput<'_, '_, W>,
    entries: &[properties::Item<'_, W>],
    request: &Augment<'_>,
    services: &mut S,
    work: &W,
) -> CheckResult<Staged<W>, C, A, S::Error> {
    let recipe = archive::Recipe {
        coverage: checked.coverage,
        protected: checked.protected,
        signature: checked.signature,
    };
    let mut facts = report::collect(checked, entries, &recipe, services, work)?;
    if !facts.faults.is_empty() || !facts.archives_ready {
        return Err(Error::Invalid("existing evidence").into());
    }
    let mut staged = work.vector();
    if !facts.signature_time {
        let first = [checked.signature];
        let input = Input::ranges(&first, &[], false, &[]);
        let issued = issue(Purpose::Signature, &input, None, services, work)?;
        facts.record_timestamp(
            Purpose::Signature,
            Some(entries.len()),
            0,
            issued.checked,
            issued.der,
        )?;
        stage(issued.json, request.incorporation, &mut staged, work)?;
    }
    if request.target >= Level::Lt {
        append_material(request, entries.len(), &mut facts, &mut staged, work)?;
        require_material(checked.certificate, &facts, services, work)?;
    }
    if request.target == Level::Lta {
        let canonical = match request.incorporation {
            Incorporation::Clear(id) if !id.is_empty() => Some(id),
            Incorporation::Clear(_) => return Err(Error::Invalid("canonAlg").into()),
            Incorporation::Base64url => None,
        };
        let issued = {
            let tail = archive::Recipe::tail(entries, &staged, canonical, services, work)?;
            recipe.with_archive(&tail, work, |input| {
                issue(Purpose::Archive, input, canonical, services, work)
            })?
        };
        // ETSI TS 119 182-1 §6.3(j), (m): the prefix covers previous actors,
        // and the finished signature must also carry validation data for this TSA.
        let ordinal = entries.len() + staged.len();
        facts.record_timestamp(
            Purpose::Archive,
            Some(ordinal),
            0,
            issued.checked,
            issued.der,
        )?;
        require_material(checked.certificate, &facts, services, work)?;
        stage(issued.json, request.incorporation, &mut staged, work)?;
    }
    Ok(staged)
}

fn require_material<C, A, S: Services, W: Work>(
    signer: &[u8],
    facts: &report::Facts<W>,
    services: &S,
    work: &W,
) -> CheckResult<(), C, A, S::Error> {
    let status = services
        .material(signer, &facts.catalogue, &facts.timestamps, work)
        .map_err(CheckError::Service)?;
    if status.completeness != Completeness::Complete {
        return Err(Error::Missing("validation material").into());
    }
    Ok(())
}

fn stage<W: Work>(
    property: OwnedVec<u8, W>,
    incorporation: Incorporation<'_>,
    staged: &mut OwnedVec<OwnedVec<u8, W>, W>,
    work: &W,
) -> Result<(), Error> {
    let wire = match incorporation {
        Incorporation::Base64url => octets::url(&property, work)?,
        Incorporation::Clear(_) => property,
    };
    staged.try_push(wire)?;
    Ok(())
}

struct Issued<W: Work> {
    json: OwnedVec<u8, W>,
    checked: super::Timestamp,
    der: OwnedVec<u8, W>,
}

fn issue<C, A, S: Augmenter, W: Work>(
    purpose: Purpose,
    input: &Input<'_>,
    canonical: Option<&str>,
    services: &mut S,
    work: &W,
) -> CheckResult<Issued<W>, C, A, S::Error> {
    let token = services
        .issue(purpose, input, work)
        .map_err(CheckError::Service)?;
    let der = token.as_ref();
    let checked = archive::check_der(der, purpose, input, services, work)?;
    if !checked.integrity || (purpose == Purpose::Signature && !checked.in_signer_validity) {
        return Err(Error::Invalid("issued timestamp").into());
    }
    let mut output = work.vector();
    output.try_extend_from_slice(match purpose {
        Purpose::Signature => b"{\"sigTst\":{",
        Purpose::Archive => b"{\"arcTst\":{",
        Purpose::Content => return Err(Error::Invalid("protected timestamp augmentation").into()),
    })?;
    if let Some(id) = canonical {
        output.try_extend_from_slice(b"\"canonAlg\":")?;
        produce::quote(id.as_bytes(), &mut output, work)?;
        output.try_push(b',')?;
    }
    output.try_extend_from_slice(b"\"tstTokens\":[{\"val\":")?;
    write_binary(der, &mut output, work)?;
    output.try_extend_from_slice(b"}]}}")?;
    let mut retained = work.vector();
    retained.try_extend_from_slice(der)?;
    Ok(Issued {
        json: output,
        checked,
        der: retained,
    })
}

fn append_material<W: Work>(
    request: &Augment<'_>,
    existing: usize,
    facts: &mut report::Facts<W>,
    staged: &mut OwnedVec<OwnedVec<u8, W>, W>,
    work: &W,
) -> Result<(), Error> {
    if request.material.is_empty() {
        return Ok(());
    }
    let parser = Parser::der(work.memory().clone());
    let ordinal = existing + staged.len();
    for data in request.material {
        material::check_der(data.der, data.kind, &parser, work)?;
        let mut bytes = work.vector();
        bytes.try_extend_from_slice(data.der)?;
        facts
            .catalogue
            .try_push(material::retained(data.kind, ordinal, bytes))?;
    }
    let mut property = work.vector();
    property.try_extend_from_slice(b"{\"anyValData\":{")?;
    let field = emit_group(
        b"\"xVals\":[",
        MaterialKind::Certificate,
        request.material,
        &mut property,
        work,
    )?;
    if request.material.iter().any(|entry| {
        matches!(
            entry.kind,
            MaterialKind::AttributeCertificate | MaterialKind::Timestamp
        )
    }) {
        return Err(Error::Invalid("anyValData certificate type"));
    }
    if request
        .material
        .iter()
        .any(|entry| matches!(entry.kind, MaterialKind::Crl | MaterialKind::Ocsp))
    {
        if field {
            property.try_push(b',')?;
        }
        property.try_extend_from_slice(b"\"rVals\":{")?;
        let wrote_crl = emit_group(
            b"\"crlVals\":[",
            MaterialKind::Crl,
            request.material,
            &mut property,
            work,
        )?;
        let has_ocsp = request
            .material
            .iter()
            .any(|entry| entry.kind == MaterialKind::Ocsp);
        if wrote_crl && has_ocsp {
            property.try_push(b',')?;
        }
        emit_group(
            b"\"ocspVals\":[",
            MaterialKind::Ocsp,
            request.material,
            &mut property,
            work,
        )?;
        property.try_push(b'}')?;
    }
    property.try_extend_from_slice(b"}}")?;
    stage(property, request.incorporation, staged, work)
}

fn emit_group<W: Work>(
    header: &[u8],
    kind: MaterialKind,
    entries: &[MaterialInput<'_>],
    out: &mut OwnedVec<u8, W>,
    work: &W,
) -> Result<bool, Error> {
    work.charge_work(entries.len() as u64)?;
    let mut emitted = false;
    for entry in entries.iter().filter(|item| item.kind == kind) {
        if emitted {
            out.try_push(b',')?;
        } else {
            out.try_extend_from_slice(header)?;
        }
        if kind == MaterialKind::Certificate {
            out.try_extend_from_slice(b"{\"x509Cert\":")?;
        }
        out.try_extend_from_slice(b"{\"val\":")?;
        write_binary(entry.der, out, work)?;
        out.try_push(b'}')?;
        if kind == MaterialKind::Certificate {
            out.try_push(b'}')?;
        }
        emitted = true;
    }
    if emitted {
        out.try_push(b']')?;
    }
    Ok(emitted)
}

fn write_binary<W: Work>(der: &[u8], out: &mut OwnedVec<u8, W>, work: &W) -> Result<(), Error> {
    work.charge_work(der.len() as u64)?;
    out.try_push(b'"')?;
    let mut buffer = [0; 1024];
    for chunk in der.chunks(768) {
        let len = STANDARD
            .encode_slice(chunk, &mut buffer)
            .expect("exact Base64 buffer width");
        out.try_extend_from_slice(&buffer[..len])?;
    }
    out.try_push(b'"')?;
    Ok(())
}

fn render<W: Work>(
    document: &Document<'_, W>,
    selected: usize,
    base64: bool,
    additions: &[OwnedVec<u8, W>],
) -> Result<OwnedVec<u8, W>, Error> {
    let work = &document.work;
    let form = if document.form() == Form::Compact {
        Form::Flattened
    } else {
        document.form()
    };
    let payload = produce::payload_text(document.data, work)?;
    let mut output = work.vector();
    produce::json_start(
        form,
        payload.as_ref().map(crate::json::Text::bytes),
        &mut output,
        work,
    )?;
    for (index, entry) in document.entries.iter().enumerate() {
        let protected = entry.protected.text(work)?;
        let signed = entry.signature.text(work)?;
        produce::json_entry_start(form, index, &mut output)?;
        produce::json_signature(protected.bytes(), signed.bytes(), &mut output, work)?;
        let new_values = if index == selected { additions } else { &[] };
        if entry.unsigned.is_some() || !new_values.is_empty() {
            output.try_extend_from_slice(b",\"header\":{\"etsiU\":")?;
            if let Some(old) = entry.unsigned {
                output.try_extend_from_slice(&old.as_bytes()[..old.len() - 1])?;
                if !new_values.is_empty() {
                    output.try_push(b',')?;
                }
            } else {
                output.try_push(b'[')?;
            }
            for (position, value) in new_values.iter().enumerate() {
                if position != 0 {
                    output.try_push(b',')?;
                }
                if base64 {
                    produce::quote(value, &mut output, work)?;
                } else {
                    output.try_extend_from_slice(value)?;
                }
            }
            output.try_extend_from_slice(b"]}")?;
        }
        produce::json_entry_end(form, &mut output)?;
    }
    produce::json_end(form, &mut output)?;
    Ok(output)
}
