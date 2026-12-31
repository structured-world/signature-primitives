//! Validation data are emitted as whole original DER streams. Existing
//! material remains visible in the new revision through its original IDs.
use super::{
    Error, Material, check,
    layout::{Id, Layout},
    point,
};
use crate::{
    date::Date,
    document::Document,
    material::{KindOf, Validation},
    range::RangeSource,
    signature::{Coverage, Signature},
};
use structured_asn1::memory::{OwnedMap, OwnedVec, Work};
use structured_pkix::algorithm::digest::AsnDigest;

/// Optional signature VRI. The caller selects the signed object and supplies
/// the generation label for the material actually used in successful validation.
pub struct Vri<'a, 's, D, G> {
    /// Actual original signature or document timestamp.
    pub signature: Signature<'a, 's, D, G>,
    /// PDF date for the TU entry.
    pub update: &'a [u8],
}

struct Item {
    id: Id,
    kind: KindOf,
    selected: bool,
}

struct Members<'a, W: Work> {
    items: OwnedVec<Item, W>,
    index: OwnedMap<&'a [u8], usize, W>,
}

#[derive(Clone, Copy)]
enum Scope {
    Dss,
    Vri,
}

impl<'s, S: RangeSource> Document<'s, S> {
    /// Add the selected validation set to the current DSS. The optional
    /// signature VRI selects these same streams by their original identities.
    /// A later renewal can add material without replacing earlier revisions.
    pub async fn add_material<'p, P: AsnDigest<'p>, W: Work>(
        &self,
        material: &Material<'_>,
        vri: Option<Vri<'_, 's, S::Document, S::Generation>>,
        provider: &'p P,
        operation: &W,
    ) -> super::Output<S, P::Error> {
        let work = self.session.query(operation);
        check(self, &work)?;
        let revision = self.revisions() - 1;
        let graph = self.graph(revision, &work).await?;
        let root = graph.root();
        let original = self.validation(revision, &work).await?;
        if !original.all_vri_material_in_dss() {
            return Err(Error::Material);
        }
        let selected = if let Some(vri) = vri {
            if !matches!(vri.signature.coverage(), Coverage::Revision(_)) {
                return Err(Error::Placement);
            }
            Date::read(vri.update, point(self), &work)?;
            let container = self
                .container(vri.signature, &work)
                .await
                .map_err(Error::Container)?;
            let name = container
                .vri_name(provider, &work)
                .map_err(Error::Name)?
                .ok_or(Error::Unsupported)?;
            Some((name, vri.update))
        } else {
            None
        };
        let mut layout = Layout::new(self, work, root.identity())?;
        let members = collect(&mut layout, &original, material)?;
        let dss = layout.next()?;
        layout.start(dss)?;
        let previous = root.get(b"DSS", &work)?;
        if let Some(old) = previous {
            layout
                .dictionary(old, &[b"Type", b"Certs", b"CRLs", b"OCSPs", b"VRI"])
                .await?;
        } else {
            layout.put(b"<<")?;
        }
        layout.put(b" /Type /DSS")?;
        write_members(&mut layout, &members, Scope::Dss)?;
        if !original.vri().is_empty() || selected.is_some() {
            layout.put(b" /VRI ")?;
            if let Some(old) = previous
                .and_then(|v| v.get(b"VRI", &work).transpose())
                .transpose()?
            {
                layout.dictionary(old, &[]).await?;
            } else {
                layout.put(b"<<")?;
            }
            write_vri(&mut layout, &original, &members, selected)?;
            layout.put(b" >>")?;
        }
        layout.put(b" >>")?;
        layout.end()?;
        layout.start(root.identity())?;
        layout.dictionary(root, &[b"DSS"]).await?;
        layout.put(b" /DSS ")?;
        layout.reference(dss)?;
        layout.put(b" >>")?;
        layout.end()?;
        layout.close().await?;
        layout.complete(None, None)
    }
}

fn collect<'q, S: RangeSource, P>(
    layout: &mut Layout<'q, '_, S>,
    original: &Validation<'_, S::Document, S::Generation>,
    material: &Material<'_>,
) -> Result<OwnedVec<Item, structured_asn1::memory::Execution<'q>>, Error<S::Error, P>> {
    let work = layout.work;
    let mut members = Members {
        items: work.vector(),
        index: work.map(),
    };
    for entry in original.dss_items() {
        work.charge_work(1)?;
        if entry.kind() != KindOf::Timestamp {
            members
                .index
                .try_insert(entry.as_bytes(), members.items.len())?;
            members.items.try_push(Item {
                id: entry.identity(),
                kind: entry.kind(),
                selected: false,
            })?;
        }
    }
    for cert in material.certificates {
        cert.execution_in(&work)
            .charge_work(cert.as_bytes().len() as u64)?;
        include(layout, &mut members, KindOf::Certificate, cert.as_bytes())?;
    }
    for crl in material.crls {
        crl.execution_in(&work)
            .charge_work(crl.as_bytes().len() as u64)?;
        include(layout, &mut members, KindOf::Crl, crl.as_bytes())?;
    }
    for ocsp in material.ocsp {
        ocsp.execution_in(&work)
            .charge_work(ocsp.as_bytes().len() as u64)?;
        let reader = layout
            .doc
            .session
            .carried(ocsp.as_bytes(), &work)
            .map_err(Error::Encoding)?;
        if ocsp.basic_in(&reader).map_err(Error::Pkix)?.is_none() {
            return Err(Error::Material);
        }
        include(layout, &mut members, KindOf::Ocsp, ocsp.as_bytes())?;
    }
    if material.certificates.is_empty() && material.crls.is_empty() && material.ocsp.is_empty() {
        return Err(Error::Material);
    }
    Ok(members.items)
}

fn include<'a, S: RangeSource, P>(
    layout: &mut Layout<'_, '_, S>,
    members: &mut Members<'a, impl Work>,
    kind: KindOf,
    bytes: &'a [u8],
) -> Result<(), Error<S::Error, P>> {
    if let Some(&index) = members.index.get(&bytes, &layout.work)? {
        let entry = &mut members.items[index];
        if entry.kind != kind {
            return Err(Error::Material);
        }
        entry.selected = true;
        return Ok(());
    }
    let id = layout.next()?;
    layout.start(id)?;
    layout.put(b"<< /Length ")?;
    layout.number(bytes.len() as u64)?;
    layout.put(b" >>\nstream\n")?;
    layout.put(bytes)?;
    layout.put(b"\nendstream")?;
    layout.end()?;
    members.index.try_insert(bytes, members.items.len())?;
    members.items.try_push(Item {
        id,
        kind,
        selected: true,
    })?;
    Ok(())
}

fn write_members<S: RangeSource, P>(
    layout: &mut Layout<'_, '_, S>,
    items: &[Item],
    scope: Scope,
) -> Result<(), Error<S::Error, P>> {
    for (kind, global, local) in [
        (KindOf::Certificate, b"Certs".as_slice(), b"Cert".as_slice()),
        (KindOf::Crl, b"CRLs", b"CRL"),
        (KindOf::Ocsp, b"OCSPs", b"OCSP"),
    ] {
        let mut open = false;
        for item in items {
            layout.work.charge_work(1)?;
            if item.kind != kind || matches!(scope, Scope::Vri) && !item.selected {
                continue;
            }
            if !open {
                layout.put(b" /")?;
                layout.put(match scope {
                    Scope::Dss => global,
                    Scope::Vri => local,
                })?;
                layout.put(b" [")?;
                open = true;
            }
            layout.reference(item.id)?;
            layout.put(b" ")?;
        }
        if open {
            layout.put(b"]")?;
        }
    }
    Ok(())
}

fn write_vri<S: RangeSource, P>(
    layout: &mut Layout<'_, '_, S>,
    original: &Validation<'_, S::Document, S::Generation>,
    items: &[Item],
    selected: Option<(crate::material::vri::Name, &[u8])>,
) -> Result<(), Error<S::Error, P>> {
    if let Some((name, _)) = selected {
        for old in original.vri() {
            layout.work.charge_work(41)?;
            if name.as_bytes() == old.name() {
                return Err(Error::Material);
            }
        }
    }
    if let Some((name, date)) = selected {
        layout.put(b" /")?;
        layout.put(name.as_bytes())?;
        layout.put(b" << /Type /VRI /TU (")?;
        layout.put(date)?;
        layout.put(b")")?;
        write_members(layout, items, Scope::Vri)?;
        layout.put(b" >>")?;
    }
    Ok(())
}
