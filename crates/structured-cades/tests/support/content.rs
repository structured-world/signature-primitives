//! A completed content pass for checks that take its digests.
use super::support::Oracle;
use structured_asn1::{Reader, memory::Work};
use structured_cms::{
    SignedData,
    verify::{ContentDigests, ContentMode, DocumentBatch},
};
use structured_pkix::algorithm::digest::Algorithm;

/// `algorithms` over the carried content, or over `detached` when it is given.
pub fn digests<'a>(
    provider: &'a Oracle,
    message: &'a SignedData<'a>,
    algorithms: &[Algorithm],
    parent: &Reader<'a>,
    detached: Option<&[u8]>,
) -> ContentDigests<'a, Oracle> {
    let batch = DocumentBatch::prepare(
        provider,
        message.metadata(),
        parent.execution().vector().into_owned(),
        algorithms,
        if detached.is_some() {
            ContentMode::Detached
        } else {
            ContentMode::Carried
        },
        parent,
    )
    .unwrap();
    match detached {
        Some(bytes) => batch.run_detached(&mut [bytes]).unwrap().1,
        None => batch.run_carried(message).unwrap().1,
    }
}
