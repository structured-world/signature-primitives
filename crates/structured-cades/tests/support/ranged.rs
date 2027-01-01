//! A file read in short, suspending ranges, which can change under its reader.
use crate::support::Oracle;
use core::{cell::Cell, future::Future, pin::pin, task::Poll};
use structured_asn1::{
    Reader,
    memory::Work,
    range::{RangeSource, ReadError, Stamp},
    source::Snapshot,
};
use structured_cms::stream::{AsyncSource, Receiver};
use structured_ltv::pki::{self, CheckedPath, PathOutcome};
use structured_pkix::{
    Certificate,
    path::{Anchor, Interval, Policy, ValidationBounds, ValidationContext},
};

pub struct File<'a> {
    pub bytes: &'a [u8],
    /// Octets acquired so far, for counting passes.
    pub acquired: Cell<u64>,
    /// The source becomes another generation once this many octets were read.
    pub change_after: Cell<Option<u64>>,
    generation: Cell<u8>,
}
impl<'a> File<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            acquired: Cell::new(0),
            change_after: Cell::new(None),
            generation: Cell::new(1),
        }
    }
}
impl RangeSource for File<'_> {
    type Document = u8;
    type Generation = u8;
    type Error = &'static str;

    fn stamp(&self) -> Stamp<u8, u8> {
        Stamp {
            snapshot: Snapshot {
                document: 1,
                generation: self.generation.get(),
            },
            length: self.bytes.len() as u64,
        }
    }

    async fn read_at<'q, W: Work + 'q>(
        &'q self,
        offset: u64,
        output: &'q mut [u8],
        _: &'q W,
    ) -> Result<usize, ReadError<&'static str>> {
        let count = output.len().min(7);
        let start = usize::try_from(offset).unwrap();
        output[..count].copy_from_slice(&self.bytes[start..start + count]);
        self.acquired.set(self.acquired.get() + count as u64);
        if self
            .change_after
            .get()
            .is_some_and(|limit| self.acquired.get() >= limit)
        {
            self.generation.set(2);
        }
        suspend().await;
        Ok(count)
    }
}

async fn suspend() {
    let mut waited = false;
    core::future::poll_fn(|_| {
        if core::mem::replace(&mut waited, true) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

/// Detached content arriving in two parts with a suspension between them.
pub struct Suspending<'a>(pub &'a [u8]);
impl AsyncSource for Suspending<'_> {
    type Error = &'static str;
    async fn stream<'q, W: Work + 'q, R: Receiver + 'q>(
        &'q mut self,
        receiver: &'q mut R,
        _: &'q W,
    ) -> Result<(), Self::Error> {
        let (head, tail) = self.0.split_at(self.0.len() / 2);
        receiver.write(head).map_err(|_| "receiver")?;
        suspend().await;
        receiver.write(tail).map_err(|_| "receiver")
    }
}

/// The genuine path of one TSA below its root, over the TSA's whole validity.
pub fn path<'d>(
    tsa: &'d Certificate<'d>,
    root: &'d Certificate<'d>,
    operation: &Reader<'d>,
    oracle: &Oracle,
) -> (CheckedPath<'d>, Interval) {
    let interval = Interval::between(
        tsa.tbs().validity().not_before().seconds(),
        tsa.tbs().validity().not_after().seconds(),
    );
    let context = ValidationContext {
        execution: &operation.execution(),
        interval,
        policy: Policy::default(),
        bounds: ValidationBounds::default(),
        verifier: oracle,
        watch: &(),
        recognizer: &(),
    };
    let PathOutcome::Accepted(path) =
        pki::check_path(&[tsa], Anchor::from_certificate(root), &context).unwrap()
    else {
        panic!("real TSA path");
    };
    (path, interval)
}

/// Polls to completion; every source above suspends and is ready at once.
pub fn finish<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
    }
}
