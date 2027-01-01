//! A file read in short, suspending ranges, which can change under its reader.
use core::{cell::Cell, future::Future, pin::pin, task::Poll};
use structured_asn1::{
    memory::Work,
    range::{RangeSource, ReadError, Stamp},
    source::Snapshot,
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
        let mut waited = false;
        core::future::poll_fn(|_| {
            if core::mem::replace(&mut waited, true) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        Ok(count)
    }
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
