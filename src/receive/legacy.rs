//! Adapt the original typed receive API. An existing messenger owns the network
//! boundary and must limit its own input before buffering or deserialization.

use super::{FrameTransport, TypedFrame, WireValue, invalid};
use curve_abstract::TrMessenger;
use serde::Serialize;
use std::io::{self, Write};

pub(crate) struct Legacy<M> {
    // A transport may still reference the boxes when an exchange is cancelled
    // or returns an error. Drop it before releasing the registered storage.
    transport: M,
    pending: Vec<Box<dyn FnOnce() -> io::Result<()> + Send>>,
}

impl<M> Legacy<M> {
    pub(crate) fn new(transport: M) -> Self {
        Self {
            transport,
            pending: Vec::new(),
        }
    }
}

// The typed API returns values without their original encoding. Count their
// canonical pickle size without allocating another copy of their ciphertext.
fn encoded_len(value: &impl Serialize, limit: usize) -> io::Result<usize> {
    struct Counter {
        bytes: usize,
        limit: usize,
    }
    impl Write for Counter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.len() > self.limit - self.bytes {
                return Err(invalid("receive frame exceeds byte limit"));
            }
            self.bytes += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter { bytes: 0, limit };
    serde_pickle::to_writer(&mut counter, value, Default::default()).map_err(io::Error::other)?;
    Ok(counter.bytes)
}

impl<M: TrMessenger> FrameTransport for Legacy<M> {
    type Carrier = M;
    fn carrier(&mut self) -> &mut M {
        &mut self.transport
    }

    fn register_typed<W: WireValue>(
        &mut self,
        frame: TypedFrame<W>,
        sid: &str,
        topic: &str,
        src: usize,
        dst: usize,
        seq: usize,
    ) {
        // Register the same concrete type the peer sends. Empty handshake
        // bytes and an empty fragment list both fail protocol validation.
        let mut wire = Box::<W>::default();
        self.transport
            .register_recv(wire.as_mut(), sid, topic, src, dst, seq);
        self.pending.push(Box::new(move || {
            let size = encoded_len(&*wire, frame.limits.bytes);
            frame
                .round
                .0
                .run(frame.limits.bytes, size, || (frame.deliver)(*wire))
        }));
    }

    async fn exchange_frames(&mut self) -> io::Result<()> {
        self.transport.exchange().await.map_err(io::Error::other)?;
        for deliver in self.pending.drain(..) {
            deliver()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{receive::RoundBudget, toy_messenger::ToyMessenger, wire_pickle::Limits};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[tokio::test]
    async fn rejected_typed_receive_invalidates_previously_validated_slots() {
        let first = vec![1u8; 8];
        let second = vec![2u8; 12];
        let wire_size = |value: &Vec<u8>| {
            serde_pickle::to_vec(value, Default::default())
                .unwrap()
                .len()
        };
        let a = wire_size(&first);
        let b = wire_size(&second);
        for (frame_limit, round_limit, error) in [
            (b - 1, a + b, "receive frame exceeds byte limit"),
            (b, a + b - 1, "receive round exceeds byte limit"),
        ] {
            let mut messenger = Legacy::new(ToyMessenger::new(Default::default()));
            let validated = Arc::new(AtomicUsize::new(0));
            let budget = RoundBudget::new(round_limit);
            let mut slots = Vec::new();
            for (seq, payload) in [&first, &second].into_iter().enumerate() {
                messenger
                    .carrier()
                    .register_send(payload, "session", "message", 1, 2, seq);
                let validated = validated.clone();
                let (frame, slot) = budget.typed_frame(
                    Limits {
                        bytes: frame_limit,
                        records: 20,
                        depth: 1,
                        scratch: 0,
                    },
                    move |bytes: Vec<u8>| {
                        validated.fetch_add(1, Ordering::Relaxed);
                        Ok(bytes)
                    },
                );
                messenger.register_typed(frame, "session", "message", 1, 2, seq);
                slots.push(slot);
            }
            let rejection = messenger.exchange_frames().await.unwrap_err().to_string();
            assert!(rejection.contains(error), "{rejection}");
            assert_eq!(validated.load(Ordering::Relaxed), 1);
            assert!(slots.into_iter().all(|slot| slot.take().is_err()));
        }
    }
}
