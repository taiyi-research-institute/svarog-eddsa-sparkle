//! Receive limits shared by the protocol and its underlying transport.

mod legacy;
pub(crate) use legacy::Legacy;

use crate::wire_pickle::{self, Limits};
use curve_abstract::TrMessenger;
use serde::{Serialize, de::DeserializeOwned};
use std::io::{self, BufRead, Read};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

/// A transport that can enforce receive limits at the first untrusted byte boundary.
///
/// Register the frame for the same address as a normal receive. During exchange,
/// bound the outer transport framing as well as the encoded value: check lengths
/// before reserving storage, count bytes as they arrive, and enforce the shared
/// round allowance across all pending addresses. Bound error bodies and framing
/// metadata too. Do not collect an unbounded response or deserialize it into
/// staging objects before applying these limits.
///
/// Hand the exact encoded value to [`ReceiveFrame::read_from`] once. Propagate
/// any error from that method, and complete every registered frame before
/// reporting a successful exchange.
pub trait BoundedMessenger: Send {
    /// Transport used for sending and completing an exchange.
    type Transport: TrMessenger;
    fn transport(&mut self) -> &mut Self::Transport;

    fn register_recv_frame(
        &mut self,
        frame: ReceiveFrame,
        sid: &str,
        topic: &str,
        src: usize,
        dst: usize,
        seq: usize,
    ) -> &mut Self;
}

/// Add bounded receive registration to an existing messenger. The callback must
/// enforce the same transport contract as [`BoundedMessenger`].
pub fn with_bounded_receives<M, F>(
    messenger: M,
    register: F,
) -> impl BoundedMessenger<Transport = M>
where
    M: TrMessenger,
    F: FnMut(&mut M, ReceiveFrame, &str, &str, usize, usize, usize) + Send,
{
    struct Adapter<M, F>(M, F);
    impl<M, F> BoundedMessenger for Adapter<M, F>
    where
        M: TrMessenger,
        F: FnMut(&mut M, ReceiveFrame, &str, &str, usize, usize, usize) + Send,
    {
        type Transport = M;
        fn transport(&mut self) -> &mut M {
            &mut self.0
        }
        fn register_recv_frame(
            &mut self,
            frame: ReceiveFrame,
            sid: &str,
            topic: &str,
            src: usize,
            dst: usize,
            seq: usize,
        ) -> &mut Self {
            (self.1)(&mut self.0, frame, sid, topic, src, dst, seq);
            self
        }
    }
    Adapter(messenger, register)
}

struct BudgetState {
    remaining: AtomicUsize,
    failed: AtomicBool,
}

impl BudgetState {
    fn check(&self) -> io::Result<()> {
        if self.failed.load(Ordering::Acquire) {
            return Err(io::Error::other("receive round has failed"));
        }
        Ok(())
    }

    fn run(
        &self,
        max: usize,
        encoded_len: io::Result<usize>,
        deliver: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        self.check()?;
        let result = encoded_len.and_then(|len| {
            if len > max {
                return Err(invalid("receive frame exceeds byte limit"));
            }
            self.remaining
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |remaining| {
                    remaining.checked_sub(len)
                })
                .map_err(|_| invalid("receive round exceeds byte limit"))?;
            deliver()
        });
        if result.is_err() {
            self.failed.store(true, Ordering::Release);
        }
        result
    }
}

#[derive(Clone)]
pub(crate) struct RoundBudget(Arc<BudgetState>);

impl RoundBudget {
    pub(crate) fn new(bytes: usize) -> Self {
        Self(Arc::new(BudgetState {
            remaining: AtomicUsize::new(bytes),
            failed: AtomicBool::new(false),
        }))
    }

    fn slot<T: Send + Sync + 'static>(
        &self,
    ) -> (
        impl FnOnce(T) -> io::Result<()> + Send + 'static,
        FrameSlot<T>,
    ) {
        let value = Arc::new(OnceLock::new());
        let destination = Arc::clone(&value);
        (
            move |value| {
                destination
                    .set(value)
                    .map_err(|_| invalid("duplicate frame"))
            },
            FrameSlot {
                value,
                round: self.0.clone(),
            },
        )
    }

    pub(crate) fn typed_frame<W, T: Send + Sync + 'static>(
        &self,
        limits: Limits,
        decode: impl FnOnce(W) -> io::Result<T> + Send + 'static,
    ) -> (TypedFrame<W>, FrameSlot<T>) {
        let (store, slot) = self.slot();
        let frame = TypedFrame {
            limits,
            round: self.clone(),
            deliver: Box::new(move |wire| store(decode(wire)?)),
        };
        (frame, slot)
    }

    fn receiver(
        &self,
        max_bytes: usize,
        decode: impl FnOnce(&mut dyn BufRead, usize) -> io::Result<()> + Send + 'static,
    ) -> ReceiveFrame {
        ReceiveFrame {
            max_bytes,
            round: self.0.clone(),
            decode: Box::new(decode),
        }
    }

    #[cfg(test)]
    fn frame<T: Send + Sync + 'static>(
        &self,
        max_bytes: usize,
        decode: impl FnOnce(&mut dyn BufRead, usize) -> io::Result<T> + Send + 'static,
    ) -> (ReceiveFrame, FrameSlot<T>) {
        let (store, slot) = self.slot();
        (
            self.receiver(max_bytes, move |input, len| store(decode(input, len)?)),
            slot,
        )
    }
}

// Only the two outer wire types (Noise bytes and encrypted fragment lists)
// cross the transport boundary. Inner protocol values share one decoder.
pub(crate) trait WireValue:
    Default + Serialize + DeserializeOwned + Clone + Send + Sync + 'static
{
}
impl<T: Default + Serialize + DeserializeOwned + Clone + Send + Sync + 'static> WireValue for T {}

pub(crate) struct TypedFrame<W> {
    limits: Limits,
    round: RoundBudget,
    deliver: Box<dyn FnOnce(W) -> io::Result<()> + Send>,
}

pub(crate) trait FrameTransport: Send {
    type Carrier: TrMessenger;
    fn carrier(&mut self) -> &mut Self::Carrier;
    fn register_typed<W: WireValue>(
        &mut self,
        frame: TypedFrame<W>,
        sid: &str,
        topic: &str,
        src: usize,
        dst: usize,
        seq: usize,
    );
    async fn exchange_frames(&mut self) -> io::Result<()>;
}

impl<M: BoundedMessenger> FrameTransport for M {
    type Carrier = M::Transport;

    fn carrier(&mut self) -> &mut Self::Carrier {
        self.transport()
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
        let TypedFrame {
            limits,
            round,
            deliver,
        } = frame;
        let raw = round.receiver(limits.bytes, move |reader, len| {
            let wire = wire_pickle::decode(
                reader,
                Limits {
                    bytes: len,
                    ..limits
                },
            )?;
            deliver(wire)
        });
        self.register_recv_frame(raw, sid, topic, src, dst, seq);
    }

    async fn exchange_frames(&mut self) -> io::Result<()> {
        self.transport().exchange().await.map_err(io::Error::other)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

type DecodeFrame = Box<dyn FnOnce(&mut dyn BufRead, usize) -> io::Result<()> + Send>;

/// One expected value on the wire, with limits for this frame and its round.
pub struct ReceiveFrame {
    max_bytes: usize,
    round: Arc<BudgetState>,
    decode: DecodeFrame,
}

impl ReceiveFrame {
    /// Maximum encoded bytes for this frame, excluding the transport's own wrapper.
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Shared remaining allowance. This snapshot does not reserve bytes.
    pub fn remaining_round_bytes(&self) -> usize {
        self.round.remaining.load(Ordering::Relaxed)
    }

    /// Reserve the exact encoded length before reading or decoding any payload.
    ///
    /// The reader must end at this frame's actual boundary. For example, use a
    /// bounded body reader for a single value. A shared connection must first
    /// delimit its current frame so the EOF check cannot read into the next one.
    /// A failed frame invalidates the round and its previously completed slots.
    pub fn read_from(self, encoded_len: usize, mut input: impl BufRead) -> io::Result<()> {
        self.round.run(self.max_bytes, Ok(encoded_len), || {
            let mut limited = (&mut input).take(encoded_len as u64);
            (self.decode)(&mut limited, encoded_len)?;
            if limited.limit() != 0 {
                if limited.fill_buf()?.is_empty() {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                return Err(invalid("decoder left unread bytes in frame"));
            }
            if !input.fill_buf()?.is_empty() {
                return Err(invalid("frame exceeds its declared length"));
            }
            Ok(())
        })
    }
}

pub(crate) struct FrameSlot<T> {
    value: Arc<OnceLock<T>>,
    round: Arc<BudgetState>,
}

impl<T> FrameSlot<T> {
    #[cfg(test)]
    pub(crate) fn get(&self) -> io::Result<&T> {
        self.round.check()?;
        self.value
            .get()
            .ok_or_else(|| invalid("missing receive frame"))
    }

    pub(crate) fn take(self) -> io::Result<T> {
        self.round.check()?;
        Arc::try_unwrap(self.value)
            .ok()
            .and_then(OnceLock::into_inner)
            .ok_or_else(|| invalid("missing receive frame"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(input: &mut dyn BufRead, _: usize) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        input.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    struct NeverRead;
    impl Read for NeverRead {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("read an over-budget frame")
        }
    }
    impl BufRead for NeverRead {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            panic!("buffered an over-budget frame")
        }
        fn consume(&mut self, _: usize) {
            panic!("consumed an over-budget frame")
        }
    }

    #[test]
    fn frame_and_round_limits_apply_before_reading() {
        let round = RoundBudget::new(4);
        let (frame, slot) = round.frame(2, |_, _| -> io::Result<()> { panic!("decoded") });
        assert!(frame.read_from(3, NeverRead).is_err());
        assert!(slot.take().is_err());

        let round = RoundBudget::new(4);
        let (first, complete) = round.frame(3, bytes);
        let (second, pending) = round.frame(3, |_, _| -> io::Result<()> { panic!("decoded") });
        first.read_from(3, &b"abc"[..]).unwrap();
        assert_eq!(second.max_bytes(), 3);
        assert_eq!(second.remaining_round_bytes(), 1);
        assert!(second.read_from(2, NeverRead).is_err());
        assert!(pending.take().is_err());
        assert!(complete.get().is_err());
    }

    #[test]
    fn exact_boundaries_and_missing_frames() {
        let round = RoundBudget::new(4);
        let (a, first) = round.frame(2, bytes);
        let (b, second) = round.frame(2, bytes);
        assert!(first.get().is_err());
        a.read_from(2, &b"ab"[..]).unwrap();
        assert_eq!(first.get().unwrap(), b"ab");
        b.read_from(2, &b"cd"[..]).unwrap();
        assert_eq!(first.take().unwrap(), b"ab");
        assert_eq!(second.take().unwrap(), b"cd");
        let (empty, slot) = round.frame(0, bytes);
        empty.read_from(0, &[][..]).unwrap();
        assert!(slot.take().unwrap().is_empty());
        let (_unread, missing) = round.frame(1, bytes);
        assert!(missing.take().is_err());
    }

    #[test]
    fn declared_length_and_decoder_must_match_the_frame() {
        for (body, expected) in [
            (&b"a"[..], io::ErrorKind::UnexpectedEof),
            (&b"abc"[..], io::ErrorKind::InvalidData),
        ] {
            let (frame, slot) = RoundBudget::new(2).frame(2, bytes);
            assert_eq!(frame.read_from(2, body).unwrap_err().kind(), expected);
            assert!(slot.get().is_err());
        }
        let (frame, slot) = RoundBudget::new(2).frame(2, |_, _| Ok(()));
        assert!(frame.read_from(2, &b"ab"[..]).is_err());
        assert!(slot.get().is_err());
    }

    #[test]
    fn concurrent_receivers_share_one_allowance() {
        let round = RoundBudget::new(2);
        let (first, _) = round.frame(2, bytes);
        let (second, _) = round.frame(2, bytes);
        let gate = std::sync::Barrier::new(2);
        let completed = std::thread::scope(|scope| {
            let run = |frame: ReceiveFrame| {
                gate.wait();
                frame.read_from(2, &b"ok"[..]).is_ok()
            };
            let a = scope.spawn(move || run(first));
            let b = scope.spawn(move || run(second));
            usize::from(a.join().unwrap()) + usize::from(b.join().unwrap())
        });
        assert_eq!(completed, 1);
    }
}
