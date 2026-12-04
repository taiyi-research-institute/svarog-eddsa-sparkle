//! Session-local encryption for point-to-point messages.
//!
//! Noise NN protects against passive observation only: peers are not
//! authenticated and an active intermediary can impersonate either side.
//! Broadcast messages are encrypted separately for each recipient, but this
//! does not guarantee broadcast agreement against an active adversary.
//! The existing `TrMessenger` API does not tie receive destinations to the
//! exchange lifetime; this private adapter inherits that limitation. Its only
//! callers must keep every registered destination alive until exchange returns.

mod frame_limits;

use crate::BoundedMessenger;
use crate::plaintext::Plaintext;
use crate::receive::RoundBudget;
use crate::wire_pickle::{self, Limits};
use curve_abstract::TrMessenger;
use frame_limits::{frame_limits, handshake_limits};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    io::{self, BufRead, Cursor, Read},
    sync::{Arc, Mutex},
};

// NN uses no static identity keys, so neither peer is authenticated.
// 25519 provides ephemeral X25519 key exchange; AESGCM encrypts messages;
// SHA256 provides the hash and key derivation used by Noise.
const PATTERN: &str = "Noise_NN_25519_AESGCM_SHA256";
const HANDSHAKE_1: &str = "__svarog_secure_nn_1";
const HANDSHAKE_2: &str = "__svarog_secure_nn_2";
const CHUNK: usize = 48 * 1024;
// Leave room below the relay's request limit for framing and metadata.
const MAX_MESSAGE: usize = 120 * 1024 * 1024;
const MAX_WIRE: usize = 124 * 1024 * 1024;
const MAX_CIPHERTEXT: usize = 65535;

// One Payload contains only routing metadata and one data chunk.
const ENVELOPE_LIMITS: Limits = Limits {
    bytes: MAX_CIPHERTEXT,
    records: 64,
    depth: 4,
    scratch: 256 * 1024,
};
const MESSAGE_LIMITS: Limits = Limits {
    bytes: MAX_MESSAGE,
    records: 32 * 1024 * 1024,
    depth: 64,
    scratch: 2 * 1024 * 1024,
};

#[derive(Debug)]
pub(crate) struct SecureError(String);
impl std::fmt::Display for SecureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for SecureError {}
fn err(e: impl std::fmt::Display) -> SecureError {
    SecureError(e.to_string())
}

#[derive(Clone, Serialize, Deserialize)]
struct Fragment {
    nonce: u64,
    #[serde(with = "serde_bytes")]
    ciphertext: Vec<u8>,
}
#[derive(Clone, Serialize, Deserialize)]
struct WireMessage {
    fragments: Vec<Fragment>,
}
#[derive(Serialize, Deserialize)]
struct Payload<D> {
    sid: String,
    topic: String,
    src: usize,
    dst: usize,
    seq: usize,
    index: usize,
    total: usize,
    data: D,
}
#[derive(Clone, Hash, Eq, PartialEq)]
struct Address {
    sid: String,
    topic: String,
    src: usize,
    dst: usize,
    seq: usize,
}
struct Peer {
    state: snow::StatelessTransportState,
    next_nonce: u64,
    received: HashSet<u64>,
}
struct ReceiveDestination<T>(*mut T);
// Private protocol callers keep the exclusive destination alive until exchange
// completes. Moving the assignment to another thread is valid when T is Send.
unsafe impl<T: Send> Send for ReceiveDestination<T> {}
impl<T> ReceiveDestination<T> {
    fn store(self, value: T) {
        unsafe { *self.0 = value };
    }
}

type Commit = Box<dyn FnOnce() + Send>;
type PrepareCommit = Box<dyn FnOnce() -> Result<Commit, SecureError> + Send>;

pub(crate) struct SecureMessenger<M: BoundedMessenger> {
    inner: M,
    sid: String,
    me: usize,
    peers: HashMap<usize, Arc<Mutex<Peer>>>,
    threshold: usize,
    round: RoundBudget,
    message_limits: Limits,
    pending: Vec<PrepareCommit>,
    pending_keys: HashSet<Address>,
    sent_keys: HashSet<Address>,
    error: Option<SecureError>,
}
impl<M: BoundedMessenger> SecureMessenger<M> {
    pub(crate) async fn establish(
        inner: M,
        sid: &str,
        players: &HashSet<usize>,
        me: usize,
        threshold: usize,
    ) -> Result<Self, SecureError> {
        if !players.contains(&me) || players.contains(&0) || sid.is_empty() {
            return Err(err("invalid secure-session participants or sid"));
        }
        let params: snow::params::NoiseParams = PATTERN.parse().map_err(err)?;
        let mut states = HashMap::new();
        let mut incoming = HashMap::new();
        for &peer in players {
            if peer == me {
                continue;
            }
            // Length-prefix sid and the ordered participant pair in the transcript.
            let mut prologue = b"svarog-noise-nn-v1".to_vec();
            prologue.extend_from_slice(&(sid.len() as u64).to_be_bytes());
            prologue.extend_from_slice(sid.as_bytes());
            prologue.extend_from_slice(&(me.min(peer) as u64).to_be_bytes());
            prologue.extend_from_slice(&(me.max(peer) as u64).to_be_bytes());
            let builder = snow::Builder::new(params.clone())
                .prologue(&prologue)
                .map_err(err)?;
            let state = if me < peer {
                builder.build_initiator()
            } else {
                builder.build_responder()
            }
            .map_err(err)?;
            states.insert(peer, state);
        }
        let mut inner = inner;
        let first_round = RoundBudget::new(MAX_WIRE);
        for (&peer, state) in &mut states {
            if me < peer {
                let mut buf = vec![0; 256];
                let n = state.write_message(&[], &mut buf).map_err(err)?;
                buf.truncate(n);
                inner
                    .transport()
                    .register_send(&buf, sid, HANDSHAKE_1, me, peer, 0);
            } else {
                let limits = handshake_limits(false);
                let (frame, slot) = first_round.frame(limits.bytes, move |reader, len| {
                    wire_pickle::decode::<Vec<u8>>(
                        reader,
                        Limits {
                            bytes: len,
                            ..limits
                        },
                    )
                });
                inner.register_recv_frame(frame, sid, HANDSHAKE_1, peer, me, 0);
                incoming.insert(peer, slot);
            }
        }
        inner.transport().exchange().await.map_err(err)?;
        let second_round = RoundBudget::new(MAX_WIRE);
        for (&peer, state) in &mut states {
            if me > peer {
                let mut buf = vec![0; 256];
                state
                    .read_message(
                        &incoming
                            .remove(&peer)
                            .ok_or_else(|| err("missing handshake"))?
                            .take()
                            .map_err(err)?,
                        &mut buf,
                    )
                    .map_err(err)?;
                let n = state.write_message(&[], &mut buf).map_err(err)?;
                buf.truncate(n);
                inner
                    .transport()
                    .register_send(&buf, sid, HANDSHAKE_2, me, peer, 0);
            } else {
                let limits = handshake_limits(true);
                let (frame, slot) = second_round.frame(limits.bytes, move |reader, len| {
                    wire_pickle::decode::<Vec<u8>>(
                        reader,
                        Limits {
                            bytes: len,
                            ..limits
                        },
                    )
                });
                inner.register_recv_frame(frame, sid, HANDSHAKE_2, peer, me, 0);
                incoming.insert(peer, slot);
            }
        }
        inner.transport().exchange().await.map_err(err)?;
        let mut peers = HashMap::new();
        for (peer, mut state) in states {
            if me < peer {
                let mut buf = vec![0; 256];
                state
                    .read_message(
                        &incoming
                            .remove(&peer)
                            .ok_or_else(|| err("missing handshake"))?
                            .take()
                            .map_err(err)?,
                        &mut buf,
                    )
                    .map_err(err)?;
            }
            let state = state.into_stateless_transport_mode().map_err(err)?;
            peers.insert(
                peer,
                Arc::new(Mutex::new(Peer {
                    state,
                    next_nonce: 0,
                    received: HashSet::new(),
                })),
            );
        }
        Ok(Self {
            inner,
            threshold,
            round: RoundBudget::new(MAX_WIRE),
            message_limits: MESSAGE_LIMITS,
            sid: sid.into(),
            me,
            peers,
            pending: Vec::new(),
            pending_keys: HashSet::new(),
            sent_keys: HashSet::new(),
            error: None,
        })
    }
    fn valid_sid(&self, sid: &str) -> bool {
        sid == self.sid
            || sid
                .strip_prefix(&self.sid)
                .is_some_and(|s| s.starts_with('/'))
    }
    fn seal(
        &mut self,
        address: &Address,
        receiver: usize,
        bytes: &[u8],
    ) -> Result<WireMessage, SecureError> {
        if !self.valid_sid(&address.sid)
            || address.src != self.me
            || (address.dst != 0 && address.dst != receiver)
        {
            return Err(err("invalid outgoing address"));
        }
        if bytes.len() > MAX_MESSAGE {
            return Err(err("message exceeds limit"));
        }
        let mut peer = self
            .peers
            .get(&receiver)
            .ok_or_else(|| err("unknown receiver"))?
            .lock()
            .map_err(err)?;
        let total = bytes.len().max(1).div_ceil(CHUNK);
        let mut fragments = Vec::with_capacity(total);
        for index in 0..total {
            let start = index * CHUNK;
            let end = (start + CHUNK).min(bytes.len());
            let payload = Payload {
                sid: address.sid.clone(),
                topic: address.topic.clone(),
                src: address.src,
                dst: address.dst,
                seq: address.seq,
                index,
                total,
                data: serde_bytes::Bytes::new(&bytes[start..end]),
            };
            let plain = Plaintext::serialize(&payload).map_err(err)?;
            if plain.len() > 65535 - 16 {
                return Err(err("secure fragment header too large"));
            }
            let nonce = peer.next_nonce;
            peer.next_nonce = nonce.checked_add(1).ok_or_else(|| err("nonce exhausted"))?;
            if nonce == u64::MAX {
                return Err(err("nonce exhausted"));
            }
            // Noise may stage plaintext in its output before encrypting in place.
            let mut output = Plaintext::zeroed(plain.len() + 16);
            let n = peer
                .state
                .write_message(nonce, &plain, &mut output)
                .map_err(err)?;
            let mut ciphertext = output.into_ciphertext();
            ciphertext.truncate(n);
            fragments.push(Fragment { nonce, ciphertext });
        }
        let wire = WireMessage { fragments };
        if serde_pickle::to_vec(&wire, Default::default())
            .map_err(err)?
            .len()
            > MAX_WIRE
        {
            return Err(err("encrypted message exceeds wire limit"));
        }
        Ok(wire)
    }
    fn receiving_peer(&self, address: &Address) -> Result<Arc<Mutex<Peer>>, SecureError> {
        if !self.valid_sid(&address.sid) || (address.dst != 0 && address.dst != self.me) {
            return Err(err("invalid incoming address"));
        }
        self.peers
            .get(&address.src)
            .cloned()
            .ok_or_else(|| err("unknown sender"))
    }

    #[cfg(test)]
    fn open<'a>(
        &self,
        address: &'a Address,
        message: WireMessage,
    ) -> Result<FragmentReader<'a>, SecureError> {
        FragmentReader::new(address, self.receiving_peer(address)?, message)
    }

    async fn exchange_round(&mut self) -> Result<(), SecureError> {
        if let Some(e) = &self.error {
            return Err(err(e));
        }
        // A cancelled or failed exchange cannot reuse pending addresses or nonce state.
        self.error = Some(err("secure exchange was interrupted"));
        let result = self
            .inner
            .transport()
            .exchange()
            .await
            .map_err(err)
            .and_then(|()| self.finish_receives());
        if let Err(e) = result {
            self.error = Some(err(&e));
            return Err(e);
        }
        self.pending_keys.clear();
        self.round = RoundBudget::new(MAX_WIRE);
        self.error = None;
        Ok(())
    }

    fn finish_receives(&mut self) -> Result<(), SecureError> {
        // Prepare every assignment before exposing any decoded value to the caller.
        let commits = self
            .pending
            .drain(..)
            .map(|prepare| prepare())
            .collect::<Result<Vec<_>, _>>()?;
        for commit in commits {
            commit();
        }
        Ok(())
    }
}

struct FragmentReader<'a> {
    address: &'a Address,
    peer: Arc<Mutex<Peer>>,
    total: usize,
    wire_bytes: usize,
    data_bytes: usize,
    fragments: std::vec::IntoIter<Fragment>,
    current: Cursor<Plaintext>,
}

impl<'a> FragmentReader<'a> {
    fn new(
        address: &'a Address,
        peer: Arc<Mutex<Peer>>,
        message: WireMessage,
    ) -> Result<Self, SecureError> {
        let total = message.fragments.len();
        if total == 0 || total > MAX_MESSAGE.div_ceil(CHUNK) {
            return Err(err("invalid fragment count"));
        }
        Ok(FragmentReader {
            address,
            peer,
            total,
            wire_bytes: 0,
            data_bytes: 0,
            fragments: message.fragments.into_iter(),
            current: Cursor::default(),
        })
    }

    fn decrypt(&mut self, fragment: Fragment) -> io::Result<Plaintext> {
        let bad = io::Error::other;
        let Fragment { nonce, ciphertext } = fragment;
        let mut peer = self
            .peer
            .lock()
            .map_err(|_| bad("secure peer lock poisoned"))?;
        if ciphertext.len() > MAX_CIPHERTEXT || peer.received.contains(&nonce) {
            return Err(bad("invalid or replayed fragment"));
        }
        self.wire_bytes += ciphertext.len();
        if self.wire_bytes > MAX_WIRE {
            return Err(bad("encrypted message exceeds wire limit"));
        }
        let mut plain = Plaintext::zeroed(ciphertext.len());
        let n = peer
            .state
            .read_message(nonce, &ciphertext, &mut plain)
            .map_err(io::Error::other)?;
        drop(ciphertext);
        let p: Payload<Plaintext> = wire_pickle::decode(&mut &plain[..n], ENVELOPE_LIMITS)?;
        let index = self.total - self.fragments.len() - 1;
        if p.sid != self.address.sid
            || p.topic != self.address.topic
            || p.src != self.address.src
            || p.dst != self.address.dst
            || p.seq != self.address.seq
            || p.index != index
            || p.total != self.total
            || p.data.len() > CHUNK
        {
            return Err(bad("fragment context mismatch"));
        }
        self.data_bytes += p.data.len();
        if self.data_bytes > MAX_MESSAGE {
            return Err(bad("message exceeds limit"));
        }
        peer.received.insert(nonce);
        Ok(p.data)
    }
}

impl BufRead for FragmentReader<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        while self.current.position() == self.current.get_ref().len() as u64 {
            self.current = Cursor::default();
            let Some(fragment) = self.fragments.next() else {
                break;
            };
            self.current = Cursor::new(self.decrypt(fragment)?);
        }
        self.current.fill_buf()
    }

    fn consume(&mut self, n: usize) {
        self.current.consume(n);
    }
}

impl Read for FragmentReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut available = self.fill_buf()?;
        let n = available.read(out)?;
        self.consume(n);
        Ok(n)
    }
}

impl<M: BoundedMessenger> TrMessenger for SecureMessenger<M> {
    type Err = SecureError;
    fn register_send<T>(
        &mut self,
        val: &T,
        sid: &str,
        topic: &str,
        src: usize,
        dst: usize,
        seq: usize,
    ) -> &mut Self
    where
        T: Serialize + for<'de> Deserialize<'de> + Clone + Send + Sync + 'static,
    {
        if self.error.is_some() {
            return self;
        }
        let address = Address {
            sid: sid.into(),
            topic: topic.into(),
            src,
            dst,
            seq,
        };
        if !self.sent_keys.insert(address.clone()) {
            self.error = Some(err("duplicate send address"));
            return self;
        }
        let bytes = match Plaintext::serialize(val) {
            Ok(bytes) => bytes,
            Err(e) => {
                self.error = Some(err(e));
                return self;
            }
        };
        let receivers: Vec<usize> = if dst == 0 {
            self.peers.keys().copied().collect()
        } else {
            vec![dst]
        };
        let route = format!(
            "{}{}",
            if dst == 0 {
                "__svarog_secure_b/"
            } else {
                "__svarog_secure_p/"
            },
            topic
        );
        for receiver in receivers {
            match self.seal(&address, receiver, &bytes) {
                Ok(wire) => {
                    self.inner
                        .transport()
                        .register_send(&wire, sid, &route, src, receiver, seq);
                }
                Err(e) => {
                    self.error = Some(e);
                    break;
                }
            }
        }
        self
    }
    fn register_recv<T>(
        &mut self,
        out: &mut T,
        sid: &str,
        topic: &str,
        src: usize,
        dst: usize,
        seq: usize,
    ) -> &mut Self
    where
        T: Serialize + for<'de> Deserialize<'de> + Clone + Send + Sync + 'static,
    {
        if self.error.is_some() {
            return self;
        }
        let addr = Address {
            sid: sid.into(),
            topic: topic.into(),
            src,
            dst,
            seq,
        };
        if !self.pending_keys.insert(addr.clone()) {
            self.error = Some(err("duplicate receive address"));
            return self;
        }
        let peer = match self.receiving_peer(&addr) {
            Ok(peer) => peer,
            Err(e) => {
                self.error = Some(e);
                return self;
            }
        };
        let Some(wire_limits) = frame_limits(sid, topic, self.threshold) else {
            self.error = Some(err("unknown receive topic"));
            return self;
        };
        let message_limits = self.message_limits;
        let (frame, slot) = self.round.frame(wire_limits.bytes, move |reader, len| {
            let wire = wire_pickle::decode(
                reader,
                Limits {
                    bytes: len,
                    ..wire_limits
                },
            )?;
            let read = || {
                let mut input = FragmentReader::new(&addr, peer, wire).map_err(io::Error::other)?;
                wire_pickle::decode::<T>(&mut input, message_limits)
            };
            #[cfg(test)]
            let result = crate::decode_memory::measure_decode(read);
            #[cfg(not(test))]
            let result = read();
            result.map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("receive {} from {}: {e}", addr.topic, addr.src),
                )
            })
        });
        let route = format!(
            "{}{}",
            if dst == 0 {
                "__svarog_secure_b/"
            } else {
                "__svarog_secure_p/"
            },
            topic
        );
        self.inner
            .register_recv_frame(frame, sid, &route, src, self.me, seq);
        let dest = ReceiveDestination(out);
        self.pending.push(Box::new(move || {
            let value = slot.take().map_err(err)?;
            Ok(Box::new(move || dest.store(value)))
        }));
        self
    }
    async fn exchange(&mut self) -> Result<(), SecureError> {
        self.exchange_round().await
    }
}

#[cfg(test)]
pub(crate) mod plaintext_tests;

#[cfg(test)]
mod receive_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::toy_messenger::ToyMessenger;
    use dashmap::DashMap;
    use std::sync::Arc;

    pub(super) async fn pair() -> (
        SecureMessenger<ToyMessenger>,
        SecureMessenger<ToyMessenger>,
        Arc<DashMap<u128, Vec<u8>>>,
    ) {
        let db = Arc::new(DashMap::new());
        let players = HashSet::from([1, 2]);
        let (a, b) = tokio::join!(
            SecureMessenger::establish(ToyMessenger::new(db.clone()), "session", &players, 1, 2),
            SecureMessenger::establish(ToyMessenger::new(db.clone()), "session", &players, 2, 2)
        );
        (a.unwrap(), b.unwrap(), db)
    }

    #[tokio::test]
    async fn encrypted_messages_support_broadcast_and_out_of_order_receives() {
        let (mut a, mut b, db) = pair().await;
        let secret = "private payload sentinel".to_string();
        let large = serde_bytes::ByteBuf::from(vec![0x5b; CHUNK * 3]);
        let broadcast = "broadcast payload sentinel".to_string();
        let mut got_secret = String::new();
        let mut got_large = serde_bytes::ByteBuf::new();
        let mut got_broadcast = String::new();
        a.register_send(&secret, "session/ot-setup", "first", 1, 2, 0);
        a.register_send(&large, "session", "second", 1, 2, 0);
        a.register_send(&broadcast, "session", "broadcast", 1, 0, 0);
        b.register_recv(&mut got_broadcast, "session", "broadcast", 1, 0, 0);
        b.register_recv(&mut got_large, "session", "second", 1, 2, 0);
        b.register_recv(&mut got_secret, "session/ot-setup", "first", 1, 2, 0);
        let (ra, rb) = tokio::join!(a.exchange(), b.exchange());
        ra.unwrap();
        rb.unwrap();
        assert_eq!(got_secret, secret);
        assert_eq!(got_large, large);
        assert_eq!(got_broadcast, broadcast);
        for value in db.iter() {
            assert!(!value.windows(secret.len()).any(|v| v == secret.as_bytes()));
            assert!(
                !value
                    .windows(broadcast.len())
                    .any(|v| v == broadcast.as_bytes())
            );
            assert!(!value.windows(256).any(|v| v.iter().all(|&x| x == 0x5b)));
        }
    }

    #[tokio::test]
    async fn cumulative_limits_and_late_failure_leave_receive_slots_untouched() {
        async fn run(limits: Limits, expect_error: bool) {
            let (mut sender, mut receiver, _) = pair().await;
            // Several fragments of ordinary integers. The second fragment must continue
            // the byte and record counters of the first one.
            let records = vec![300u16; 40_000];
            assert!(
                serde_pickle::to_vec(&records, Default::default())
                    .unwrap()
                    .len()
                    > CHUNK
            );
            receiver.message_limits = limits;
            let mut first = 7u16;
            let mut second = vec![11u16];
            sender.register_send(&13u16, "session", "first", 1, 2, 0);
            sender.register_send(&records, "session", "records", 1, 2, 0);
            receiver.register_recv(&mut first, "session", "first", 1, 2, 0);
            receiver.register_recv(&mut second, "session", "records", 1, 2, 0);
            let (sent, received) = tokio::join!(sender.exchange(), receiver.exchange());
            sent.unwrap();
            if expect_error {
                let error = received.unwrap_err().to_string();
                assert!(error.contains("receive records from 1"), "{error}");
                assert!(error.contains("budget"), "{error}");
                assert_eq!(first, 7);
                assert_eq!(second, [11]);
                assert!(receiver.exchange().await.is_err());
            } else {
                received.unwrap();
                assert_eq!(first, 13);
                assert_eq!(second, records);
            }
        }
        tokio::join!(
            run(
                Limits {
                    bytes: CHUNK + 32,
                    ..MESSAGE_LIMITS
                },
                true
            ),
            run(
                Limits {
                    records: 18_000,
                    ..MESSAGE_LIMITS
                },
                true
            ),
            run(MESSAGE_LIMITS, false)
        );
    }

    #[tokio::test]
    async fn cancelled_exchange_cannot_be_reused() {
        let (mut a, _b, _) = pair().await;
        let mut output = String::new();
        a.register_recv(&mut output, "session", "never-sent", 2, 1, 0);
        let result = tokio::time::timeout(std::time::Duration::from_millis(20), a.exchange()).await;
        assert!(result.is_err());
        assert!(a.exchange().await.is_err());
    }

    #[tokio::test]
    async fn replay_tamper_and_wrong_context_are_rejected() {
        let (mut a, b, _) = pair().await;
        let addr = Address {
            sid: "session".into(),
            topic: "private".into(),
            src: 1,
            dst: 2,
            seq: 0,
        };
        let wire = a.seal(&addr, 2, b"hello").unwrap();
        let read = |addr: &Address, wire: WireMessage| -> Result<Vec<u8>, SecureError> {
            let mut bytes = Vec::new();
            b.open(addr, wire)?.read_to_end(&mut bytes).map_err(err)?;
            Ok(bytes)
        };
        let mut tampered = wire.clone();
        tampered.fragments[0].ciphertext[0] ^= 1;
        assert!(read(&addr, tampered).is_err());
        let mut other = addr.clone();
        other.topic = "other".into();
        assert!(read(&other, wire.clone()).is_err());
        assert_eq!(read(&addr, wire.clone()).unwrap(), b"hello");
        assert!(read(&addr, wire).is_err());
    }
}
