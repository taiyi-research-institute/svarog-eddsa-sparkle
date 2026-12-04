//! 测试用的内存 messenger. 实现 `TrMessenger` 接口, 通过共享 `DashMap`
//! 模拟多方异步收发. 仅用于单进程内的 tokio::spawn 测试, 非生产代码.
//!
//! 与 svarog-ecdsa-otmta 的 toy_messenger 同构, 可独立演进.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::{collections::HashMap, sync::Arc};

use blake2::Blake2bVar;
use blake2::digest::{Update, VariableOutput};
use curve_abstract::TrMessenger;
use dashmap::DashMap;
use erreur::*;
use serde::{Deserialize, Serialize};
use tokio::time::{Duration, sleep};

use crate::receive::{BoundedMessenger, ReceiveFrame};

type Receive = Box<dyn FnOnce(&[u8]) -> Resultat<()> + Send>;

// The legacy TrMessenger interface requires tests to keep the destination
// alive and exclusively borrowed until exchange completes.
struct RegisteredDestination<T>(*mut T);
unsafe impl<T: Send> Send for RegisteredDestination<T> {}
impl<T> RegisteredDestination<T> {
    fn store(self, value: T) {
        unsafe { *self.0 = value };
    }
}

pub struct ToyMessenger {
    exchanges: Arc<AtomicUsize>,
    db: Arc<DashMap<u128, Vec<u8>>>,
    tx: Vec<(u128, Vec<u8>)>,
    rx: HashMap<u128, Receive>,
}

impl ToyMessenger {
    pub fn new(db: Arc<DashMap<u128, Vec<u8>>>) -> Self {
        Self {
            exchanges: Arc::default(),
            db,
            tx: Vec::new(),
            rx: HashMap::new(),
        }
    }

    pub fn exchange_counter(&self) -> Arc<AtomicUsize> {
        self.exchanges.clone()
    }
}

impl TrMessenger for ToyMessenger {
    type Err = Box<Erreur>;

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
        let key = index(sid, topic, src, dst, seq);
        let buf = serde_pickle::to_vec(val, Default::default()).unwrap();
        self.tx.push((key, buf));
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
        let key = index(sid, topic, src, dst, seq);
        let destination = RegisteredDestination(out);
        let receive: Receive = Box::new(move |bytes| {
            let value = serde_pickle::from_slice(bytes, Default::default())
                .catch("DeserializationFailed", "ToyMessenger")?;
            destination.store(value);
            Ok(())
        });
        self.rx.insert(key, receive);
        self
    }

    async fn exchange(&mut self) -> Resultat<()> {
        self.exchanges.fetch_add(1, Ordering::Relaxed);
        for (key, val) in self.tx.drain(..) {
            let _ = self.db.insert(key, val);
        }
        for (key, receive) in self.rx.drain() {
            loop {
                if let Some(buf) = self.db.get(&key) {
                    receive(buf.as_slice())?;
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        }
        Ok(())
    }
}

impl BoundedMessenger for ToyMessenger {
    type Transport = Self;
    fn transport(&mut self) -> &mut Self {
        self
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
        let key = index(sid, topic, src, dst, seq);
        self.rx.insert(
            key,
            Box::new(move |bytes| {
                frame
                    .read_from(bytes.len(), bytes)
                    .catch("ReceiveFrameFailed", "ToyMessenger")
            }),
        );
        self
    }
}

pub(super) fn index(sid: &str, topic: &str, src: usize, dst: usize, seq: usize) -> u128 {
    let mut hasher = Blake2bVar::new(16).unwrap();
    hasher.update(sid.as_bytes());
    hasher.update(b"|");
    hasher.update(topic.as_bytes());
    hasher.update(b"|");
    hasher.update(&src.to_le_bytes());
    hasher.update(&dst.to_le_bytes());
    hasher.update(&seq.to_le_bytes());
    let mut buf = [0u8; 16];
    hasher.finalize_variable(&mut buf).unwrap();
    u128::from_le_bytes(buf)
}
