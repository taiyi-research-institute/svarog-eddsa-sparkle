use super::{Address, ENVELOPE_LIMITS, Payload, tests::pair};
use crate::plaintext::Plaintext;
use curve_abstract::TrMessenger;
use serde::{Deserialize, Serialize, Serializer, ser::SerializeSeq};
use std::cell::Cell;
use std::io::{BufRead, Write};

const MARKER: &[u8] = b"synthetic split for wipe tests";

#[derive(Clone, Copy, Default)]
struct Observations {
    marked_buffers: usize,
    incomplete_wipes: usize,
}

thread_local! {
    static OBSERVATIONS: Cell<Option<Observations>> = const { Cell::new(None) };
}

// The two callbacks bracket the real wipe in Drop, while its allocation is live.
pub(crate) fn contains_marker(bytes: &[u8]) -> bool {
    OBSERVATIONS.get().is_some() && bytes.windows(MARKER.len()).any(|window| window == MARKER)
}

pub(crate) fn observe_wipe(marked: bool, bytes: &[u8]) {
    if marked && let Some(mut observed) = OBSERVATIONS.get() {
        observed.marked_buffers += 1;
        let cleared = bytes.len() >= MARKER.len() && bytes.iter().all(|&byte| byte == 0);
        observed.incomplete_wipes += usize::from(!cleared);
        OBSERVATIONS.set(Some(observed));
    }
}

fn start_observing() {
    assert!(
        OBSERVATIONS
            .replace(Some(Observations::default()))
            .is_none()
    );
}

fn assert_wiped() {
    let observed = OBSERVATIONS.take().unwrap();
    assert!(
        observed.marked_buffers > 0,
        "no marked plaintext buffer was dropped"
    );
    assert_eq!(observed.incomplete_wipes, 0);
}

#[test]
fn borrowed_and_protected_fragments_keep_the_old_wire_encoding() {
    #[derive(Serialize)]
    struct LegacyPayload {
        sid: String,
        topic: String,
        src: usize,
        dst: usize,
        seq: usize,
        index: usize,
        total: usize,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    }
    let old = LegacyPayload {
        sid: "session".into(),
        topic: "reshare/r0b/split".into(),
        src: 1,
        dst: 2,
        seq: 3,
        index: 0,
        total: 1,
        data: MARKER.to_vec(),
    };
    let wire = serde_pickle::to_vec(&old, Default::default()).unwrap();
    let borrowed = Payload {
        sid: old.sid,
        topic: old.topic,
        src: old.src,
        dst: old.dst,
        seq: old.seq,
        index: old.index,
        total: old.total,
        data: serde_bytes::Bytes::new(&old.data),
    };
    assert_eq!(Plaintext::serialize(&borrowed).unwrap().as_ref(), wire);
    let decoded: Payload<Plaintext> =
        crate::wire_pickle::decode(&mut wire.as_slice(), ENVELOPE_LIMITS).unwrap();
    assert_eq!(decoded.data.as_ref(), MARKER);
}

#[test]
fn growing_writer_wipes_its_old_allocation() {
    let mut bytes = Plaintext::default();
    bytes.write_all(MARKER).unwrap();
    let extra = vec![1; bytes.capacity() + 1];
    start_observing();
    bytes.write_all(&extra).unwrap();
    assert_wiped();
    assert!(bytes.starts_with(MARKER));
}

#[tokio::test]
async fn send_and_receive_wipe_their_plaintext_buffers() {
    let (mut sender, mut receiver, _) = pair().await;
    let split = serde_bytes::ByteBuf::from(MARKER.to_vec());
    let mut received = serde_bytes::ByteBuf::new();
    let topic = "reshare/r0b/split";

    start_observing();
    sender.register_send(&split, "session", topic, 1, 2, 0);
    assert_wiped();
    sender.exchange().await.unwrap();
    receiver.register_recv(&mut received, "session", topic, 1, 2, 0);
    start_observing();
    receiver.exchange().await.unwrap();
    assert_wiped();
    assert_eq!(received, split);
}

#[tokio::test]
async fn partial_serialization_is_wiped_on_error() {
    #[derive(Clone, Deserialize)]
    struct Interrupted;

    impl Serialize for Interrupted {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut sequence = serializer.serialize_seq(Some(2))?;
            sequence.serialize_element(serde_bytes::Bytes::new(MARKER))?;
            Err(serde::ser::Error::custom(
                "interrupted after the first element",
            ))
        }
    }

    let (mut sender, _, _) = pair().await;
    start_observing();
    sender.register_send(&Interrupted, "session", "reshare/r0b/split", 1, 2, 0);
    assert_wiped();
    let error = sender.exchange().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("interrupted after the first element")
    );
}

#[tokio::test]
async fn decrypted_plaintext_is_wiped_on_context_mismatch() {
    let (mut sender, receiver, _) = pair().await;
    let address = Address {
        sid: "session".into(),
        topic: "reshare/r0b/split".into(),
        src: 1,
        dst: 2,
        seq: 0,
    };
    let wire = sender.seal(&address, 2, MARKER).unwrap();
    let other_slot = Address { seq: 1, ..address };
    let mut reader = receiver.open(&other_slot, wire).unwrap();
    start_observing();
    let error = reader.fill_buf().unwrap_err();
    drop(reader);
    assert_wiped();
    assert_eq!(error.to_string(), "fragment context mismatch");
}
