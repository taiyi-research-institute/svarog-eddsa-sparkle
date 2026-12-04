use super::{frame_limits, tests::pair};
use crate::{receive::RoundBudget, toy_messenger::index};
use curve_abstract::TrMessenger;
use svarog_curve25519::Point;

#[tokio::test]
async fn oversized_commitment_table_fails_before_decryption() {
    let (mut sender, mut receiver, db) = pair().await;
    // A valid table for a larger group exceeds this two-party session's FiX allowance.
    let coefficients = vec![Point::default(); 8];
    sender.register_send(&coefficients, "session", "FiX", 1, 0, 0);
    sender.exchange().await.unwrap();
    let key = index("session", "__svarog_secure_b/FiX", 1, 2, 0);
    let size = db.get(&key).unwrap().len();
    assert!(
        size > frame_limits("session", "FiX", receiver.threshold)
            .unwrap()
            .bytes
    );

    let mut received = vec![Point::default()];
    receiver.register_recv(&mut received, "session", "FiX", 1, 0, 0);
    let error = receiver.exchange().await.unwrap_err().to_string();
    assert!(
        error.contains("receive frame exceeds byte limit"),
        "{error}"
    );
    assert!(receiver.peers[&1].lock().unwrap().received.is_empty());
    assert_eq!(received.len(), 1);
    assert_eq!(receiver.exchange().await.unwrap_err().to_string(), error);
}

#[tokio::test]
async fn round_limit_leaves_all_commitment_slots_untouched() {
    let (mut sender, mut receiver, db) = pair().await;
    sender.register_send(&vec![0x12u8; 64], "session", "ComRi", 1, 0, 0);
    sender.register_send(&vec![0x34u8; 64], "session", "ComRi", 1, 0, 1);
    sender.exchange().await.unwrap();
    let sizes = [0, 1].map(|seq| {
        let key = index("session", "__svarog_secure_b/ComRi", 1, 2, seq);
        db.get(&key).unwrap().len()
    });
    let per_frame = frame_limits("session", "ComRi", receiver.threshold)
        .unwrap()
        .bytes;
    assert!(sizes.iter().all(|&size| size <= per_frame));
    // Either message fits first regardless of the transport's delivery order.
    receiver.round = RoundBudget::new(sizes.iter().sum::<usize>() - 1);

    let mut first = vec![1u8];
    let mut second = vec![2u8];
    receiver.register_recv(&mut first, "session", "ComRi", 1, 0, 0);
    receiver.register_recv(&mut second, "session", "ComRi", 1, 0, 1);
    let error = receiver.exchange().await.unwrap_err().to_string();
    assert!(
        error.contains("receive round exceeds byte limit"),
        "{error}"
    );
    assert_eq!(receiver.peers[&1].lock().unwrap().received.len(), 1);
    assert_eq!(first, [1]);
    assert_eq!(second, [2]);
    assert_eq!(receiver.exchange().await.unwrap_err().to_string(), error);
}
