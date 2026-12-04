use std::collections::HashSet;
use std::sync::Arc;

use curve_abstract::TrMessenger;
use dashmap::DashMap;
use svarog_curve25519::Scalar;
use tokio::time::{Duration, timeout};

use crate::toy_messenger::ToyMessenger;
use crate::{BoundedMessenger, bounded, keygen, reshare, sign_batch};

// Hiding the concrete type checks that downstream callers only need TrMessenger.
fn standard_channel(db: &Arc<DashMap<u128, Vec<u8>>>) -> impl TrMessenger {
    ToyMessenger::new(Arc::clone(db))
}

fn bounded_channel(db: &Arc<DashMap<u128, Vec<u8>>>) -> impl BoundedMessenger {
    ToyMessenger::new(Arc::clone(db))
}

#[tokio::test]
async fn standard_and_bounded_peers_interoperate() {
    timeout(Duration::from_secs(20), async {
        let db = Arc::default();
        let standard = || standard_channel(&db);
        let limited = || bounded_channel(&db);
        let members = || HashSet::from([1, 2]);
        let (first, second) = tokio::try_join!(
            keygen(standard(), "gen".into(), members(), 1, 2, None, None),
            bounded::keygen(limited(), "gen".into(), members(), 2, 2, None, None),
        )
        .unwrap();
        let pk = first.public_key();
        assert_eq!(second.public_key(), pk);

        let (first, second) = tokio::try_join!(
            reshare(standard(), "rotate".into(), members(), 1, 2, Some(&first)),
            bounded::reshare(limited(), "rotate".into(), members(), 2, 2, Some(&second)),
        )
        .unwrap();
        assert_eq!(first.public_key(), pk);
        assert_eq!(second.public_key(), pk);

        let msg = b"signed after rotation";
        let offsets = || vec![Scalar::default()];
        let messages = || vec![msg.to_vec()];
        let (a, b) = tokio::try_join!(
            sign_batch(
                standard(),
                "sign".into(),
                members(),
                &first,
                offsets(),
                messages()
            ),
            bounded::sign_batch(
                limited(),
                "sign".into(),
                members(),
                &second,
                offsets(),
                messages()
            ),
        )
        .unwrap();
        let ([a], [b]) = (a.as_slice(), b.as_slice()) else {
            panic!("expected one signature from each participant")
        };
        assert_eq!(a.to_rsv(), b.to_rsv());
        a.verify(&pk, msg).unwrap();
    })
    .await
    .expect("timed out waiting for the other messenger");
}
