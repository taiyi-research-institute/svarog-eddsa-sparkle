//! Threshold EdDSA share rotation (reshare).
//!
//! * Round 0a: everyone announces the new threshold. Old share holders also
//!   announce the old public key, chain code and threshold. At least the old
//!   threshold of holders must participate before any splits are sent.
//! * Round 0b: each holder randomly splits $\lambda_i x_i$ into additive
//!   shares and sends one to each participant on the new roster.
//! * Each participant uses the sum it received as its contribution to keygen
//!   at the new threshold, retaining the chain code and checking the public key.

use std::collections::{HashMap, HashSet};

use curve_abstract::{TrMessenger, TrScalar as _};
use erreur::*;
use rug::{Integer, integer::Order};
use serde::{Deserialize, Serialize};
use svarog_curve25519::{Curve25519, Point, Scalar};
use svarog_lagrange::{Keystore, VerifiableSecretSharing};
use zeroize::Zeroize;

use crate::BoundedMessenger;
use crate::checked_key_parameters;
use crate::keygen::keygen_inner;
use crate::secure_messenger::SecureMessenger;
use crate::validate_public_key;

#[derive(Clone, Default, Serialize, Deserialize)]
struct AliveAnnounce {
    new_threshold: usize,
    old_key: Option<OldKey>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct OldKey {
    public_key: Point,
    chain_code: [u8; 32],
    threshold: usize,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
struct SecretSplit {
    // A staged receive can move into its destination without moving the secret bytes.
    scalar: Box<Scalar>,
}

impl Drop for SecretSplit {
    fn drop(&mut self) {
        self.scalar.0.zeroize();
    }
}

/// Rotate the shares of an existing key. The transport controls buffering of incoming messages.
pub async fn reshare(
    chan: impl TrMessenger,
    sid: String,
    new_players: HashSet<usize>,
    i: usize,
    th: usize,
    old_keystore: Option<&Keystore<Curve25519>>,
) -> Resultat<Keystore<Curve25519>> {
    reshare_with_transport(
        crate::receive::Legacy::new(chan),
        sid,
        new_players,
        i,
        th,
        old_keystore,
    )
    .await
}

/// Rotate the shares of an existing key. The transport applies protocol limits before buffering a frame.
pub async fn reshare_bounded(
    chan: impl BoundedMessenger,
    sid: String,
    new_players: HashSet<usize>,
    i: usize,
    th: usize,
    old_keystore: Option<&Keystore<Curve25519>>,
) -> Resultat<Keystore<Curve25519>> {
    reshare_with_transport(chan, sid, new_players, i, th, old_keystore).await
}

async fn reshare_with_transport(
    chan: impl crate::receive::FrameTransport,
    sid: String,
    new_players: HashSet<usize>,
    i: usize,
    th: usize,
    old_keystore: Option<&Keystore<Curve25519>>,
) -> Resultat<Keystore<Curve25519>> {
    assert_throw!(
        new_players.contains(&i),
        "InvalidArgument",
        format!("reshare: party {} not in new_players", i)
    );

    assert_throw!(
        (1..=new_players.len()).contains(&th),
        "InvalidThreshold",
        "reshare: new threshold must be in 1..=participant count"
    );
    let old_key = if let Some(ks) = old_keystore {
        assert_throw!(
            ks.i == i,
            "InvalidArgument",
            "reshare: keystore ID must match local ID"
        );
        let (public_key, threshold) = checked_key_parameters(ks)?;
        assert_throw!(
            new_players.len() >= threshold,
            "InsufficientActiveProducers",
            "reshare: fewer participants than required by the old threshold"
        );
        Some(OldKey {
            public_key,
            chain_code: ks.chain_code,
            threshold,
        })
    } else {
        None
    };
    let my_announce = AliveAnnounce {
        new_threshold: th,
        old_key,
    };

    let mut chan = SecureMessenger::establish(chan, &sid, &new_players, i, th)
        .await
        .catch("SecureChannelFailed", "reshare")?;

    let others: Vec<usize> = {
        let mut v: Vec<usize> = new_players.iter().copied().filter(|&p| p != i).collect();
        v.sort();
        v
    };

    // Round 0a identifies the old share holders before anyone sends a split.
    let mut announces: HashMap<usize, AliveAnnounce> = HashMap::new();
    let _ = announces.insert(i, my_announce.clone());
    for &j in &others {
        let _ = announces.insert(j, AliveAnnounce::default());
    }
    let _ = chan.register_send(&my_announce, &sid, "reshare/r0a/announce", i, 0, 0);
    for &j in &others {
        let slot = announces.get_mut(&j).unwrap();
        let _ = chan.register_recv(slot, &sid, "reshare/r0a/announce", j, 0, 0);
    }
    chan.exchange()
        .await
        .catch("ExchangeFailed", "reshare Round 0a")?;

    let mut active_producers = HashSet::new();
    let mut consensus = None;
    for (&id, announcement) in &announces {
        assert_throw!(
            announcement.new_threshold == th,
            "InconsistentReshareAnnounce",
            "reshare: participants disagree on the new threshold"
        );
        if let Some(old_key) = &announcement.old_key {
            if let Some(expected) = consensus {
                assert_throw!(
                    expected == old_key,
                    "InconsistentReshareAnnounce",
                    "reshare: old public key, chain code or threshold differs between holders"
                );
            }
            consensus = Some(old_key);
            active_producers.insert(id);
        }
    }
    let old_key = consensus.ifnone("InsufficientActiveProducers", "reshare: no old shares")?;
    assert_throw!(
        old_key.threshold > 0 && active_producers.len() >= old_key.threshold,
        "InsufficientActiveProducers",
        format!(
            "reshare: need {} old shares, got {}",
            old_key.threshold,
            active_producers.len()
        )
    );
    validate_public_key(&old_key.public_key)?;

    // -- Round 0b: producer random split + P2P --
    let imported_ui = {
        let mut sum = SecretSplit::default();
        if let Some(ks) = old_keystore {
            let lambda_i = Curve25519::lagrange_lambda(i, &active_producers);
            *sum.scalar = lambda_i.mul(&ks.xi);
            // Send one independent random split per peer and keep the remainder locally.
            for &j in &others {
                let split = SecretSplit {
                    scalar: Box::new(Scalar::new_rand()),
                };
                *sum.scalar = sum.scalar.sub(&split.scalar);
                chan.register_send(&split, &sid, "reshare/r0b/split", i, j, 0);
            }
        }

        let mut incoming: Vec<_> = active_producers
            .iter()
            .filter(|&&p| p != i)
            .map(|&p| (p, SecretSplit::default()))
            .collect();
        for (p, split) in &mut incoming {
            chan.register_recv(split, &sid, "reshare/r0b/split", *p, i, 0);
        }
        chan.exchange()
            .await
            .catch("ExchangeFailed", "reshare Round 0b")?;

        for (_, split) in incoming {
            *sum.scalar = sum.scalar.add(&split.scalar);
        }
        Integer::from_digits(sum.scalar.0.as_bytes(), Order::Lsf)
    };

    // -- Reuse keygen with forced constant term + chain code --
    let ks = keygen_inner(
        chan,
        sid,
        new_players,
        i,
        th,
        Some(imported_ui),
        Some(old_key.chain_code),
    )
    .await?;

    assert_throw!(
        ks.public_key() == old_key.public_key,
        "InvalidKeyRefresh",
        "reshare: aggregated public key does not match expected"
    );

    Ok(ks)
}

#[cfg(test)]
mod secure_regression_tests {
    use super::*;
    use crate::toy_messenger::ToyMessenger;
    use dashmap::DashMap;
    use std::sync::Arc;

    #[test]
    fn secret_split_retains_scalar_wire_format() {
        let scalar = Scalar::new(37);
        let legacy = serde_pickle::to_vec(&scalar, Default::default()).unwrap();
        let split: SecretSplit = serde_pickle::from_slice(&legacy, Default::default()).unwrap();
        assert_eq!(*split.scalar, scalar);
        let encoded = serde_pickle::to_vec(&split, Default::default()).unwrap();
        assert_eq!(encoded, legacy);
        let decoded: Scalar = serde_pickle::from_slice(&encoded, Default::default()).unwrap();
        assert_eq!(decoded, scalar);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_lost_shares_can_reshare_and_sign() {
        let players = HashSet::from([1, 2, 3, 4]);
        let db = Arc::new(DashMap::new());
        let mut tasks = Vec::new();
        for &id in &players {
            let (db, players) = (db.clone(), players.clone());
            tasks.push(tokio::spawn(async move {
                crate::keygen(
                    ToyMessenger::new(db),
                    "kg".into(),
                    players,
                    id,
                    2,
                    None,
                    None,
                )
                .await
                .unwrap()
            }));
        }
        let mut old = Vec::new();
        for task in tasks {
            old.push(task.await.unwrap());
        }
        let expected = old[0].public_key();

        let db = Arc::new(DashMap::new());
        let mut tasks = Vec::new();
        for ks in old {
            let (db, players) = (db.clone(), players.clone());
            tasks.push(tokio::spawn(async move {
                let old = if ks.i <= 2 { Some(&ks) } else { None };
                reshare(
                    ToyMessenger::new(db),
                    "refresh".into(),
                    players,
                    ks.i,
                    2,
                    old,
                )
                .await
                .unwrap()
            }));
        }
        let mut refreshed = Vec::new();
        for task in tasks {
            let ks = task.await.unwrap();
            assert_eq!(ks.public_key(), expected);
            if ks.i >= 3 {
                refreshed.push(ks);
            }
        }

        let db = Arc::new(DashMap::new());
        let mut tasks = Vec::new();
        for ks in refreshed {
            let db = db.clone();
            tasks.push(tokio::spawn(async move {
                crate::sign_batch(
                    ToyMessenger::new(db),
                    "after-refresh".into(),
                    HashSet::from([3, 4]),
                    &ks,
                    vec![Scalar::default()],
                    vec![b"two recovered participants".to_vec()],
                )
                .await
                .unwrap()
            }));
        }
        for task in tasks {
            let sig = task.await.unwrap();
            sig[0]
                .verify(&expected, b"two recovered participants")
                .unwrap();
        }
    }
}
