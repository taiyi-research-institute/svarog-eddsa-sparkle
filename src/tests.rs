//! 端到端集成测试: keygen + sign_batch + reshare.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use curve_abstract::{TrCurve, TrMessenger, TrPoint, TrScalar};
use dashmap::DashMap;
use svarog_curve25519::{Curve25519, Point, Scalar};
use tokio::time::{Duration, timeout};

use crate::keygen::{commitment_view_digest, keygen_inner};
use crate::toy_messenger::{ToyMessenger, index};
use crate::{Keystore, Signature, keygen, reshare, sign_batch};

async fn run_keygen(players: HashSet<usize>, th: usize) -> Vec<Keystore> {
    let db = Arc::new(DashMap::new());
    let mut handles = Vec::new();
    for &i in &players {
        let dbi = db.clone();
        let pls = players.clone();
        let h = tokio::spawn(async move {
            let ch = ToyMessenger::new(dbi);
            keygen(ch, "dkg-sid".into(), pls, i, th, None, None)
                .await
                .unwrap()
        });
        handles.push(h);
    }
    let mut ks = Vec::with_capacity(players.len());
    for h in handles {
        ks.push(h.await.unwrap());
    }
    ks.sort_by_key(|k| k.i);
    ks
}

async fn run_sign(
    keystores: Vec<Keystore>,
    signers: HashSet<usize>,
    msgs: Vec<Vec<u8>>,
) -> Vec<Signature> {
    let db = Arc::new(DashMap::new());
    let sid = "sign-sid".to_string();
    let mut handles = Vec::new();
    for ks in keystores.into_iter().filter(|k| signers.contains(&k.i)) {
        let dbi = db.clone();
        let sg = signers.clone();
        let sid_i = sid.clone();
        let msgs_i = msgs.clone();
        let h = tokio::spawn(async move {
            let ch = ToyMessenger::new(dbi);
            // 全部 offset = 0, 等价于不做 BIP32 派生.
            let offsets: Vec<Scalar> = (0..msgs_i.len()).map(|_| Scalar::default()).collect();
            sign_batch(ch, sid_i, sg, &ks, offsets, msgs_i)
                .await
                .unwrap()
        });
        handles.push(h);
    }
    let mut all = Vec::new();
    for h in handles {
        all.push(h.await.unwrap());
    }
    // 所有方应输出一致的签名向量.
    let first = all[0].clone();
    for sigs in &all[1..] {
        assert_eq!(sigs.len(), first.len());
        for (a, b) in sigs.iter().zip(first.iter()) {
            assert_eq!(a.R, b.R);
            assert_eq!(a.s, b.s);
        }
    }
    first
}

async fn run_reshare(
    sid: &str,
    inputs: Vec<(usize, Option<Keystore>)>,
    new_players: HashSet<usize>,
    th: usize,
) -> Vec<Keystore> {
    let db = Arc::new(DashMap::new());
    let mut handles = Vec::new();
    for (i, ks_opt) in inputs {
        let dbi = db.clone();
        let pls = new_players.clone();
        let sid_i = sid.to_string();
        let h = tokio::spawn(async move {
            let ch = ToyMessenger::new(dbi);
            reshare(ch, sid_i, pls, i, th, ks_opt.as_ref())
                .await
                .unwrap()
        });
        handles.push(h);
    }
    let mut ks = Vec::with_capacity(handles.len());
    for h in handles {
        ks.push(h.await.unwrap());
    }
    ks.sort_by_key(|k| k.i);
    ks
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_keygen_sign_2_of_2() {
    let players: HashSet<usize> = [1usize, 2].iter().copied().collect();
    let ks = run_keygen(players.clone(), 2).await;
    let sigs = run_sign(ks, players, vec![b"hello".to_vec()]).await;
    assert_eq!(sigs.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_keygen_sign_2_of_3() {
    let players: HashSet<usize> = [1usize, 2, 3].iter().copied().collect();
    let ks = run_keygen(players.clone(), 2).await;
    for member in &ks[1..] {
        assert_eq!(ks[0].vss_scheme, member.vss_scheme);
    }
    let signers: HashSet<usize> = [1usize, 3].iter().copied().collect();
    let sigs = run_sign(ks, signers, vec![b"hello".to_vec()]).await;
    assert_eq!(sigs.len(), 1);
}

#[test]
fn commitment_digest_binds_session_roster_threshold_and_all_coefficients() {
    let g = Curve25519::generator();
    let row_a = vec![g.clone(), g.add(g)];
    let row_b = vec![g.add(g), g.clone()];
    let mut table = HashMap::from([(1, row_a.clone()), (2, row_b.clone())]);
    let digest = commitment_view_digest("session", 2, &table);
    let reverse_order = HashMap::from([(2, row_b.clone()), (1, row_a.clone())]);
    assert_eq!(digest, commitment_view_digest("session", 2, &reverse_order));
    assert_ne!(digest, commitment_view_digest("next-session", 2, &table));
    assert_ne!(digest, commitment_view_digest("session", 1, &table));

    let different_roster = HashMap::from([(1, row_a), (3, row_b)]);
    assert_ne!(
        digest,
        commitment_view_digest("session", 2, &different_roster)
    );

    table.get_mut(&2).unwrap()[1] = g.add(g);
    assert_ne!(digest, commitment_view_digest("session", 2, &table));
}

#[tokio::test]
async fn keygen_rejects_conflicting_digests_before_sending_shares() {
    let sid = "digest-disagreement";
    let db = Arc::new(DashMap::new());
    let mut fixtures = ToyMessenger::new(db.clone());
    let row = vec![Curve25519::generator().clone(); 2];
    for (peer, digest) in [(2, [0u8; 32]), (3, [1u8; 32])] {
        fixtures.register_send(&row, sid, "FiX", peer, 1, 0);
        fixtures.register_send(&digest, sid, "FiX_digest", peer, 1, 0);
    }
    fixtures.exchange().await.unwrap();

    let keygen = keygen_inner(
        ToyMessenger::new(db.clone()),
        sid.into(),
        HashSet::from([1, 2, 3]),
        1,
        2,
        None,
        None,
    );
    let err = timeout(Duration::from_secs(10), keygen)
        .await
        .expect("keygen did not reject the conflicting digests")
        .err()
        .expect("keygen accepted the conflicting digests");
    assert_eq!(err.get_name(), "CommitmentViewMismatch");
    for peer in [2, 3] {
        assert!(db.contains_key(&index(sid, "FiX_digest", 1, peer, 0)));
        assert!(!db.contains_key(&index(sid, "xij_ct", 1, peer, 0)));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_sign_batch_two_messages() {
    let players: HashSet<usize> = [1usize, 2].iter().copied().collect();
    let ks = run_keygen(players.clone(), 2).await;
    let sigs = run_sign(
        ks,
        players,
        vec![b"first message".to_vec(), b"second message".to_vec()],
    )
    .await;
    assert_eq!(sigs.len(), 2);
    assert_ne!(sigs[0].R, sigs[1].R);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_reshare_rotation_2_of_3() {
    let old_players: HashSet<usize> = [1usize, 2, 3].iter().copied().collect();
    let old_ks = run_keygen(old_players.clone(), 2).await;
    let pk = old_ks[0].public_key();
    let cc = old_ks[0].chain_code;
    let inputs: Vec<(usize, Option<Keystore>)> =
        old_ks.iter().map(|k| (k.i, Some(k.clone()))).collect();
    let new_ks = run_reshare("reshare-rot", inputs, old_players.clone(), 2).await;
    for k in &new_ks {
        assert_eq!(k.public_key(), pk);
        assert_eq!(k.chain_code, cc);
    }
    let signers: HashSet<usize> = [2usize, 3].iter().copied().collect();
    let _ = run_sign(new_ks, signers, vec![b"after rotation".to_vec()]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_reshare_recover_lost_share() {
    let old_players: HashSet<usize> = [1usize, 2, 3].iter().copied().collect();
    let old_ks = run_keygen(old_players.clone(), 2).await;
    let pk = old_ks[0].public_key();
    let inputs: Vec<(usize, Option<Keystore>)> = old_ks
        .iter()
        .map(|k| (k.i, if k.i == 1 { None } else { Some(k.clone()) }))
        .collect();
    let new_ks = run_reshare("reshare-recover", inputs, old_players, 2).await;
    for k in &new_ks {
        assert_eq!(k.public_key(), pk);
    }
    // 含恢复方在内的任选两方签名.
    let signers: HashSet<usize> = [1usize, 2].iter().copied().collect();
    let _ = run_sign(new_ks, signers, vec![b"after recovery".to_vec()]).await;
}

#[test]
fn verify_rfc8032_vector_and_reject_identity_key() {
    // RFC 8032 §7.1, TEST 1 (empty message).
    let pk =
        hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
    let signature = hex::decode(concat!(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ))
    .unwrap();
    let pk = Point::new_from_bytes(&pk).unwrap();
    let sig = Signature {
        R: Point::new_from_bytes(&signature[..32]).unwrap(),
        s: Scalar::new_from_bytes(&signature[32..]),
    };
    sig.verify(&pk, b"").unwrap();
    assert!(sig.verify(&pk, b"changed").is_err());
    let err = sig.verify(Curve25519::identity(), b"").unwrap_err();
    assert_eq!(err.get_name(), "InvalidPublicKey");
}

#[tokio::test]
async fn keygen_rejects_identity_aggregate_from_nonzero_contributions() {
    let db = Arc::new(DashMap::new());
    let generate = |player, contribution: i32| {
        keygen(
            ToyMessenger::new(db.clone()),
            "identity-aggregate".into(),
            HashSet::from([1, 2]),
            player,
            2,
            Some(contribution.into()),
            None,
        )
    };
    let (first, second) = tokio::join!(generate(1, 1), generate(2, -1));
    for result in [first, second] {
        let err = result.err().expect("keygen returned an identity group key");
        assert_eq!(err.get_name(), "InvalidPublicKey");
    }
}

fn keystore_with_public_key(pk: Point) -> Keystore {
    Keystore {
        i: 1,
        vss_scheme: HashMap::from([(1, vec![pk]), (2, vec![Point::default()])]),
        ..Keystore::default()
    }
}

#[tokio::test]
async fn signing_rejects_identity_base_or_child_before_exchange() {
    let g = Curve25519::generator();
    let zero = Scalar::default();
    let one = Scalar::new_from_int(1);
    let mut missing_commitment = keystore_with_public_key(g.clone());
    missing_commitment.vss_scheme.get_mut(&1).unwrap().clear();
    for (ks, offsets) in [
        (
            keystore_with_public_key(Point::default()),
            vec![one.clone()],
        ),
        (keystore_with_public_key(g.clone()), vec![zero, one.neg()]),
        (missing_commitment, vec![one]),
    ] {
        let db = Arc::new(DashMap::new());
        let msgs = vec![b"message".to_vec(); offsets.len()];
        let sign = sign_batch(
            ToyMessenger::new(db.clone()),
            "invalid-sign-key".into(),
            HashSet::from([1, 2]),
            &ks,
            offsets,
            msgs,
        );
        let err = timeout(Duration::from_secs(2), sign)
            .await
            .expect("signing waited for the absent peer")
            .unwrap_err();
        assert_eq!(err.get_name(), "InvalidPublicKey");
        assert!(db.is_empty());
    }
}

#[tokio::test]
async fn reshare_rejects_identity_old_group_key_before_exchange() {
    let db = Arc::new(DashMap::new());
    let ks = keystore_with_public_key(Point::default());
    let rotate = reshare(
        ToyMessenger::new(db.clone()),
        "invalid-rotation-key".into(),
        HashSet::from([1, 2]),
        1,
        1,
        Some(&ks),
    );
    let err = timeout(Duration::from_secs(2), rotate)
        .await
        .expect("reshare waited for the absent peer")
        .err()
        .expect("reshare accepted the identity key");
    assert_eq!(err.get_name(), "InvalidPublicKey");
    assert!(db.is_empty());
}

#[test]
fn aes_nonce_wire_format_is_compatible_with_older_peers() {
    use crate::aes::{AEAD, aes_decrypt, aes_encrypt};

    #[derive(serde::Deserialize, serde::Serialize)]
    struct LegacyMessage {
        ciphertext: Vec<u8>,
        tag: Vec<u8>,
        aad: Vec<u8>,
    }

    let key = [7; 32];
    let plaintext = b"test share";
    let message = aes_encrypt(&key, plaintext).unwrap();
    let wire = serde_pickle::to_vec(&message, Default::default()).unwrap();
    let legacy: LegacyMessage = serde_pickle::from_slice(&wire, Default::default()).unwrap();
    assert_eq!(legacy.tag.len(), 12);
    assert_eq!(legacy.tag, message.aes_nonce);

    let old_wire = serde_pickle::to_vec(&legacy, Default::default()).unwrap();
    let named_fields = HashMap::from([
        ("ciphertext", &legacy.ciphertext),
        ("aes_nonce", &legacy.tag),
        ("aad", &legacy.aad),
    ]);
    let named_wire = serde_pickle::to_vec(&named_fields, Default::default()).unwrap();
    for bytes in [old_wire, named_wire] {
        let decoded: AEAD = serde_pickle::from_slice(&bytes, Default::default()).unwrap();
        assert_eq!(aes_decrypt(&key, &decoded).unwrap(), plaintext);
    }
}

#[test]
fn aes_decrypt_distinguishes_nonce_length_from_authentication_failure() {
    use crate::aes::{aes_decrypt, aes_encrypt};

    let key = [7; 32];
    let mut message = aes_encrypt(&key, b"test share").unwrap();
    for length in [0, 11, 13] {
        let mut malformed = message.clone();
        malformed.aes_nonce.resize(length, 0);
        let err = aes_decrypt(&key, &malformed).unwrap_err();
        assert_eq!(err.get_name(), "InvalidAesNonceLength");
    }
    message.ciphertext[0] ^= 1;
    let err = aes_decrypt(&key, &message).unwrap_err();
    assert_eq!(err.get_name(), "AesGcmDecryptFailed");
}
