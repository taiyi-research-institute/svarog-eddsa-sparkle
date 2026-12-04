//! Threshold EdDSA MPC keygen (Curve25519).
//!
//! Stages:
//! 1. Commit to each Feldman coefficient vector with a fresh secret salt.
//! 2. Confirm the same commitment table, then reveal and verify the salted openings.
//! 3. [xij_ct]   DH-AES encrypted share exchange $f_i(j)$. Verify via Feldman on receipt.
//! 4. [xi_proof] Verify final share proofs and confirm the root public key and chain code.
//!
//! Output: `svarog_lagrange::Keystore<Curve25519>`.

use std::collections::{BTreeMap, HashSet};

use curve_abstract::{TrCurve, TrMessenger, TrPoint as _, TrScalar as _};
use erreur::*;
use rug::{Integer, integer::Order};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use svarog_curve25519::{Curve25519, Point};
use svarog_lagrange::{Keystore, VerifiableSecretSharing};

use crate::BoundedMessenger;
use crate::aes::{AEAD, aes_decrypt, aes_encrypt};
use crate::dlog_proof::{DLogProof, dlog_prove, dlog_verify};
use crate::make_map;
use crate::rng::fill_random;
use crate::secure_messenger::SecureMessenger;
use crate::validate_public_key;

#[derive(Clone, Default, Serialize, Deserialize)]
struct FinalShareConfirmation {
    proof: DLogProof<Curve25519>,
    key_digest: [u8; 32],
}

pub(super) fn contribution_digest(
    sid: &str,
    player: usize,
    salt: &[u8; 32],
    coefficients: &[Point],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"svarog-eddsa-sparkle/keygen/FiX/commit/v2");
    hash.update((sid.len() as u64).to_be_bytes());
    hash.update(sid.as_bytes());
    hash.update((player as u64).to_be_bytes());
    hash.update(salt);
    for point in coefficients {
        hash.update(point.to_bytes());
    }
    hash.finalize().into()
}

pub(super) fn commitment_view_digest(
    sid: &str,
    threshold: usize,
    commitments: &BTreeMap<usize, [u8; 32]>,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"svarog-eddsa-sparkle/keygen/FiX/view/v2");
    hash.update((sid.len() as u64).to_be_bytes());
    hash.update(sid.as_bytes());
    hash.update((threshold as u64).to_be_bytes());
    for (&player, digest) in commitments {
        hash.update((player as u64).to_be_bytes());
        hash.update(digest);
    }
    hash.finalize().into()
}

/// Generate a key and one share per participant. The transport controls buffering of incoming messages.
pub async fn keygen(
    chan: impl TrMessenger,
    sid: String,
    players: HashSet<usize>,
    i: usize,
    th: usize,
    imported_ui: Option<Integer>,
    chain_code: Option<[u8; 32]>,
) -> Resultat<Keystore<Curve25519>> {
    keygen_with_transport(
        crate::receive::Legacy::new(chan),
        sid,
        players,
        i,
        th,
        imported_ui,
        chain_code,
    )
    .await
}

/// Generate a key and one share per participant. The transport applies protocol limits before buffering a frame.
pub async fn keygen_bounded(
    chan: impl BoundedMessenger,
    sid: String,
    players: HashSet<usize>,
    i: usize,
    th: usize,
    imported_ui: Option<Integer>,
    chain_code: Option<[u8; 32]>,
) -> Resultat<Keystore<Curve25519>> {
    keygen_with_transport(chan, sid, players, i, th, imported_ui, chain_code).await
}

async fn keygen_with_transport(
    chan: impl crate::receive::FrameTransport,
    sid: String,
    players: HashSet<usize>,
    i: usize,
    th: usize,
    imported_ui: Option<Integer>,
    chain_code: Option<[u8; 32]>,
) -> Resultat<Keystore<Curve25519>> {
    assert_throw!(
        players.contains(&i),
        "InvalidArgument",
        format!("keygen: party {} not in players", i)
    );
    assert_throw!(
        (1..=players.len()).contains(&th),
        "InvalidThreshold",
        format!("keygen: threshold {th} must be in 1..={}", players.len())
    );
    let chan = SecureMessenger::establish(chan, &sid, &players, i, th)
        .await
        .catch("SecureChannelFailed", "keygen")?;
    keygen_inner(chan, sid, players, i, th, imported_ui, chain_code).await
}

pub(crate) async fn keygen_inner(
    mut chan: impl TrMessenger,
    sid: String,
    players: HashSet<usize>,
    i: usize,
    th: usize,
    imported_ui: Option<Integer>,
    chain_code: Option<[u8; 32]>,
) -> Resultat<Keystore<Curve25519>> {
    assert_throw!(
        players.contains(&i),
        "InvalidArgument",
        format!("keygen: party {} not in players", i)
    );

    let others = {
        let mut val = players.clone();
        let _ = val.remove(&i);
        val
    };

    // ===== [FiX] polynomial + commitments + broadcast =====
    let ui_original = match &imported_ui {
        None => {
            let mut num = [0u8; 32];
            loop {
                fill_random(&mut num);
                num[0] &= 0x1f; // The subgroup order is 253 bits.
                let candidate = Integer::from_digits(&num, Order::Msf);
                if &candidate < Curve25519::curve_order() {
                    break candidate;
                }
            }
        }
        Some(val) => val.clone(),
    };
    let ui = <Curve25519 as TrCurve>::ScalarT::new_from_int(&ui_original);
    let (_fiX, FiX, xij_send) = Curve25519::generate_shares(&ui, &players, th);

    let mut salt = [0u8; 32];
    fill_random(&mut salt);
    let local_commitment = contribution_digest(&sid, i, &salt, &FiX);
    let mut commitments: BTreeMap<_, _> = others.iter().map(|&j| (j, [0u8; 32])).collect();
    for (&j, received) in &mut commitments {
        chan.register_send(&local_commitment, &sid, "FiX_commit", i, j, 0);
        chan.register_recv(received, &sid, "FiX_commit", j, i, 0);
    }
    chan.exchange()
        .await
        .catch("ExchangeFailed", "keygen stage: FiX_commit")?;
    commitments.insert(i, local_commitment);

    // Compare the full table over the authenticated peer channels before revealing any coefficient points.
    let digest = commitment_view_digest(&sid, th, &commitments);
    let mut peer_digests = make_map!(&others, [0u8; 32]);
    for (&j, received) in &mut peer_digests {
        chan.register_send(&digest, &sid, "FiX_digest", i, j, 0);
        chan.register_recv(received, &sid, "FiX_digest", j, i, 0);
    }
    chan.exchange()
        .await
        .catch("ExchangeFailed", "keygen stage: FiX_digest")?;
    for (j, received) in peer_digests {
        assert_throw!(
            received == digest,
            "CommitmentViewMismatch",
            format!("keygen: commitment table digest differs from peer {}", j)
        );
    }

    let mut FjX_recv = make_map!(&players, Vec::<<Curve25519 as TrCurve>::PointT>::new());
    let mut salts = make_map!(&others, [0u8; 32]);
    for j in &others {
        let FjX = FjX_recv.get_mut(j).unwrap();
        chan.register_send(&salt, &sid, "FiX_salt", i, *j, 0);
        chan.register_recv(salts.get_mut(j).unwrap(), &sid, "FiX_salt", *j, i, 0);
        let _ = chan.register_send(&FiX, &sid, "FiX", i, *j, 0);
        let _ = chan.register_recv(FjX, &sid, "FiX", *j, i, 0);
    }
    chan.exchange()
        .await
        .catch("ExchangeFailed", "keygen stage: FiX")?;
    for j in &others {
        let FjX = &FjX_recv[j];
        // https://blog.trailofbits.com/2024/02/20/breaking-the-shared-key-in-threshold-signature-schemes/
        assert_throw!(
            FjX.len() == th,
            "InvalidPolyCommitLen",
            format!("keygen: peer {} sent FjX of wrong length", j)
        );
        assert_throw!(
            contribution_digest(&sid, *j, &salts[j], FjX) == commitments[j],
            "InvalidContributionOpening",
            format!("keygen: opening differs from the commitment of player {j}")
        );
    }
    let _ = FjX_recv.insert(i, FiX);
    let vss_scheme = FjX_recv;

    let mut pk = Curve25519::identity().clone();
    for j in &players {
        let guj = &vss_scheme.get(j).unwrap()[0];
        pk = pk.add(guj);
    }
    validate_public_key(&pk)?;

    // ===== [xij_ct] DH-AES encrypted share exchange =====
    let mut aes_key_hold = make_map!(&others, Vec::<u8>::new());
    for j in &others {
        let guj = &vss_scheme.get(j).unwrap()[0];
        let dh = guj.mul_x(&ui).to_bytes();
        let _ = aes_key_hold.insert(*j, dh);
    }

    let mut xji_ct_recv_map = make_map!(&others, AEAD::default());
    for j in &others {
        let key = &aes_key_hold[j];
        let xij = xij_send[j].to_bytes();
        let xij_ct = aes_encrypt(key, &xij)
            .catch("AesEncryptFailed", format!("keygen: xij to peer {}", j))?;

        let xji = xji_ct_recv_map.get_mut(j).unwrap();
        let _ = chan.register_send(&xij_ct, &sid, "xij_ct", i, *j, 0);
        let _ = chan.register_recv(xji, &sid, "xij_ct", *j, i, 0);
    }
    chan.exchange()
        .await
        .catch("ExchangeFailed", "keygen stage: xij_ct")?;

    let mut xji_recv = make_map!(&others, Curve25519::zero().clone());
    let mut xi = xij_send[&i].clone();
    drop(xij_send);
    for j in &others {
        let key = &aes_key_hold[j];
        let xji_ct = &xji_ct_recv_map[j];
        let xji: Vec<u8> = aes_decrypt(key, xji_ct)
            .catch("AesDecryptFailed", format!("keygen: xji from peer {}", j))?;
        let xji = <Curve25519 as TrCurve>::ScalarT::new_from_bytes(&xji);
        let _ = xji_recv.insert(*j, xji);
    }
    Curve25519::verify_fj_at_i(i, &xji_recv, &vss_scheme)
        .catch("FeldmanVerifyFailed", "keygen: f_j(i) * G != F_j(i)")?;

    for j in &others {
        xi = xi.add(&xji_recv[j]);
    }
    drop(xji_ct_recv_map);

    // ===== [xi_proof] final share proof and agreement on the extended public key =====
    let pk_bytes = pk.to_bytes();
    let chain_code =
        chain_code.unwrap_or_else(|| Sha512::digest(&pk_bytes)[..32].try_into().unwrap());
    let key_digest = Sha256::new()
        .chain_update(b"svarog-eddsa-sparkle/keygen/extended-public-key/v1")
        .chain_update((sid.len() as u64).to_be_bytes())
        .chain_update(sid.as_bytes())
        .chain_update(&pk_bytes)
        .chain_update(chain_code)
        .finalize()
        .into();
    let (_, proof) = dlog_prove::<Curve25519>(&xi);
    let confirmation = FinalShareConfirmation { proof, key_digest };
    let mut confirmations = make_map!(&others, FinalShareConfirmation::default());
    for (&j, received) in &mut confirmations {
        chan.register_send(&confirmation, &sid, "xi_proof", i, j, 0);
        chan.register_recv(received, &sid, "xi_proof", j, i, 0);
    }
    chan.exchange()
        .await
        .catch("ExchangeFailed", "keygen stage: xi_proof")?;
    for (j, received) in confirmations {
        assert_throw!(
            received.key_digest == key_digest,
            "InconsistentKeyMaterial",
            format!("keygen: peer {j} disagrees on root public key or chain code")
        );
        let xjG = Curve25519::eval_xi_com(j, &vss_scheme);
        dlog_verify(&received.proof, &xjG)
            .catch("InvalidDLogProof", format!("keygen: dishonest peer {}", j))?;
    }

    Ok(Keystore {
        i,
        ui: ui_original,
        xi,
        vss_scheme,
        chain_code,
        aux: vec![],
    })
}

#[cfg(test)]
mod chain_code_tests;
