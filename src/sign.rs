//! Sparkle threshold EdDSA batch signing (Curve25519).
//!
//! 3-round commit-reveal-respond, N messages per batch. For each (msg, tweak):
//! 1. Derive child public key $\mathrm{pk}^{(s)} = \mathrm{pk} + \nabla x^{(s)} G$, adjust $x_i^{(s)}$.
//! 2. R1 broadcast $H(m, S, R_i)$. R2 reveal $R_i$. R3 broadcast
//!    $z_i = r_i + c\cdot\lambda_i\cdot x_i^{(s)}$, where $c = H(R, \mathrm{pk}^{(s)}, m)$.
//! 3. Verify $z_j G = R_j + (\lambda_j c)(X_j + \nabla x^{(s)} G)$, aggregate $s = \sum_i z_i$.
//!
//! The first-round commitment binds the message, sorted signer list, and nonce point.
//! Each signer ID is encoded as an unsigned 64-bit little-endian integer.
//! The secure messenger checks the session ID, sender, and batch index.

use std::collections::HashSet;

use curve_abstract::{TrMessenger, TrPoint as _, TrScalar as _};
use erreur::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512, digest::Update};
use svarog_curve25519::{Curve25519, Point, Scalar};
use svarog_lagrange::{Keystore, VerifiableSecretSharing};

use crate::BoundedMessenger;
use crate::macros::make_vec_with;
use crate::secure_messenger::SecureMessenger;
use crate::{checked_key_parameters, let_immutable, make_map, make_vec, validate_public_key};

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Signature {
    pub R: Point,
    pub s: Scalar,
}

pub(super) fn encode_signers(signers: &HashSet<usize>) -> Vec<u8> {
    let mut ids: Vec<_> = signers.iter().copied().collect();
    ids.sort_unstable();
    ids.into_iter()
        .flat_map(|id| (id as u64).to_le_bytes())
        .collect()
}

/// Sign a batch of messages with the selected shares. The transport controls buffering of incoming messages.
pub async fn sign_batch(
    chan: impl TrMessenger,
    sid: String,
    signers: HashSet<usize>,
    keystore: &Keystore<Curve25519>,
    offsets: Vec<Scalar>,
    msgs: Vec<Vec<u8>>,
) -> Resultat<Vec<Signature>> {
    sign_batch_with_transport(
        crate::receive::Legacy::new(chan),
        sid,
        signers,
        keystore,
        offsets,
        msgs,
    )
    .await
}

/// Sign a batch of messages with the selected shares. The transport applies protocol limits before buffering a frame.
pub async fn sign_batch_bounded(
    chan: impl BoundedMessenger,
    sid: String,
    signers: HashSet<usize>,
    keystore: &Keystore<Curve25519>,
    offsets: Vec<Scalar>,
    msgs: Vec<Vec<u8>>,
) -> Resultat<Vec<Signature>> {
    sign_batch_with_transport(chan, sid, signers, keystore, offsets, msgs).await
}

async fn sign_batch_with_transport(
    chan: impl crate::receive::FrameTransport,
    sid: String,
    signers: HashSet<usize>,
    keystore: &Keystore<Curve25519>,
    offsets: Vec<Scalar>,
    msgs: Vec<Vec<u8>>,
) -> Resultat<Vec<Signature>> {
    let sid = &sid;
    let my_id = keystore.i;
    assert_throw!(
        signers.contains(&my_id),
        "NotASigner",
        format!("sign_batch: party {} not in signers", my_id)
    );
    let others = {
        let mut val = signers.clone();
        let _ = val.remove(&my_id);
        val
    };
    let ntask = msgs.len();
    assert_throw!(ntask >= 1, "EmptyBatch", "sign_batch: msgs is empty");
    assert_throw!(
        offsets.len() == ntask,
        "LenMismatch",
        format!(
            "sign_batch: offsets.len()={} but msgs.len()={}",
            offsets.len(),
            ntask
        )
    );

    let (base_pk, threshold) = checked_key_parameters(keystore)?;
    assert_throw!(
        signers.len() >= threshold,
        "InsufficientSigners",
        format!(
            "sign_batch: need {threshold} participants, got {}",
            signers.len()
        )
    );
    let mut child_pk_vec = Vec::with_capacity(ntask);
    for offset in &offsets {
        let child_pk = base_pk.add_gx(offset);
        validate_public_key(&child_pk)?;
        child_pk_vec.push(child_pk);
    }

    let mut chan = SecureMessenger::establish(chan, sid, &signers, my_id, threshold)
        .await
        .catch("SecureChannelFailed", "sign_batch")?;

    let signer_bytes = encode_signers(&signers);

    let recv_keys: HashSet<(usize, usize)> = {
        let mut obj = HashSet::new();
        for j in &others {
            for seq in 0..ntask {
                let _ = obj.insert((*j, seq));
            }
        }
        obj
    };

    // -- R1 broadcast $\mathrm{ComR}_i = H(m, S, R_i)$ --
    let ri_hold = make_vec_with(ntask, |_| Scalar::new_rand());
    let Ri_send = make_vec_with(ntask, |seq| Point::new_gx(&ri_hold[seq]));
    let ComRi_send = make_vec_with(ntask, |seq| {
        Sha512::new()
            .chain(&msgs[seq])
            .chain(&signer_bytes)
            .chain(Ri_send[seq].to_bytes())
            .finalize()
            .to_vec()
    });
    let mut ComRj_recv = make_map!(&recv_keys, Vec::<u8>::new());

    for (seq, val) in ComRi_send.iter().enumerate() {
        let _ = chan.register_send(val, sid, "ComRi", my_id, 0, seq);
        for j in &others {
            let out = ComRj_recv.get_mut(&(*j, seq)).unwrap();
            let _ = chan.register_recv(out, sid, "ComRi", *j, 0, seq);
        }
    }
    chan.exchange()
        .await
        .catch("ExchangeFailed", "sign_batch R1 (ComRi)")?;
    let_immutable!(ComRj_recv);

    // -- R2 reveal $R_i$ --
    let mut Rj_recv = make_map!(&recv_keys, Point::default());
    for (seq, val) in Ri_send.iter().enumerate() {
        let _ = chan.register_send(val, sid, "Ri", my_id, 0, seq);
        for j in &others {
            let out = Rj_recv.get_mut(&(*j, seq)).unwrap();
            let _ = chan.register_recv(out, sid, "Ri", *j, 0, seq);
        }
    }
    chan.exchange()
        .await
        .catch("ExchangeFailed", "sign_batch R2 (Ri)")?;
    let_immutable!(Rj_recv);

    for (seq, msg) in msgs.iter().enumerate() {
        for j in &others {
            let j_idx = &(*j, seq);
            let com_eval = Sha512::new()
                .chain(msg)
                .chain(&signer_bytes)
                .chain(Rj_recv[j_idx].to_bytes())
                .finalize()
                .to_vec();
            let com_recv = &ComRj_recv[j_idx];
            assert_throw!(
                &com_eval == com_recv,
                "InvalidCommitment",
                format!("sign_batch: ComR mismatch for peer {} seq {}", j, seq)
            );
        }
    }

    // Aggregate $R = \sum_j R_j$.
    let mut R_hold = make_vec!(ntask, Point::default());
    for seq in 0..ntask {
        let R = R_hold.get_mut(seq).unwrap();
        *R = R.add(&Ri_send[seq]);
        for j in &others {
            *R = R.add(&Rj_recv[&(*j, seq)]);
        }
    }
    let_immutable!(R_hold);

    // Challenge $c = H(R \| \mathrm{pk} \| m)$.
    let c_hold = make_vec_with(ntask, |seq| {
        let c = Sha512::new()
            .chain(R_hold[seq].to_bytes())
            .chain(child_pk_vec[seq].to_bytes())
            .chain(&msgs[seq])
            .finalize()
            .to_vec();
        Scalar::new_from_bytes(&c)
    });

    // -- R3 broadcast $z_i = r_i + c\cdot\lambda_i\cdot x_i$ --
    let lambda_i = Curve25519::lagrange_lambda(my_id, &signers);
    let zi_send = make_vec_with(ntask, |seq| {
        let c = &c_hold[seq];
        let ri = &ri_hold[seq];
        let xi = keystore.xi.add(&offsets[seq]);
        ri.add(&c.mul(&lambda_i).mul(&xi))
    });
    let mut zj_recv = make_map!(&recv_keys, Scalar::default());
    for (seq, val) in zi_send.iter().enumerate() {
        let _ = chan.register_send(val, sid, "zi", my_id, 0, seq);
        for j in &others {
            let out = zj_recv.get_mut(&(*j, seq)).unwrap();
            let _ = chan.register_recv(out, sid, "zi", *j, 0, seq);
        }
    }
    chan.exchange()
        .await
        .catch("ExchangeFailed", "sign_batch R3 (zi)")?;
    let_immutable!(zj_recv);

    for j in &others {
        let lambda_j = Curve25519::lagrange_lambda(*j, &signers);
        let base_share = Curve25519::eval_xi_com(*j, &keystore.vss_scheme);
        // X_j + offset·G = (X_j - base_pk) + child_pk for every message.
        let share_minus_root = base_share.sub(&base_pk);
        for seq in 0..ntask {
            let j_idx = &(*j, seq);
            let zjG = Point::new_gx(&zj_recv[j_idx]);
            let Rj = &Rj_recv[j_idx];
            let c = &c_hold[seq];
            let child_share = share_minus_root.add(&child_pk_vec[seq]);
            let zj_valid = zjG == Rj.add(&child_share.mul_x(&lambda_j.mul(c)));
            assert_throw!(
                zj_valid,
                "InvalidPartialSignature",
                format!("sign_batch: z_j check failed for peer {} seq {}", j, seq)
            );
        }
    }

    // Aggregate + local verify.
    let mut sig_vec = Vec::new();
    for seq in 0..ntask {
        let R = R_hold[seq].clone();
        let mut s = zi_send[seq].clone();
        for j in &others {
            let zj = &zj_recv[&(*j, seq)];
            s = s.add(zj);
        }
        let sig = Signature { R, s };
        sig.verify(&child_pk_vec[seq], &msgs[seq])
            .catch("EdDSAVerifyFailed", format!("sign_batch: seq {}", seq))?;
        sig_vec.push(sig);
    }

    Ok(sig_vec)
}

impl Signature {
    pub fn verify(&self, pk: &Point, m: &[u8]) -> Resultat<()> {
        validate_public_key(pk)?;
        let c = Sha512::new()
            .chain(self.R.to_bytes())
            .chain(pk.to_bytes())
            .chain(m)
            .finalize()
            .to_vec();
        let c = Scalar::new_from_bytes(&c);
        let lhs = Point::new_gx(&self.s);
        let rhs = self.R.add(&pk.mul_x(&c));
        assert_throw!(
            lhs == rhs,
            "EdDSAVerifyFailed",
            "EdDSA signature verification failed"
        );
        Ok(())
    }

    pub fn to_rsv(&self) -> (Vec<u8>, Vec<u8>, u8) {
        (self.R.to_bytes(), self.s.to_bytes(), 0)
    }
}
