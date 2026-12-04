//! `svarog-eddsa-sparkle`: Sparkle threshold EdDSA (Curve25519).
//!
//! * [`keygen`] - Feldman VSS + DLog proof + AES encrypted share distribution.
//! * [`sign_batch`] - Sparkle 3-round signing, N messages per batch.
//! * [`reshare`] - share rotation using a quorum of existing shares.
//!
//! Messaging uses [`curve_abstract::TrMessenger`]. For transport-enforced receive limits, see [`bounded`].

#![allow(nonstandard_style)]

use curve_abstract::TrCurve;
use erreur::{Resultat, assert_throw};
use svarog_curve25519::{Curve25519, Point};

#[cfg(test)]
mod decode_memory;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod toy_messenger;

mod macros;

pub(crate) mod aes;
pub(crate) mod dlog_proof;
mod plaintext;
mod receive;
pub(crate) mod rng;
pub use receive::{BoundedMessenger, ReceiveFrame, with_bounded_receives};
mod secure_messenger;
mod wire_pickle;

mod keygen;
pub use keygen::keygen;

mod sign;
pub use sign::{Signature, sign_batch};

mod reshare;
pub use reshare::reshare;

/// Protocol entry points for transports that enforce per-frame and per-round receive limits.
pub mod bounded {
    pub use crate::keygen::keygen_bounded as keygen;
    pub use crate::reshare::reshare_bounded as reshare;
    pub use crate::sign::sign_batch_bounded as sign_batch;
}

pub type Keystore = svarog_lagrange::Keystore<svarog_curve25519::Curve25519>;

/// Checks that a prime-order subgroup point can be used as an EdDSA public key.
/// Call this before registering or storing a public key supplied by another party.
pub fn validate_public_key(pk: &Point) -> Resultat<()> {
    assert_throw!(
        pk != Curve25519::identity(),
        "InvalidPublicKey",
        "the identity point cannot be used as an EdDSA public key"
    );
    Ok(())
}

fn checked_key_parameters(keystore: &Keystore) -> Resultat<(Point, usize)> {
    let threshold = keystore.vss_scheme.values().next().map_or(0, Vec::len);
    assert_throw!(
        (1..=keystore.vss_scheme.len()).contains(&threshold)
            && keystore
                .vss_scheme
                .values()
                .all(|row| row.len() == threshold),
        "InvalidPublicKey",
        "keystore must contain one commitment per coefficient and agree on a valid threshold"
    );
    let pk = keystore.public_key();
    validate_public_key(&pk)?;
    Ok((pk, threshold))
}
