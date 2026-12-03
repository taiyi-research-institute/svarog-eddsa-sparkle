//! `svarog-eddsa-sparkle`: Sparkle threshold EdDSA (Curve25519).
//!
//! * [`keygen`] - Feldman VSS + DLog proof + AES encrypted share distribution.
//! * [`sign_batch`] - Sparkle 3-round signing, N messages per batch.
//! * [`reshare`] - share rotation (player set and threshold unchanged).
//!
//! Messaging via [`curve_abstract::TrMessenger`]; errors via [`erreur::Resultat`].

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
pub(crate) mod rng;
mod secure_messenger;
mod wire_pickle;

mod keygen;
pub use keygen::keygen;

mod sign;
pub use sign::{Signature, sign_batch};

mod reshare;
pub use reshare::reshare;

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

fn checked_root_public_key(keystore: &Keystore) -> Resultat<Point> {
    assert_throw!(
        keystore.vss_scheme.values().all(|row| !row.is_empty()),
        "InvalidPublicKey",
        "cannot compute the public key without each member's constant commitment"
    );
    let pk = keystore.public_key();
    validate_public_key(&pk)?;
    Ok(pk)
}
