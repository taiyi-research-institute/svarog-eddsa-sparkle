use super::*;
use crate::toy_messenger::ToyMessenger;
use dashmap::DashMap;
use ring::hmac;
use std::sync::{Arc, atomic::Ordering};
use svarog_curve25519::Scalar;
use tokio::time::{Duration, timeout};

// Contributions 1, 2 and 3 make the root known before the exchange. This
// lets callers supply the exact bytes another member obtains from None.
fn expected_root() -> Point {
    Point::new_gx(&Scalar::new(6))
}

async fn generate(codes: [Option<[u8; 32]>; 3]) -> [Resultat<crate::Keystore>; 3] {
    let db = Arc::new(DashMap::new());
    let member = |i: usize| {
        let ch = ToyMessenger::new(db.clone());
        let count = ch.exchange_counter();
        let code = codes[i - 1];
        async move {
            let result = keygen(
                ch,
                "chain-code-agreement".into(),
                HashSet::from([1, 2, 3]),
                i,
                2,
                Some(i.into()),
                code,
            )
            .await;
            // Two transport handshakes, then commit, confirm, open, share, prove.
            assert_eq!(count.load(Ordering::Relaxed), 7);
            result
        }
    };
    timeout(Duration::from_secs(15), async {
        let (a, b, c) = tokio::join!(member(1), member(2), member(3));
        [a, b, c]
    })
    .await
    .expect("all three members must finish keygen")
}

// The business-layer non-hardened path m/7. The left HMAC half is read
// big-endian before reduction, including on the Edwards curve.
fn child_at_seven(root: &Point, chain_code: &[u8; 32]) -> Point {
    let mut input = root.to_bytes();
    input.extend_from_slice(&7u32.to_be_bytes());
    let digest = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, chain_code), &input);
    let offset = Integer::from_digits(&digest.as_ref()[..32], Order::Msf);
    root.add_gx(&Scalar::new_from_int(offset))
}

#[tokio::test]
async fn equal_explicit_codes_agree_on_the_child_public_key() {
    let explicit = [0x56; 32];
    let expected = expected_root();
    let child = child_at_seven(&expected, &explicit);
    for member in generate([Some(explicit); 3]).await {
        let member = member.unwrap();
        assert_eq!(member.public_key(), expected);
        assert_eq!(member.chain_code, explicit);
        assert_eq!(
            child_at_seven(&member.public_key(), &member.chain_code),
            child
        );
    }
}

#[tokio::test]
async fn default_and_equivalent_explicit_code_agree() {
    let pk = expected_root();
    let default = Sha512::digest(pk.to_bytes())[..32].try_into().unwrap();
    for codes in [[None; 3], [None, Some(default), None]] {
        for member in generate(codes).await {
            let member = member.unwrap();
            assert_eq!(member.public_key(), pk);
            assert_eq!(member.chain_code, default);
        }
    }
}

#[tokio::test]
async fn unequal_codes_fail_keygen_for_every_member() {
    for result in generate([Some([2; 32]), Some([2; 32]), Some([3; 32])]).await {
        let error = result
            .err()
            .expect("conflicting chain codes produced a keystore");
        assert_eq!(error.get_name(), "InconsistentKeyMaterial");
    }
}
