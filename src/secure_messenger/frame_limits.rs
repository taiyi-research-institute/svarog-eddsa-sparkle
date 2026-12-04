use super::{CHUNK, MAX_CIPHERTEXT, MAX_MESSAGE, MAX_WIRE};
use crate::wire_pickle::Limits;

pub(super) fn handshake_limits(second: bool) -> Limits {
    // Empty-payload Noise NN: the public key (32 bytes), plus a 16-byte tag in round 2.
    let raw_len = if second { 48 } else { 32 };
    // The transport pickles Vec<u8> as a list of two-byte BININT1 instructions.
    Limits {
        bytes: 6 + 2 * raw_len,
        records: 1 + raw_len,
        depth: 1,
        scratch: 0,
    }
}

pub(super) fn frame_limits(sid: &str, topic: &str, threshold: usize) -> Option<Limits> {
    let plaintext = match topic {
        "ComRi" => 6 + 2 * 64, // Vec<u8> containing a SHA-512 digest
        // These arrays, curve points and scalars serialize as 32-element tuples.
        "Ri" | "zi" | "FiX_commit" | "FiX_digest" | "FiX_salt" | "reshare/r0b/split" => 69,
        // A list of points: 66 bytes per tuple, plus pickle's list block delimiters.
        "FiX" => threshold
            .saturating_mul(68)
            .saturating_add(8)
            .min(MAX_MESSAGE),
        // AEAD (48 + 12 + 64 bytes); a DLog proof and digest; or old key metadata.
        "xij_ct" | "xi_proof" | "reshare/r0a/announce" => 512,
        #[cfg(test)]
        "first" | "second" | "records" | "broadcast" | "never-sent" => MAX_MESSAGE,
        _ => return None,
    };
    let fragments = plaintext.div_ceil(CHUNK);
    // Each Payload has 8 named fields, 5 indices (up to 11 bytes apiece in
    // pickle v3) and one bytes header. 176 covers these and the Noise tag.
    let envelope = sid.len().saturating_add(topic.len()).saturating_add(176);
    let ciphertext = plaintext
        .saturating_add(envelope.saturating_mul(fragments))
        .min(fragments * MAX_CIPHERTEXT);
    // The outer pickle adds a 2-field Fragment dict per chunk (including its
    // nonce and list block delimiters), and one WireMessage dict for the list.
    let bytes = (ciphertext + fragments * 64 + 32).min(MAX_WIRE);
    Some(Limits {
        bytes,
        // Root dict, key, list; then one dict, two keys and two values per fragment.
        records: 3 + 5 * fragments,
        depth: 3,
        scratch: bytes.min(MAX_CIPHERTEXT),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_messenger::{Address, WireMessage, tests::pair};
    use crate::wire_pickle;
    use svarog_curve25519::Point;

    #[test]
    fn handshake_bounds_match_the_encoded_noise_messages() {
        for (second, raw_len) in [(false, 32), (true, 48)] {
            let message = vec![0xffu8; raw_len];
            let bytes = serde_pickle::to_vec(&message, Default::default()).unwrap();
            let limits = handshake_limits(second);
            assert_eq!(bytes.len(), limits.bytes);
            let got: Vec<u8> = wire_pickle::decode(&mut bytes.as_slice(), limits).unwrap();
            assert_eq!(got, message);
        }
    }

    #[tokio::test]
    async fn frame_bounds_cover_signed_messages_and_fragmented_commitment_tables() {
        let (mut sender, _, _) = pair().await;
        let sid = format!("session/{}", "签".repeat(1024));
        let threshold = 1025; // Both the pickle list and the Noise message span blocks.
        let table = vec![Point::default(); threshold];
        let digest = vec![0xffu8; 64];
        let commitment = serde_pickle::to_vec(&digest, Default::default()).unwrap();
        let coefficients = serde_pickle::to_vec(&table, Default::default()).unwrap();
        sender.peers[&2].lock().unwrap().next_nonce = u64::MAX - 4;
        for (topic, plaintext) in [("ComRi", commitment), ("FiX", coefficients)] {
            let address = Address {
                sid: sid.clone(),
                topic: topic.into(),
                src: 1,
                dst: 2,
                seq: usize::MAX,
            };
            let message = sender.seal(&address, 2, &plaintext).unwrap();
            let bytes = serde_pickle::to_vec(&message, Default::default()).unwrap();
            let limits = frame_limits(&sid, topic, threshold).unwrap();
            assert!(bytes.len() <= limits.bytes);
            let decoded: WireMessage = wire_pickle::decode(&mut bytes.as_slice(), limits).unwrap();
            assert_eq!(decoded.fragments.len(), plaintext.len().div_ceil(CHUNK));
        }
        assert!(frame_limits(&sid, "FiX", usize::MAX).unwrap().bytes <= MAX_WIRE);
    }
}
