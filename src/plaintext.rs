//! Temporary byte storage for the secure transport. Growth wipes the old allocation
//! before releasing it, just as dropping the completed buffer does.

use serde::de::{Error, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use std::io::{self, Write};
use std::ops::{Deref, DerefMut};
use zeroize::Zeroize;

#[derive(Default)]
pub(crate) struct Plaintext(Vec<u8>);

impl Plaintext {
    pub(crate) fn serialize(value: &impl Serialize) -> serde_pickle::Result<Self> {
        let mut bytes = Self::default();
        serde_pickle::to_writer(&mut bytes, value, Default::default())?;
        Ok(bytes)
    }

    pub(crate) fn zeroed(len: usize) -> Self {
        Self(vec![0; len])
    }

    // Only the successful Noise encryption path transfers ownership to the wire.
    pub(crate) fn into_ciphertext(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.0.capacity()
    }
}

impl Drop for Plaintext {
    fn drop(&mut self) {
        #[cfg(test)]
        let marked = crate::secure_messenger::plaintext_tests::contains_marker(&self.0);
        self.0.as_mut_slice().zeroize();
        self.0.spare_capacity_mut().zeroize();
        #[cfg(test)]
        crate::secure_messenger::plaintext_tests::observe_wipe(marked, &self.0);
    }
}

impl Write for Plaintext {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.0.capacity() - self.0.len() {
            let required = self
                .0
                .len()
                .checked_add(bytes.len())
                .ok_or(io::ErrorKind::OutOfMemory)?;
            let capacity = required
                .checked_next_power_of_two()
                .unwrap_or(required)
                .max(128);
            let mut next = Vec::new();
            next.try_reserve_exact(capacity).map_err(io::Error::other)?;
            next.extend_from_slice(&self.0);
            *self = Self(next);
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Deref for Plaintext {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for Plaintext {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl AsRef<[u8]> for Plaintext {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<'de> Deserialize<'de> for Plaintext {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Bytes;
        impl<'de> Visitor<'de> for Bytes {
            type Value = Plaintext;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a byte array")
            }

            fn visit_bytes<E: Error>(self, bytes: &[u8]) -> Result<Plaintext, E> {
                Ok(Plaintext(bytes.to_vec()))
            }

            fn visit_byte_buf<E: Error>(self, bytes: Vec<u8>) -> Result<Plaintext, E> {
                Ok(Plaintext(bytes))
            }

            fn visit_str<E: Error>(self, value: &str) -> Result<Plaintext, E> {
                self.visit_bytes(value.as_bytes())
            }

            fn visit_string<E: Error>(self, value: String) -> Result<Plaintext, E> {
                self.visit_byte_buf(value.into_bytes())
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Plaintext, A::Error> {
                let mut bytes = Plaintext::default();
                while let Some(byte) = seq.next_element()? {
                    bytes.write_all(&[byte]).map_err(A::Error::custom)?;
                }
                Ok(bytes)
            }
        }
        deserializer.deserialize_byte_buf(Bytes)
    }
}
