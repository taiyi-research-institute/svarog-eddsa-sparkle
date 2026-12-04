//! Streaming decoder for the pickle v3 representation written by this crate's
//! serde-pickle serializer. Containers go straight to the typed Serde visitor.
//! The writer never emits memo references or instructions that construct Python objects.

use serde::de::{
    self, DeserializeOwned, DeserializeSeed, EnumAccess, MapAccess, SeqAccess, VariantAccess,
    Visitor,
};
use std::fmt;
use std::io::{self, BufRead};
use zeroize::Zeroizing;

#[cfg(test)]
mod record_tests;

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub bytes: usize,
    pub records: usize,
    pub depth: usize,
    pub scratch: usize,
}

#[derive(Debug)]
struct Error(io::Error);
type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Error {}
impl de::Error for Error {
    fn custom<T: fmt::Display>(_: T) -> Self {
        // Serde's diagnostic can quote the plaintext supplied by the peer.
        invalid("invalid value in pickle")
    }
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self(e)
    }
}
fn invalid(message: &'static str) -> Error {
    Error(io::Error::new(io::ErrorKind::InvalidData, message))
}

pub(crate) fn decode<T: DeserializeOwned>(
    reader: &mut dyn BufRead,
    limits: Limits,
) -> io::Result<T> {
    let mut p = Parser {
        reader,
        remaining: limits,
        // Independent of reusable parser scratch. Allow modest fixed overhead
        // for short messages, then two materialization bytes per wire-budget byte.
        materialization_left: limits.bytes.saturating_mul(2).saturating_add(1024),
        replay: Zeroizing::default(),
        offset: 0,
        tuple_sibling: false,
    };
    let mut decode_one = || -> Result<T> {
        p.expect(0x80)?;
        p.expect(3)?;
        p.materialize(size_of::<T>())?;
        let value = T::deserialize(&mut p)?;
        p.expect(b'.')?;
        if p.offset != p.replay.len() || !p.reader.fill_buf()?.is_empty() {
            return Err(invalid("trailing bytes in pickle"));
        }
        Ok(value)
    };
    decode_one().map_err(|e| e.0)
}

struct Parser<'a> {
    reader: &'a mut dyn BufRead,
    remaining: Limits,
    materialization_left: usize,
    // Only used for a MARK that could start a neighbouring tuple. Ordinarily
    // nested records and their fields are consumed directly from the fragment reader.
    replay: Zeroizing<Vec<u8>>,
    offset: usize,
    tuple_sibling: bool,
}

impl Parser<'_> {
    fn peek(&mut self) -> Result<u8> {
        if let Some(&b) = self.replay.get(self.offset) {
            return Ok(b);
        }
        self.reader
            .fill_buf()?
            .first()
            .copied()
            .ok_or_else(|| invalid("truncated pickle"))
    }
    fn read(&mut self, dst: &mut [u8]) -> Result<()> {
        let buffered = &self.replay[self.offset..];
        let n = buffered.len().min(dst.len());
        dst[..n].copy_from_slice(&buffered[..n]);
        self.offset += n;
        if self.offset == self.replay.len() && self.offset != 0 {
            self.replay = Zeroizing::default();
            self.offset = 0;
        }
        let fresh = &mut dst[n..];
        self.remaining.bytes = self
            .remaining
            .bytes
            .checked_sub(fresh.len())
            .ok_or_else(|| invalid("pickle byte budget exceeded"))?;
        self.reader.read_exact(fresh)?;
        Ok(())
    }
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut buf = [0; N];
        self.read(&mut buf)?;
        Ok(buf)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take::<1>()?[0])
    }
    fn expect(&mut self, op: u8) -> Result<()> {
        if self.byte()? == op {
            Ok(())
        } else {
            Err(invalid("unexpected pickle instruction"))
        }
    }
    fn record(&mut self) -> Result<()> {
        self.remaining.records = self
            .remaining
            .records
            .checked_sub(1)
            .ok_or_else(|| invalid("pickle record budget exceeded"))?;
        Ok(())
    }
    // Cumulative cost of typed storage. Copying or dropping a completed
    // value never restores this budget. Allocator metadata and custom
    // Deserialize implementations are outside this structural estimate.
    fn materialize(&mut self, bytes: usize) -> Result<()> {
        self.materialization_left = self
            .materialization_left
            .checked_sub(bytes)
            .ok_or_else(|| invalid("pickle materialization budget exceeded"))?;
        Ok(())
    }
    fn nested<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.remaining.depth = self
            .remaining
            .depth
            .checked_sub(1)
            .ok_or_else(|| invalid("pickle depth budget exceeded"))?;
        let result = f(self);
        self.remaining.depth += 1;
        result
    }
    fn with_blob<T>(&mut self, len: usize, visit: impl FnOnce(&[u8]) -> Result<T>) -> Result<T> {
        if len
            > self
                .remaining
                .scratch
                .saturating_sub(self.replay.capacity())
        {
            return Err(invalid("pickle scratch budget exceeded"));
        }
        if len > self.remaining.bytes + (self.replay.len() - self.offset) {
            return Err(invalid("pickle byte budget exceeded"));
        }
        self.materialize(len)?;
        if self.offset == self.replay.len() {
            let chunk = self.reader.fill_buf()?;
            if let Some(bytes) = chunk.get(..len) {
                let value = visit(bytes)?;
                self.reader.consume(len);
                self.remaining.bytes -= len;
                return Ok(value);
            }
        }
        // A value spanning input fragments needs contiguous scratch for Serde.
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(len)
            .map_err(|_| invalid("pickle buffer unavailable"))?;
        bytes.resize(len, 0);
        self.read(&mut bytes)?;
        visit(&bytes)
    }

    // An empty list/dict has no terminator. In a heterogeneous tuple or map,
    // the immediately following MARK might belong to the next tuple. Look
    // only through the disputed MARK group and replay the bytes once.
    fn probe(&mut self, pos: usize, n: usize) -> Result<&[u8]> {
        let end = pos
            .checked_add(n)
            .ok_or_else(|| invalid("pickle length overflow"))?;
        if end > self.remaining.scratch {
            return Err(invalid("pickle lookahead budget exceeded"));
        }
        if end > self.replay.len() {
            let missing = end - self.replay.len();
            self.remaining.bytes = self
                .remaining
                .bytes
                .checked_sub(missing)
                .ok_or_else(|| invalid("pickle byte budget exceeded"))?;
            if end > self.replay.capacity() {
                let capacity = end
                    .max(self.replay.capacity().saturating_mul(2))
                    .min(self.remaining.scratch);
                // Growing in place can release an old allocation with plaintext in it.
                let mut replacement = Zeroizing::new(Vec::new());
                replacement
                    .try_reserve_exact(capacity)
                    .map_err(|_| invalid("pickle lookahead unavailable"))?;
                replacement.extend_from_slice(&self.replay);
                self.replay = replacement;
            }
            let start = self.replay.len();
            self.replay.resize(end, 0);
            self.reader.read_exact(&mut self.replay[start..])?;
        }
        Ok(&self.replay[pos..end])
    }
    fn begins_group(&mut self, end: u8) -> Result<bool> {
        if self.peek()? != b'(' {
            return Ok(false);
        }
        if !self.tuple_sibling {
            return Ok(true);
        }
        if self.offset != 0 {
            self.replay.drain(..self.offset);
            self.offset = 0;
        }
        let mut pos = 1;
        // Ensure the initial MARK is buffered when probe starts on a real reader.
        self.probe(0, 1)?;
        let mut nesting: usize = 1;
        loop {
            let op = self.probe(pos, 1)?[0];
            pos += 1;
            let payload = match op {
                b'(' => {
                    nesting += 1;
                    if nesting > self.remaining.depth.saturating_add(1) {
                        return Err(invalid("pickle depth budget exceeded"));
                    }
                    0
                }
                b't' | b'e' | b'u' => {
                    nesting -= 1;
                    if nesting == 0 {
                        return Ok(op == end);
                    }
                    0
                }
                b'K' => 1,
                b'M' => 2,
                b'J' => 4,
                b'G' => 8,
                b'C' | 0x8a => {
                    let n = self.probe(pos, 1)?[0];
                    pos += 1;
                    usize::from(n)
                }
                b'B' | b'X' => {
                    let n = u32::from_le_bytes(self.probe(pos, 4)?.try_into().unwrap());
                    pos += 4;
                    n as usize
                }
                b']' | b'}' | b')' | b'N' | b's' | 0x88 | 0x89 => 0,
                _ => return Err(invalid("unsupported pickle instruction")),
            };
            self.probe(pos, payload)?;
            pos += payload;
        }
    }

    fn container<'de, V: Visitor<'de>>(
        &mut self,
        op: u8,
        tuple_len: Option<usize>,
        struct_keys: bool,
        visitor: V,
    ) -> Result<V::Value> {
        let end = match op {
            b']' => b'e',
            b'}' => b'u',
            _ => b't',
        };
        let nonempty = match op {
            b')' => false,
            b'(' => true,
            _ if self.begins_group(end)? => {
                self.expect(b'(')?;
                true
            }
            _ => false,
        };
        self.nested(|p| {
            let mut group = Group {
                p,
                end,
                done: !nonempty,
                count: 0,
                tuple_len,
                struct_keys,
            };
            let value = if end == b'u' {
                visitor.visit_map(&mut group)?
            } else {
                visitor.visit_seq(&mut group)?
            };
            if !group.at_end()? {
                return Err(invalid("unconsumed pickle container fields"));
            }
            Ok(value)
        })
    }

    fn any<'de, V: Visitor<'de>>(
        &mut self,
        visitor: V,
        tuple_len: Option<usize>,
        struct_keys: bool,
    ) -> Result<V::Value> {
        self.record()?;
        let op = self.byte()?;
        match op {
            b'K' => visitor.visit_u8(self.byte()?),
            b'M' => visitor.visit_u16(u16::from_le_bytes(self.take()?)),
            b'J' => visitor.visit_i32(i32::from_le_bytes(self.take()?)),
            b'G' => visitor.visit_f64(f64::from_be_bytes(self.take()?)),
            b'N' => visitor.visit_unit(),
            0x88 | 0x89 => visitor.visit_bool(op == 0x88),
            0x8a => {
                let n = self.byte()? as usize;
                if n > 9 {
                    return Err(invalid("unsupported pickle integer width"));
                }
                let mut bits = [0; 9];
                self.read(&mut bits[..n])?;
                if n == 9 && bits[8] != 0 {
                    return Err(invalid("pickle integer out of range"));
                }
                if n > 0 && n <= 8 && bits[n - 1] & 0x80 != 0 {
                    bits[n..8].fill(0xff);
                    visitor.visit_i64(i64::from_le_bytes(bits[..8].try_into().unwrap()))
                } else {
                    visitor.visit_u64(u64::from_le_bytes(bits[..8].try_into().unwrap()))
                }
            }
            b'X' | b'C' | b'B' => {
                let len = if op == b'C' {
                    self.byte()? as usize
                } else {
                    u32::from_le_bytes(self.take()?) as usize
                };
                self.with_blob(len, |bytes| {
                    if op == b'X' {
                        visitor.visit_str(
                            std::str::from_utf8(bytes)
                                .map_err(|_| invalid("invalid pickle UTF-8"))?,
                        )
                    } else {
                        visitor.visit_bytes(bytes)
                    }
                })
            }
            b']' | b'}' | b'(' | b')' => self.container(op, tuple_len, struct_keys, visitor),
            _ => Err(invalid("unsupported pickle instruction")),
        }
    }
}

// List and dictionary blocks are flushed every 1000 items by serde-pickle,
// including a final empty block after exact multiples of 1000.
struct Group<'a, 'r> {
    p: &'a mut Parser<'r>,
    end: u8,
    done: bool,
    count: usize,
    tuple_len: Option<usize>,
    struct_keys: bool,
}
impl Group<'_, '_> {
    fn at_end(&mut self) -> Result<bool> {
        if self.done {
            return Ok(true);
        }
        if self.p.peek()? != self.end {
            if self.end != b't' && self.count >= 1000 {
                return Err(invalid("invalid pickle block length"));
            }
            return Ok(false);
        }
        self.p.expect(self.end)?;
        if self.end != b't' && self.count == 1000 {
            self.p.expect(b'(')?;
            self.count = 0;
            return self.at_end();
        }
        self.done = true;
        Ok(true)
    }
    fn child<'de, S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
        tuple_sibling: bool,
    ) -> Result<S::Value> {
        let width = size_of::<S::Value>();
        // A Vec can start with several slots and subsequently double its
        // capacity. Charge this slack before the visitor can insert the item.
        // Fixed tuples/structs already have inline storage in their parent.
        let slots = match self.end {
            b'e' if self.count == 1 && width == 1 => 8,
            b'e' if self.count == 1 && width <= 1024 => 4,
            b'e' => 2,
            b'u' if !self.struct_keys => 2,
            _ => 1,
        };
        self.p.materialize(width.saturating_mul(slots))?;
        let saved = std::mem::replace(&mut self.p.tuple_sibling, tuple_sibling);
        let value = seed.deserialize(&mut *self.p);
        self.p.tuple_sibling = saved;
        value
    }
}
impl<'de> SeqAccess<'de> for &mut Group<'_, '_> {
    type Error = Error;
    fn next_element_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<Option<S::Value>> {
        if self.at_end()? {
            return Ok(None);
        }
        self.count += 1;
        let ambiguous = self.end == b't' && self.tuple_len.is_none_or(|n| self.count < n);
        self.child(seed, ambiguous).map(Some)
    }
}
impl<'de> MapAccess<'de> for &mut Group<'_, '_> {
    type Error = Error;
    fn next_key_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<Option<S::Value>> {
        if self.at_end()? {
            return Ok(None);
        }
        self.child(seed, !self.struct_keys).map(Some)
    }
    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value> {
        self.count += 1;
        self.child(seed, !self.struct_keys)
    }
}

impl<'de> de::Deserializer<'de> for &mut Parser<'_> {
    type Error = Error;
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.any(visitor, None, false)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        self.any(visitor, None, true)
    }
    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value> {
        self.any(visitor, Some(len), false)
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value> {
        self.deserialize_tuple(len, visitor)
    }
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        if self.peek()? == b'N' {
            self.record()?;
            self.expect(b'N')?;
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value> {
        visitor.visit_newtype_struct(self)
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        let tagged = self.peek()? == b'}';
        if tagged {
            self.record()?;
            self.expect(b'}')?;
        }
        self.nested(|p| {
            let value = visitor.visit_enum(Variant { p, tagged })?;
            if tagged {
                p.expect(b's')?;
            }
            Ok(value)
        })
    }
    serde::forward_to_deserialize_any! {
        bool u8 u16 u32 u64 u128 i8 i16 i32 i64 i128 f32 f64 char str string unit seq
        bytes byte_buf map identifier ignored_any unit_struct
    }
}
struct Variant<'a, 'r> {
    p: &'a mut Parser<'r>,
    tagged: bool,
}
impl<'de> EnumAccess<'de> for Variant<'_, '_> {
    type Error = Error;
    type Variant = Self;
    fn variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<(S::Value, Self)> {
        if self.p.peek()? != b'X' {
            return Err(invalid("invalid enum variant name"));
        }
        Ok((seed.deserialize(&mut *self.p)?, self))
    }
}
impl<'de> VariantAccess<'de> for Variant<'_, '_> {
    type Error = Error;
    fn unit_variant(self) -> Result<()> {
        if self.tagged {
            Err(invalid("invalid unit variant"))
        } else {
            Ok(())
        }
    }
    fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<S::Value> {
        if !self.tagged {
            return Err(invalid("missing enum value"));
        }
        seed.deserialize(self.p)
    }
    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value> {
        if !self.tagged {
            return Err(invalid("missing enum value"));
        }
        self.p.any(visitor, Some(len), false)
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        if !self.tagged {
            return Err(invalid("missing enum value"));
        }
        self.p.any(visitor, None, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;
    use std::io::{BufReader, Cursor};

    const LIMITS: Limits = Limits {
        bytes: 1 << 20,
        records: 10000,
        depth: 8,
        scratch: 1 << 16,
    };

    fn roundtrip<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(value: T) {
        let wire = serde_pickle::to_vec(&value, Default::default()).unwrap();
        let mut input = BufReader::with_capacity(3, Cursor::new(wire));
        assert_eq!(decode::<T>(&mut input, LIMITS).unwrap(), value);
    }
    #[test]
    fn empty_collection_followed_by_tuple() {
        roundtrip((
            Vec::<u8>::new(),
            [7, 9],
            BTreeMap::<String, u8>::new(),
            ([0x4b; 32], 19),
        ));
        roundtrip((vec![2_u8; 1000], [3, 4]));
        roundtrip((vec![2_u8; 1001], [3, 4]));
    }

    #[test]
    fn signed_integers_and_serde_enum_forms() {
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        enum Notice {
            Unit,
            Scalar(i64),
            Pair(u32, bool),
            Named {
                items: Vec<i64>,
                tail: Option<String>,
            },
        }
        roundtrip(vec![
            Notice::Unit,
            Notice::Scalar(i64::MIN),
            Notice::Pair(u32::MAX, true),
            Notice::Named {
                items: vec![i32::MIN as i64 - 1, -1, 0, i64::MAX],
                tail: None,
            },
        ]);
        roundtrip((u64::MAX, i64::MIN));
    }

    #[test]
    fn short_records_share_one_typed_storage_budget() {
        // Each empty inner Vec costs only one pickle byte but occupies a
        // full Vec header in the typed outer container.
        let rows = vec![Vec::<u8>::new(); 256];
        let wire = serde_pickle::to_vec(&rows, Default::default()).unwrap();
        let limits = Limits {
            bytes: wire.len(),
            ..LIMITS
        };
        let read = |limits| decode::<Vec<Vec<u8>>>(&mut Cursor::new(&wire), limits);
        let err = read(limits).unwrap_err();
        assert_eq!(err.to_string(), "pickle materialization budget exceeded");
        assert_eq!(read(LIMITS).unwrap(), rows);
    }

    #[test]
    fn error_does_not_retain_rejected_plaintext() {
        let wire = serde_pickle::to_vec(&"private field value", Default::default()).unwrap();
        let err = decode::<u8>(&mut Cursor::new(&wire), LIMITS).unwrap_err();
        assert_eq!(err.to_string(), "invalid value in pickle");
    }
    #[test]
    fn boundaries_reject_before_constructing_large_values() {
        let wire = serde_pickle::to_vec(&vec![vec!["abcdefgh"]], Default::default()).unwrap();
        let read = |limits| decode::<Vec<Vec<String>>>(&mut Cursor::new(&wire), limits);
        assert!(
            read(Limits {
                depth: 2,
                scratch: 8,
                records: 3,
                ..LIMITS
            })
            .is_ok()
        );
        for budget in [
            Limits { depth: 1, ..LIMITS },
            Limits {
                scratch: 7,
                ..LIMITS
            },
            Limits {
                records: 2,
                ..LIMITS
            },
        ] {
            assert!(read(budget).is_err());
        }
        let mut trailing = wire.clone();
        trailing.extend_from_slice(&wire);
        assert!(decode::<Vec<Vec<String>>>(&mut Cursor::new(trailing), LIMITS).is_err());
    }
}
