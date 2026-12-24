// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use serde::de::{
    DeserializeSeed, EnumAccess, IntoDeserializer, SeqAccess, VariantAccess,
    Visitor,
};

use crate::{Decoder, Error, Result, Strictness};

/// Reads XDR from a borrowed byte slice through a [`Decoder`].
#[derive(Debug)]
pub struct Deserializer<'de> {
    d: Decoder<'de>,
    /// Set by `deserialize_newtype_struct(SENTINEL_FIXED, ..)` so that the
    /// next `deserialize_tuple(N, ..)` reads `N` bytes of fixed opaque.
    fixed_pending: bool,
    /// Set by `deserialize_tuple_struct(SENTINEL_BOUNDED, max, ..)`. The next
    /// length read is held to this bound and clears it.
    bound_pending: Option<usize>,
    /// Set by `deserialize_tuple_struct(SENTINEL_ARRAY_REF, ..)` to where a
    /// borrowed array or list starts. `deserialize_newtype_struct` under the
    /// same name hands back the input from there to the current position.
    span_start: Option<usize>,
    depth: usize,
    max_depth: usize,
}

impl<'de> Deserializer<'de> {
    /// The nesting depth past which decoding is [`Error::RecursionLimit`].
    /// The bound keeps hostile input from overflowing the stack.
    ///
    /// Every struct, array, optional, union and newtype is one level, so a
    /// list of optional data (§4.19) nests at least one level deeper for each
    /// element. [`with_max_depth`](Self::with_max_depth) raises the bound for
    /// data that nests deeper.
    pub const DEFAULT_MAX_DEPTH: usize = 128;

    /// A deserializer over `input` with the given strictness.
    pub fn new(input: &'de [u8], mode: Strictness) -> Self {
        Deserializer {
            d: Decoder::new(input, mode),
            fixed_pending: false,
            bound_pending: None,
            span_start: None,
            depth: 0,
            max_depth: Self::DEFAULT_MAX_DEPTH,
        }
    }

    /// Set the maximum nesting depth in place of [`DEFAULT_MAX_DEPTH`].
    ///
    /// [`DEFAULT_MAX_DEPTH`]: Self::DEFAULT_MAX_DEPTH
    pub fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// The bytes not yet consumed.
    pub fn remaining(&self) -> &'de [u8] {
        self.d.remaining()
    }

    #[inline]
    fn descend(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > self.max_depth {
            return Err(Error::RecursionLimit {
                limit: self.max_depth,
            });
        }
        Ok(())
    }

    #[inline]
    fn ascend(&mut self) {
        self.depth -= 1;
    }

    #[inline]
    fn read_opaque(&mut self) -> Result<&'de [u8]> {
        match self.bound_pending.take() {
            None => self.d.read_opaque(),
            Some(max) => self.d.read_opaque_max(max),
        }
    }

    #[inline]
    fn read_str(&mut self) -> Result<&'de str> {
        match self.bound_pending.take() {
            None => self.d.read_str(),
            Some(max) => self.d.read_str_max(max),
        }
    }

    #[inline]
    fn seq(&mut self, remaining: usize) -> SeqReader<'_, 'de> {
        SeqReader {
            de: self,
            remaining,
        }
    }
}

impl<'de> serde::Deserializer<'de> for &mut Deserializer<'de> {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, _v: V) -> Result<V::Value> {
        Err(Error::Unsupported("self-describing decoding"))
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(
        self,
        v: V,
    ) -> Result<V::Value> {
        self.deserialize_any(v)
    }
    fn deserialize_identifier<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        self.deserialize_any(v)
    }

    fn deserialize_bool<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let b = self.d.read_bool()?;
        v.visit_bool(b)
    }
    fn deserialize_i8<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let w = self.d.read_i32()?;
        v.visit_i8(i8::try_from(w).map_err(|_| Error::Range)?)
    }
    fn deserialize_i16<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let w = self.d.read_i32()?;
        v.visit_i16(i16::try_from(w).map_err(|_| Error::Range)?)
    }
    fn deserialize_i32<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        v.visit_i32(self.d.read_i32()?)
    }
    fn deserialize_i64<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        v.visit_i64(self.d.read_i64()?)
    }
    fn deserialize_u8<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let w = self.d.read_u32()?;
        v.visit_u8(u8::try_from(w).map_err(|_| Error::Range)?)
    }
    fn deserialize_u16<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let w = self.d.read_u32()?;
        v.visit_u16(u16::try_from(w).map_err(|_| Error::Range)?)
    }
    fn deserialize_u32<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        v.visit_u32(self.d.read_u32()?)
    }
    fn deserialize_u64<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        v.visit_u64(self.d.read_u64()?)
    }
    fn deserialize_f32<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        v.visit_f32(self.d.read_f32()?)
    }
    fn deserialize_f64<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        v.visit_f64(self.d.read_f64()?)
    }
    fn deserialize_char<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let w = self.d.read_u32()?;
        v.visit_char(char::try_from(w).map_err(|_| Error::Range)?)
    }

    fn deserialize_str<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let s = self.read_str()?;
        v.visit_borrowed_str(s)
    }
    fn deserialize_string<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let s = self.read_str()?;
        v.visit_str(s)
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let bytes = self.read_opaque()?;
        v.visit_borrowed_bytes(bytes)
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let bytes = self.read_opaque()?;
        v.visit_byte_buf(bytes.to_vec())
    }

    fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        if self.d.read_bool()? {
            self.descend()?;
            let out = v.visit_some(&mut *self);
            self.ascend();
            out
        } else {
            v.visit_none()
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        v.visit_unit()
    }
    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        v: V,
    ) -> Result<V::Value> {
        v.visit_unit()
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        v: V,
    ) -> Result<V::Value> {
        if name == crate::SENTINEL_ARRAY_REF {
            let start = self.span_start.ok_or(Error::Unsupported(
                "the span of an array that was not marked",
            ))?;
            return v.visit_borrowed_bytes(self.d.since(start));
        }
        if name == crate::SENTINEL_FIXED {
            self.fixed_pending = true;
        }
        self.descend()?;
        let out = v.visit_newtype_struct(&mut *self);
        self.ascend();
        out
    }

    fn deserialize_seq<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let count = match self.bound_pending.take() {
            None => self.d.read_array_len()?,
            Some(max) => self.d.read_array_len_max(max)?,
        };
        self.descend()?;
        let reader = self.seq(count);
        let out = v.visit_seq(reader);
        self.ascend();
        out
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        v: V,
    ) -> Result<V::Value> {
        if std::mem::take(&mut self.fixed_pending) {
            let bytes = self.d.read_fixed_opaque(len)?;
            return v.visit_borrowed_bytes(bytes);
        }
        self.descend()?;
        let reader = self.seq(len);
        let out = v.visit_seq(reader);
        self.ascend();
        out
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        v: V,
    ) -> Result<V::Value> {
        self.descend()?;
        let out = if name == crate::SENTINEL_BOUNDED {
            self.bound_pending = Some(len);
            v.visit_newtype_struct(&mut *self)
        } else if name == crate::SENTINEL_ARRAY_REF {
            let outer = self.span_start.replace(self.d.position());
            let reader = self.seq(len);
            let out = v.visit_seq(reader);
            self.span_start = outer;
            out
        } else {
            let reader = self.seq(len);
            v.visit_seq(reader)
        };
        self.ascend();
        out
    }

    fn deserialize_map<V: Visitor<'de>>(self, _v: V) -> Result<V::Value> {
        Err(Error::Unsupported("maps"))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        v: V,
    ) -> Result<V::Value> {
        self.descend()?;
        let reader = self.seq(fields.len());
        let out = v.visit_seq(reader);
        self.ascend();
        out
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        v: V,
    ) -> Result<V::Value> {
        let tag = self.d.read_u32()?;
        self.descend()?;
        let out = v.visit_enum(EnumReader {
            de: &mut *self,
            variant_index: tag,
        });
        self.ascend();
        out
    }

    fn is_human_readable(&self) -> bool {
        false
    }
}

struct SeqReader<'a, 'de> {
    de: &'a mut Deserializer<'de>,
    remaining: usize,
}

impl<'de> SeqAccess<'de> for SeqReader<'_, 'de> {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>> {
        if self.remaining == 0 {
            return Ok(None);
        }
        self.remaining -= 1;
        seed.deserialize(&mut *self.de).map(Some)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.remaining)
    }
}

struct EnumReader<'a, 'de> {
    de: &'a mut Deserializer<'de>,
    variant_index: u32,
}

impl<'de> EnumAccess<'de> for EnumReader<'_, 'de> {
    type Error = Error;
    type Variant = Self;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self)> {
        let variant =
            seed.deserialize(self.variant_index.into_deserializer())?;
        Ok((variant, self))
    }
}

impl<'de> VariantAccess<'de> for EnumReader<'_, 'de> {
    type Error = Error;

    fn unit_variant(self) -> Result<()> {
        Ok(())
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value> {
        seed.deserialize(&mut *self.de)
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        len: usize,
        v: V,
    ) -> Result<V::Value> {
        let reader = self.de.seq(len);
        v.visit_seq(reader)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        v: V,
    ) -> Result<V::Value> {
        let reader = self.de.seq(fields.len());
        v.visit_seq(reader)
    }
}
