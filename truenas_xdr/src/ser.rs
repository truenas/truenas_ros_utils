// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use serde::ser::{
    Impossible, SerializeSeq, SerializeStruct, SerializeStructVariant,
    SerializeTuple, SerializeTupleStruct, SerializeTupleVariant,
};
use std::io::Write;

use crate::{Encoder, Error, Result, SENTINEL_BOUNDED, SENTINEL_FIXED};

pub(crate) struct Serializer<W> {
    e: Encoder<W>,
    /// Set by `serialize_newtype_struct(SENTINEL_FIXED, ..)` so that the next
    /// `serialize_bytes` writes fixed opaque.
    fixed_pending: bool,
    /// Set by `serialize_tuple_struct(SENTINEL_BOUNDED, max)`. The next
    /// length written is held to this bound and clears it.
    bound_pending: Option<usize>,
}

impl<W: Write> Serializer<W> {
    pub(crate) fn new(w: W) -> Self {
        Serializer {
            e: Encoder::new(w),
            fixed_pending: false,
            bound_pending: None,
        }
    }

    #[inline]
    fn check_bound(&mut self, len: usize) -> Result<()> {
        match self.bound_pending.take() {
            Some(max) if len > max => Err(Error::TooLong { len, max }),
            _ => Ok(()),
        }
    }
}

pub(crate) struct CountWriter {
    pub(crate) n: usize,
}

impl Write for CountWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.n += buf.len();
        Ok(buf.len())
    }
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.n += buf.len();
        Ok(())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<W: Write> serde::Serializer for &mut Serializer<W> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Impossible<(), Error>;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    fn serialize_bool(self, v: bool) -> Result<()> {
        self.e.write_bool(v)
    }
    fn serialize_i8(self, v: i8) -> Result<()> {
        self.e.write_i32(i32::from(v))
    }
    fn serialize_i16(self, v: i16) -> Result<()> {
        self.e.write_i32(i32::from(v))
    }
    fn serialize_i32(self, v: i32) -> Result<()> {
        self.e.write_i32(v)
    }
    fn serialize_i64(self, v: i64) -> Result<()> {
        self.e.write_i64(v)
    }
    fn serialize_u8(self, v: u8) -> Result<()> {
        self.e.write_u32(u32::from(v))
    }
    fn serialize_u16(self, v: u16) -> Result<()> {
        self.e.write_u32(u32::from(v))
    }
    fn serialize_u32(self, v: u32) -> Result<()> {
        self.e.write_u32(v)
    }
    fn serialize_u64(self, v: u64) -> Result<()> {
        self.e.write_u64(v)
    }
    fn serialize_f32(self, v: f32) -> Result<()> {
        self.e.write_f32(v)
    }
    fn serialize_f64(self, v: f64) -> Result<()> {
        self.e.write_f64(v)
    }
    fn serialize_char(self, v: char) -> Result<()> {
        self.e.write_u32(v as u32)
    }

    fn serialize_str(self, v: &str) -> Result<()> {
        self.fixed_pending = false;
        self.check_bound(v.len())?;
        self.e.write_str(v)
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<()> {
        if std::mem::take(&mut self.fixed_pending) {
            self.e.write_fixed_opaque(v)
        } else {
            self.check_bound(v.len())?;
            self.e.write_opaque(v)
        }
    }

    fn serialize_none(self) -> Result<()> {
        self.e.write_bool(false)
    }
    fn serialize_some<T: ?Sized + serde::Serialize>(
        self,
        value: &T,
    ) -> Result<()> {
        self.e.write_bool(true)?;
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<()> {
        Ok(())
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<()> {
        Ok(())
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
    ) -> Result<()> {
        self.e.write_u32(variant_index)
    }

    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>(
        self,
        name: &'static str,
        value: &T,
    ) -> Result<()> {
        if name == SENTINEL_FIXED {
            self.fixed_pending = true;
        }
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + serde::Serialize>(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        value: &T,
    ) -> Result<()> {
        self.e.write_u32(variant_index)?;
        value.serialize(self)
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq> {
        let len =
            len.ok_or(Error::Unsupported("a sequence of unknown length"))?;
        self.check_bound(len)?;
        self.e.write_array_len(len)?;
        Ok(self)
    }
    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple> {
        Ok(self)
    }
    fn serialize_tuple_struct(
        self,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct> {
        if name == SENTINEL_BOUNDED {
            self.bound_pending = Some(len);
        }
        Ok(self)
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant> {
        self.e.write_u32(variant_index)?;
        Ok(self)
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap> {
        Err(Error::Unsupported("maps"))
    }
    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct> {
        Ok(self)
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant> {
        self.e.write_u32(variant_index)?;
        Ok(self)
    }

    fn is_human_readable(&self) -> bool {
        false
    }
}

macro_rules! forward_elements {
    ($trait:ident, $method:ident $(, $key:ty)?) => {
        impl<W: Write> $trait for &mut Serializer<W> {
            type Ok = ();
            type Error = Error;
            fn $method<T: ?Sized + serde::Serialize>(
                &mut self,
                $(_key: $key,)?
                value: &T,
            ) -> Result<()> {
                value.serialize(&mut **self)
            }
            fn end(self) -> Result<()> {
                Ok(())
            }
        }
    };
}

forward_elements!(SerializeSeq, serialize_element);
forward_elements!(SerializeTuple, serialize_element);
forward_elements!(SerializeTupleStruct, serialize_field);
forward_elements!(SerializeTupleVariant, serialize_field);
forward_elements!(SerializeStruct, serialize_field, &'static str);
forward_elements!(SerializeStructVariant, serialize_field, &'static str);

#[cfg(test)]
mod tests {
    use super::*;

    /// Catches a length past `u32::MAX` that is truncated rather than refused,
    /// a refusal of `u32::MAX` itself, and a refused length that writes any
    /// bytes.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn an_oversize_length_is_refused_not_truncated() {
        struct Overlong;
        impl serde::Serialize for Overlong {
            fn serialize<S: serde::Serializer>(
                &self,
                s: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                use serde::ser::SerializeSeq;
                s.serialize_seq(Some(u32::MAX as usize + 1))?.end()
            }
        }
        let err = crate::to_bytes(&Overlong).unwrap_err();
        assert_eq!(err, Error::Unsupported("a length beyond u32::MAX"));

        let mut e = Encoder::new(CountWriter { n: 0 });
        assert!(e.write_array_len(u32::MAX as usize).is_ok());
        assert!(e.write_array_len(u32::MAX as usize + 1).is_err());
        assert_eq!(e.into_inner().n, 4);
    }

    #[test]
    fn the_count_writer_counts_and_flushes() {
        let mut w = CountWriter { n: 0 };
        w.write_all(b"abcd").unwrap();
        w.write_all(b"ef").unwrap();
        w.flush().unwrap();
        assert_eq!(w.n, 6);
    }

    #[test]
    fn a_failing_writer_surfaces_as_io() {
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::StorageFull,
                    "no space",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let err = crate::to_writer(Full, &1u32).unwrap_err();
        assert!(matches!(err, Error::Io(_)), "{err:?}");
        assert!(err.to_string().contains("no space"));
    }
}
