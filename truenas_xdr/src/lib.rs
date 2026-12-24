// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! A byte-exact codec for XDR (RFC 4506).
//!
//! [`Encoder`] and [`Decoder`] take one call for each item of the standard.
//! They need no serde and stay when the `serde` feature is off.
//!
//! ```
//! use truenas_xdr::{Decoder, Encoder, Strictness};
//!
//! let mut encoder = Encoder::new(Vec::new());
//! encoder.write_i32(1)?;
//! encoder.write_i32(-1)?;
//! let bytes = encoder.into_inner();
//! assert_eq!(bytes, [0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff]);
//!
//! let mut decoder = Decoder::new(&bytes, Strictness::default());
//! assert_eq!((decoder.read_i32()?, decoder.read_i32()?), (1, -1));
//! # Ok::<(), truenas_xdr::Error>(())
//! ```
//!
//! # The serde layer
//!
//! The `serde` feature adds a serde codec over the engine. It is on by
//! default. XDR carries no type tags, so the target type's `Deserialize` impl
//! alone drives decoding. `deserialize_any` is therefore unsupported. Neither
//! `#[serde(flatten)]` nor a self-describing value type works without it.
//!
//! ```
//! # #[cfg(feature = "serde")] {
//! use serde::{Deserialize, Serialize};
//!
//! #[derive(Serialize, Deserialize, PartialEq, Debug)]
//! struct Point { x: i32, y: i32 }
//!
//! let bytes = truenas_xdr::to_bytes(&Point { x: 1, y: -1 })?;
//! assert_eq!(bytes, [0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff]);
//! assert_eq!(truenas_xdr::from_bytes::<Point>(&bytes)?, Point { x: 1, y: -1 });
//! # }
//! # Ok::<(), truenas_xdr::Error>(())
//! ```
//!
//! ## Type mapping
//!
//! The serde layer covers bool, 32-bit int and unsigned, 64-bit hyper, float
//! and double, enum, fixed and variable opaque, string, fixed and variable
//! array, optional data, discriminated union and struct. Everything is padded
//! to a 4-byte boundary.
//!
//! Three shapes need more than a stock serde call.
//!
//! - Variable opaque (`opaque<>`) is [`VarOpaque`], or [`VarOpaqueRef`] to
//!   borrow. A bare `Vec<u8>` or `&[u8]` is a serde sequence and encodes one
//!   4-byte unit per byte. [`VarOpaqueCow`] borrows its bytes when it is
//!   decoded and may own them when it is built.
//! - Fixed opaque (`opaque[N]`) is [`FixedOpaque`].
//! - Enums and unions whose discriminants are not their declaration order need
//!   [`XdrEnum`] or [`XdrUnion`]. A stock `#[derive(Serialize)]` enum encodes
//!   the declaration index.
//!
//! A variable array (`T name<>`) is a `Vec<T>`, or [`VarArrayRef`] to keep the
//! elements as the bytes they arrived in and decode them one at a time.
//!
//! A declared upper bound (`opaque<N>`, `string<N>`, `T<N>`) is [`Bounded`]
//! around the variable-length type. A length over the bound is
//! [`Error::TooLong`] when decoding and when encoding.
//!
//! A union's default arm (§4.15) is its last variant, marked
//! `#[xdr(default)]`. The first field of that variant holds the discriminant
//! and any further fields are the arm's body.
//!
//! A single-field newtype is wire-transparent, so wrappers cost no bytes.
//!
//! A map or a sequence whose length is not known up front is
//! [`Error::Unsupported`].
//!
//! ## Borrowing from the input
//!
//! Strings and opaque data can decode as borrows of the input rather than
//! copies. A string borrows as `&str` and opaque data as [`VarOpaqueRef`]. A
//! `VarOpaqueRef` field of a struct needs serde's `#[serde(borrow)]`.
//!
//! ```
//! # #[cfg(feature = "serde")] {
//! # use serde::{Deserialize, Serialize};
//! # use truenas_xdr::{from_bytes, to_bytes, VarOpaqueRef};
//! #[derive(Serialize, Deserialize, PartialEq, Debug)]
//! struct Record<'a> {
//!     id: u32,
//!     #[serde(borrow)]
//!     name: &'a str,
//!     #[serde(borrow)]
//!     body: VarOpaqueRef<'a>,
//! }
//!
//! let wire = to_bytes(&Record {
//!     id: 1,
//!     name: "example",
//!     body: VarOpaqueRef(b"payload"),
//! })?;
//! let decoded: Record<'_> = from_bytes(&wire)?; // no allocation
//! assert_eq!(decoded.name, "example");
//! # }
//! # Ok::<(), truenas_xdr::Error>(())
//! ```
//!
//! A union derived with [`XdrUnion`] borrows the same way. It declares a
//! lifetime and needs no attribute on its arms.
//!
//! [`VarArrayRef`] borrows a whole array. [`ListRef`] borrows a whole list of
//! optional data (§4.19) in the same way.
//!
//! ## Decoding
//!
//! [`from_bytes`] requires the input to be consumed exactly. [`from_prefix`]
//! decodes a value from the front of the input and returns the unread tail.
//! Both have `_with` forms that take a [`Strictness`], because
//! implementations disagree on whether a non-zero pad byte or an embedded NUL
//! in a string is an error. Encoding is the same under either strictness.
#![forbid(unsafe_code)]

#[cfg(feature = "serde")]
mod de;
mod decoder;
mod encoder;
mod error;
#[cfg(feature = "serde")]
mod ser;
mod strict;
#[cfg(feature = "serde")]
mod wrappers;

#[cfg(feature = "serde")]
pub use de::Deserializer;
pub use decoder::Decoder;
pub use encoder::Encoder;
pub use error::{Error, Result};
pub use strict::Strictness;
#[cfg(feature = "serde")]
pub use wrappers::{
    Bounded, Counted, FixedOpaque, ListIter, ListRef, VarArrayIter,
    VarArrayRef, VarOpaque, VarOpaqueCow, VarOpaqueRef,
};

#[cfg(feature = "derive")]
pub use truenas_xdr_derive::{XdrEnum, XdrUnion};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// Bytes in one XDR unit (RFC 4506 §3). Every encoded item is a whole number
/// of these.
pub const BYTES_PER_XDR_UNIT: usize = 4;

/// Support for the code that the derive macros generate. It is not a stable
/// part of the API.
#[cfg(feature = "derive")]
#[doc(hidden)]
pub mod __private {
    use crate::{BYTES_PER_XDR_UNIT, Error, Result, to_writer};
    use serde::Serialize;

    /// The discriminant that `value` encodes as. A discriminant is one XDR
    /// unit (RFC 4506 §4.15), so a value that encodes to any other size is
    /// refused.
    pub fn discriminant<T: ?Sized + Serialize>(value: &T) -> Result<i32> {
        let mut unit = [0u8; BYTES_PER_XDR_UNIT];
        let mut rest: &mut [u8] = &mut unit;
        if to_writer(&mut rest, value).is_ok() && rest.is_empty() {
            Ok(i32::from_be_bytes(unit))
        } else {
            Err(Error::Unsupported(
                "a union discriminant that is not one XDR unit",
            ))
        }
    }
}

/// The newtype name under which the codec takes the bytes inside as fixed
/// opaque.
#[cfg(feature = "serde")]
pub(crate) const SENTINEL_FIXED: &str = "\u{0}truenas-xdr-fixed-opaque";

/// The tuple-struct name under which [`Bounded`] hands the codec its bound in
/// place of a field count.
#[cfg(feature = "serde")]
pub(crate) const SENTINEL_BOUNDED: &str = "\u{0}truenas-xdr-bounded";

/// The name under which the codec hands [`VarArrayRef`] and [`ListRef`] the
/// input that an array or a list took up.
#[cfg(feature = "serde")]
pub(crate) const SENTINEL_ARRAY_REF: &str = "\u{0}truenas-xdr-array-ref";

pub(crate) const fn pad4(len: usize) -> usize {
    (BYTES_PER_XDR_UNIT - (len % BYTES_PER_XDR_UNIT)) % BYTES_PER_XDR_UNIT
}

/// Encode `value` to canonical XDR bytes.
///
/// The output starts with room for 128 bytes, so a short value takes one
/// allocation.
#[cfg(feature = "serde")]
pub fn to_bytes<T: ?Sized + Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(128);
    to_writer(&mut buf, value)?;
    Ok(buf)
}

/// Encode `value` into `writer`.
///
/// Bytes go to `writer` as they are produced.
#[cfg(feature = "serde")]
pub fn to_writer<W: std::io::Write, T: ?Sized + Serialize>(
    mut writer: W,
    value: &T,
) -> Result<()> {
    let mut ser = ser::Serializer::new(&mut writer);
    value.serialize(&mut ser)
}

/// The number of bytes that `value` encodes to, counted without building the
/// output.
///
/// It is always a multiple of [`BYTES_PER_XDR_UNIT`].
#[cfg(feature = "serde")]
pub fn serialized_size<T: ?Sized + Serialize>(value: &T) -> Result<usize> {
    let mut counter = ser::CountWriter { n: 0 };
    to_writer(&mut counter, value)?;
    Ok(counter.n)
}

/// Decode a `T` from all of `bytes`.
///
/// Leftover input is [`Error::TrailingBytes`]. Use [`from_prefix`] to decode a
/// value from the front of a larger buffer.
#[cfg(feature = "serde")]
pub fn from_bytes<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> Result<T> {
    from_bytes_with(bytes, Strictness::default())
}

/// Decode a `T` from all of `bytes` under an explicit [`Strictness`].
#[cfg(feature = "serde")]
pub fn from_bytes_with<'de, T: Deserialize<'de>>(
    bytes: &'de [u8],
    mode: Strictness,
) -> Result<T> {
    let (value, rest) = from_prefix_with(bytes, mode)?;
    if rest.is_empty() {
        Ok(value)
    } else {
        Err(Error::TrailingBytes { rest: rest.len() })
    }
}

/// Decode a `T` from the front of `bytes` and return it with the unread tail.
#[cfg(feature = "serde")]
pub fn from_prefix<'de, T: Deserialize<'de>>(
    bytes: &'de [u8],
) -> Result<(T, &'de [u8])> {
    from_prefix_with(bytes, Strictness::default())
}

/// Decode a `T` from the front of `bytes` under an explicit [`Strictness`]
/// and return it with the unread tail.
#[cfg(feature = "serde")]
pub fn from_prefix_with<'de, T: Deserialize<'de>>(
    bytes: &'de [u8],
    mode: Strictness,
) -> Result<(T, &'de [u8])> {
    let mut de = Deserializer::new(bytes, mode);
    let value = T::deserialize(&mut de)?;
    Ok((value, de.remaining()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad4_rounds_up_to_a_unit() {
        assert_eq!(
            [0, 1, 2, 3, 4, 5, 6, 7, 8].map(pad4),
            [0, 3, 2, 1, 0, 3, 2, 1, 0]
        );
        for len in 0..64usize {
            assert_eq!((len + pad4(len)) % BYTES_PER_XDR_UNIT, 0);
            assert!(pad4(len) < BYTES_PER_XDR_UNIT);
        }
    }
}
