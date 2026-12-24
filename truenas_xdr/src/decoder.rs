// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use std::fmt;

use crate::{BYTES_PER_XDR_UNIT, Error, Result, Strictness, pad4};

/// Reads the items of RFC 4506 from the front of a byte slice with one call
/// for each.
///
/// A read takes an item and its padding and moves past both. A read that
/// fails consumes nothing. [`Error::Eof`] says how many more bytes the item
/// needs. Strings and opaque data are borrowed from the input.
///
/// The [`Strictness`] decides whether padding that is not zero, a boolean
/// other than 0 or 1 and a string that holds a NUL are refused.
///
/// ```
/// use truenas_xdr::{Decoder, Error, Strictness};
///
/// let bytes = [0, 0, 0, 2, b'h', b'i', 0, 0, 0, 0, 0, 1];
/// let mut decoder = Decoder::new(&bytes, Strictness::Strict);
/// assert_eq!(decoder.read_opaque()?, b"hi");
/// assert!(decoder.read_bool()?);
/// assert_eq!(decoder.read_u32(), Err(Error::Eof { need: 4 }));
/// assert_eq!(decoder.position(), bytes.len());
/// # Ok::<(), truenas_xdr::Error>(())
/// ```
#[derive(Clone)]
pub struct Decoder<'a> {
    input: &'a [u8],
    rest: &'a [u8],
    mode: Strictness,
}

impl<'a> Decoder<'a> {
    /// A decoder at the start of `input`.
    pub fn new(input: &'a [u8], mode: Strictness) -> Self {
        Decoder {
            input,
            rest: input,
            mode,
        }
    }

    /// The bytes not yet read.
    #[inline]
    pub fn remaining(&self) -> &'a [u8] {
        self.rest
    }

    /// The number of bytes read so far.
    #[inline]
    pub fn position(&self) -> usize {
        self.input.len() - self.rest.len()
    }

    #[cfg(feature = "serde")]
    pub(crate) fn since(&self, start: usize) -> &'a [u8] {
        &self.input[start..self.position()]
    }

    /// An integer (§4.1). An enumeration (§4.3) is read as one.
    #[inline]
    pub fn read_i32(&mut self) -> Result<i32> {
        self.read_u32().map(|v| v as i32)
    }

    /// An unsigned integer (§4.2).
    #[inline]
    pub fn read_u32(&mut self) -> Result<u32> {
        let (word, rest) = chunk::<4>(self.rest)?;
        self.rest = rest;
        Ok(u32::from_be_bytes(*word))
    }

    /// A hyper integer (§4.5).
    #[inline]
    pub fn read_i64(&mut self) -> Result<i64> {
        self.read_u64().map(|v| v as i64)
    }

    /// An unsigned hyper integer (§4.5).
    #[inline]
    pub fn read_u64(&mut self) -> Result<u64> {
        let (word, rest) = chunk::<8>(self.rest)?;
        self.rest = rest;
        Ok(u64::from_be_bytes(*word))
    }

    /// A floating-point number (§4.6) from its IEEE 754 bits.
    #[inline]
    pub fn read_f32(&mut self) -> Result<f32> {
        self.read_u32().map(f32::from_bits)
    }

    /// A double-precision floating-point number (§4.7) from its IEEE 754
    /// bits.
    #[inline]
    pub fn read_f64(&mut self) -> Result<f64> {
        self.read_u64().map(f64::from_bits)
    }

    /// A boolean (§4.4). Optional data (§4.19) starts with one.
    ///
    /// The standard defines a boolean as an enumeration of 0 and 1, so §4.3
    /// makes any other value an error. [`Strictness::Strict`] refuses one as
    /// [`Error::InvalidBool`]. [`Strictness::Lenient`] reads it as true.
    #[inline]
    pub fn read_bool(&mut self) -> Result<bool> {
        let (word, rest) = chunk::<4>(self.rest)?;
        let value = match u32::from_be_bytes(*word) {
            0 => false,
            1 => true,
            value if self.mode == Strictness::Strict => {
                return Err(Error::InvalidBool { value });
            }
            _ => true,
        };
        self.rest = rest;
        Ok(value)
    }

    /// Fixed-length opaque data (§4.9) of `len` bytes with no length in
    /// front.
    #[inline]
    pub fn read_fixed_opaque(&mut self, len: usize) -> Result<&'a [u8]> {
        let (data, rest) = body(self.rest, len, self.mode)?;
        self.rest = rest;
        Ok(data)
    }

    /// Variable-length opaque data (§4.10).
    #[inline]
    pub fn read_opaque(&mut self) -> Result<&'a [u8]> {
        self.read_opaque_max(usize::MAX)
    }

    #[inline]
    pub(crate) fn read_opaque_max(&mut self, max: usize) -> Result<&'a [u8]> {
        let (data, rest) = opaque(self.rest, max, self.mode)?;
        self.rest = rest;
        Ok(data)
    }

    /// A string (§4.11) in UTF-8.
    ///
    /// A string with a NUL is [`Error::EmbeddedNul`] under
    /// [`Strictness::Strict`]. The standard allows one. Code that hands the
    /// string to C would cut it short there.
    #[inline]
    pub fn read_str(&mut self) -> Result<&'a str> {
        self.read_str_max(usize::MAX)
    }

    #[inline]
    pub(crate) fn read_str_max(&mut self, max: usize) -> Result<&'a str> {
        let (data, rest) = opaque(self.rest, max, self.mode)?;
        let s = std::str::from_utf8(data).map_err(|_| Error::Utf8)?;
        if self.mode == Strictness::Strict && data.contains(&0) {
            return Err(Error::EmbeddedNul);
        }
        self.rest = rest;
        Ok(s)
    }

    /// The count that starts a variable-length array (§4.13).
    ///
    /// Every element takes at least one unit, so a count beyond the units
    /// left is [`Error::Eof`] before any element is read.
    #[inline]
    pub fn read_array_len(&mut self) -> Result<usize> {
        self.read_array_len_max(usize::MAX)
    }

    #[inline]
    pub(crate) fn read_array_len_max(&mut self, max: usize) -> Result<usize> {
        let (word, rest) = chunk::<4>(self.rest)?;
        let count = u32::from_be_bytes(*word) as usize;
        if count > max {
            return Err(too_long(count, max));
        }
        if count > rest.len() / BYTES_PER_XDR_UNIT {
            let need = count.saturating_mul(BYTES_PER_XDR_UNIT);
            return Err(eof(need.saturating_sub(rest.len())));
        }
        self.rest = rest;
        Ok(count)
    }
}

impl fmt::Debug for Decoder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder")
            .field("position", &self.position())
            .field("remaining", &self.rest.len())
            .field("mode", &self.mode)
            .finish()
    }
}

#[inline]
fn chunk<const N: usize>(input: &[u8]) -> Result<(&[u8; N], &[u8])> {
    match input.split_first_chunk::<N>() {
        Some(split) => Ok(split),
        None => Err(eof(N - input.len())),
    }
}

#[inline]
fn opaque(
    input: &[u8],
    max: usize,
    mode: Strictness,
) -> Result<(&[u8], &[u8])> {
    let (word, rest) = chunk::<4>(input)?;
    let len = u32::from_be_bytes(*word) as usize;
    if len > max {
        return Err(too_long(len, max));
    }
    body(rest, len, mode)
}

#[inline]
fn body(input: &[u8], len: usize, mode: Strictness) -> Result<(&[u8], &[u8])> {
    let Some((data, rest)) = input.split_at_checked(len) else {
        return Err(eof(len - input.len()));
    };
    let pad = pad4(len);
    let Some((padding, rest)) = rest.split_at_checked(pad) else {
        return Err(eof(pad - rest.len()));
    };
    if mode == Strictness::Strict && padding.iter().any(|&b| b != 0) {
        return Err(Error::NonZeroPadding);
    }
    Ok((data, rest))
}

#[cold]
fn eof(need: usize) -> Error {
    Error::Eof { need }
}

#[cold]
fn too_long(len: usize, max: usize) -> Error {
    Error::TooLong { len, max }
}
