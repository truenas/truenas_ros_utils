// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use std::io::Write;

use crate::{Error, Result, pad4};

/// Writes the items of RFC 4506 to an [`io::Write`](std::io::Write) with one
/// call for each.
///
/// Every item is a whole number of 4-byte units with zero padding. Bytes go
/// straight to the writer as they are produced. A write fails with
/// [`Error::Io`] when the writer does. The writer can then hold part of the
/// item.
///
/// ```
/// use truenas_xdr::{Decoder, Encoder, Strictness};
///
/// let mut encoder = Encoder::new(Vec::new());
/// encoder.write_u32(7)?;
/// encoder.write_str("abc")?;
/// let bytes = encoder.into_inner();
/// assert_eq!(bytes, [0, 0, 0, 7, 0, 0, 0, 3, b'a', b'b', b'c', 0]);
///
/// let mut decoder = Decoder::new(&bytes, Strictness::Strict);
/// assert_eq!(decoder.read_u32()?, 7);
/// assert_eq!(decoder.read_str()?, "abc");
/// assert!(decoder.remaining().is_empty());
/// # Ok::<(), truenas_xdr::Error>(())
/// ```
#[derive(Debug)]
pub struct Encoder<W> {
    w: W,
}

impl<W: Write> Encoder<W> {
    /// An encoder that writes to `w`.
    pub fn new(w: W) -> Self {
        Encoder { w }
    }

    /// The writer.
    pub fn get_ref(&self) -> &W {
        &self.w
    }

    /// The writer to write to directly.
    pub fn get_mut(&mut self) -> &mut W {
        &mut self.w
    }

    /// Gives up the encoder for its writer.
    pub fn into_inner(self) -> W {
        self.w
    }

    #[inline]
    fn put(&mut self, bytes: &[u8]) -> Result<()> {
        self.w.write_all(bytes).map_err(io_error)
    }

    /// An integer (§4.1). An enumeration (§4.3) is written as one.
    #[inline]
    pub fn write_i32(&mut self, v: i32) -> Result<()> {
        self.put(&v.to_be_bytes())
    }

    /// An unsigned integer (§4.2).
    #[inline]
    pub fn write_u32(&mut self, v: u32) -> Result<()> {
        self.put(&v.to_be_bytes())
    }

    /// A hyper integer (§4.5).
    #[inline]
    pub fn write_i64(&mut self, v: i64) -> Result<()> {
        self.put(&v.to_be_bytes())
    }

    /// An unsigned hyper integer (§4.5).
    #[inline]
    pub fn write_u64(&mut self, v: u64) -> Result<()> {
        self.put(&v.to_be_bytes())
    }

    /// A floating-point number (§4.6) as its IEEE 754 bits.
    #[inline]
    pub fn write_f32(&mut self, v: f32) -> Result<()> {
        self.write_u32(v.to_bits())
    }

    /// A double-precision floating-point number (§4.7) as its IEEE 754 bits.
    #[inline]
    pub fn write_f64(&mut self, v: f64) -> Result<()> {
        self.write_u64(v.to_bits())
    }

    /// A boolean (§4.4) as 1 or 0. Optional data (§4.19) starts with one
    /// that says whether the value follows.
    #[inline]
    pub fn write_bool(&mut self, v: bool) -> Result<()> {
        self.write_u32(u32::from(v))
    }

    /// Fixed-length opaque data (§4.9) as the bytes and their padding with no
    /// length in front.
    #[inline]
    pub fn write_fixed_opaque(&mut self, v: &[u8]) -> Result<()> {
        self.put(v)?;
        // Each arm writes a constant length so that no call copies the padding.
        match pad4(v.len()) {
            1 => self.put(&[0]),
            2 => self.put(&[0; 2]),
            3 => self.put(&[0; 3]),
            _ => Ok(()),
        }
    }

    /// Variable-length opaque data (§4.10) as the length, the bytes and their
    /// padding.
    ///
    /// # Errors
    ///
    /// More than `u32::MAX` bytes is [`Error::Unsupported`] and writes nothing.
    #[inline]
    pub fn write_opaque(&mut self, v: &[u8]) -> Result<()> {
        self.write_len(v.len())?;
        self.write_fixed_opaque(v)
    }

    /// A string (§4.11) as the opaque data of its bytes.
    ///
    /// # Errors
    ///
    /// More than `u32::MAX` bytes is [`Error::Unsupported`] and writes nothing.
    #[inline]
    pub fn write_str(&mut self, v: &str) -> Result<()> {
        self.write_opaque(v.as_bytes())
    }

    /// The count that starts a variable-length array (§4.13). The caller
    /// writes the elements after it.
    ///
    /// # Errors
    ///
    /// A count beyond `u32::MAX` is [`Error::Unsupported`] and writes nothing.
    #[inline]
    pub fn write_array_len(&mut self, len: usize) -> Result<()> {
        self.write_len(len)
    }

    #[inline]
    fn write_len(&mut self, len: usize) -> Result<()> {
        let len = u32::try_from(len).map_err(|_| too_long_for_u32())?;
        self.write_u32(len)
    }
}

#[cold]
fn io_error(e: std::io::Error) -> Error {
    Error::Io(e.to_string())
}

#[cold]
fn too_long_for_u32() -> Error {
    Error::Unsupported("a length beyond u32::MAX")
}
