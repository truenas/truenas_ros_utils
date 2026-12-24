// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

/// How strictly the decoder treats input that RFC 4506 does not permit an
/// encoder to produce.
///
/// Encoding is the same under either mode, so only decoding takes one.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum Strictness {
    /// Accept padding that is not zero, a string that holds a NUL and a
    /// boolean other than 0 or 1. Such a boolean reads as true.
    ///
    /// This is the default because some encoders leave padding uninitialised
    /// and some write a C `int` for a boolean.
    #[default]
    Lenient,
    /// Refuse input that the standard does not permit and a string that holds
    /// a NUL.
    ///
    /// - A padding byte that is not zero is
    ///   [`Error::NonZeroPadding`](crate::Error::NonZeroPadding) (§3).
    /// - A boolean or optional-data discriminant other than 0 or 1 is
    ///   [`Error::InvalidBool`](crate::Error::InvalidBool) (§4.3, §4.4, §4.19).
    /// - A string that holds a NUL is
    ///   [`Error::EmbeddedNul`](crate::Error::EmbeddedNul).
    ///
    /// The standard allows a NUL in a string (§4.11). Strict refuses one
    /// because code that hands the string to C would cut it short there.
    Strict,
}
