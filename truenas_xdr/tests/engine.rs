// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! What the engine promises beyond the bytes it reads and writes.

use truenas_xdr::{Decoder, Error, Strictness};

type Read = fn(&mut Decoder<'_>) -> Result<(), Error>;

/// This catches a read that consumes input before it fails.
#[test]
fn a_read_that_fails_consumes_nothing() {
    use Strictness::{Lenient, Strict};
    let u32_: Read = |d| d.read_u32().map(drop);
    let u64_: Read = |d| d.read_u64().map(drop);
    let bool_: Read = |d| d.read_bool().map(drop);
    let fixed: Read = |d| d.read_fixed_opaque(3).map(drop);
    let opaque: Read = |d| d.read_opaque().map(drop);
    let string: Read = |d| d.read_str().map(drop);
    let array: Read = |d| d.read_array_len().map(drop);
    let cases: [(&str, &[u8], Strictness, Read, Error); 10] = [
        ("a word", &[0, 0, 7], Lenient, u32_, Error::Eof { need: 1 }),
        (
            "a hyper",
            &[0, 0, 0, 0, 0, 7],
            Lenient,
            u64_,
            Error::Eof { need: 2 },
        ),
        (
            "fixed opaque",
            &[1, 2],
            Lenient,
            fixed,
            Error::Eof { need: 1 },
        ),
        (
            "an opaque body",
            &[0, 0, 0, 5, 1, 2],
            Lenient,
            opaque,
            Error::Eof { need: 3 },
        ),
        (
            "opaque padding",
            &[0, 0, 0, 5, 1, 2, 3, 4, 5, 0],
            Lenient,
            opaque,
            Error::Eof { need: 2 },
        ),
        (
            "an array count",
            &[0, 0, 0, 2, 0, 0, 0, 1],
            Lenient,
            array,
            Error::Eof { need: 4 },
        ),
        (
            "a boolean",
            &[0, 0, 0, 2],
            Strict,
            bool_,
            Error::InvalidBool { value: 2 },
        ),
        (
            "padding",
            &[0, 0, 0, 1, b'a', 0, 1, 0],
            Strict,
            opaque,
            Error::NonZeroPadding,
        ),
        (
            "UTF-8",
            &[0, 0, 0, 1, 0xff, 0, 0, 0],
            Lenient,
            string,
            Error::Utf8,
        ),
        (
            "a NUL",
            &[0, 0, 0, 1, 0, 0, 0, 0],
            Strict,
            string,
            Error::EmbeddedNul,
        ),
    ];
    for (what, item, mode, read, error) in cases {
        let mut input = vec![0, 0, 0, 9];
        input.extend_from_slice(item);
        let mut decoder = Decoder::new(&input, mode);
        assert_eq!(decoder.read_u32(), Ok(9));
        assert_eq!(read(&mut decoder), Err(error), "{what}");
        assert_eq!(decoder.position(), 4, "{what}");
        assert_eq!(decoder.remaining(), item, "{what}");
    }
}
