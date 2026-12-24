// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! Decoding that borrows from the input buffer instead of copying it.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use truenas_xdr::{
    Strictness, VarOpaque, VarOpaqueCow, VarOpaqueRef, from_bytes,
    from_bytes_with, from_prefix, to_bytes,
};

#[track_caller]
fn borrows_from(part: &[u8], whole: &[u8]) -> bool {
    let (start, end) = (
        whole.as_ptr() as usize,
        whole.as_ptr() as usize + whole.len(),
    );
    let at = part.as_ptr() as usize;
    at >= start && at + part.len() <= end
}

#[test]
fn a_string_decodes_as_a_borrow_of_the_input() {
    let wire = to_bytes(&"hello world".to_string()).unwrap();
    let decoded: &str = from_bytes(&wire).unwrap();
    assert_eq!(decoded, "hello world");
    assert!(
        borrows_from(decoded.as_bytes(), &wire),
        "copied, not borrowed"
    );
}

#[test]
fn opaque_bytes_decode_as_a_borrow_of_the_input() {
    let payload: Vec<u8> = (0..=255u8).collect();
    let wire = to_bytes(&VarOpaque(payload.clone())).unwrap();
    let decoded: &[u8] = from_bytes(&wire).unwrap();
    assert_eq!(decoded, &payload[..]);
    assert!(borrows_from(decoded, &wire), "copied, not borrowed");
}

#[test]
fn an_empty_payload_borrows_without_panicking() {
    let wire = to_bytes(&String::new()).unwrap();
    assert_eq!(from_bytes::<&str>(&wire).unwrap(), "");
    let wire = to_bytes(&VarOpaque(vec![])).unwrap();
    assert_eq!(from_bytes::<&[u8]>(&wire).unwrap(), b"");
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Borrowed<'a> {
    id: u32,
    #[serde(borrow)]
    name: &'a str,
    #[serde(borrow)]
    blob: VarOpaqueRef<'a>,
    trailing: i64,
}

#[test]
fn a_struct_of_borrowed_fields_points_into_the_input() {
    let owned = Borrowed {
        id: 7,
        name: "sillyprog",
        blob: VarOpaqueRef(b"(quit)"),
        trailing: -1,
    };
    let wire = to_bytes(&owned).unwrap();

    let decoded: Borrowed<'_> = from_bytes(&wire).unwrap();
    assert_eq!(decoded, owned);
    assert!(borrows_from(decoded.name.as_bytes(), &wire));
    assert!(borrows_from(decoded.blob.0, &wire));

    assert_eq!(to_bytes(&decoded).unwrap(), wire);
    assert_eq!(wire.len(), 40);
}

#[test]
fn borrowed_opaque_agrees_with_its_owned_form() {
    let payload: Vec<u8> = (0..=255u8).collect();
    let borrowed = to_bytes(&VarOpaqueRef(&payload)).unwrap();
    let owned = to_bytes(&VarOpaque(payload.clone())).unwrap();
    assert_eq!(borrowed, owned);

    let as_ref: VarOpaqueRef<'_> = from_bytes(&owned).unwrap();
    let as_buf: VarOpaque = from_bytes(&borrowed).unwrap();
    assert_eq!(as_ref.0, &payload[..]);
    assert_eq!(as_buf.0, payload);
    assert_eq!(VarOpaque::from(as_ref), as_buf);
    assert!(borrows_from(as_ref.0, &owned));
}

#[test]
fn a_bare_byte_slice_is_a_sequence_not_opaque() {
    let as_seq = to_bytes(&&b"ab"[..]).unwrap();
    assert_eq!(as_seq, [0, 0, 0, 2, 0, 0, 0, b'a', 0, 0, 0, b'b']);
    assert_eq!(
        to_bytes(&VarOpaqueRef(b"ab")).unwrap(),
        [0, 0, 0, 2, b'a', b'b', 0, 0]
    );
}

#[test]
fn borrowed_sequences_point_into_the_input() {
    let owned: Vec<&str> = vec!["a", "bcde", ""];
    let wire = to_bytes(&owned).unwrap();
    let decoded: Vec<&str> = from_bytes(&wire).unwrap();
    assert_eq!(decoded, owned);
    for part in &decoded {
        assert!(borrows_from(part.as_bytes(), &wire), "{part:?} was copied");
    }
}

#[test]
fn borrowing_survives_both_decode_entry_points_and_both_modes() {
    let mut wire = to_bytes(&"payload".to_string()).unwrap();
    let value_len = wire.len();
    wire.extend_from_slice(b"tail");

    let (decoded, rest) = from_prefix::<&str>(&wire).unwrap();
    assert_eq!(decoded, "payload");
    assert_eq!(rest, b"tail");
    assert!(borrows_from(decoded.as_bytes(), &wire));
    assert!(borrows_from(rest, &wire), "the tail is a borrow too");

    let exact = &wire[..value_len];
    for mode in [Strictness::Lenient, Strictness::Strict] {
        let decoded = from_bytes_with::<&str>(exact, mode).unwrap();
        assert_eq!(decoded, "payload");
        assert!(borrows_from(decoded.as_bytes(), &wire));
    }
}

#[test]
fn a_borrow_outlives_the_decoder_but_not_the_buffer() {
    let wire =
        to_bytes(&("abc".to_string(), VarOpaque(vec![1, 2, 3]))).unwrap();
    let (text, blob): (&str, &[u8]) = from_bytes(&wire).unwrap();
    assert_eq!(text, "abc");
    assert_eq!(blob, &[1, 2, 3]);
    assert!(borrows_from(text.as_bytes(), &wire));
    assert!(borrows_from(blob, &wire));
}

#[test]
fn invalid_utf8_still_borrows_as_opaque() {
    let payload = vec![0xff, 0xfe, 0x00, 0x80];
    let wire = to_bytes(&VarOpaque(payload.clone())).unwrap();
    assert!(from_bytes::<&str>(&wire).is_err());
    let decoded: &[u8] = from_bytes(&wire).unwrap();
    assert_eq!(decoded, &payload[..]);
    assert!(borrows_from(decoded, &wire));
}

/// This catches either state of the Cow form writing bytes that differ from
/// the owned form.
#[test]
fn a_cow_opaque_encodes_like_the_owned_opaque() {
    let wire = [0, 0, 0, 3, 1, 2, 3, 0];
    assert_eq!(to_bytes(&VarOpaque(vec![1, 2, 3])).unwrap(), wire);
    assert_eq!(
        to_bytes(&VarOpaqueCow::from(&[1u8, 2, 3][..])).unwrap(),
        wire
    );
    assert_eq!(
        to_bytes(&VarOpaqueCow::from(vec![1u8, 2, 3])).unwrap(),
        wire
    );
    assert_eq!(to_bytes(&VarOpaqueCow::default()).unwrap(), [0, 0, 0, 0]);
}

/// This catches a decode that copies the bytes when it could have lent them.
#[test]
fn a_cow_opaque_decodes_as_a_borrow_of_the_input() {
    let wire = [0, 0, 0, 3, 1, 2, 3, 0];
    let decoded: VarOpaqueCow<'_> = from_bytes(&wire).unwrap();
    assert!(matches!(decoded.0, Cow::Borrowed(_)));
    assert!(borrows_from(&decoded.0, &wire), "copied, not borrowed");
    assert_eq!(decoded.as_ref(), [1, 2, 3]);
}

/// This catches `into_owned` returning a value that points at the input.
#[test]
fn an_owned_cow_opaque_outlives_the_input() {
    let kept: VarOpaqueCow<'static> = {
        let wire = vec![0, 0, 0, 3, 1, 2, 3, 0];
        let decoded: VarOpaqueCow<'_> = from_bytes(&wire).unwrap();
        let kept = decoded.into_owned();
        assert!(!borrows_from(&kept.0, &wire), "still points at the input");
        kept
    };
    assert!(matches!(kept.0, Cow::Owned(_)));
    assert_eq!(kept.as_ref(), [1, 2, 3]);
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Reply<'a> {
    status: u32,
    #[serde(borrow)]
    owner: VarOpaqueCow<'a>,
}

/// This catches the Cow form failing inside a derived struct.
#[test]
fn a_struct_built_owned_reads_back_borrowed() {
    let built = Reply {
        status: 7,
        owner: VarOpaqueCow::from(b"server".to_vec()),
    };
    let wire = to_bytes(&built).unwrap();
    assert_eq!(
        wire,
        [
            0, 0, 0, 7, 0, 0, 0, 6, b's', b'e', b'r', b'v', b'e', b'r', 0, 0
        ]
    );
    let read: Reply<'_> = from_bytes(&wire).unwrap();
    assert_eq!(read, built);
    assert!(borrows_from(&read.owner.0, &wire));
}
