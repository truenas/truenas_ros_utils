// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! A variable-length array that stays in the input, RFC 4506 §4.13.

use serde::{Deserialize, Serialize};
use truenas_xdr::{
    Bounded, Error, Strictness, VarArrayRef, VarOpaqueRef, from_bytes,
    from_bytes_with, from_prefix, serialized_size, to_bytes,
};

fn borrows_from(part: &[u8], whole: &[u8]) -> bool {
    let (start, end) = (
        whole.as_ptr() as usize,
        whole.as_ptr() as usize + whole.len(),
    );
    let at = part.as_ptr() as usize;
    at >= start && at + part.len() <= end
}

fn elements<'a, T: Deserialize<'a>>(array: &VarArrayRef<'a, T>) -> Vec<T> {
    array.iter().collect::<Result<Vec<T>, Error>>().unwrap()
}

/// This catches an array that is laid out otherwise than §4.13 has it.
#[test]
fn an_array_is_its_count_and_then_its_elements() {
    let wire = [0, 0, 0, 2, 0, 0, 0, 7, 0, 0, 0, 8];
    let array: VarArrayRef<'_, u32> = from_bytes(&wire).unwrap();
    assert_eq!(array.len(), 2);
    assert!(!array.is_empty());
    assert_eq!(elements(&array), [7, 8]);
    assert_eq!(to_bytes(&array).unwrap(), wire);
    assert_eq!(serialized_size(&array).unwrap(), wire.len());
    assert_eq!(to_bytes(&vec![7u32, 8]).unwrap(), wire);

    let none: VarArrayRef<'_, u32> = from_bytes(&[0, 0, 0, 0]).unwrap();
    assert!(none.is_empty());
    assert_eq!(elements(&none), [0u32; 0]);
    assert_eq!(none, VarArrayRef::default());
    assert_eq!(to_bytes(&none).unwrap(), [0, 0, 0, 0]);
}

/// This catches an array that copies its elements out of the input.
#[test]
fn the_elements_are_a_borrow_of_the_input() {
    let wire = [0, 0, 0, 2, 0, 0, 0, 7, 0, 0, 0, 8];
    let array: VarArrayRef<'_, u32> = from_bytes(&wire).unwrap();
    assert!(std::ptr::eq(array.encoded().as_ptr(), wire[4..].as_ptr()));
    assert_eq!(array.encoded(), &wire[4..]);
}

/// This catches a span that is an element's own opaque or that ends at the
/// wrong place when elements differ in length.
#[test]
fn elements_of_differing_length_are_each_found() {
    let wire = [0, 0, 0, 2, 0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 0, 1, 9, 0, 0, 0];
    let array: VarArrayRef<'_, VarOpaqueRef<'_>> = from_bytes(&wire).unwrap();
    assert_eq!(array.len(), 2);
    assert_eq!(array.encoded(), &wire[4..]);
    let found = elements(&array);
    assert_eq!(found, [VarOpaqueRef(&[1, 2, 3]), VarOpaqueRef(&[9])]);
    assert!(found.iter().all(|opaque| borrows_from(opaque.0, &wire)));
    assert_eq!(to_bytes(&array).unwrap(), wire);
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Between<'a> {
    before: u32,
    #[serde(borrow)]
    names: VarArrayRef<'a, &'a str>,
    after: u32,
}

/// This catches an array that takes too few or too many bytes of the value
/// around it.
#[test]
fn what_follows_an_array_is_read_from_where_it_ends() {
    let wire = [
        0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 2, b'a', b'b', 0, 0, 0, 0, 0, 1, b'c',
        0, 0, 0, 0, 0, 0, 5,
    ];
    let value: Between<'_> = from_bytes(&wire).unwrap();
    assert_eq!((value.before, value.after), (1, 5));
    assert_eq!(elements(&value.names), ["ab", "c"]);
    assert_eq!(value.names.encoded(), &wire[8..24]);
    assert_eq!(to_bytes(&value).unwrap(), wire);

    let (names, rest) =
        from_prefix::<VarArrayRef<'_, &str>>(&wire[4..]).unwrap();
    assert_eq!(names, value.names);
    assert_eq!(rest, [0, 0, 0, 5]);
}

/// This catches an inner array that moves the start of the outer one.
#[test]
fn an_array_of_arrays_keeps_each_span_apart() {
    let wire = [
        0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 3,
    ];
    let outer: VarArrayRef<'_, VarArrayRef<'_, u32>> =
        from_bytes(&wire).unwrap();
    assert_eq!(outer.len(), 2);
    assert_eq!(outer.encoded(), &wire[4..]);
    let inner = elements(&outer);
    assert_eq!(inner[0].encoded(), &wire[8..16]);
    assert_eq!(inner[1].encoded(), &wire[20..24]);
    assert_eq!(elements(&inner[0]), [1, 2]);
    assert_eq!(elements(&inner[1]), [3]);
    assert_eq!(to_bytes(&outer).unwrap(), wire);
}

/// This catches a bound that does not reach the count of a borrowed array,
/// on the way in or on the way out.
#[test]
fn a_bound_holds_the_count_in_both_directions() {
    type AtMostTwo<'a> = Bounded<VarArrayRef<'a, u32>, 2>;
    let two = [0, 0, 0, 2, 0, 0, 0, 7, 0, 0, 0, 8];
    let array: AtMostTwo<'_> = from_bytes(&two).unwrap();
    assert_eq!(elements(&array.0), [7, 8]);
    assert_eq!(to_bytes(&array).unwrap(), two);

    let too_long = Error::TooLong { len: 3, max: 2 };
    let three = [0, 0, 0, 3];
    assert_eq!(from_bytes::<AtMostTwo<'_>>(&three).unwrap_err(), too_long);

    let encoded = [0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3];
    let built = VarArrayRef::<u32>::from_encoded(3, &encoded).unwrap();
    assert_eq!(to_bytes(&Bounded::<_, 2>(built)).unwrap_err(), too_long);
    assert!(to_bytes(&Bounded::<_, 3>(built)).is_ok());
}

/// This catches an array that decodes from fewer bytes than it has or from a
/// count the input cannot back.
#[test]
fn an_array_the_input_cannot_back_is_refused() {
    let wire = [0, 0, 0, 2, 0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 0, 1, 9, 0, 0, 0];
    for cut in 0..wire.len() {
        let short =
            from_bytes::<VarArrayRef<'_, VarOpaqueRef<'_>>>(&wire[..cut]);
        assert!(short.is_err(), "decoded from {cut} of {} bytes", wire.len());
    }
    let huge = [0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1];
    assert!(matches!(
        from_bytes::<VarArrayRef<'_, u32>>(&huge),
        Err(Error::Eof { .. })
    ));
    assert!(matches!(
        from_bytes::<VarArrayRef<'_, ()>>(&huge[..4]),
        Err(Error::Eof { .. })
    ));
}

/// This catches an array that accepts an element its type refuses.
#[test]
fn an_element_that_does_not_decode_fails_the_array() {
    let two = [0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2];
    assert_eq!(
        from_bytes_with::<VarArrayRef<'_, bool>>(&two, Strictness::Strict),
        Err(Error::InvalidBool { value: 2 })
    );
    let not_text = [0, 0, 0, 1, 0, 0, 0, 1, 0xff, 0, 0, 0];
    assert_eq!(
        from_bytes::<VarArrayRef<'_, &str>>(&not_text),
        Err(Error::Utf8)
    );
}

/// This catches elements that were accepted when the array was decoded and
/// are refused when they are read.
#[test]
fn what_decoded_leniently_is_still_read_and_written_as_it_came() {
    let odd_bool = [0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2];
    let array: VarArrayRef<'_, bool> =
        from_bytes_with(&odd_bool, Strictness::Lenient).unwrap();
    assert_eq!(elements(&array), [true, true]);
    assert_eq!(to_bytes(&array).unwrap(), odd_bool);

    let odd_pad = [0, 0, 0, 1, 0, 0, 0, 1, 9, 0, 0, 7];
    let array: VarArrayRef<'_, VarOpaqueRef<'_>> =
        from_bytes_with(&odd_pad, Strictness::Lenient).unwrap();
    assert_eq!(elements(&array), [VarOpaqueRef(&[9])]);
    assert_eq!(to_bytes(&array).unwrap(), odd_pad);
    let strict = from_bytes_with::<VarArrayRef<'_, VarOpaqueRef<'_>>>(
        &odd_pad,
        Strictness::Strict,
    );
    assert_eq!(strict, Err(Error::NonZeroPadding));
}

/// This catches an array built from bytes that do not hold the elements it
/// claims.
#[test]
fn an_array_is_built_only_from_bytes_that_hold_its_elements() {
    let encoded = [0, 0, 0, 7, 0, 0, 0, 8];
    let array = VarArrayRef::<u32>::from_encoded(2, &encoded).unwrap();
    assert_eq!(elements(&array), [7, 8]);
    assert_eq!(
        to_bytes(&array).unwrap(),
        [0, 0, 0, 2, 0, 0, 0, 7, 0, 0, 0, 8]
    );
    assert_eq!(array, from_bytes(&to_bytes(&array).unwrap()).unwrap());

    assert_eq!(
        VarArrayRef::<u32>::from_encoded(1, &encoded),
        Err(Error::TrailingBytes { rest: 4 })
    );
    assert_eq!(
        VarArrayRef::<u32>::from_encoded(3, &encoded),
        Err(Error::Eof { need: 4 })
    );
    assert_eq!(
        VarArrayRef::<u64>::from_encoded(2, &encoded),
        Err(Error::Eof { need: 8 })
    );
    assert!(VarArrayRef::<()>::from_encoded(usize::MAX, &[]).is_err());
    assert_eq!(
        VarArrayRef::<bool>::from_encoded(1, &[0, 0, 0, 2]),
        Err(Error::InvalidBool { value: 2 })
    );
}

/// This catches two arrays told apart or taken for one another by anything
/// but their count and their bytes.
#[test]
fn arrays_are_equal_when_their_counts_and_bytes_are() {
    let wire = [0, 0, 0, 2, 0, 0, 0, 7, 0, 0, 0, 8];
    let copy = wire;
    let a: VarArrayRef<'_, u32> = from_bytes(&wire).unwrap();
    let b: VarArrayRef<'_, u32> = from_bytes(&copy).unwrap();
    assert_eq!(a, b);
    let other: VarArrayRef<'_, u32> =
        from_bytes(&[0, 0, 0, 2, 0, 0, 0, 7, 0, 0, 0, 9]).unwrap();
    assert_ne!(a, other);
    let one = VarArrayRef::<u64>::from_encoded(1, &wire[4..]).unwrap();
    assert_eq!((one.len(), one.encoded()), (1, a.encoded()));

    let set: std::collections::HashSet<VarArrayRef<'_, u32>> =
        [a, b, other].into_iter().collect();
    assert_eq!(set.len(), 2);

    let shown = format!("{a:?}");
    assert!(shown.starts_with("VarArrayRef { len: 2"), "{shown}");
    let mut walk = a.iter();
    assert_eq!(walk.len(), 2);
    assert_eq!(walk.next(), Some(Ok(7)));
    assert_eq!(walk.size_hint(), (1, Some(1)));
    assert!(format!("{walk:?}").starts_with("VarArrayIter { left: 1"));
}
