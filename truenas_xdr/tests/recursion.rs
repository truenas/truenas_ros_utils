// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! Decoding bounds its own nesting.

use serde::Deserialize;
use truenas_xdr::{Deserializer, Error, Strictness, VarArrayRef, from_bytes};

#[derive(Deserialize, PartialEq, Debug)]
struct Node {
    next: Option<Box<Node>>,
}

fn nested(levels: usize) -> Vec<u8> {
    let mut wire = Vec::with_capacity(4 * levels + 4);
    for _ in 0..levels {
        wire.extend_from_slice(&[0, 0, 0, 1]);
    }
    wire.extend_from_slice(&[0, 0, 0, 0]);
    wire
}

#[test]
fn a_hostile_deep_chain_is_an_error_not_a_crash() {
    let err = from_bytes::<Node>(&nested(1_000_000)).unwrap_err();
    assert!(
        matches!(err, Error::RecursionLimit { .. }),
        "expected RecursionLimit, got {err:?}"
    );
}

#[test]
fn nesting_within_the_limit_still_decodes() {
    let nodes = 30;
    assert!(2 * nodes + 1 < Deserializer::DEFAULT_MAX_DEPTH);
    let decoded = from_bytes::<Node>(&nested(nodes)).unwrap();
    let mut n = &decoded;
    let mut count = 0;
    while let Some(next) = &n.next {
        count += 1;
        n = &**next;
    }
    assert_eq!(count, nodes);
}

#[test]
fn the_depth_bound_is_configurable() {
    let wire = nested(500);
    assert!(matches!(
        from_bytes::<Node>(&wire).unwrap_err(),
        Error::RecursionLimit { .. }
    ));
    let mut de =
        Deserializer::new(&wire, Strictness::default()).with_max_depth(4096);
    let decoded = Node::deserialize(&mut de).unwrap();
    assert!(decoded.next.is_some());
    assert!(de.remaining().is_empty());
    let shallow = nested(8);
    let mut de =
        Deserializer::new(&shallow, Strictness::default()).with_max_depth(4);
    assert!(matches!(
        Node::deserialize(&mut de).unwrap_err(),
        Error::RecursionLimit { .. }
    ));
}

#[derive(Deserialize, PartialEq, Debug)]
struct Tree<'a> {
    #[serde(borrow)]
    children: VarArrayRef<'a, Tree<'a>>,
}

fn depth_of(tree: &Tree<'_>) -> usize {
    let mut levels = 0;
    let mut children = tree.children;
    while let Some(child) = children.iter().next() {
        children = child.unwrap().children;
        levels += 1;
    }
    levels
}

#[test]
fn a_hostile_deep_array_is_an_error_not_a_crash() {
    let err = from_bytes::<Tree<'_>>(&nested(1_000_000)).unwrap_err();
    assert!(
        matches!(err, Error::RecursionLimit { .. }),
        "expected RecursionLimit, got {err:?}"
    );
}

#[test]
fn a_borrowed_array_within_the_limit_is_read_to_its_last_level() {
    let levels = 30;
    assert!(3 * levels + 3 < Deserializer::DEFAULT_MAX_DEPTH);
    let wire = nested(levels);
    let tree = from_bytes::<Tree<'_>>(&wire).unwrap();
    assert_eq!(depth_of(&tree), levels);
}

/// This catches a read of the elements that holds them to a lower bound than
/// their first decode did.
#[test]
fn an_array_decoded_under_a_raised_bound_is_still_read() {
    let wire = nested(300);
    assert!(matches!(
        from_bytes::<Tree<'_>>(&wire).unwrap_err(),
        Error::RecursionLimit { .. }
    ));
    let mut de =
        Deserializer::new(&wire, Strictness::default()).with_max_depth(4096);
    let tree = Tree::deserialize(&mut de).unwrap();
    assert!(de.remaining().is_empty());
    assert_eq!(depth_of(&tree), 300);
}
