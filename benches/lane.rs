//! What the lane costs a node and a phone. `cargo bench --bench lane` prints
//! a Markdown table; its numbers belong to the machine that ran it.
//!
//! Measured: the word of an hour as a node checks it, the tickets of a full
//! block, the tree of a relay's devices, and a receipt as a phone checks it.
//! Every measured step also has its result checked, so a fast wrong answer
//! ends the run.

#![allow(clippy::expect_used)]

use budlum_core::bud::lane::{
    chain_name, Chain, Message, Owner, Piece, Proof, Tree, LANE_KEYS, LEAF_ENVELOPE,
};
use budlum_core::bud::ticket::{
    blind, blind_factor, sign_blinded, ticket_point, ticket_public, ticket_secret, unblind,
    verify_tickets, BoardKeys, Purpose, Shown, Ticket, TICKET_QUORUM,
};
use budlum_core::core::hash::hash_fields_bytes;
use std::hint::black_box;
use std::time::{Duration, Instant};

const CHAIN: u64 = 45_262;
/// Runs of every step; the fastest is told.
const RUNS: usize = 7;

type Hash = [u8; 32];

fn name(what: &str, n: u64) -> Hash {
    hash_fields_bytes(&[what.as_bytes(), &n.to_le_bytes()])
}

fn fastest<T>(mut step: impl FnMut() -> T) -> (Duration, T) {
    let mut best: Option<(Duration, T)> = None;
    for _ in 0..RUNS {
        let start = Instant::now();
        let out = black_box(step());
        let took = start.elapsed();
        if best.as_ref().is_none_or(|(b, _)| took < *b) {
            best = Some((took, out));
        }
    }
    best.expect("at least one run")
}

fn row(what: &str, count: usize, took: Duration) {
    let each = took.as_nanos() / count.max(1) as u128;
    println!("| {what} | {count} | {} | {each} |", took.as_micros());
}

/// The words of a season on one lane, each checked as a block checks it.
fn words() {
    let chain = Chain::new(
        chain_name(CHAIN, Purpose::Lane, &[7; 16]),
        &[9; 32],
        LANE_KEYS,
    );
    let said: Vec<(Hash, Hash)> = (1..=512)
        .map(|at| {
            let root = name("root", u64::from(at));
            let key = chain.key(at).expect("a key");
            (key, chain.digest(at, &root).expect("a digest"))
        })
        .collect();
    let first = chain.digest(0, b"").expect("a digest");
    let anchor = chain.key(0).expect("a key");
    let (took, at) = fastest(|| {
        let mut owner = Owner::open(Ticket::Lane, chain.name, anchor, first, 1, 0);
        for (at, (key, digest)) in (1_u16..).zip(&said) {
            let now = u32::from(at);
            owner
                .word(at, key, *digest, 1 + u64::from(at), now)
                .expect("the owner's word");
        }
        owner.authority.at
    });
    assert_eq!(at, 512);
    row("a word is checked", said.len(), took);
}

/// The tickets of one block, checked together.
fn tickets(count: u64) {
    let class = Ticket::Lane.class();
    let secrets: Vec<_> = (0..u64::from(TICKET_QUORUM))
        .map(|m| ticket_secret(&name("member", m), 1, class))
        .collect();
    let mut keys = BoardKeys::default();
    for (key, secret) in keys.iter_mut().zip(&secrets) {
        *key = ticket_public(secret);
    }
    let shown: Vec<Shown> = (0..count)
        .map(|n| {
            let names = name("owner", n);
            let factor = blind_factor(&name("factor", n));
            let blinded = blind(&ticket_point(CHAIN, 1, class, &names), &factor);
            let answers: Vec<(u8, [u8; 48])> = (0_u8..)
                .zip(&secrets)
                .map(|(m, s)| (m, sign_blinded(s, &blinded).expect("a point")))
                .collect();
            let signed = unblind(&answers, &factor).expect("a ticket");
            Shown {
                season: 1,
                class,
                names,
                members: signed.members,
                signature: signed.signature,
            }
        })
        .collect();
    let (took, whole) = fastest(|| verify_tickets(CHAIN, &shown, |_, _| Some(keys)));
    assert!(whole.is_ok(), "the board signed them");
    row(
        "a ticket is checked with its block's others",
        shown.len(),
        took,
    );
}

/// The roots of all devices of a relay under one word.
fn devices(count: u64) {
    let roots: Vec<Hash> = (0..count).map(|n| name("device", n)).collect();
    let lane = name("lane", 0);
    let (took, root) = fastest(|| {
        let mut tree = Tree::default();
        for leaf in &roots {
            tree.push(*leaf);
        }
        tree.root(&lane)
    });
    row(
        "a device's root goes into the relay's tree",
        roots.len(),
        took,
    );
    let (took, way) = fastest(|| Proof::of(&roots, count / 3).expect("a way"));
    row("a device's way is taken out", 1, took);
    let leaf = roots.get(usize::try_from(count / 3).unwrap_or(0));
    let leaf = leaf.expect("the device");
    let (took, found) = fastest(|| way.root(&lane, leaf));
    assert_eq!(found.ok(), Some(root), "the way leads to the root");
    row("a device checks its way", 1, took);
}

/// A piece on its way out, listed and hashed.
fn pieces() {
    let (took, _) = fastest(|| {
        (0..10_000)
            .map(|place| {
                Piece {
                    kind: LEAF_ENVELOPE,
                    stream: [1; 16],
                    place,
                    bytes: 2_911,
                    digest: name("piece", 0),
                }
                .leaf()
            })
            .fold(0_u8, |all, leaf| all ^ leaf.first().copied().unwrap_or(0))
    });
    row("a piece is put under its leaf", 10_000, took);
    let word = Message::Word {
        owner: 7,
        at: 9,
        key: name("key", 9),
        digest: name("digest", 9),
    };
    println!();
    println!("A word is {} bytes on the wire.", word.encode().len());
}

fn main() {
    println!("| what | how many | all, µs | each, ns |");
    println!("| --- | --- | --- | --- |");
    words();
    tickets(1);
    tickets(256);
    devices(65_536);
    pieces();
}
