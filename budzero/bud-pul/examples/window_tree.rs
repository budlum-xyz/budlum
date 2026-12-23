//! The measured tree of `docs/pq/MEASUREMENTS.md`: 64 stamp windows under one
//! proof, in steps that can run one at a time.
//!
//! ```text
//! cargo run --release -p bud-pul --features parallel --example window_tree -- DIR leaf 0 1 2 3 4 5 6 7
//! cargo run --release -p bud-pul --features parallel --example window_tree -- DIR root
//! ```
//!
//! `leaf N...` proves, for each `N`, the windows `8N..8N+8` and one proof over
//! them; `root`
//! proves and verifies the proof over the eight leaves, then checks that a
//! swapped, a dropped and a repeated window are refused.

use std::path::Path;
use std::time::Instant;

use bud_proof::recursion::{Child, RecursionEnvelope, Subtree, Tree, TreeVerifier};
use bud_pul::window_air::{
    batch_child_shape, batch_child_statement, prove_batch_child, WindowStatement,
};

const FAN_IN: usize = 8;
const LEVELS: usize = 2;

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

/// Two statements per window.
fn window(index: usize) -> Vec<WindowStatement> {
    (0..2u8)
        .map(|leg| {
            let mut txid = [0x57; 32];
            txid[0] = u8::try_from(index).unwrap_or(u8::MAX);
            txid[1] = leg;
            WindowStatement {
                txid,
                from_address: [0x41 + leg; 32],
                suite_id: 3,
            }
        })
        .collect()
}

fn leaf(tree: &Tree, dir: &Path, index: usize) -> Outcome<()> {
    let start = Instant::now();
    let children = (index * FAN_IN..(index + 1) * FAN_IN)
        .map(|at| prove_batch_child(&window(at)).map_err(|e| format!("{e:?}").into()))
        .collect::<Outcome<Vec<Child>>>()?;
    let windows = start.elapsed();
    let start = Instant::now();
    let proof = tree.prove_leaf(&children)?;
    println!(
        "leaf {index}: {FAN_IN} windows in {windows:.1?}, their proof in {:.1?}, {} bytes",
        start.elapsed(),
        proof.envelope.proof.len()
    );
    std::fs::write(
        dir.join(format!("leaf-{index}")),
        postcard::to_allocvec(&proof)?,
    )?;
    Ok(())
}

fn root(tree: &Tree, dir: &Path) -> Outcome<()> {
    let leaves = (0..FAN_IN)
        .map(|index| {
            let bytes = std::fs::read(dir.join(format!("leaf-{index}")))?;
            Ok(postcard::from_bytes(&bytes)?)
        })
        .collect::<Outcome<Vec<Subtree>>>()?;
    let start = Instant::now();
    let proof = tree.prove_node(&leaves)?.envelope;
    let proving = start.elapsed();
    check(&tree.verifier(), &proof)?;
    println!("root: {proving:.1?}, {} bytes", proof.proof.len());
    Ok(())
}

fn check(verifier: &TreeVerifier, proof: &RecursionEnvelope) -> Outcome<()> {
    let statements = (0..FAN_IN * FAN_IN)
        .map(|at| batch_child_statement(&window(at)).map_err(|e| format!("{e:?}").into()))
        .collect::<Outcome<Vec<_>>>()?;
    let start = Instant::now();
    verifier.verify(proof, &statements)?;
    println!(
        "verified {} windows in {:.1?}",
        statements.len(),
        start.elapsed()
    );
    let mut swapped = statements.clone();
    swapped.swap(3, 40);
    let mut repeated = statements.clone();
    repeated[63] = repeated[62].clone();
    let dropped = statements[..63].to_vec();
    for (name, list) in [
        ("swapped", swapped),
        ("repeated", repeated),
        ("dropped", dropped),
    ] {
        match verifier.verify(proof, &list) {
            Ok(()) => return Err(format!("a {name} window was accepted").into()),
            Err(error) => println!("{name}: {error}"),
        }
    }
    Ok(())
}

fn main() -> Outcome<()> {
    let usage = "usage: window_tree DIR (leaf 0..=7 ... | root)";
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = Path::new(args.first().ok_or(usage)?);
    let shape = batch_child_shape(&window(0)).map_err(|e| format!("{e:?}"))?;
    let start = Instant::now();
    let tree = Tree::new(shape, FAN_IN, LEVELS)?;
    println!("setup {:.1?}: {:?}", start.elapsed(), tree.sizes());
    match args.get(1).map(String::as_str) {
        Some("leaf") => {
            for index in args.iter().skip(2) {
                let index: usize = index.parse()?;
                if index >= FAN_IN {
                    return Err(usage.into());
                }
                leaf(&tree, dir, index)?;
            }
            Ok(())
        }
        Some("root") => root(&tree, dir),
        _ => Err(usage.into()),
    }
}
