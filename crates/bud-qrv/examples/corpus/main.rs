//! Measure the corpus of `benches/qrv_corpus.toml`:
//! `cargo run --release --example corpus -- [DIR] [CLASS...]`.
//!
//! Every file here is held to its digest, stored as a QR video, rebuilt from
//! the symbols alone and compared; the run stops at the first that is not
//! the same. Files that are not here are named, never estimated.

#[allow(dead_code, reason = "the tests use the rest")]
mod corpus;

use corpus::{beside, hard, listed, measure, table, Failed, Row};
use std::path::PathBuf;

fn main() -> Result<(), Failed> {
    let mut args = std::env::args().skip(1);
    let dir = args.next().map(PathBuf::from);
    let only: Vec<String> = args.collect();
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let mut classes: Vec<(String, Row)> = Vec::new();
    let (mut away, mut model) = (Vec::new(), None);
    for entry in listed()? {
        if !only.is_empty() && !only.contains(&entry.class) {
            continue;
        }
        let Some(content) = entry.read(dir.as_deref())? else {
            away.push(entry.name);
            continue;
        };
        let row = measure(&content, &[], threads).map_err(|e| format!("{}: {e}", entry.name))?;
        eprintln!(
            "{} {} -> {} in {:.2} s, read in {:.2} s",
            entry.name, row.bytes, row.stored, row.write, row.read
        );
        match classes.iter_mut().find(|c| c.0 == entry.class) {
            Some((_, all)) => all.add(&row),
            None => classes.push((entry.class.clone(), row)),
        }
        let large = model
            .as_ref()
            .is_none_or(|m: &Vec<u8>| m.len() < content.len());
        if large && content.len() < 4 << 20 {
            model = Some(content);
        }
    }
    println!("{}", table(&classes));
    if let Some(model) = model {
        let mut rows = Vec::new();
        for (name, content) in hard(&model) {
            rows.push((name.to_owned(), measure(&content, &[], threads)?));
        }
        for (name, content) in beside(&model) {
            rows.push((name.to_owned(), measure(&content, &[&model], threads)?));
        }
        println!("{}", table(&rows));
    }
    if !away.is_empty() {
        println!("Not here, not measured: {}.", away.join(", "));
    }
    Ok(())
}
