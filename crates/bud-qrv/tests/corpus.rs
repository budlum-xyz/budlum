//! The measuring corpus. The files that are part of the repository are
//! always measured; `BUD_QRV_CORPUS` names the folder of the others.

#[path = "../examples/corpus/corpus.rs"]
#[allow(dead_code, reason = "the example uses the rest")]
mod corpus;

use corpus::{beside, hard, listed, measure, table};
use std::collections::BTreeSet;
use std::path::PathBuf;

fn dir() -> Option<PathBuf> {
    std::env::var_os("BUD_QRV_CORPUS").map(PathBuf::from)
}

#[test]
fn the_corpus_manifest_matches_every_file_digest() {
    let all = listed().unwrap();
    let names: BTreeSet<&str> = all.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names.len(), all.len(), "a name stands once");
    let mut here = 0;
    for e in &all {
        assert!(e.sha256.len() == 64 && e.sha256.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(!e.source.is_empty() && !e.license.is_empty(), "{}", e.name);
        // `read` refuses a file of another digest or length.
        here += usize::from(e.read(dir().as_deref()).unwrap().is_some());
        assert!(e.tree.is_none() || here > 0);
    }
    assert!(here >= all.iter().filter(|e| e.tree.is_some()).count());
}

#[test]
fn every_corpus_file_comes_back_bit_for_bit() {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    for e in listed().unwrap() {
        if let Some(content) = e.read(dir().as_deref()).unwrap() {
            let row = measure(&content, &[], threads);
            assert!(row.is_ok(), "{}: {:?}", e.name, row.err());
        }
    }
    let photo = include_bytes!("data/photo.jpg");
    for (name, content) in hard(photo) {
        assert!(measure(&content, &[], threads).is_ok(), "{name}");
    }
    for (name, content) in beside(photo) {
        let row = measure(&content, &[photo], threads).unwrap();
        let whole = photo.len().max(content.len());
        assert!(row.stored * 10 < whole, "{name}: {}", row.stored);
    }
}

#[test]
fn the_two_drops_are_reported_side_by_side() {
    // Eight lines of one kind: far fewer bytes, and still one symbol, as the
    // file itself took. Neither number stands for the other.
    let text = b"holder 12 keeps 40 symbols of segment 7\n".repeat(8);
    let row = measure(&text, &[], 1).unwrap();
    assert_eq!((row.plain_codes, row.codes), (1, 1));
    let shown = table(&[("text".to_owned(), row)]);
    let head: Vec<&str> = shown.lines().next().unwrap().split('|').collect();
    let line: Vec<&str> = shown.lines().nth(2).unwrap().split('|').collect();
    let at = |what: &str| head.iter().position(|h| h.contains(what)).unwrap();
    let (video, file) = (at("against its QR video"), at("against the file"));
    assert_eq!(file, video + 1);
    assert_eq!(line[video].trim(), "0.00");
    assert!(line[file].trim().parse::<f64>().unwrap() > 50.0);
}
