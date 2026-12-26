//! Real folders, shared photos and printed receipts.
//!
//! The people's folders are not in this repository. `BUD_ARCHIVES` names a
//! folder with one folder per person in it, `BUD_MESSENGER` one with pairs
//! `<name>.original.jpg` and `<name>.<app>.jpg`. Without them the same rig
//! runs on folders and photos made here, and says so: that is a simulation
//! and no measurement.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bud_client::machine;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Files of one folder a run without real archives looks at.
const FEW: usize = 24;
/// The contents a file is written from at most.
const SOURCES: usize = 8;

fn dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(PathBuf::from)
}

fn files_under(dir: &Path, all: &mut Vec<PathBuf>) {
    let mut here: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    here.sort();
    for path in here {
        let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
        if kind.is_dir() {
            files_under(&path, all);
        } else if kind.is_file() {
            all.push(path);
        }
    }
}

#[derive(Default)]
struct Row {
    files: usize,
    bytes: u64,
    alone: u64,
    stored: u64,
    again: usize,
    traces: u64,
    looking: Duration,
    longest: Duration,
}

/// Puts the files of one person into an archive of their own, one after the
/// other, as a phone does.
fn archive(files: &[PathBuf]) -> Row {
    let mut row = Row::default();
    let mut index: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut kept: Vec<&PathBuf> = Vec::new();
    for path in files {
        let content = std::fs::read(path).unwrap();
        if content.is_empty() {
            continue;
        }
        row.files += 1;
        row.bytes += content.len() as u64;
        let start = Instant::now();
        let traces = machine::traces(&&content[..]).unwrap();
        let mut near: BTreeMap<usize, usize> = BTreeMap::new();
        for one in traces.traces.iter().chain(&traces.looks) {
            row.traces += one.len() as u64 / 2;
            for file in index.get(one).into_iter().flatten() {
                *near.entry(*file).or_default() += 1;
            }
            index.entry(one.clone()).or_default().push(kept.len());
        }
        let took = start.elapsed();
        row.looking += took;
        row.longest = row.longest.max(took);
        let mut near: Vec<(usize, usize)> = near.into_iter().map(|(f, n)| (n, f)).collect();
        near.sort_unstable_by(|a, b| b.cmp(a));
        let sources: Vec<Vec<u8>> = near
            .iter()
            .take(SOURCES)
            .map(|(_, f)| std::fs::read(kept[*f]).unwrap())
            .collect();
        let size = |film: &Option<Vec<u8>>| film.as_ref().map_or(content.len(), Vec::len) as u64;
        let alone = machine::write(&&content[..], &[]);
        if let Some(film) = &alone {
            assert_eq!(machine::play(film, &[]).unwrap(), content, "{path:?}");
        }
        row.alone += size(&alone);
        if sources.is_empty() {
            row.stored += size(&alone);
        } else {
            let film = machine::write(&&content[..], &sources);
            if let Some(film) = &film {
                assert_eq!(machine::play(film, &sources).unwrap(), content, "{path:?}");
            }
            let best = size(&film).min(size(&alone));
            row.again += usize::from(best * 2 < size(&alone));
            row.stored += best;
        }
        kept.push(path);
    }
    row
}

#[test]
fn ten_real_archives_are_measured() {
    let (people, real) = dir("BUD_ARCHIVES").map_or_else(
        || {
            let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
            let all = [
                "docs",
                "config",
                "proto",
                "crates/bud-core/src",
                "crates/bud-qrv/src",
                "crates/bud-qrv/tests/data",
                "crates/bud-web",
                "src/bud",
                "src/network",
                "src/rpc",
            ];
            (all.map(|d| root.join(d)).to_vec(), false)
        },
        |dir| {
            let mut all: Vec<PathBuf> = std::fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.is_dir())
                .collect();
            all.sort();
            (all, true)
        },
    );
    assert!(people.len() >= 10, "ten people, not {}", people.len());
    println!(
        "{}",
        if real {
            "archives of people"
        } else {
            "SIMULATION: folders of this repository, not people's archives"
        }
    );
    println!("| archive | files | bytes | alone | with what is there | written from another | traces | search, all | search, longest |");
    println!("| --- | --- | --- | --- | --- | --- | --- | --- | --- |");
    for (at, person) in people.iter().enumerate() {
        let mut files = Vec::new();
        files_under(person, &mut files);
        if !real {
            files.retain(|f| std::fs::metadata(f).unwrap().len() < 256 * 1024);
            files.truncate(FEW);
        }
        let row = archive(&files);
        assert!(row.stored <= row.alone && row.alone <= row.bytes);
        // A person's folder has no name in a table.
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {} ms | {} ms |",
            at + 1,
            row.files,
            row.bytes,
            row.alone,
            row.stored,
            row.again,
            row.traces,
            row.looking.as_millis(),
            row.longest.as_millis(),
        );
    }
}

/// A photo that never was: soft light, edges and grain.
fn photo(seed: u32) -> image::RgbImage {
    let mut noise = seed.wrapping_mul(2_654_435_761) | 1;
    image::RgbImage::from_fn(960, 720, |x, y| {
        noise ^= noise << 13;
        noise ^= noise >> 17;
        noise ^= noise << 5;
        let grain = noise % 7;
        let (cx, cy) = (200 + seed * 37 % 500, 150 + seed * 53 % 400);
        let far = x.abs_diff(cx).pow(2) + y.abs_diff(cy).pow(2);
        let sun = if far < 9_000 { 90 } else { 0 };
        let hill = if y > 420 + (x * (seed % 5 + 1) / 9) % 120 {
            60
        } else {
            0
        };
        let light = (y / 6 + x / 16 + grain + sun).min(230);
        image::Rgb([
            light.min(255) as u8,
            (light / 2 + 70 + hill).min(255) as u8,
            (200 - y / 5 + grain - hill / 2).min(255) as u8,
        ])
    })
}

fn jpeg(picture: &image::RgbImage, quality: u8) -> Vec<u8> {
    let mut out = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality)
        .encode_image(picture)
        .unwrap();
    out
}

#[test]
fn a_messenger_copy_comes_back_bit_for_bit() {
    let mut pairs: Vec<(String, Vec<u8>, Vec<u8>)> = Vec::new();
    if let Some(dir) = dir("BUD_MESSENGER") {
        let mut files = Vec::new();
        files_under(&dir, &mut files);
        for path in &files {
            let name = path.file_name().unwrap().to_str().unwrap();
            let Some((photo, app)) = name.trim_end_matches(".jpg").rsplit_once('.') else {
                continue;
            };
            if app != "original" {
                let original = path.with_file_name(format!("{photo}.original.jpg"));
                pairs.push((
                    app.to_owned(),
                    std::fs::read(original).unwrap(),
                    std::fs::read(path).unwrap(),
                ));
            }
        }
        assert!(!pairs.is_empty(), "no pair in {}", dir.display());
    } else {
        println!("SIMULATION: photos and copies made here, not a messenger's");
        // What the three do: a smaller size, a worse table, or both.
        let apps = [("size", 800, 80), ("table", 960, 60), ("both", 640, 70)];
        for seed in 1..=3 {
            let original = photo(seed);
            for (app, width, quality) in apps {
                let height = width * 3 / 4;
                let kind = image::imageops::FilterType::Triangle;
                let copy = image::imageops::resize(&original, width, height, kind);
                pairs.push((app.to_owned(), jpeg(&original, 92), jpeg(&copy, quality)));
            }
        }
    }
    let mut table: BTreeMap<String, (usize, usize, usize, usize)> = BTreeMap::new();
    for (app, original, copy) in &pairs {
        let alone = machine::write(&&copy[..], &[]).unwrap_or_else(|| copy.clone());
        let sources = [original.clone()];
        let film = machine::write(&&copy[..], &sources).expect("a photo has a film");
        assert_eq!(&machine::play(&film, &sources).unwrap(), copy, "{app}");
        let row = table.entry(app.clone()).or_default();
        row.0 += 1;
        row.1 += copy.len();
        row.2 += alone.len();
        row.3 += film.len().min(alone.len());
    }
    println!("| app | copies | bytes | alone | from the original |");
    println!("| --- | --- | --- | --- | --- |");
    for (app, (copies, bytes, alone, stored)) in table {
        println!("| {app} | {copies} | {bytes} | {alone} | {stored} |");
        assert!(stored <= alone && alone <= bytes, "{app}");
    }
}
