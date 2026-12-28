//! B.U.D. measurements: codec ratios per corpus class, the JPEG codec, the
//! cost of an upload's symbols and digest, the Embedded Link read rate and
//! the chain state one object keeps. `harness = false`; this binary prints a
//! Markdown report and refuses (status 2) when a round trip loses a bit.
//!
//! # Running it
//!
//! `cargo bench --bench bud_measure -- <corpus-dir>...`
//!
//! With `BUD_MEASURE_MARK_DIR` set, the Embedded Link rows mark the
//! `cover-*.pgm` pictures found there (real photographs converted to grey;
//! synthetic pictures otherwise), write each marked one as
//! `marked-<n>.pgm`, and read back any `reencoded-q<quality>-<n>.pgm` an
//! external JPEG encoder made of them on an earlier run.
//!
//! Every regular file under the given directories is classed by its
//! extension (photo, document, audio, video, code, model, other) and coded
//! the way an upload codes it (`bud_codec::select`). Without an argument
//! the repository's own `src` and `docs` are the corpus, which holds code
//! and documents only: a class with no file in the corpus is reported as
//! not measured, never estimated. `BUD_MEASURE_UPLOAD_MB` sets the size of
//! the upload measured (100 by default). With `--speed` the report ends
//! after the speed targets.
//!
//! # What is measured and what is not
//!
//! Measured on the host that runs it: coded size against raw size and a
//! decode of every payload; the JPEG codec's gain and bit-exact rebuild on
//! every JPEG of the corpus; wall-clock time to digest an upload and to
//! build every symbol of its committed space; the share of marked pictures
//! whose link reads back after each transform; the bytes of one placed
//! object's registry entry on a directory of full size. Not measured here:
//! a phone's timing (the upload figure belongs to this host), a camera
//! reading a screen, and a JPEG re-encoding done inside the tree (no
//! encoder is part of it: the re-encoded rows come from an external
//! encoder, through the PGM files above). The numbers belong to the host
//! and corpus that produced them.

use std::path::{Path, PathBuf};
use std::process::exit;
use std::time::Instant;

use budlum_core::bud::bof1::Object;
use budlum_core::bud::client;
use budlum_core::bud::content_id::ContentId;
use budlum_core::bud::custody::prove_segment_root;
use budlum_core::bud::embed::{embed_mark, read_mark, EmbeddedLink};
use budlum_core::bud::frame::{stream_object_frames, BudFrame};
use budlum_core::bud::limits::{BudLimits, Profile};
use budlum_core::bud::meter::Meter;
use budlum_core::bud::pipeline::{committed_symbols, ObjectRecord, PipelineError, SpacePlan};
use budlum_core::bud::placement::{Class, Directory, Durability, Holder};
use budlum_core::bud::qr::layout::{render_png, OpticalLayout, RasterKind};
use budlum_core::bud::registry::{BudRegistry, Registered};
use budlum_core::bud::segment::{commit_object, Segmentation};
use budlum_core::bud::stream::{view_stream, SegmentFetch};
use budlum_core::bud::text::{read_text_stream, write_text_stream};
use budlum_core::bud::BudParams;
use budlum_core::core::hash::hash_fields_bytes;

/// Corpus classes, in report order.
const CLASSES: [&str; 7] = [
    "photo", "document", "audio", "video", "code", "model", "other",
];
/// Files larger than this are skipped: the corpus is read whole.
const MAX_FILE_BYTES: u64 = 256 << 20;
/// Pictures marked for the Embedded Link rows.
const PICTURES: u32 = 40;
/// The full-size directory of the state row: Full and Mobile custodians.
const FULL_CUSTODIANS: u32 = 128;
const MOBILE_CUSTODIANS: u32 = 1_024;

fn fail(msg: &str) -> ! {
    eprintln!("bud_measure: {msg}");
    exit(2)
}

fn class_of(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "webp" | "heic" | "gif" | "bmp" | "tif" | "tiff" => "photo",
        "md" | "txt" | "pdf" | "html" | "htm" | "json" | "jsonl" | "toml" | "yaml" | "yml"
        | "csv" | "xml" | "rst" | "tex" => "document",
        "wav" | "mp3" | "flac" | "ogg" | "opus" | "m4a" | "aac" => "audio",
        "mp4" | "mkv" | "webm" | "mov" | "avi" => "video",
        "rs" | "go" | "ts" | "js" | "py" | "sol" | "c" | "h" | "cpp" | "hpp" | "sh" | "java"
        | "kt" | "swift" | "proto" => "code",
        "safetensors" | "gguf" | "onnx" | "pt" | "ckpt" | "npy" => "model",
        _ => "other",
    }
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for path in paths {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            let skip = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with('.') || n == "target" || n == "node_modules");
            if !skip {
                walk(&path, out);
            }
        } else if meta.is_file() && meta.len() > 0 && meta.len() <= MAX_FILE_BYTES {
            out.push(path);
        }
    }
}

/// `part / whole` as a decimal with three places, in integers.
fn ratio(part: u64, whole: u64) -> String {
    if whole == 0 {
        return "n/a".to_owned();
    }
    let permille = u128::from(part) * 1000 / u128::from(whole);
    format!("{}.{:03}", permille / 1000, permille % 1000)
}

/// `part / whole` as a percentage with one place, in integers.
fn percent(part: u64, whole: u64) -> String {
    if whole == 0 {
        return "n/a".to_owned();
    }
    let per_mille = u128::from(part) * 1000 / u128::from(whole);
    format!("{}.{}%", per_mille / 10, per_mille % 10)
}

#[derive(Default, Clone, Copy)]
struct Tally {
    files: u64,
    raw: u64,
    coded: u64,
}

fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// `len` bytes of incompressible, reproducible content.
fn pseudo(len: usize, tag: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(len.saturating_add(32));
    let mut block = 0u64;
    while out.len() < len {
        out.extend_from_slice(&hash_fields_bytes(&[tag, &block.to_le_bytes()]));
        block += 1;
    }
    out.truncate(len);
    out
}

/// A xorshift stream: grain for the pictures, not a source of keys.
struct Grain(u64);

impl Grain {
    fn next(&mut self, modulus: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % modulus
    }
}

fn codec_ratios(files: &[PathBuf]) {
    let mut tallies = [Tally::default(); CLASSES.len()];
    let mut jpeg = (0u64, 0u64, 0u64, 0u64); // files, raw, coded, exact
    for path in files {
        let Ok(content) = std::fs::read(path) else {
            continue;
        };
        let selected = bud_codec::select(&content);
        match bud_codec::decode(selected.codec, &selected.payload, len64(content.len())) {
            Ok(back) if back == content => {}
            _ => fail(&format!("{} does not decode back", path.display())),
        }
        let class = class_of(path);
        if let Some(t) = CLASSES
            .iter()
            .position(|c| *c == class)
            .and_then(|i| tallies.get_mut(i))
        {
            t.files += 1;
            t.raw += len64(content.len());
            t.coded += len64(selected.payload.len());
        }
        if bud_codec::jpeg::looks_like_jpeg(&content) {
            jpeg.0 += 1;
            jpeg.1 += len64(content.len());
            if let Ok(payload) = bud_codec::jpeg::encode(&content) {
                let exact = bud_codec::jpeg::decode(&payload, len64(content.len()))
                    .is_ok_and(|back| back == content);
                if !exact {
                    fail(&format!("{} does not rebuild bit for bit", path.display()));
                }
                jpeg.2 += len64(payload.len());
                jpeg.3 += 1;
            } else {
                // Refused (progressive, arithmetic, 12-bit): counted raw.
                jpeg.2 += len64(content.len());
            }
        }
    }
    println!("## Codec ratios by corpus class");
    println!();
    println!("| Class | Files | Raw bytes | Coded bytes | Coded / raw | Round trip |");
    println!("|---|---:|---:|---:|---:|---|");
    for (class, t) in CLASSES.iter().zip(tallies) {
        if t.files == 0 {
            println!("| {class} | 0 | | | not measured: no file of this class | |");
        } else {
            println!(
                "| {class} | {} | {} | {} | {} | every file |",
                t.files,
                t.raw,
                t.coded,
                ratio(t.coded, t.raw)
            );
        }
    }
    println!();
    println!("## JPEG codec");
    println!();
    if jpeg.0 == 0 {
        println!("Not measured: the corpus holds no JPEG.");
    } else {
        println!(
            "{} JPEG files, {} bytes; coded {} bytes ({} smaller); {} of {} taken by the codec, every one rebuilt bit for bit.",
            jpeg.0,
            jpeg.1,
            jpeg.2,
            percent(jpeg.1.saturating_sub(jpeg.2), jpeg.1),
            jpeg.3,
            jpeg.0
        );
    }
    println!();
}

/// What coding costs: the time a file of at most 16 KiB takes from bytes to
/// payload, and the time the trial that keeps a block raw takes on a block.
fn coding_time(files: &[PathBuf]) {
    let contents: Vec<Vec<u8>> = files.iter().filter_map(|p| std::fs::read(p).ok()).collect();
    let small: Vec<&Vec<u8>> = contents.iter().filter(|c| c.len() <= 16 << 10).collect();
    let started = Instant::now();
    let coded: u64 = small
        .iter()
        .map(|c| len64(bud_codec::select(c).payload.len()))
        .sum();
    let select_time = started.elapsed();
    let block = usize::try_from(bud_codec::MAX_BLOCK_BYTES).unwrap_or(usize::MAX);
    let blocks: Vec<&[u8]> = contents.iter().flat_map(|c| c.chunks(block)).collect();
    let started = Instant::now();
    let raw = blocks
        .iter()
        .filter(|b| bud_codec::incompressible(b))
        .count();
    let trial_time = started.elapsed();
    println!("## Coding time");
    println!();
    println!("| Row | Count | Time each |");
    println!("| --- | --- | --- |");
    println!(
        "| Files up to 16 KiB, coded to {coded} bytes | {} | {} us |",
        small.len(),
        select_time.as_micros() / (small.len().max(1) as u128)
    );
    println!(
        "| Trial of a block, {raw} kept raw | {} | {} us |",
        blocks.len(),
        trial_time.as_micros() / (blocks.len().max(1) as u128)
    );
    println!();
}

fn upload_cost() {
    let mb: u64 = std::env::var("BUD_MEASURE_UPLOAD_MB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    let len = usize::try_from(mb << 20).unwrap_or_else(|_| fail("upload size"));
    // Incompressible content: the codec passes it raw, and every byte is
    // coded into symbols.
    let content = pseudo(len, b"bud-measure upload");
    let profile = Profile::P0;
    let space = committed_symbols(&profile, &BudParams::default())
        .unwrap_or_else(|e| fail(&format!("committed space: {e:?}")));
    let digest_start = Instant::now();
    let id = ContentId::public(&content);
    let digest_ms = digest_start.elapsed().as_millis();
    let spool = spool_dir("upload");
    let start = Instant::now();
    let source: &[u8] = &content;
    let up = client::prepare_upload_stream(&source, None, space, &BudLimits::default(), &spool)
        .unwrap_or_else(|e| fail(&format!("upload: {e:?}")));
    let (mut segments, mut symbols) = (0usize, 0usize);
    up.for_each_segment(|_, coded, _| {
        segments += 1;
        symbols += coded.len();
        Ok(())
    })
    .unwrap_or_else(|e| fail(&format!("upload: {e:?}")));
    let total_ms = start.elapsed().as_millis();
    let (record, _) = up
        .record()
        .unwrap_or_else(|e| fail(&format!("upload record: {e:?}")));
    if record.content_id != id {
        fail("the upload names another content id");
    }
    drop(up);
    let _ = std::fs::remove_dir_all(&spool);
    println!("## Upload: digest and symbols");
    println!();
    println!(
        "{mb} MiB of incompressible content, profile P0, {segments} segments, {symbols} symbols over the committed space ({space} per segment), through the streamed upload the CLI runs.",
    );
    println!();
    println!("| Step | Milliseconds on this host |");
    println!("|---|---:|");
    println!("| Content digest | {digest_ms} |");
    println!("| Codec selection, symbols of the whole space, roots | {total_ms} |");
    println!();
}

/// A fresh spool directory for one streamed upload.
fn spool_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bud-measure-{label}-{}", std::process::id()));
    if std::fs::create_dir_all(&dir).is_err() {
        fail(&format!("cannot create {}", dir.display()));
    }
    dir
}

/// The record the streamed public upload of `content` registers.
fn streamed_record(content: &[u8], space: u32, label: &str) -> ObjectRecord {
    let spool = spool_dir("record");
    let source: &[u8] = content;
    let record = client::prepare_upload_stream(&source, None, space, &BudLimits::default(), &spool)
        .and_then(|up| up.record().map_err(Into::into))
        .map(|(record, _)| record)
        .unwrap_or_else(|e| fail(&format!("upload {label}: {e:?}")));
    let _ = std::fs::remove_dir_all(&spool);
    record
}

/// A deterministic picture with light, edges and grain, as a photograph has.
fn picture(index: u32, w: usize, h: usize) -> Vec<u8> {
    let tilt = usize::try_from(index % 7).unwrap_or(0) + 1;
    let mut grain = Grain(0x9E37_79B9_7F4A_7C15 ^ u64::from(index));
    (0..w * h)
        .map(|i| {
            let (x, y) = (i % w, i / w);
            let light = 40 + (x * 100 * tilt / 7) / w + (y * 60) / h;
            let edge = if (x / (24 + tilt * 4) + y / 40) % 2 == 0 {
                30
            } else {
                0
            };
            let g = usize::try_from(grain.next(9)).unwrap_or(0);
            u8::try_from((light + edge + g).min(255)).unwrap_or(255)
        })
        .collect()
}

fn halve(luma: &[u8], w: usize, h: usize) -> Vec<u8> {
    let (hw, hh) = (w / 2, h / 2);
    (0..hw * hh)
        .map(|i| {
            let (x, y) = ((i % hw) * 2, (i / hw) * 2);
            let at = |dx: usize, dy: usize| {
                usize::from(luma.get((y + dy) * w + x + dx).copied().unwrap_or(0))
            };
            u8::try_from((at(0, 0) + at(1, 0) + at(0, 1) + at(1, 1)) / 4).unwrap_or(255)
        })
        .collect()
}

/// Scale by bilinear interpolation, a filter other than the reader's.
fn scale(luma: &[u8], (w, h): (usize, usize), (nw, nh): (usize, usize)) -> Vec<u8> {
    let at = |x: usize, y: usize| {
        u64::from(
            luma.get(y.min(h - 1) * w + x.min(w - 1))
                .copied()
                .unwrap_or(0),
        )
    };
    (0..nw * nh)
        .map(|i| {
            // Source position of the sample centre, in 1/256 of a pixel.
            let sx = ((2 * (i % nw) + 1) * w * 256 / (2 * nw)).saturating_sub(128);
            let sy = ((2 * (i / nw) + 1) * h * 256 / (2 * nh)).saturating_sub(128);
            let (x, y, fx, fy) = (sx / 256, sy / 256, (sx % 256) as u64, (sy % 256) as u64);
            let top = at(x, y) * (256 - fx) + at(x + 1, y) * fx;
            let bottom = at(x, y + 1) * (256 - fx) + at(x + 1, y + 1) * fx;
            u8::try_from((top * (256 - fy) + bottom * fy + 32768) >> 16).unwrap_or(255)
        })
        .collect()
}

/// Cut `l`, `t`, `r` and `b` pixels from the left, top, right and bottom.
fn cut(luma: &[u8], (w, h): (usize, usize), (l, t, r, b): (usize, usize, usize, usize)) -> Vec<u8> {
    (t..h - b)
        .flat_map(|y| {
            luma.get(y * w + l..y * w + w - r)
                .unwrap_or(&[])
                .iter()
                .copied()
        })
        .collect()
}

/// Put the picture inside a grey border `m` pixels wide.
fn border(luma: &[u8], (w, h): (usize, usize), m: usize) -> Vec<u8> {
    let bw = w + 2 * m;
    (0..bw * (h + 2 * m))
        .map(|i| {
            let (x, y) = (i % bw, i / bw);
            if x < m || y < m || x >= w + m || y >= h + m {
                128
            } else {
                luma.get((y - m) * w + x - m).copied().unwrap_or(0)
            }
        })
        .collect()
}

/// Read a binary PGM (`P5`, 8-bit) picture.
fn read_pgm(path: &Path) -> Option<(Vec<u8>, usize, usize)> {
    let bytes = std::fs::read(path).ok()?;
    let mut fields = Vec::new();
    let mut at = 0usize;
    while fields.len() < 4 {
        while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        if bytes.get(at) == Some(&b'#') {
            while bytes.get(at).is_some_and(|b| *b != b'\n') {
                at += 1;
            }
            continue;
        }
        let begin = at;
        while bytes.get(at).is_some_and(|b| !b.is_ascii_whitespace()) {
            at += 1;
        }
        fields.push(std::str::from_utf8(bytes.get(begin..at)?).ok()?.to_owned());
    }
    let (w, h): (usize, usize) = (fields.get(1)?.parse().ok()?, fields.get(2)?.parse().ok()?);
    if fields.first()? != "P5" || fields.get(3)? != "255" {
        return None;
    }
    let body = bytes.get(at + 1..)?.get(..w.checked_mul(h)?)?.to_vec();
    Some((body, w, h))
}

fn write_pgm(path: &Path, luma: &[u8], w: usize, h: usize) {
    let mut out = format!("P5\n{w} {h}\n255\n").into_bytes();
    out.extend_from_slice(luma);
    if std::fs::write(path, out).is_err() {
        fail(&format!("cannot write {}", path.display()));
    }
}

/// The pictures to mark: `cover-*.pgm` of `dir` when it holds any (real
/// photographs converted to grey), otherwise synthetic ones.
fn covers(dir: Option<&Path>) -> Vec<(String, Vec<u8>, usize, usize)> {
    let mut found = Vec::new();
    if let Some(dir) = dir {
        let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
            .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).collect())
            .unwrap_or_default();
        paths.sort();
        for path in paths {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_owned();
            if name.starts_with("cover-") && name.ends_with(".pgm") {
                if let Some((luma, w, h)) = read_pgm(&path) {
                    // The library's own rule decides what is markable.
                    let probe = EmbeddedLink::for_object(&[0u8; 32]);
                    if embed_mark(&mut luma.clone(), w, h, &probe).is_ok() {
                        found.push((name, luma, w, h));
                    }
                }
            }
        }
    }
    if found.is_empty() {
        let (w, h) = (640usize, 480usize);
        for index in 0..PICTURES {
            found.push((format!("synthetic-{index}"), picture(index, w, h), w, h));
        }
    }
    found
}

fn embedded_link() {
    let dir = std::env::var_os("BUD_MEASURE_MARK_DIR").map(PathBuf::from);
    let pictures = covers(dir.as_deref());
    let mut read = [0u32; 12];
    let mut psnr: Vec<f64> = Vec::new();
    // Unmarked covers that read as carrying a link.
    let mut false_reads = 0u64;
    // Reads of marked pictures an external encoder re-encoded, by quality.
    let mut reencoded: std::collections::BTreeMap<u32, (u32, u32)> =
        std::collections::BTreeMap::new();
    // An optional slice of the pictures, `start,count`, so a long run can
    // be split; a picture keeps its index (and so its link) in every slice.
    let slice: Option<(usize, usize)> =
        std::env::var("BUD_MEASURE_MARK_SLICE").ok().and_then(|v| {
            let (a, b) = v.split_once(',')?;
            Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
        });
    let mut measured = 0u64;
    for (index, (_, cover, w, h)) in (0u32..).zip(&pictures) {
        let at = usize::try_from(index).unwrap_or(usize::MAX);
        if slice.is_some_and(|(start, count)| at < start || at >= start.saturating_add(count)) {
            continue;
        }
        measured += 1;
        let (w, h) = (*w, *h);
        let link = EmbeddedLink::for_object(&hash_fields_bytes(&[
            b"bud-measure object",
            &index.to_le_bytes(),
        ]));
        let mut marked = cover.clone();
        if embed_mark(&mut marked, w, h, &link).is_err() {
            fail("a picture of a markable size was refused");
        }
        let squares: u64 = cover
            .iter()
            .zip(&marked)
            .map(|(a, b)| u64::from(a.abs_diff(*b)).pow(2))
            .sum();
        let pixels = u64::try_from(cover.len()).unwrap_or(u64::MAX).max(1);
        // Peak signal to noise of the marked picture against its cover.
        let mse = (squares as f64 / pixels as f64).max(f64::MIN_POSITIVE);
        psnr.push(10.0 * (255.0f64 * 255.0 / mse).log10());
        if let Some(dir) = &dir {
            write_pgm(&dir.join(format!("marked-{index}.pgm")), &marked, w, h);
            for quality in [95u32, 90, 85, 75, 60, 50] {
                let path = dir.join(format!("reencoded-q{quality}-{index}.pgm"));
                if let Some((luma, rw, rh)) = read_pgm(&path) {
                    let slot = reencoded.entry(quality).or_default();
                    slot.1 += 1;
                    if read_mark(&luma, rw, rh) == Ok(link) {
                        slot.0 += 1;
                    }
                }
            }
        }
        let mut noise = Grain(0xD1B5_4A32_D192_ED03 ^ u64::from(index));
        let grain: Vec<u8> = marked
            .iter()
            .map(|v| {
                let n = u8::try_from(noise.next(7)).unwrap_or(0);
                v.saturating_add(n).saturating_sub(3)
            })
            .collect();
        let screenshot: Vec<u8> = marked
            .iter()
            .map(|v| u8::try_from(u16::from(*v) * 9 / 10 + 16).unwrap_or(255))
            .collect();
        let quantised: Vec<u8> = marked.iter().map(|v| (v / 8) * 8 + 4).collect();
        let (sw, sh) = (w * 4 / 5, h * 4 / 5);
        let small_shot: Vec<u8> = scale(&marked, (w, h), (sw, sh))
            .iter()
            .map(|v| u8::try_from(u16::from(*v) * 9 / 10 + 16).unwrap_or(255))
            .collect();
        let (lw, lh) = (w * 3 / 2, h * 3 / 2);
        let short = w.min(h);
        let even = |m: usize| (cut(&marked, (w, h), (m, m, m, m)), w - 2 * m, h - 2 * m);
        let uneven = (short / 100, short / 200, short * 3 / 200, 0);
        let (uw, uh) = (w - uneven.0 - uneven.2, h - uneven.1 - uneven.3);
        let (vw, vh) = (uw * 4 / 5, uh * 4 / 5);
        let uneven_shot = scale(&cut(&marked, (w, h), uneven), (uw, uh), (vw, vh));
        let wide = short / 100;
        let cases: [(Vec<u8>, usize, usize); 12] = [
            (marked.clone(), w, h),
            (halve(&marked, w, h), w / 2, h / 2),
            (grain, w, h),
            (screenshot, w, h),
            (quantised, w, h),
            (small_shot, sw, sh),
            (scale(&marked, (w, h), (lw, lh)), lw, lh),
            even(short / 200),
            even(short / 100),
            even(short / 50),
            (uneven_shot, vw, vh),
            (border(&marked, (w, h), wide), w + 2 * wide, h + 2 * wide),
        ];
        if read_mark(cover, w, h).is_ok() {
            false_reads += 1;
        }
        for (slot, (luma, cw, ch)) in read.iter_mut().zip(cases) {
            if read_mark(&luma, cw, ch) == Ok(link) {
                *slot += 1;
            }
        }
    }
    let names = [
        "as marked",
        "half size",
        "grain of 7 levels",
        "screenshot (contrast 0.9, +16 levels)",
        "8-level quantisation",
        "screenshot at 80% size (bilinear, contrast 0.9, +16 levels)",
        "shown at 150% size (bilinear)",
        "edges cut by 0.5% of the short side",
        "edges cut by 1% of the short side",
        "edges cut by 2% of the short side",
        "cut unevenly (left 1%, top 0.5%, right 1.5%), then 80% size",
        "inside a grey border of 1% (a screenshot cut wide)",
    ];
    let total = measured;
    let kind = if pictures
        .first()
        .is_some_and(|(n, ..)| n.starts_with("cover-"))
    {
        "photographs (grey)"
    } else {
        "synthetic 640x480 pictures"
    };
    println!("## Embedded Link read rate");
    println!();
    println!("{measured} marked {kind}.");
    println!();
    if !psnr.is_empty() {
        let mean = psnr.iter().sum::<f64>() / psnr.len() as f64;
        let low = psnr.iter().copied().fold(f64::INFINITY, f64::min);
        println!(
            "Marked against cover: peak signal to noise {mean:.1} dB on average, {low:.1} dB at the lowest."
        );
        println!();
    }
    println!("| Transform | Read back |");
    println!("|---|---:|");
    for (name, n) in names.iter().zip(read) {
        println!(
            "| {name} | {} ({n} of {total}) |",
            percent(u64::from(n), total)
        );
    }
    for (quality, (ok, seen)) in reencoded.iter().rev() {
        println!(
            "| JPEG re-encode at quality {quality} (external encoder, {seen} pictures) | {} |",
            percent(u64::from(*ok), u64::from(*seen))
        );
    }
    if reencoded.is_empty() {
        println!("| JPEG re-encode | not measured: no re-encoded picture given |");
    }
    println!();
    println!("Unmarked covers read as carrying a link: {false_reads} of {measured}.");
    println!();
}

fn state_per_object() {
    let mut holders = Vec::new();
    for i in 0..FULL_CUSTODIANS + MOBILE_CUSTODIANS {
        let mut address = [0u8; 32];
        address[..4].copy_from_slice(&i.to_be_bytes());
        address[31] = 1;
        let class = if i < FULL_CUSTODIANS {
            Class::Full
        } else {
            Class::Mobile
        };
        holders.push(Holder {
            address,
            class,
            quota_bytes: if class == Class::Full {
                1 << 40
            } else {
                8 << 30
            },
            domain: i % 8,
        });
    }
    let directory = Directory::new(holders);
    let mut r = BudRegistry::default();
    r.set_directory(directory.clone());
    let lag = r.params().placement.seed_lag_epochs;
    let profile = Profile::P0;
    let space = committed_symbols(&profile, &BudParams::default())
        .unwrap_or_else(|e| fail(&format!("committed space: {e:?}")));
    let mut rows = Vec::new();
    for (label, len) in [("64 KiB", 64usize << 10), ("24 MiB", 24 << 20)] {
        let content = pseudo(len, label.as_bytes());
        let record = streamed_record(&content, space, label);
        let key = match r.register_object([7u8; 32], record, 0, 1_000) {
            Ok(Registered::New(key)) => key,
            other => fail(&format!("registration: {other:?}")),
        };
        rows.push((label, key));
    }
    r.begin_epoch(lag, [1; 32], [2; 32], directory);
    println!("## Chain state per object");
    println!();
    println!(
        "Directory of {FULL_CUSTODIANS} Full and {MOBILE_CUSTODIANS} Mobile custodians in 8 domains; placement drawn, every first holder acknowledged."
    );
    println!();
    println!("| Object | Segments | First holders | Fixed bytes | Bitmap bytes | Exceptions | Whole entry bytes |");
    println!("|---|---:|---:|---:|---:|---:|---:|");
    for (label, key) in rows {
        let (segments, first) = r
            .object_view(&key)
            .map(|v| (v.segments(), v.first_holders()))
            .unwrap_or_else(|| fail("no view after placement"));
        for holder in &first {
            if r.ack(&key, holder).is_err() {
                fail("an acknowledgment was refused");
            }
        }
        let Some(entry) = r.object(&key) else {
            fail("the object left the registry");
        };
        let mut entry = entry.clone();
        entry.custody.audits.clear();
        let exceptions = entry.custody.flags.len() + entry.custody.renewals.len();
        let whole = bincode::serialize(&entry)
            .map(|b| b.len())
            .unwrap_or_else(|e| fail(&format!("encode: {e}")));
        println!(
            "| {label} | {segments} | {} | {} | {} | {exceptions} | {whole} |",
            first.len(),
            entry.custody.base_bytes(),
            entry.custody.acks.len(),
        );
    }
    println!();
}

/// The rows of the speed targets: `(row, measured, target, met)`.
type Speed = (String, String, String, bool);

/// The best of three runs, in seconds, and what the last one gave.
fn best<T>(mut work: impl FnMut() -> T) -> (f64, T) {
    let mut run = || {
        let started = Instant::now();
        let out = work();
        (started.elapsed().as_secs_f64(), out)
    };
    let (first, _) = run();
    let (second, _) = run();
    let (third, out) = run();
    (first.min(second).min(third), out)
}

/// An upload under `class`, and the proven source symbols its holders answer
/// a view with. Returns the seconds of the upload and of the view.
fn there_and_back(content: &[u8], class: Durability) -> (f64, f64) {
    let bad = |what: &str, e: &dyn std::fmt::Debug| -> ! { fail(&format!("{what}: {e:?}")) };
    let profile = Profile::P0;
    let plan = SpacePlan::of(&profile, &BudParams::NEW_CHAIN, 0, class)
        .unwrap_or_else(|e| bad("space", &e));
    let spool = spool_dir("speed");
    let source: &[u8] = content;
    let prepare = || {
        client::prepare_upload_stream(&source, None, plan, &BudLimits::default(), &spool)
            .unwrap_or_else(|e| bad("upload", &e))
    };
    let (upload, _) = best(|| {
        prepare()
            .for_each_segment(|_, _, _| Ok(()))
            .unwrap_or_else(|e| bad("upload", &e))
    });
    let up = prepare();
    let mut segments = Vec::new();
    up.for_each_segment(|_, coded, _| {
        segments.push(coded.to_vec());
        Ok(())
    })
    .unwrap_or_else(|e| bad("upload", &e));
    let (record, roots) = up.record().unwrap_or_else(|e| bad("record", &e));
    let seg = Segmentation::new(record.object_len, &profile)
        .unwrap_or_else(|| fail("the object has no segments"));
    let answers: Vec<SegmentFetch> = segments
        .iter()
        .enumerate()
        .map(|(at, symbols)| {
            let segment = len64(at);
            let path = prove_segment_root(&roots, at).unwrap_or_else(|| fail("no segment path"));
            let hint = up.segment_hint(segment);
            let share = client::Share {
                mobile: false,
                segment,
                first_esi: 0,
                symbols: seg
                    .source_symbols(segment)
                    .and_then(|k| u32::try_from(k).ok())
                    .unwrap_or_else(|| fail("no source symbols")),
                holder: [1; 32],
            };
            let items = client::Cutter::new(symbols, &path, hint.as_ref())
                .cut(&share)
                .unwrap_or_else(|e| bad("share", &e));
            SegmentFetch {
                symbols: Vec::new(),
                items: items.into_iter().flatten().collect(),
                roots: roots
                    .get(at)
                    .map(|root| (*root, path))
                    .into_iter()
                    .collect(),
            }
        })
        .collect();
    let mut view = f64::MAX;
    for _ in 0..3 {
        let mut answers = answers.clone().into_iter();
        let mut out = Vec::with_capacity(content.len());
        let started = Instant::now();
        view_stream(&record, None, &mut out, |_| {
            answers.next().ok_or(PipelineError::TooLarge)
        })
        .unwrap_or_else(|e| bad("view", &e));
        view = view.min(started.elapsed().as_secs_f64());
        if out != content {
            fail("a view lost a bit");
        }
    }
    drop(up);
    let _ = std::fs::remove_dir_all(&spool);
    (upload, view)
}

/// A large object through every way in and out, against the digest of it.
fn large_objects(rows: &mut Vec<Speed>) {
    const MIB: usize = 64;
    let content = pseudo(MIB << 20, b"bud-measure speed");
    let rate = |seconds: f64| MIB as f64 / seconds;
    let (digest, _) = best(|| ContentId::public(&content));
    for (class, least) in [
        (Durability::Kale, 52.0),
        (Durability::Denge, 65.0),
        (Durability::Yalin, 65.0),
    ] {
        let (upload, view) = there_and_back(&content, class);
        rows.push((
            format!("Upload of {MIB} MiB, {class:?}"),
            format!("{:.0} MiB/s", rate(upload)),
            format!("{least:.0} MiB/s"),
            rate(upload) >= least,
        ));
        if class == Durability::Kale {
            // The view used to code the whole space again, as an upload did:
            // 3 851 ms for 100 MiB on such a computer.
            rows.push((
                format!("View of {MIB} MiB from its source symbols"),
                format!(
                    "{:.0} MiB/s, {:.2} of the upload",
                    rate(view),
                    view / upload
                ),
                "78 MiB/s, three times the 26 before".to_owned(),
                rate(view) >= 78.0,
            ));
        }
    }
    let object = Object::raw_public(&content)
        .encode()
        .unwrap_or_else(|e| fail(&format!("object: {e:?}")));
    let len = len64(object.len());
    let mut text = Vec::new();
    let mut ways: Vec<(&str, f64)> = Vec::new();
    let (seconds, ()) = best(|| {
        text.clear();
        write_text_stream(&mut object.as_slice(), len, &mut text)
            .map(drop)
            .unwrap_or_else(|e| fail(&format!("text: {e:?}")));
    });
    ways.push(("Object to text", seconds));
    // The buffer is kept from run to run: a page the system hands out for the
    // first time is not the reader's work.
    let mut back = Vec::new();
    let (seconds, ()) = best(|| {
        back.clear();
        read_text_stream(text.as_slice(), &mut back, &mut Meter::for_object(1 << 30))
            .map(drop)
            .unwrap_or_else(|e| fail(&format!("text: {e:?}")));
    });
    if back != object {
        fail("a text lost a bit");
    }
    ways.push(("Text to object", seconds));
    for (way, seconds) in ways {
        rows.push((
            format!("{way}, {MIB} MiB"),
            format!(
                "{:.0} MiB/s, {:.1} digests",
                rate(seconds),
                seconds / digest
            ),
            "two digests of the content".to_owned(),
            seconds <= 2.0 * digest,
        ));
    }
    frame_stream(&object, digest, rows);
}

/// The frame stream of an object, written and read back.
fn frame_stream(object: &[u8], digest: f64, rows: &mut Vec<Speed>) {
    let len = len64(object.len());
    let bad = |e: &dyn std::fmt::Debug| -> ! { fail(&format!("frames: {e:?}")) };
    let commitment = commit_object(object, &Profile::P0).unwrap_or_else(|| fail("no commitment"));
    let write = || {
        let mut wires = Vec::new();
        stream_object_frames(&mut &*object, len, &Profile::P0, 0, |frame| {
            wires.push(frame.encode_wire());
            Ok(())
        })
        .unwrap_or_else(|e| bad(&e));
        wires
    };
    let (written, wires) = best(write);
    let mut back = Vec::new();
    let (read, whole) = best(|| {
        back.clear();
        let mut meter = Meter::new(1 << 30, len64(wires.len()));
        for wire in &wires {
            let frame = BudFrame::decode_wire(wire, &mut meter).unwrap_or_else(|e| bad(&e));
            back.extend(frame.into_symbol().data);
        }
        // The last symbol of a segment is filled up; a segment here is whole
        // but the last one.
        back.truncate(object.len());
        commit_object(&back, &Profile::P0) == Some(commitment)
    });
    if !whole || back != object {
        fail("a frame stream lost a bit");
    }
    for (way, seconds) in [
        ("Object to frame stream", written),
        ("Frame stream to object", read),
    ] {
        rows.push((
            format!("{way}, {} MiB", len >> 20),
            format!(
                "{:.0} MiB/s, {:.1} digests",
                (len >> 20) as f64 / seconds,
                seconds / digest
            ),
            "two digests of the content".to_owned(),
            seconds <= 2.0 * digest,
        ));
    }
}

/// Small objects, and dense QR pictures on four cores.
fn small_and_dense(files: &[PathBuf], rows: &mut Vec<Speed>) {
    let small = pseudo(100, b"bud-measure small");
    let (_, view) = there_and_back(&small, Durability::Kale);
    rows.push((
        "View of 100 bytes".to_owned(),
        format!("{:.0} us", view * 1e6),
        "1 000 us".to_owned(),
        view < 1e-3,
    ));
    let contents: Vec<Vec<u8>> = files
        .iter()
        .filter_map(|p| std::fs::read(p).ok())
        .filter(|c| c.len() <= 16 << 10)
        .collect();
    let (seconds, _) = best(|| {
        contents
            .iter()
            .map(|c| bud_codec::select(c).payload.len())
            .sum::<usize>()
    });
    let each = seconds * 1e3 / contents.len().max(1) as f64;
    rows.push((
        "Codec step of a file up to 16 KiB".to_owned(),
        format!("{each:.2} ms"),
        "10 ms, a third of the 30 ms before".to_owned(),
        each <= 10.0,
    ));

    let layout = OpticalLayout {
        planes: 3,
        tiles_x: 4,
        tiles_y: 4,
        module_px: 1,
        qr_version: 40,
    };
    let object = pseudo(layout.symbols() * 2_911, b"bud-measure pictures");
    let mut wires = Vec::new();
    stream_object_frames(
        &mut object.as_slice(),
        len64(object.len()),
        &Profile::P0,
        0,
        |frame| {
            wires.push(frame.encode_wire());
            Ok(())
        },
    )
    .unwrap_or_else(|e| fail(&format!("frames: {e:?}")));
    const EACH: u32 = 4;
    let draw = || {
        for _ in 0..EACH {
            render_png(&layout, RasterKind::Dense, &wires)
                .map(drop)
                .unwrap_or_else(|e| fail(&format!("picture: {e:?}")));
        }
    };
    let (seconds, ()) = best(|| {
        std::thread::scope(|cores| {
            for _ in 0..4 {
                cores.spawn(draw);
            }
        });
    });
    let rate = f64::from(4 * EACH) / seconds;
    rows.push((
        "Dense QR pictures, 3 planes of 4 by 4, four cores".to_owned(),
        format!("{rate:.1} a second"),
        "10 a second".to_owned(),
        rate >= 10.0,
    ));
}

/// Every speed target this repository can measure on one computer.
fn speed_targets(files: &[PathBuf]) {
    let mut rows = Vec::new();
    small_and_dense(files, &mut rows);
    large_objects(&mut rows);
    println!("## Speed targets");
    println!();
    println!("The best of three runs. A camera's rate and the machine's are not here:");
    println!("`bud storage qr-measure` and `qrv-corpus` measure those.");
    println!();
    println!("| Row | Measured | Target | Met |");
    println!("| --- | --- | --- | --- |");
    for (row, measured, target, met) in rows {
        let met = if met { "yes" } else { "no" };
        println!("| {row} | {measured} | {target} | {met} |");
    }
    println!();
}

fn main() {
    let args: Vec<PathBuf> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with("--"))
        .map(PathBuf::from)
        .collect();
    let roots = if args.is_empty() {
        let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        vec![here.join("src"), here.join("docs")]
    } else {
        args
    };
    let mut files = Vec::new();
    for root in &roots {
        walk(root, &mut files);
    }
    println!("# B.U.D. measurements");
    println!();
    let names: Vec<String> = roots.iter().map(|r| r.display().to_string()).collect();
    println!("Corpus: {} files under {}.", files.len(), names.join(", "));
    println!();
    codec_ratios(&files);
    coding_time(&files);
    speed_targets(&files);
    if std::env::args().any(|a| a == "--speed") {
        return;
    }
    upload_cost();
    embedded_link();
    state_per_object();
}
