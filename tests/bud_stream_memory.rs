//! Client memory under streaming: a sealed upload and its view hold about
//! one segment at a time, so the process stays under 256 MB whatever the
//! object's size.
//!
//! The source is generated (three compressible 8 MiB blocks of words, then
//! one of noise) and opened again at every pass; the uploader hands each
//! segment to the viewer as a holder would, a few source symbols dropped so
//! recovery needs repair symbols; the viewer checks the content against a
//! fresh run of the generator as it arrives. Nothing touches the disk but
//! the codec's spool.
//!
//! `BUD_STREAM_TEST_BYTES` sets the content length (a byte count, or with a
//! `MiB` / `GiB` suffix): 48 MiB by default, 4 GiB and 16 GiB in the
//! nightly run. The peak is the kernel's resident high-water mark for the
//! whole test process, so it counts the test harness too.

use budlum_core::bud::client;
use budlum_core::bud::custody::prove_segment_root;
use budlum_core::bud::fountain::FountainError;
use budlum_core::bud::limits::{BudLimits, Profile};
use budlum_core::bud::params::BudParams;
use budlum_core::bud::pipeline::{committed_symbols, ObjectRecord, PipelineError};
use budlum_core::bud::seal::Padding;
use budlum_core::bud::segment::Segmentation;
use budlum_core::bud::stream::{Reopen, SegmentFetch};
use budlum_core::bud::wallet_data::DataRoot;
use std::io::{self, Read, Write};
use std::sync::mpsc;

/// The client memory bound, in bytes.
const BOUND: u64 = 256_000_000;

/// Content length without `BUD_STREAM_TEST_BYTES`.
const DEFAULT_BYTES: u64 = 48 << 20;

/// The codec's block: the generator switches kind at these boundaries.
const BLOCK: u64 = 8 << 20;

/// The generator's unit of output.
const PIECE: u64 = 4096;

/// Source symbols the holders lose in every segment.
const DROPPED: u64 = 7;

/// Symbols handed over beyond a segment's source count.
const SLACK: u64 = 4;

/// The wallet's seed and the catalog path the object is sealed at.
const SEED: [u8; 32] = [7u8; 32];
const PATH: (u32, u64) = (0, 1);

const WORDS: [&str; 32] = [
    "custody",
    "segment",
    "holder",
    "symbol",
    "root",
    "seal",
    "grant",
    "epoch",
    "ledger",
    "proof",
    "wallet",
    "catalog",
    "object",
    "repair",
    "audit",
    "placement",
    "fountain",
    "stream",
    "chunk",
    "nonce",
    "digest",
    "record",
    "share",
    "view",
    "lane",
    "block",
    "lock",
    "echo",
    "fact",
    "carriage",
    "genesis",
    "pollen",
];

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Content of a given length, the same bytes at every opening.
struct Generated {
    len: u64,
}

impl Reopen for Generated {
    fn content_len(&self) -> u64 {
        self.len
    }

    fn reopen(&self) -> io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(GenReader {
            len: self.len,
            pos: 0,
            rng: 0,
            piece: Vec::new(),
            at: 0,
        }))
    }
}

/// One run of the generator. Pieces start at fixed offsets, so the bytes do
/// not depend on how the reader is called.
struct GenReader {
    len: u64,
    pos: u64,
    rng: u64,
    piece: Vec<u8>,
    at: usize,
}

impl GenReader {
    fn refill(&mut self) {
        let block = self.pos / BLOCK;
        if self.pos.is_multiple_of(BLOCK) {
            self.rng = block.wrapping_mul(0xD1B5_4A32_D192_ED03) ^ 0x5EED;
        }
        let end = (self.pos + PIECE).min((block + 1) * BLOCK).min(self.len);
        let want = usize::try_from(end - self.pos).unwrap_or(0);
        self.piece.clear();
        if block % 4 == 3 {
            while self.piece.len() < want {
                self.piece
                    .extend_from_slice(&splitmix(&mut self.rng).to_le_bytes());
            }
        } else {
            while self.piece.len() < want {
                let r = splitmix(&mut self.rng);
                let word = usize::try_from(r % 32).unwrap_or(0);
                self.piece.extend_from_slice(WORDS[word].as_bytes());
                self.piece.push(if r >> 59 == 0 { b'\n' } else { b' ' });
            }
        }
        self.piece.truncate(want);
        self.at = 0;
    }
}

impl Read for GenReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || out.is_empty() {
            return Ok(0);
        }
        if self.at == self.piece.len() {
            self.refill();
        }
        let n = out.len().min(self.piece.len() - self.at);
        out[..n].copy_from_slice(&self.piece[self.at..self.at + n]);
        self.at += n;
        self.pos += u64::try_from(n).unwrap_or(u64::MAX);
        Ok(n)
    }
}

/// An output that compares every byte with a fresh run of the generator.
struct Checker<'a> {
    expected: Box<dyn Read + 'a>,
    seen: u64,
    scratch: Vec<u8>,
}

impl Write for Checker<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.scratch.resize(buf.len(), 0);
        self.expected.read_exact(&mut self.scratch)?;
        if self.scratch != buf {
            return Err(io::Error::other(format!(
                "the view differs from the content after byte {}",
                self.seen
            )));
        }
        self.seen += u64::try_from(buf.len()).unwrap_or(u64::MAX);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What the uploader hands the viewer.
enum Handover {
    Record(Box<ObjectRecord>),
    Segment(u64, SegmentFetch),
}

fn content_bytes() -> u64 {
    let Ok(raw) = std::env::var("BUD_STREAM_TEST_BYTES") else {
        return DEFAULT_BYTES;
    };
    let raw = raw.trim();
    let (digits, unit) = if let Some(d) = raw.strip_suffix("GiB") {
        (d, 1u64 << 30)
    } else if let Some(d) = raw.strip_suffix("MiB") {
        (d, 1u64 << 20)
    } else {
        (raw, 1)
    };
    digits
        .trim()
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(unit))
        .unwrap_or(DEFAULT_BYTES)
}

/// A `kB` field of `/proc/self/status`, in bytes.
fn status_bytes(field: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with(field))?;
    let kib = line
        .trim_start_matches(field)
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse::<u64>()
        .ok()?;
    kib.checked_mul(1024)
}

/// Start the resident high-water mark again from the current size. Older
/// kernels refuse; the mark then counts from the process start, which only
/// makes the check stricter.
fn reset_peak() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

#[test]
fn a_sealed_upload_and_its_view_stay_under_the_client_memory_bound() {
    let len = content_bytes();
    let sps = committed_symbols(&Profile::P0, &BudParams::default()).unwrap();
    let spool = std::env::temp_dir();
    let baseline = status_bytes("VmRSS:");
    reset_peak();

    let (tx, rx) = mpsc::sync_channel::<Handover>(0);
    let (viewed, uploaded) = std::thread::scope(|scope| {
        let spool = &spool;
        let uploader = scope.spawn(move || -> Result<[u8; 32], String> {
            let root = DataRoot::from_seed(&SEED);
            let source = Generated { len };
            let stream = client::seal_stream(
                &source,
                &root,
                PATH,
                sps,
                &BudLimits::default(),
                spool,
                Padding::Padme,
            )
            .map_err(|e| format!("sealing: {e}"))?;
            let (record, roots) = stream.record().map_err(|e| format!("record: {e:?}"))?;
            let seg = Segmentation::new(record.object_len, &record.profile)
                .ok_or("the record names no segmentation")?;
            let commitment = record.commitment;
            tx.send(Handover::Record(Box::new(record)))
                .map_err(|_| "the viewer stopped")?;
            let gone = || PipelineError::Fountain(FountainError::Io("the viewer stopped".into()));
            let again = stream
                .for_each_segment(|index, symbols, root| {
                    let k = seg.source_symbols(index).unwrap_or(0);
                    let picked = symbols
                        .iter()
                        .filter(|s| {
                            let esi = u64::from(s.esi);
                            esi >= DROPPED && esi < k + DROPPED + SLACK
                        })
                        .cloned()
                        .collect();
                    let at = usize::try_from(index).map_err(|_| gone())?;
                    let path = prove_segment_root(&roots, at).ok_or_else(gone)?;
                    assert_eq!(roots[at], *root, "the second run yields the same root");
                    let fetch = SegmentFetch {
                        symbols: picked,
                        items: Vec::new(),
                        roots: vec![(*root, path)],
                    };
                    tx.send(Handover::Segment(index, fetch)).map_err(|_| gone())
                })
                .map_err(|e| format!("delivery: {e:?}"))?;
            assert_eq!(again, commitment, "delivery rebuilds the registered object");
            Ok(commitment)
        });

        let viewed = (|| -> Result<u64, String> {
            let Ok(Handover::Record(record)) = rx.recv() else {
                return Err("the uploader stopped before the record".into());
            };
            let key = DataRoot::from_seed(&SEED).content_key(PATH.0, PATH.1);
            let source = Generated { len };
            let mut check = Checker {
                expected: source.reopen().map_err(|e| e.to_string())?,
                seen: 0,
                scratch: Vec::new(),
            };
            let n = client::open_view_stream(&record, Some(&key), &mut check, |segment| {
                match rx.recv() {
                    Ok(Handover::Segment(index, fetch)) if index == segment => Ok(fetch),
                    _ => Err(PipelineError::Fountain(FountainError::Io(
                        "the uploader stopped".into(),
                    ))),
                }
            })
            .map_err(|e| e.to_string())?;
            let mut tail = [0u8; 1];
            if check.expected.read(&mut tail).map_err(|e| e.to_string())? != 0 {
                return Err("the view ended before the content".into());
            }
            Ok(n)
        })();
        drop(rx);
        (viewed, uploader.join().unwrap())
    });

    uploaded.unwrap();
    assert_eq!(viewed.unwrap(), len);
    let Some(peak) = status_bytes("VmHWM:") else {
        eprintln!("no /proc/self/status: the memory bound is not measured here");
        return;
    };
    eprintln!(
        "streamed {len} bytes up and back: peak resident {peak} bytes, {} at the start",
        baseline.unwrap_or(0)
    );
    assert!(
        peak <= BOUND,
        "a {len}-byte upload and view peaked at {peak} resident bytes, over {BOUND}"
    );
}
