//! Storing and reading B.U.D. content on the phone (`crates/bud-client`).
//!
//! The app gives the network and its wallet through [`StorageDevice`]; the
//! file is coded and sealed here, in the app's cache directory, one segment
//! at a time. The calls block: run them off the main thread.

use bud_client::blocking::{run, Device, Threads};
use bud_client::{Lean, PutOptions, Seal};
use bud_core::content_id::ContentKey;
use bud_core::placement::Durability;
use bud_core::stream::{FileSource, Reopen};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

/// The most bytes one [`storage_read`] hands back: a player reads on.
pub const MAX_RANGE_BYTES: u64 = 8 << 20;

/// Why storing or reading failed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum StorageError {
    /// The step's own words, for the user.
    Failed {
        /// What went wrong.
        reason: String,
    },
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Failed { reason } => f.write_str(reason),
        }
    }
}

impl std::error::Error for StorageError {}

fn failed(why: impl std::fmt::Display) -> StorageError {
    StorageError::Failed {
        reason: why.to_string(),
    }
}

/// How far an upload or a view is.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct StorageProgress {
    /// `filming`, `coding`, `registering`, `placing`, `sending` or `reading`.
    pub stage: String,
    /// Steps done of this stage.
    pub done: u64,
    /// Its steps.
    pub total: u64,
}

/// What the app gives: its connection to a gateway and its wallet.
#[uniffi::export(foreign)]
pub trait StorageDevice: Send + Sync {
    /// Answer one JSON-RPC call: `params` is the call's one parameter, the
    /// answer its `result`, both as JSON. Called from several threads.
    ///
    /// # Errors
    ///
    /// The node's refusal, in its words, or no answer.
    fn call(&self, method: String, params: String) -> Result<String, StorageError>;

    /// Show `registration` (JSON) to the user, sign and send it, and return
    /// once a block holds it.
    ///
    /// # Errors
    ///
    /// The user's, the wallet's or the chain's refusal.
    fn register(&self, registration: String) -> Result<(), StorageError>;

    /// Show how far the work is.
    fn progress(&self, progress: StorageProgress);
}

/// The longest content this phone writes and plays as a QR video: the video
/// and all it leans on are in memory together.
const FILM_BYTES: u64 = 160 << 20;

struct Phone<'d>(&'d dyn StorageDevice);

/// Run the machine so that a fall is an answer, not the app's end.
fn machine<T>(job: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)).ok()
}

impl Device for Phone<'_> {
    fn call(&self, method: &str, params: &serde_json::Value) -> Result<serde_json::Value, String> {
        let answer = self
            .0
            .call(method.to_owned(), params.to_string())
            .map_err(|e| e.to_string())?;
        serde_json::from_str(&answer).map_err(|e| e.to_string())
    }

    fn register(&self, registration: &bud_client::Registration) -> Result<(), String> {
        let text = serde_json::to_string(registration).map_err(|e| e.to_string())?;
        self.0.register(text).map_err(|e| e.to_string())
    }

    fn progress(&self, progress: bud_client::Progress) {
        self.0.progress(StorageProgress {
            stage: progress.stage.name().to_owned(),
            done: progress.done,
            total: progress.total,
        });
    }

    fn film_limit(&self) -> u64 {
        FILM_BYTES
    }

    fn write_film(&self, content: &dyn Reopen, sources: &[Vec<u8>]) -> Option<Vec<u8>> {
        machine(|| bud_client::machine::write(content, sources))?
    }

    fn play_film(&self, film: &[u8], sources: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        machine(|| bud_client::machine::play(film, sources))
            .unwrap_or_else(|| Err("the QR video machine fell".to_owned()))
    }

    fn traces(&self, content: &dyn Reopen) -> Option<bud_client::Traces> {
        machine(|| bud_client::machine::traces(content))?
    }
}

/// How to store a file.
#[derive(Clone, uniffi::Record)]
pub struct StoragePut {
    /// The durability class by its name.
    pub class: String,
    /// The lifetime in days.
    pub days: u64,
    /// The 32-byte content key of a sealed object, which the app keeps in its
    /// wallet; none for a public one.
    pub key: Option<Vec<u8>>,
    /// The 32-byte salt of a sealed object: with it and the key an upload
    /// that was cut off is finished.
    pub salt: Option<Vec<u8>>,
    /// The object is on the chain already: only hand out its shares.
    pub registered: bool,
    /// The public objects a public content's QR video leans on, in hex: the
    /// version before, or, to finish an upload, [`StoredObject::sources`] of
    /// its registration. The nearest ones when none is given.
    #[uniffi(default = None)]
    pub sources: Option<Vec<String>>,
}

/// A stored object.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct StoredObject {
    /// Its commitment, in hex.
    pub object: String,
    /// The lifetime paid for, in epochs.
    pub lifetime_epochs: u64,
    /// The price, in atoms.
    pub fee_atoms: u64,
    /// The public objects its QR video leans on, in hex.
    pub sources: Vec<String>,
    /// Batches a holder did not take.
    pub undelivered: u64,
}

fn bytes32(bytes: &[u8], what: &str) -> Result<[u8; 32], StorageError> {
    bytes
        .try_into()
        .map_err(|_| failed(format!("{what} is not 32 bytes")))
}

fn object_key(object: &str) -> Result<[u8; 32], StorageError> {
    let bytes = hex::decode(object.strip_prefix("0x").unwrap_or(object)).map_err(failed)?;
    bytes32(&bytes, "the object's commitment")
}

/// Store the file at `path`, with the app's cache directory for what its
/// coding writes.
///
/// # Errors
///
/// [`StorageError`] with the step that refused.
#[uniffi::export]
pub fn storage_put(
    device: std::sync::Arc<dyn StorageDevice>,
    path: String,
    cache_dir: String,
    options: StoragePut,
) -> Result<StoredObject, StorageError> {
    let class = Durability::ALL
        .into_iter()
        .find(|c| c.name() == options.class)
        .ok_or_else(|| failed("no such durability class"))?;
    let salt = options
        .salt
        .as_deref()
        .map(|s| bytes32(s, "the salt"))
        .transpose()?;
    let seal = options
        .key
        .as_deref()
        .map(|k| bytes32(k, "the content key"))
        .transpose()?
        .map(|key| Seal {
            key: ContentKey(key),
            salt,
        });
    let lean = match &options.sources {
        None => Lean::Search,
        Some(list) => Lean::On(
            list.iter()
                .map(|k| object_key(k))
                .collect::<Result<_, _>>()?,
        ),
    };
    let source = FileSource::open(Path::new(&path)).map_err(failed)?;
    let phone = Phone(device.as_ref());
    let stored = run(bud_client::put(
        &Threads(&phone),
        &source,
        &PutOptions {
            class,
            days: options.days,
            seal,
            registered: options.registered,
            lean,
            ..PutOptions::default()
        },
        Path::new(&cache_dir),
    ))
    .map_err(failed)?;
    Ok(StoredObject {
        object: stored.object,
        lifetime_epochs: stored.lifetime_epochs,
        fee_atoms: stored.fee_atoms,
        sources: stored.sources,
        undelivered: stored.undelivered,
    })
}

/// Read `object` into the file at `path`. The bytes stand at `<path>.part`
/// until the whole is held to its content id. The content length.
///
/// # Errors
///
/// [`StorageError`] with the step that refused.
#[uniffi::export]
pub fn storage_get(
    device: std::sync::Arc<dyn StorageDevice>,
    object: String,
    key: Option<Vec<u8>>,
    path: String,
) -> Result<u64, StorageError> {
    let object = object_key(&object)?;
    let key = key
        .as_deref()
        .map(|k| bytes32(k, "the content key"))
        .transpose()?
        .map(ContentKey);
    let part = format!("{path}.part");
    let phone = Phone(device.as_ref());
    let read = File::create(&part).map_err(failed).and_then(|file| {
        let mut out = BufWriter::new(file);
        let len = run(bud_client::get(
            &Threads(&phone),
            &object,
            key.as_ref(),
            &mut out,
        ))
        .map_err(failed)?;
        out.flush().map_err(failed)?;
        std::fs::rename(&part, &path).map_err(failed)?;
        Ok(len)
    });
    if read.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    read
}

/// Bytes `start..end` of the public `object`, at most
/// [`MAX_RANGE_BYTES`]: what a player seeks with.
///
/// # Errors
///
/// [`StorageError`] with the step that refused.
#[uniffi::export]
pub fn storage_read(
    device: std::sync::Arc<dyn StorageDevice>,
    object: String,
    start: u64,
    end: u64,
) -> Result<Vec<u8>, StorageError> {
    if end < start || end - start > MAX_RANGE_BYTES {
        return Err(failed("a range is at most 8 MiB"));
    }
    let object = object_key(&object)?;
    let mut out = Vec::new();
    let phone = Phone(device.as_ref());
    run(bud_client::read_range(
        &Threads(&phone),
        &object,
        start,
        end,
        &mut out,
    ))
    .map_err(failed)?;
    Ok(out)
}
