//! `bud storage`: the user's door to B.U.D.
//!
//! Coding and sealing run here, on the user's machine; a node only answers
//! reads, takes signed transactions and carries symbols to their holders.
//! A sealed object's content key derives from the wallet's Data Root and a
//! derivation path the wallet catalog records, so the same 24 words on
//! another machine read the catalog back from the chain and open every
//! object it lists.
//!
//! What a command does on chain is an ordinary transaction from the wallet
//! (`RegisterObject`, `SetCatalog`, `MoveNft`, `IssueViewGrant`, ...); the
//! symbols go to each holder through `bud_storagePutSymbols`, every symbol
//! with its custody proof, so no node is trusted with anything it could
//! forge.
//!
//! Local state lives next to the key file, in `<key file>.storage/`: the
//! device id that enters every content-key path, and the last catalog
//! version this machine sealed (sealed, so it says nothing to a reader of
//! the disk), which finishes a delivery that was cut short.

use super::{
    open_key_entropy, parse_rpc_u64, rpc_call, rpc_call_body_within, send_v5_hash, v5_template,
    TransactionType, V5Signer, WalletKey, RESPONSE_READ_ERROR,
};
use budlum_core::bud::armor::Armor;
use budlum_core::bud::bof1::Object;
use budlum_core::bud::client::{self, GrantRequest, Share};
use budlum_core::bud::content_id::{ContentIdKind, ContentKey};
use budlum_core::bud::custody::{prove_segment_root, PathStep};
use budlum_core::bud::fees::fee_bound;
use budlum_core::bud::fountain::{FountainError, Symbol};
use budlum_core::bud::grants::{Capsule, GrantPolicy};
use budlum_core::bud::limits::BudLimits;
use budlum_core::bud::meter::Meter;
use budlum_core::bud::outer::{Layout, ParityWriter};
use budlum_core::bud::pipeline::{
    decode_object, fresh_sealed_salt, verify_object_symbols, ObjectRecord, PipelineError,
    PreparedUpload, SpacePlan,
};
use budlum_core::bud::placement::Durability;
use budlum_core::bud::registry::{BudRegistry, ObjectKey};
use budlum_core::bud::seal::Padding;
use budlum_core::bud::segment::{commit_object, SegmentHint, Segmentation};
use budlum_core::bud::stream::{FileSource, Reopen, SegmentFetch, StreamUpload};
use budlum_core::bud::tx::BudTx;
use budlum_core::bud::visibility::{self, Visibility};
use budlum_core::bud::wallet_data::{
    Catalog, CatalogEntry, CatalogGrant, CatalogOp, CatalogView, DataRoot, EntryVisibility,
    GrantOrigin,
};
use budlum_core::bud::VerifiedSymbolItem;
use budlum_core::socialfi::derive_bud_nft_id;
use budlum_core::socialfi::{NftMeta, NftMintData};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[path = "storage_collection.rs"]
mod collection;
#[path = "storage_composite.rs"]
mod composite_put;
#[path = "storage_film.rs"]
mod film;
#[path = "storage_home.rs"]
pub(crate) mod home;
#[path = "storage_live.rs"]
mod live;
#[path = "storage_members.rs"]
mod members;
#[path = "storage_qr.rs"]
mod qr;
#[path = "storage_refs.rs"]
mod refs_put;
#[path = "storage_site.rs"]
mod site;
#[path = "storage_sources.rs"]
mod sources;
#[path = "storage_table.rs"]
mod table;

/// The lifetime every catalog version is paid for. A new version replaces
/// the last one at each change, so this bounds only a wallet left alone.
const CATALOG_DAYS: u64 = 365;

/// How often a wait polls the node.
const POLL: Duration = Duration::from_secs(3);

/// How long one batch is offered again to a holder that refused it. A
/// holder takes pushes against a per-second budget, so a refusal from it
/// clears within seconds.
const PUSH_RETRY_FOR: Duration = Duration::from_secs(120);

/// The first pause before a refused batch is offered again; it doubles up
/// to [`PUSH_PAUSE_MAX`].
const PUSH_PAUSE: Duration = Duration::from_secs(1);

/// The longest pause between two offers of one batch.
const PUSH_PAUSE_MAX: Duration = Duration::from_secs(8);

/// How long one push waits for the node's answer. The node stores the batch,
/// then relays it and waits up to 15 seconds for the holder's receipt
/// (`BUD_PUSH_TIMEOUT` in the node), so an answer can take longer than an
/// ordinary call's timeout. A client that gave up first counted a push the
/// node was still finishing as a failure.
const PUSH_CALL_TIMEOUT: Duration = Duration::from_secs(90);

/// The start of the error a door's HTTP 429 answer becomes: the push was
/// over the door's per-address budget and was not taken.
const TOO_MANY: &str = "RPC HTTP 429";

/// Hand one batch to its holder through `call` (`bud_storagePutSymbols`),
/// offering it again while the holder refuses it, the door answers HTTP 429
/// or the node's answer does not arrive in time, until `deadline`. Offering a batch again is safe: a
/// holder keeps a symbol once. A batch the holder never took is an error:
/// its share is not whole, so the holder cannot acknowledge the object, and
/// a delivery that went on would report an object that can never be
/// confirmed. Any other RPC failure ends the delivery at once.
fn push_batch(
    call: &mut dyn FnMut() -> Result<Value, String>,
    deadline: Instant,
    first_pause: Duration,
) -> Result<(), String> {
    let mut pause = first_pause;
    loop {
        let err = match call() {
            Ok(answer) => match answer.get("relay_error").and_then(Value::as_str) {
                None => return Ok(()),
                Some(err) => err.to_string(),
            },
            Err(err) if err.starts_with(RESPONSE_READ_ERROR) || err.starts_with(TOO_MANY) => err,
            Err(err) => return Err(err),
        };
        if Instant::now() >= deadline {
            return Err(err);
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(PUSH_PAUSE_MAX);
    }
}

/// How many holders of one segment are handed their shares at once. A push
/// waits for its holder's receipt, so one holder at a time left the others
/// idle; each holder stores on its own node.
const PUSH_WORKERS: usize = 4;

/// The most calls one run sends per second, pushes of all its workers
/// included: under the 600 a minute (`rate_limit_per_minute` in
/// `config/testnet.toml`) a door takes from one address, with room left for
/// other clients there. A door answers a call past its budget with HTTP 429.
const CALLS_PER_SEC: u32 = 8;

/// Spaces calls evenly at most `per_sec` a second, shared by threads.
struct Pace {
    gap: Duration,
    next: Mutex<Instant>,
}

impl Pace {
    fn new(per_sec: u32) -> Self {
        Self {
            gap: Duration::from_secs(1) / per_sec.max(1),
            next: Mutex::new(Instant::now()),
        }
    }

    /// Wait for this caller's turn.
    fn wait(&self) {
        let now = Instant::now();
        let at = match self.next.lock() {
            Ok(mut next) => {
                let at = (*next).max(now);
                *next = at + self.gap;
                at
            }
            Err(_) => now,
        };
        std::thread::sleep(at.saturating_duration_since(now));
    }
}

/// Hand `share` of `segment` to its holder, batch by batch, through the
/// door at `rpc`.
fn push_share(
    rpc: &str,
    cut: &client::Cutter<'_>,
    pace: &Pace,
    object_hex: &str,
    segment: u64,
    share: &Share,
) -> Result<(), String> {
    let holder = hex::encode(share.holder);
    for batch in cut
        .cut(share)
        .map_err(|e| format!("cutting a share: {e}"))?
    {
        let body = push_body(&holder, object_hex, segment, &batch)?;
        push_batch(
            &mut || {
                pace.wait();
                rpc_call_body_within(rpc, &body, PUSH_CALL_TIMEOUT)
            },
            Instant::now() + PUSH_RETRY_FOR,
            PUSH_PAUSE,
        )
        .map_err(|err| {
            format!(
                "holder {holder} did not take segment {segment} of {object_hex}: {err}; \
                 run `bud storage deliver {object_hex} --file <the file>` later"
            )
        })?;
    }
    Ok(())
}

/// The JSON-RPC body of one `bud_storagePutSymbols` push, written straight
/// from the items. Built as a `serde_json::Value` first, every byte of a
/// symbol was a value of its own, tens of times the batch's size, and four
/// workers held four of them: the 64 MiB rehearsal put went from 219 MB to
/// 343 MB resident.
fn push_body(
    holder: &str,
    object_hex: &str,
    segment: u64,
    items: &[VerifiedSymbolItem],
) -> Result<String, String> {
    #[derive(serde::Serialize)]
    struct Push<'a> {
        holder: &'a str,
        object: &'a str,
        segment: u64,
        items: &'a [VerifiedSymbolItem],
    }
    #[derive(serde::Serialize)]
    struct Body<'a> {
        jsonrpc: &'static str,
        method: &'static str,
        params: [Push<'a>; 1],
        id: u32,
    }
    serde_json::to_string(&Body {
        jsonrpc: "2.0",
        method: "bud_storagePutSymbols",
        params: [Push {
            holder,
            object: object_hex,
            segment,
            items,
        }],
        id: 1,
    })
    .map_err(|e| format!("request serialization: {e}"))
}

/// Say on stderr how far a delivery of `total` segments is, once each
/// segment is handed to all its holders: a large upload runs for long.
fn segment_progress(segment: u64, total: usize, started: Instant) {
    eprintln!(
        "segment {} of {total} handed over ({}s)",
        segment.saturating_add(1),
        started.elapsed().as_secs()
    );
}

/// Base candidates a near-copy upload views before storing alone.
const BASE_CANDIDATES: usize = 3;

/// `bud storage` subcommands.
#[derive(clap::Subcommand)]
pub(super) enum StorageAction {
    /// Upload a file. Sealed by default: coded and sealed on this machine
    /// under a key only this wallet's words derive.
    Put {
        #[command(flatten)]
        signer: V5Signer,
        /// The file to upload.
        file: PathBuf,
        /// Upload in the open: anyone reads it.
        #[arg(long)]
        public: bool,
        /// Seal without padding. The object is then as long as its
        /// ciphertext, and its length on the chain tells the file's.
        #[arg(long, conflicts_with = "public")]
        no_pad: bool,
        /// How many holders may vanish before the object is in danger, and
        /// so what it costs: kale (a third of them), denge (a fifth), yalin
        /// (an eighth). It is fixed for the object's life.
        #[arg(long, value_parser = parse_class, default_value = "kale")]
        class: Durability,
        #[command(flatten)]
        lifetime: LifetimeArgs,
        /// Mint a `SocialFi` NFT over the object and bind it.
        #[arg(long)]
        mint: bool,
        /// The name the catalog lists it under (default: the file name).
        #[arg(long)]
        name: Option<String>,
        /// Its media type.
        #[arg(long, default_value = "application/octet-stream")]
        kind: String,
        /// Seconds to wait for the placement and the transactions.
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
        /// Code a public upload against this shared dictionary object (its
        /// commitment): the object names it as its base.
        #[arg(long, requires = "public")]
        dictionary: Option<String>,
        /// Store repeats within the file once: the upload becomes a map over
        /// its own parts when that costs less.
        #[arg(long)]
        dedup: bool,
        /// Copy what the file repeats of this public object (its
        /// commitment), viewed from the network. Repeatable.
        #[arg(long = "ref", requires = "public", conflicts_with = "dictionary")]
        refs: Vec<String>,
        /// As `--ref`, from a local copy of the object: `<file>:<object>`.
        /// The copy is checked against the object's content id.
        #[arg(long = "ref-file", requires = "public", conflicts_with = "dictionary")]
        ref_files: Vec<String>,
        /// Content bytes of the similarity index's candidate bases read at
        /// most, for a public upload longer than one codec block (0: none).
        #[arg(long, default_value_t = 256 << 20)]
        ref_budget: u64,
        /// Add this many parity segments (1, 2 or 3) to every 64 segments:
        /// as many of them may then lose every holder and come back. The
        /// parity is paid like the file, by its stored bytes, and is
        /// renewed and deleted with it.
        #[arg(
            long,
            value_parser = clap::value_parser!(u8).range(1..=3),
            conflicts_with_all = ["dictionary", "dedup", "refs", "ref_files"]
        )]
        outer: Option<u8>,
        /// Store the content as the codec register codes it, not as a QR
        /// video.
        #[arg(long)]
        raw: bool,
        /// Store the file as an object of its own, registered by this
        /// account. On a device that is a home (`bud home start`) a sealed
        /// file goes into the open volume of the personal circle otherwise,
        /// and `bud storage flush` records it.
        #[arg(long)]
        alone: bool,
        /// The object this file is the next version of (its commitment): it
        /// is stored as its differences from that version.
        #[arg(
            long,
            requires = "public",
            conflicts_with_all = ["raw", "dictionary", "dedup", "refs", "ref_files", "outer"]
        )]
        version_of: Option<String>,
        /// Write the file's QR video here and send nothing.
        #[arg(long, conflicts_with_all = ["raw", "mint"])]
        qr_video: Option<PathBuf>,
    },
    /// Small files that share one placed segment, through a gateway's ticket
    /// or in this wallet's own volumes.
    Volume {
        #[command(subcommand)]
        action: members::VolumeAction,
    },
    /// Write one of this wallet's sealed objects again: over its nearest
    /// contents, over the one `--version-of` names, or alone. The key stays,
    /// so grants stay; the old object is kept for a probation.
    Rewrite {
        #[command(flatten)]
        signer: V5Signer,
        /// The object: catalog name or commitment.
        target: String,
        /// Lean on nothing.
        #[arg(long, conflicts_with = "version_of")]
        alone: bool,
        /// The content it is the next version of.
        #[arg(long)]
        version_of: Option<String>,
        /// Seconds to wait for the holders and the transactions.
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Take a rewriting back within its probation: the old object stands.
    Rollback {
        #[command(flatten)]
        signer: V5Signer,
        /// The old object's commitment.
        object: String,
        /// Seconds to wait for the transactions.
        #[arg(long, default_value_t = 600)]
        wait_secs: u64,
    },
    /// Look after what this wallet's contents lean on: renew the sources
    /// with them, copy a public source thirty days before it ends, and once
    /// a month sample the sources' shares and upload again what is missing.
    Keep {
        #[command(flatten)]
        signer: V5Signer,
        /// Sample now, whenever the last time was.
        #[arg(long)]
        now: bool,
        /// Seconds to wait for the holders and the transactions.
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Live streams: publish, watch, hand out.
    Live {
        #[command(subcommand)]
        action: live::LiveAction,
    },
    /// Collections that grow by their changes: keys and values, or rows. Each
    /// write stores what changed; every 64th stores the whole.
    Coll {
        #[command(subcommand)]
        action: table::TableAction,
    },
    /// Store the files of a directory as one collection: by name, each as a
    /// QR video that leans on the nearest of those before it. Run again, it
    /// adds the files that are new. `volume get --volume <name> --file` reads
    /// one.
    PutCollection {
        #[command(flatten)]
        signer: V5Signer,
        /// The directory.
        dir: PathBuf,
        /// The name the catalog lists the collection under.
        #[arg(long, required = true)]
        name: String,
        /// Store the files in the open: anyone reads them.
        #[arg(long)]
        public: bool,
        /// How many holders may vanish: kale, denge or yalin.
        #[arg(long, value_parser = parse_class, default_value = "kale")]
        class: Durability,
        #[command(flatten)]
        lifetime: LifetimeArgs,
        /// Seconds to wait for the placement and the transactions.
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Train a shared dictionary for one class of small public objects from
    /// sample files, and write it out to publish with `put --public`.
    Dictionary {
        /// The class the dictionary serves (for example `application/json`).
        #[arg(long)]
        class: String,
        /// Where the dictionary is written.
        #[arg(long)]
        out: PathBuf,
        /// The largest dictionary trained, in bytes.
        #[arg(long, default_value_t = 64 * 1024)]
        max_bytes: usize,
        /// The sample files: public objects of the class.
        #[arg(required = true)]
        samples: Vec<PathBuf>,
    },
    /// Finish delivering an upload's shares from its file, after `put` gave
    /// up waiting; also finishes the wallet catalog's last version.
    Deliver {
        #[command(flatten)]
        signer: V5Signer,
        /// The object (catalog name or commitment). Omit to finish only the
        /// catalog.
        target: Option<String>,
        /// The file the object was uploaded from.
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Serve the S3-compatible face on this machine: `PUT`, `GET` and
    /// `HEAD` object calls and `ListObjectsV2`, path-style, with the
    /// wallet's BNS name as the only bucket. Objects are sealed here with
    /// this wallet's keys before they leave the machine.
    S3 {
        #[command(flatten)]
        signer: V5Signer,
        /// The wallet's BNS name (`name.bud`): the bucket.
        #[arg(long, required = true)]
        bucket: String,
        /// Where to listen. Loopback only: the face holds the wallet.
        #[arg(long, default_value = "127.0.0.1:9000")]
        listen: String,
        /// How long each uploaded object is paid for.
        #[command(flatten)]
        lifetime: LifetimeArgs,
        /// Seconds an upload waits for its placement and transactions.
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Close the open volume of the personal circle and record it.
    Flush,
    /// Put the content of an older sealed object into the open volume, where
    /// neither its length nor its owner shows. Worth it when the object would
    /// be renewed.
    ToVolume {
        #[command(flatten)]
        signer: V5Signer,
        /// Catalog name or commitment.
        target: String,
    },
    /// Download an object to a file.
    Get {
        #[command(flatten)]
        signer: V5Signer,
        /// Catalog name or commitment. Omit with `--grant`.
        target: Option<String>,
        /// Where to write the bytes.
        #[arg(long, required = true)]
        out: PathBuf,
        /// A grant someone gave this wallet (`bud storage grant --out`).
        #[arg(long)]
        grant: Option<PathBuf>,
    },
    /// Print an object as text: its lines, or with `--bof` the canonical
    /// text of the object, which carries it through any text channel and
    /// comes back with `--import`. `--explain` prints a map's entries.
    Text {
        #[command(flatten)]
        signer: V5Signer,
        /// Catalog name or commitment; not needed with `--import`.
        #[arg(required_unless_present = "import")]
        target: Option<String>,
        /// The first line printed (from 0).
        #[arg(long, default_value_t = 0)]
        from: u64,
        /// Lines printed (default: all).
        #[arg(long)]
        lines: Option<u64>,
        /// Write the object's canonical text instead, streamed, byte for
        /// byte: to `--out`, or to standard output.
        #[arg(long)]
        bof: bool,
        /// Write the object's bytes in one of three alphabets instead, one
        /// line a scene: b94 where bytes are counted, z85 for source text,
        /// b32768 where characters are.
        #[arg(long, conflicts_with_all = ["bof", "explain", "import"], value_parser = parse_armor)]
        armor: Option<Armor>,
        /// With `--bof` or `--armor`: write the text here. With `--import`: write the
        /// content here.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Read an object's text from this file (`-` for standard input)
        /// and write its content to `--out`, opened the way `get` opens it.
        #[arg(long, conflicts_with_all = ["target", "bof", "explain"], requires = "out")]
        import: Option<PathBuf>,
        /// Import with no node: the text must carry `--expect`, and a
        /// derivative's or a map's bases come from the texts and containers
        /// beside it.
        #[arg(long, requires = "expect", requires = "import")]
        offline: bool,
        /// Import: the commitment the text must carry.
        #[arg(long)]
        expect: Option<String>,
        /// Print a map's entries: which base, which range, which bytes ride
        /// in the map. A presentation, not the canonical text.
        #[arg(long, conflicts_with = "bof")]
        explain: bool,
    },
    /// Render an object as QR frames, or play frames back into its bytes.
    Qr {
        #[command(flatten)]
        signer: V5Signer,
        /// Catalog name or commitment; not needed with `--offline` or
        /// `--score`.
        target: Option<String>,
        /// Render: write the frames here, as pictures or as one container
        /// named `<commitment hex>.<extension>`.
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Play: read this picture directory, APNG or frame stream file, or
        /// the one Single Frame PNG this file is.
        #[arg(long)]
        play: Option<PathBuf>,
        /// Single Frame: write the whole object as one QR PNG here, for an
        /// object one symbol holds.
        #[arg(long)]
        single: Option<PathBuf>,
        /// Play: where to write the bytes. With `--from-text`: where the
        /// container goes.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Render the object an object's text carries, with no node.
        #[arg(long, conflicts_with_all = ["target", "play", "out_dir", "single"], requires = "out")]
        from_text: Option<PathBuf>,
        /// Play: write the object's canonical text here instead of its
        /// content.
        #[arg(long, requires = "play", conflicts_with = "out")]
        text_out: Option<PathBuf>,
        /// Repair frames per segment rendered.
        #[arg(long, default_value_t = 2)]
        repair: u32,
        /// Render: the container.
        #[arg(long, value_enum, default_value = "png-dir")]
        format: qr::QrFormat,
        /// QR codes one picture of a QR video holds: 1, 3, 6, 9 or 24. The
        /// video is the object's own: each picture is what one scene adds.
        #[arg(
            long = "ust-uste",
            visible_alias = "stack",
            value_parser = parse_stack,
            conflicts_with_all = ["broadcast", "offline", "single", "text_out"]
        )]
        stack: Option<u8>,
        /// Every picture stands alone: the object's fountain symbols, for a
        /// channel nobody answers on. What every object but a public QR
        /// video is drawn as.
        #[arg(long)]
        broadcast: bool,
        /// Render: `screen` (RGB, 4 pixels a module) or `dense` (1 pixel a
        /// module, 1 bit grey or a 4 bit palette).
        #[arg(long, value_enum, default_value = "screen")]
        raster: qr::QrRaster,
        /// Symbols a picture carries in colour planes: 1 or 3.
        #[arg(long, default_value = "1", value_parser = qr::parse_planes)]
        planes: u8,
        /// Symbols a picture carries in tiles: `AxB`, 1 to 4 each.
        #[arg(long, default_value = "1x1", value_parser = qr::parse_tiles)]
        tiles: (u8, u8),
        /// Render: frame under the record's profile (`p0`) or reframe for a
        /// camera (`p1`, `p1:<version>,<symbol>,<fps>`), or draw the
        /// record's symbols as glyph pictures (`p2-a` to `p2-d`, `p2-e27`,
        /// `p2-e64`, `p2-f`) or a session read against taught colours
        /// (`reference`, `reference:<cell px>`). Play and `--score` need the
        /// same word for the last two kinds.
        #[arg(long, default_value = "p0", value_parser = qr::parse_optical)]
        optical: qr::Optical,
        /// Render: write every base's container beside the object's.
        #[arg(long)]
        self_contained: bool,
        /// Play with no node: the object is held to `--expect`, its bases
        /// come from the containers beside it.
        #[arg(long, requires = "expect", requires = "play")]
        offline: bool,
        /// Play: the commitment the object must have.
        #[arg(long)]
        expect: Option<String>,
        /// Read the pictures a camera took in this directory and report
        /// what it read.
        #[arg(long)]
        score: Option<PathBuf>,
    },
    /// Set the glyph pictures and the reference mode side by side over a
    /// modelled screen and camera. No rate it prints was read by a phone.
    QrMeasure {
        /// One model: `good`, `middle` or `poor`; all three by default.
        #[arg(long)]
        channel: Option<String>,
        /// Data pictures a way shows.
        #[arg(long, default_value_t = 4)]
        scenes: usize,
    },
    /// Read a content back from QR codes somebody sent: a directory of
    /// pictures, a GIF, an APNG, a frame stream or a video. Asks no node
    /// unless what the pictures show leans on other contents or is sealed.
    /// Any other video needs `ffmpeg` on the path.
    QrImport {
        #[command(flatten)]
        signer: V5Signer,
        /// The pictures or the film.
        input: PathBuf,
        /// Where to write the content.
        #[arg(long)]
        out: PathBuf,
        /// Symbols a picture carries in colour planes: 1 or 3.
        #[arg(long, default_value = "1", value_parser = qr::parse_planes)]
        planes: u8,
    },
    /// Print a public object's Embedded Link (hex and its Base45 corner
    /// text), or with `--resolve` the object a link names. With `--mark`
    /// the link goes into a preview picture; with `--scan` it is read off
    /// one and resolved. Pictures are binary PGM (8-bit luminance).
    Link {
        #[command(flatten)]
        signer: V5Signer,
        /// Catalog name or commitment, with `--resolve` a link, with
        /// `--scan` a picture.
        target: String,
        /// Resolve `target` as a link through `bud_storageResolveLink`.
        #[arg(long)]
        resolve: bool,
        /// Read the link the picture `target` carries and resolve it.
        #[arg(long, conflicts_with = "resolve")]
        scan: bool,
        /// Mark this preview picture with the object's link.
        #[arg(long, requires = "out", conflicts_with_all = ["resolve", "scan"])]
        mark: Option<PathBuf>,
        /// Where `--mark` writes the marked preview.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// List the wallet: its objects and the grants it gave and received.
    Ls {
        #[command(flatten)]
        signer: V5Signer,
    },
    /// Custody and placement of an object.
    Status {
        #[command(flatten)]
        signer: V5Signer,
        /// Catalog name or commitment.
        target: String,
    },
    /// What storing a file (or `--bytes N`) costs for a lifetime: the fee,
    /// the physical bytes, the parts of a content longer than one object,
    /// and the network's room. Sends nothing.
    Price {
        /// The file to price.
        file: Option<PathBuf>,
        /// A content length to price instead of a file.
        #[arg(long, conflicts_with = "file")]
        bytes: Option<u64>,
        /// Price sealed storage (the default prices it in the open).
        #[arg(long)]
        sealed: bool,
        #[command(flatten)]
        lifetime: LifetimeArgs,
    },
    /// Write a file as a QR video without storing it, and say how many bytes,
    /// QR codes and characters it takes, what of it B.U.D. already holds and
    /// what storing it costs.
    Scenes {
        #[command(flatten)]
        signer: V5Signer,
        /// The file.
        file: PathBuf,
        /// As it would be stored sealed: only over the wallet's own contents.
        #[arg(long)]
        sealed: bool,
        /// How many holders may vanish: kale, denge or yalin.
        #[arg(long, value_parser = parse_class, default_value = "kale")]
        class: Durability,
        #[command(flatten)]
        lifetime: LifetimeArgs,
    },
    /// Pay for more time: `--days`, `--hours`, `--epochs` or `--until`.
    Renew {
        #[command(flatten)]
        signer: V5Signer,
        /// Catalog name or commitment.
        target: String,
        #[command(flatten)]
        lifetime: LifetimeArgs,
    },
    /// Say that the shorter encoding accepted for an object does not open: a
    /// second committee looks. Locks half the proposer's bond, which is lost
    /// when the committee finds nothing wrong.
    ChallengeReencode {
        #[command(flatten)]
        signer: V5Signer,
        /// Catalog name or commitment of the object that stands.
        target: String,
        /// The most to lock, in atoms.
        #[arg(long)]
        max_deposit: u64,
    },
    /// Delete an object and drop it from the catalog.
    Delete {
        #[command(flatten)]
        signer: V5Signer,
        /// Catalog name or commitment.
        target: String,
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Let another wallet open a sealed object.
    Grant {
        #[command(flatten)]
        signer: V5Signer,
        /// Catalog name or commitment.
        target: String,
        /// The grantee's receive key (`bud storage receive-key`), or the
        /// name of a circle.
        #[arg(long, required = true)]
        to: String,
        /// The grantee may open it once.
        #[arg(long)]
        once: bool,
        /// The last epoch the grant holds (default: 30 days on).
        #[arg(long)]
        until: Option<u64>,
        /// A note the catalog keeps: whom it was given to.
        #[arg(long, default_value = "")]
        note: String,
        /// Write the grant for the grantee here (default: print it).
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Revoke a grant this wallet gave.
    Revoke {
        #[command(flatten)]
        signer: V5Signer,
        /// The grant tag (`bud storage ls` lists them), or with `--to` the
        /// file.
        grant_tag: String,
        /// The circle a file is taken back from.
        #[arg(long)]
        to: Option<String>,
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Publish a sealed object: its content becomes a public object, its NFT
    /// moves with it, and the sealed object is deleted.
    Publish {
        #[command(flatten)]
        signer: V5Signer,
        /// Catalog name or commitment.
        target: String,
        #[command(flatten)]
        lifetime: LifetimeArgs,
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Reseal a public object: its content becomes a new sealed object, its
    /// NFT moves with it, and the public object is deleted.
    Reseal {
        #[command(flatten)]
        signer: V5Signer,
        /// Catalog name or commitment.
        target: String,
        #[command(flatten)]
        lifetime: LifetimeArgs,
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Print this wallet's receive key: others seal grants to it.
    ReceiveKey {
        #[command(flatten)]
        signer: V5Signer,
    },
    /// List a sealed object for sale on Polen: buyers encapsulate to this
    /// wallet's receive key and the seller answers each sale.
    Sell {
        #[command(flatten)]
        signer: V5Signer,
        /// Catalog name or commitment.
        target: String,
        /// The price, in atoms.
        #[arg(long, required = true)]
        price: u64,
        /// The bond, in atoms (default: the price).
        #[arg(long)]
        bond: Option<u64>,
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Buy a listing; the ticket keeps the seed that opens or disputes it.
    Buy {
        #[command(flatten)]
        signer: V5Signer,
        /// The listing id.
        listing: String,
        /// Where to write the ticket.
        #[arg(long, required = true)]
        ticket: PathBuf,
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Answer every sale awaiting its key under a listing of this wallet.
    Answer {
        #[command(flatten)]
        signer: V5Signer,
        /// The listing id.
        listing: String,
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Open a bought object with its posted key, or dispute a wrong key.
    Unlock {
        #[command(flatten)]
        signer: V5Signer,
        /// The ticket `buy` wrote.
        ticket: PathBuf,
        /// Where to write the content.
        #[arg(long, required = true)]
        out: PathBuf,
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Settle a sale whose window passed.
    CloseSale {
        #[command(flatten)]
        signer: V5Signer,
        /// The sale id.
        sale: String,
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
}

/// Run one `bud storage` command.
pub(super) fn run(rpc_url: &str, action: &StorageAction) -> Result<(), String> {
    match action {
        StorageAction::Put {
            signer,
            file,
            public,
            no_pad,
            class,
            lifetime,
            mint,
            name,
            kind,
            wait_secs,
            dictionary,
            dedup,
            refs,
            ref_files,
            ref_budget,
            outer,
            raw,
            alone,
            version_of,
            qr_video,
        } => {
            if let Some(out) = qr_video {
                return film::write_local(file, out);
            }
            // What asks for an object of its own gets one.
            let own = *public
                || *alone
                || *mint
                || *no_pad
                || *raw
                || *dedup
                || outer.is_some()
                || lifetime.is_given();
            if !own && home::is_home() {
                let path = file.to_string_lossy();
                let mut words = vec!["file", "put", path.as_ref()];
                words.extend(name.iter().flat_map(|n| ["--name", n.as_str()]));
                return home::hand(&words);
            }
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            s.class = *class;
            s.outer = *outer;
            s.film = film::FilmHow {
                raw: *raw,
                version_of: match version_of {
                    Some(of) => Some(resolve(&s.load_catalog()?.0.view(), of)?.object),
                    None => None,
                },
                // An NFT may leave the wallet: what it holds opens alone.
                alone: *mint && !*public,
                without: Vec::new(),
            };
            if *no_pad {
                s.padding = Padding::None;
                println!("no padding: the object's real length will be visible on the chain");
            }
            let name = match name {
                Some(n) => n.clone(),
                None => file
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .ok_or("give the object a --name")?,
            };
            let dictionary = dictionary.as_deref().map(parse_key).transpose()?;
            let how = PutHow {
                public: *public,
                lifetime: lifetime.resolve(unix_now())?,
                mint: *mint,
                dictionary,
            };
            let args = refs_put::RefArgs {
                dedup: *dedup,
                refs: refs
                    .iter()
                    .map(|r| parse_key(r))
                    .collect::<Result<_, _>>()?,
                ref_files: ref_files
                    .iter()
                    .map(|r| refs_put::parse_ref_file(r))
                    .collect::<Result<_, _>>()?,
                budget: *ref_budget,
            };
            let len = std::fs::metadata(file)
                .map_err(|e| format!("cannot read {}: {e}", file.display()))?
                .len();
            let by_hand = args.dedup || !args.refs.is_empty() || !args.ref_files.is_empty();
            // A QR video finds its own sources.
            s.film.raw |= by_hand || how.dictionary.is_some() || s.outer.is_some();
            let filmed = s.machine()?.is_some();
            if (by_hand || !filmed && refs_put::wants_discovery(how.public, len, args.budget))
                && how.dictionary.is_none()
                && s.outer.is_none()
                && refs_put::put_referenced(&mut s, file, &how, &name, kind, &args)?
            {
                return Ok(());
            }
            put(&mut s, file, &how, &name, kind)
        }
        StorageAction::Volume { action } => members::run(rpc_url, action),
        StorageAction::Coll { action } => table::run(rpc_url, action),
        StorageAction::Live { action } => live::run(rpc_url, action),
        StorageAction::PutCollection {
            signer,
            dir,
            name,
            public,
            class,
            lifetime,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            s.class = *class;
            let lifetime = lifetime.resolve(unix_now())?;
            collection::put_collection(&mut s, dir, name, *public, lifetime)
        }
        StorageAction::Dictionary {
            class,
            out,
            max_bytes,
            samples,
        } => train_dictionary(class, out, *max_bytes, samples),
        StorageAction::Deliver {
            signer,
            target,
            file,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            deliver_cmd(&mut s, target.as_deref(), file.as_deref())
        }
        StorageAction::S3 {
            signer,
            bucket,
            listen,
            lifetime,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            serve_s3(&mut s, bucket, listen, lifetime)
        }
        StorageAction::Flush => home::hand(&["file", "flush"]),
        StorageAction::ToVolume { signer, target } => {
            home::to_volume(&Session::open(rpc_url, signer, 0)?, target)
        }
        StorageAction::Get {
            signer,
            target,
            out,
            grant,
        } => {
            // A file of a circle opens with the circle's keys; what does not
            // is an object of its own.
            if let (None, Some(name)) = (grant, target) {
                if parse_key(name).is_err() && home::is_home() && home::get(name, out)? {
                    println!("wrote {}", out.display());
                    return Ok(());
                }
            }
            let s = Session::open(rpc_url, signer, 0)?;
            let (object, key) = match grant {
                Some(path) => {
                    let (object, key) = open_granted(&s, path, target.as_deref())?;
                    (object, Some(key))
                }
                None => {
                    let target = target
                        .as_deref()
                        .ok_or("name the object, or give --grant")?;
                    let (cat, _) = s.load_catalog()?;
                    let t = resolve(&cat.view(), target)?;
                    let key = t.entry.as_ref().and_then(|e| s.key_of(e));
                    (t.object, key)
                }
            };
            let len = s.view_to_file(&object, key.as_ref(), out)?;
            println!("wrote {len} bytes to {}", out.display());
            Ok(())
        }
        StorageAction::Text {
            signer,
            target,
            from,
            lines,
            bof,
            armor,
            out,
            import,
            offline,
            expect,
            explain,
        } => {
            let s = Session::open(rpc_url, signer, 0)?;
            let expect = expect.as_deref().map(parse_key).transpose()?;
            if let Some(input) = import {
                let out = out.as_ref().ok_or("--import needs --out")?;
                let len = if *offline {
                    let expect = expect.ok_or("--offline needs --expect")?;
                    qr::text::import(&s, input, &qr::text::ImportCheck::Offline(expect), out)?
                } else {
                    let (cat, _) = s.load_catalog()?;
                    let view = cat.view();
                    let key_for = |object: &ObjectKey| {
                        view.entries
                            .values()
                            .find(|e| e.object == *object)
                            .and_then(|e| s.key_of(e))
                    };
                    let check = qr::text::ImportCheck::Online(&key_for);
                    qr::text::import(&s, input, &check, out)?
                };
                println!("{len} bytes to {}", out.display());
                return Ok(());
            }
            let target = target.as_deref().ok_or("name the object")?;
            let (cat, _) = s.load_catalog()?;
            let t = resolve(&cat.view(), target)?;
            if let Some(armor) = armor {
                return qr::text::print_armor(&s, &t.object, *armor, out.as_deref());
            }
            if *bof {
                return qr::text::print_text(&s, &t.object, out.as_deref());
            }
            if *explain {
                let key = t.entry.as_ref().and_then(|e| s.key_of(e));
                return qr::text::explain(&s, &t.object, key.as_ref());
            }
            let bytes = s.open_content(&t)?;
            let text = std::str::from_utf8(&bytes).map_err(|_| "the object is not UTF-8 text")?;
            let take = lines.map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
            let on_terminal = std::io::IsTerminal::is_terminal(&std::io::stdout());
            for line in text
                .lines()
                .skip(usize::try_from(*from).unwrap_or(usize::MAX))
                .take(take)
            {
                if on_terminal {
                    println!("{}", shown_line(line));
                } else {
                    println!("{line}");
                }
            }
            Ok(())
        }
        StorageAction::QrMeasure { channel, scenes } => {
            qr::camera::bench(channel.as_deref(), *scenes)
        }
        StorageAction::QrImport {
            signer,
            input,
            out,
            planes,
        } => {
            let s = Session::open(rpc_url, signer, 0)?;
            qr::film_import::import(&s, input, *planes, out)
        }
        StorageAction::Qr {
            signer,
            target,
            out_dir,
            play,
            single,
            out,
            from_text,
            text_out,
            repair,
            format,
            raster,
            planes,
            tiles,
            optical,
            self_contained,
            offline,
            expect,
            score,
            stack,
            broadcast,
        } => {
            if let Some(dir) = score {
                return match optical {
                    qr::Optical::Camera(c) => qr::camera::score(dir, *c),
                    qr::Optical::P0 | qr::Optical::P1(_) => qr::score(dir, *planes),
                };
            }
            let pres = qr::Presentation {
                format: *format,
                raster: *raster,
                planes: *planes,
                tiles: *tiles,
                optical: *optical,
                repair: *repair,
                self_contained: *self_contained,
            };
            let s = Session::open(rpc_url, signer, 0)?;
            let expect = expect.as_deref().map(parse_key).transpose()?;
            // Photos of glyphs become a frame stream first; from there on
            // they are read as any other.
            let mut photos = None;
            if let (Some(path), qr::Optical::Camera(camera)) = (play, optical) {
                std::fs::create_dir_all(&s.state_dir)
                    .map_err(|e| format!("{}: {e}", s.state_dir.display()))?;
                let read = s
                    .state_dir
                    .join(format!("camera-{}.budfrms", std::process::id()));
                let hint = expect.unwrap_or_default();
                let guard = qr::camera::transcribe(path, *camera, &hint, &read)?;
                photos = Some((read, guard));
            }
            let read = photos.as_ref().map(|(path, _)| path.clone());
            let play = if read.is_some() { &read } else { play };
            if let Some(input) = from_text {
                let dest = out.as_ref().ok_or("--from-text needs --out")?;
                let (commitment, frames) =
                    qr::text::frames_from_text(&s.state_dir, input, &pres, dest)?;
                println!(
                    "{frames} frames of {} in {}",
                    hex::encode(commitment),
                    dest.display()
                );
                return Ok(());
            }
            if let (Some(path), Some(text_out), true) = (play, text_out, *offline) {
                let expect = expect.ok_or("--offline needs --expect")?;
                let (frames, len) = qr::text::text_from_frames(
                    &s.state_dir,
                    path,
                    *planes,
                    &expect,
                    None,
                    text_out,
                )?;
                println!(
                    "{frames} frames read, {len} text bytes to {}",
                    text_out.display()
                );
                return Ok(());
            }
            if *offline {
                let path = play.as_ref().ok_or("--offline plays: give --play")?;
                let out = out.as_ref().ok_or("--play needs --out")?;
                let expect = expect.ok_or("--offline needs --expect")?;
                std::fs::create_dir_all(&s.state_dir)
                    .map_err(|e| format!("{}: {e}", s.state_dir.display()))?;
                let played = qr::play_offline(&s.state_dir, path, *planes, &expect, out)?;
                println!(
                    "{} frames read, {} object bytes, content to {}",
                    played.frames,
                    played.object_len,
                    out.display()
                );
                return Ok(());
            }
            let target = target.as_deref().ok_or("name the object")?;
            let (cat, _) = s.load_catalog()?;
            let t = resolve(&cat.view(), target)?;
            if expect.is_some_and(|e| e != t.object) {
                return Err(format!(
                    "{target} is {}, not the expected commitment",
                    hex::encode(t.object)
                ));
            }
            let film = stack.is_some()
                || !broadcast && !self_contained && text_out.is_none() && {
                    let (record, _) = s.record_of(&t.object)?;
                    record.codec == bud_codec::QRV
                };
            match (out_dir, play, single) {
                (Some(dir), None, None) if film => {
                    return s.draw_film(&t.object, stack.unwrap_or(1), dir);
                }
                (None, Some(path), None) if film && path.is_dir() => {
                    let out = out.as_ref().ok_or("--play needs --out")?;
                    return s.play_pictures(&t.object, path, out);
                }
                _ => {}
            }
            match (out_dir, play, single) {
                (Some(dir), None, None) => qr::render(&s, &t.object, dir, &pres),
                (None, None, Some(png)) => {
                    let object = s.fetch_bof(&t.object)?;
                    let picture = budlum_core::bud::single_frame::single_frame_png(&object)
                        .map_err(|e| e.to_string())?;
                    std::fs::write(png, &picture).map_err(|e| format!("{}: {e}", png.display()))?;
                    println!("one symbol in {}", png.display());
                    Ok(())
                }
                (None, Some(path), None) if text_out.is_some() => {
                    let text_out = text_out.as_ref().ok_or("--text-out")?;
                    let (record, _) = s.record_of(&t.object)?;
                    let (frames, len) = qr::text::text_from_frames(
                        &s.state_dir,
                        path,
                        *planes,
                        &t.object,
                        Some(&record),
                        text_out,
                    )?;
                    println!(
                        "{frames} frames read, {len} text bytes to {}",
                        text_out.display()
                    );
                    Ok(())
                }
                (None, Some(path), None) => {
                    let out = out.as_ref().ok_or("--play needs --out")?;
                    if path.is_file() && is_single_frame_png(path)? {
                        single_frame_play(&s, &t, path, out)
                    } else {
                        let key = t.entry.as_ref().and_then(|e| s.key_of(e));
                        qr::play(&s, &t.object, key.as_ref(), path, *planes, out)
                    }
                }
                _ => Err(
                    "give one of --out-dir (render), --single (one symbol) or --play (read back)"
                        .into(),
                ),
            }
        }
        StorageAction::Link {
            signer,
            target,
            resolve: by_link,
            scan,
            mark,
            out,
        } => {
            use budlum_core::bud::embed::{self, EmbeddedLink};
            let s = Session::open(rpc_url, signer, 0)?;
            let query = if *scan {
                let (luma, w, h) = read_pgm(Path::new(target))?;
                let link = embed::read_mark(&luma, w, h).map_err(|e| format!("{target}: {e}"))?;
                println!("link {}", hex::encode(link.to_bytes()));
                Some(hex::encode(link.to_bytes()))
            } else if *by_link {
                Some(target.clone())
            } else {
                None
            };
            if let Some(query) = query {
                let answer = s.call("bud_storageResolveLink", json!({ "link": query }))?;
                if answer.is_null() {
                    return Err("the link names no live public object".into());
                }
                println!("{answer:#}");
                return Ok(());
            }
            let (cat, _) = s.load_catalog()?;
            let t = resolve(&cat.view(), target)?;
            let link = EmbeddedLink::for_object(&t.object);
            if let (Some(preview), Some(out)) = (mark, out) {
                if !embed::MARK_OPEN {
                    return Err("the Embedded Link mark is not open".into());
                }
                // Only a live public object has a preview: the chain's own
                // answer for the link decides, so a sealed one is never marked.
                let named = s.call(
                    "bud_storageResolveLink",
                    json!({ "link": hex::encode(link.to_bytes()) }),
                )?;
                if named.is_null() {
                    return Err("only a live public object has a preview to mark".into());
                }
                let (mut luma, w, h) = read_pgm(preview)?;
                embed::embed_mark(&mut luma, w, h, &link)
                    .map_err(|e| format!("{}: {e}", preview.display()))?;
                write_pgm(out, &luma, w, h)?;
                println!("marked {}", out.display());
            }
            println!("link {}", hex::encode(link.to_bytes()));
            println!("text {}", link.to_text());
            Ok(())
        }
        StorageAction::Ls { signer } => {
            let s = Session::open(rpc_url, signer, 0)?;
            let (cat, head) = s.load_catalog()?;
            print_catalog(&cat.view(), head);
            Ok(())
        }
        StorageAction::Status { signer, target } => {
            let s = Session::open(rpc_url, signer, 0)?;
            let (cat, _) = s.load_catalog()?;
            let t = resolve(&cat.view(), target)?;
            status(&s, &t)
        }
        StorageAction::Price {
            file,
            bytes,
            sealed,
            lifetime,
        } => {
            let len = match (file, bytes) {
                (Some(f), _) => std::fs::metadata(f)
                    .map_err(|e| format!("{}: {e}", f.display()))?
                    .len(),
                (None, Some(n)) => *n,
                (None, None) => return Err("name a file or --bytes N".into()),
            };
            price(rpc_url, len, *sealed, lifetime.resolve(unix_now())?)
        }
        StorageAction::Scenes {
            signer,
            file,
            sealed,
            class,
            lifetime,
        } => {
            let mut s = Session::open(rpc_url, signer, 0)?;
            s.class = *class;
            film::scenes(&s, file, *sealed, lifetime.resolve(unix_now())?)
        }
        StorageAction::ChallengeReencode {
            signer,
            target,
            max_deposit,
        } => {
            let mut s = Session::open(rpc_url, signer, 600)?;
            let (cat, _) = s.load_catalog()?;
            let old = resolve(&cat.view(), target)?.object;
            let hash = s.send_bud(BudTx::ChallengeReencode {
                old,
                max_deposit: *max_deposit,
            })?;
            s.wait_included(&[hash])?;
            println!(
                "challenged the shorter encoding of {}; `status` shows the vote",
                hex::encode(old)
            );
            Ok(())
        }
        StorageAction::Renew {
            signer,
            target,
            lifetime,
        } => {
            if !lifetime.is_given() {
                return Err("name the time to add: --days, --hours, --epochs or --until".into());
            }
            let mut s = Session::open(rpc_url, signer, 600)?;
            let (cat, _) = s.load_catalog()?;
            let t = resolve(&cat.view(), target)?;
            let extra_epochs = s.plan(1, lifetime.resolve(unix_now())?)?.lifetime_epochs;
            // A map is renewed from the inside out: each map it stands on
            // first reaches its new end, its parts are extended with it.
            let answer = s.call(
                "bud_storageGetObject",
                json!({ "object": hex::encode(t.object) }),
            )?;
            let end = answer
                .get("expires_at_epoch")
                .and_then(Value::as_u64)
                .ok_or("the object is not live")?
                .saturating_add(extra_epochs);
            composite_put::renew_to(&mut s, &t.object, end, extra_epochs, 0)?;
            // What it is played with lives as long.
            let also = match &t.entry {
                Some(e) if e.kind == members::BATCH_KIND => {
                    collection::renewed_together(&s, &t.object)?
                }
                _ => sources::beneath(&cat.view(), &t.object),
            };
            for source in also {
                composite_put::renew_to(&mut s, &source, end, extra_epochs, 0)?;
            }
            println!("renewed {} by {extra_epochs} epochs", hex::encode(t.object));
            let sealed = t
                .entry
                .as_ref()
                .is_some_and(|e| e.visibility != EntryVisibility::Public);
            if sealed && home::is_home() {
                println!(
                    "its length and its owner show on the chain; `bud storage to-volume {target}` \
                     puts it where they do not"
                );
            }
            Ok(())
        }
        StorageAction::Delete {
            signer,
            target,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            let object = resolve(&s.load_catalog()?.0.view(), target)?.object;
            sources::free_dependents(&mut s, &object)?;
            delete(&mut s, target)
        }
        StorageAction::Rewrite {
            signer,
            target,
            alone,
            version_of,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            let view = s.load_catalog()?.0.view();
            let object = resolve(&view, target)?.object;
            let how = film::FilmHow {
                alone: *alone,
                version_of: match version_of {
                    Some(of) => Some(resolve(&view, of)?.object),
                    None => None,
                },
                // Not over what stands on it: a row of videos has an end.
                without: vec![object],
                raw: false,
            };
            let new = sources::rewrite(&mut s, &object, how)?;
            println!("object: {}", hex::encode(new));
            Ok(())
        }
        StorageAction::Rollback {
            signer,
            object,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            sources::rollback(&mut s, object)
        }
        StorageAction::Keep {
            signer,
            now,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            sources::keep(&mut s, *now)
        }
        StorageAction::Grant {
            signer,
            target,
            to,
            once,
            until,
            note,
            out,
            wait_secs,
        } => {
            // Another circle is named, not a key: the file is shared there.
            if hex::decode(to.trim_start_matches("0x")).is_err() && home::is_home() {
                return home::hand(&["file", "grant", target, "--to", to]);
            }
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            let target = sources::whole(&mut s, target)?;
            let req = GrantArgs {
                target: &target,
                to,
                once: *once,
                until: *until,
                note,
                out: out.as_deref(),
            };
            grant(&mut s, &req)
        }
        StorageAction::Revoke {
            signer,
            grant_tag,
            to,
            wait_secs,
        } => {
            if let Some(to) = to {
                return home::hand(&["file", "revoke", grant_tag, "--to", to]);
            }
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            revoke(&mut s, grant_tag)
        }
        StorageAction::Publish {
            signer,
            target,
            lifetime,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            let lifetime = lifetime.resolve(unix_now())?;
            change_visibility(&mut s, target, lifetime, EntryVisibility::Public)
        }
        StorageAction::Reseal {
            signer,
            target,
            lifetime,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            let lifetime = lifetime.resolve(unix_now())?;
            change_visibility(&mut s, target, lifetime, EntryVisibility::Sealed)
        }
        StorageAction::Sell {
            signer,
            target,
            price,
            bond,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            let target = sources::whole(&mut s, target)?;
            sell(&mut s, &target, *price, bond.unwrap_or(*price))
        }
        StorageAction::Buy {
            signer,
            listing,
            ticket,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            buy(&mut s, listing, ticket)
        }
        StorageAction::Answer {
            signer,
            listing,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            answer(&mut s, listing)
        }
        StorageAction::Unlock {
            signer,
            ticket,
            out,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            unlock(&mut s, ticket, out)
        }
        StorageAction::CloseSale {
            signer,
            sale,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            let sale = parse_key(sale)?;
            let hash = s.send_bud(BudTx::CloseSale { sale })?;
            s.wait_included(&[hash])?;
            println!("closed {}", hex::encode(sale));
            Ok(())
        }
        StorageAction::ReceiveKey { signer } => {
            let s = Session::open(rpc_url, signer, 0)?;
            let pair = s
                .root
                .receive_key()
                .map_err(|e| format!("receive key: {e}"))?;
            println!("{}", hex::encode(pair.public_key()));
            Ok(())
        }
    }
}

/// How long an upload or a renewal pays for: one of `--days`, `--hours`,
/// `--epochs` or `--until`. Without any, an upload pays for 30 days.
#[derive(clap::Args, Clone, Debug, Default)]
#[group(multiple = false)]
pub(super) struct LifetimeArgs {
    /// Days paid for (default 30).
    #[arg(long)]
    days: Option<u64>,
    /// Hours paid for, rounded up to whole epochs.
    #[arg(long)]
    hours: Option<u64>,
    /// Epochs paid for.
    #[arg(long)]
    epochs: Option<u64>,
    /// Paid until this moment: unix seconds, a date (`2027-03-01`) or a
    /// UTC time (`2027-03-01T12:00:00Z`), rounded up to whole epochs.
    #[arg(long)]
    until: Option<String>,
}

/// Days an upload pays for when no lifetime is named.
const DEFAULT_DAYS: u64 = 30;

impl LifetimeArgs {
    /// Whether a lifetime was named at all.
    const fn is_given(&self) -> bool {
        self.days.is_some() || self.hours.is_some() || self.epochs.is_some() || self.until.is_some()
    }

    /// The lifetime these flags name, at unix time `now`.
    fn resolve(&self, now: u64) -> Result<Lifetime, String> {
        if let Some(epochs) = self.epochs {
            return Ok(Lifetime::Epochs(epochs.max(1)));
        }
        if let Some(hours) = self.hours {
            return Ok(Lifetime::Secs(hours.max(1).saturating_mul(3_600)));
        }
        if let Some(until) = &self.until {
            let at = parse_moment(until)?;
            if at <= now {
                return Err(format!("--until {until} is not in the future"));
            }
            return Ok(Lifetime::Secs(at - now));
        }
        Ok(Lifetime::Days(self.days.unwrap_or(DEFAULT_DAYS).max(1)))
    }
}

/// A lifetime as the plan request names it; the chain rounds days and
/// seconds up to whole epochs of its own length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lifetime {
    Epochs(u64),
    Days(u64),
    Secs(u64),
}

impl Lifetime {
    /// The plan request field and its value.
    const fn request_field(self) -> (&'static str, u64) {
        match self {
            Self::Epochs(n) => ("lifetime_epochs", n),
            Self::Days(n) => ("lifetime_days", n),
            Self::Secs(n) => ("lifetime_secs", n),
        }
    }

    /// The epochs this lifetime is on the chain `chain_id`, counted here: the
    /// chain knows no longest lifetime and charges what the wallet signed.
    fn epochs_on(self, chain_id: u64) -> u64 {
        let epoch_secs = budlum_core::core::chain_config::epoch_seconds_for_chain_id(chain_id);
        let chain = budlum_core::bud::params::BudParams::TESTNET.with_epoch_secs(epoch_secs);
        match self {
            Self::Epochs(n) => n,
            Self::Days(n) => chain.epochs_for(n.saturating_mul(86_400)),
            Self::Secs(n) => chain.epochs_for(n),
        }
    }

    /// Refuse a plan whose lifetime is not the one asked for.
    ///
    /// # Errors
    ///
    /// The two lifetimes, or a missing `--signing-chain-id`.
    pub(super) fn check_planned(self, planned: u64) -> Result<(), String> {
        let asked = match self {
            Self::Epochs(n) => n,
            Self::Days(_) | Self::Secs(_) => self.epochs_on(super::requested_chain_id()?),
        };
        if planned != asked {
            return Err(format!(
                "the node plans {planned} epochs for a lifetime of {asked}: nothing signed"
            ));
        }
        Ok(())
    }
}

/// One on-chain step of `bud party`: each a transaction this wallet signs,
/// waited for until it is in a block.
pub(super) enum PartyStep {
    /// Register the record of a session's heads, paid for `days`.
    Register {
        /// The session.
        session: [u8; 32],
        /// The parties, sorted.
        parties: Vec<[u8; 32]>,
        /// One head a party, in party order.
        heads: Vec<budlum_core::bud::party::chain::PartyHead>,
        /// Paid lifetime in days.
        days: u64,
    },
    /// Confirm a record.
    Confirm([u8; 32]),
    /// Mint an NFT over a confirmed record and bind it.
    Mint([u8; 32]),
    /// Take this wallet's confirmation and NFT off a record.
    Leave([u8; 32]),
    /// Extend a record by `days`.
    Renew {
        /// The record.
        record: [u8; 32],
        /// Days added.
        days: u64,
    },
    /// Take this wallet's NFT off a record.
    Unbind([u8; 32]),
}

/// Run one on-chain `bud party` step signed by `signer`.
pub(super) fn party_step(rpc_url: &str, signer: &V5Signer, step: PartyStep) -> Result<(), String> {
    let mut s = Session::open(rpc_url, signer, 0)?;
    match step {
        PartyStep::Register {
            session,
            parties,
            heads,
            days,
        } => {
            let lifetime_epochs = s.plan(1, Lifetime::Days(days))?.lifetime_epochs;
            let key = budlum_core::bud::registry::party_record_key(&session, &parties, &heads);
            let hash = s.send_bud(BudTx::RegisterPartyRecord {
                session_id: session,
                parties,
                heads,
                lifetime_epochs,
            })?;
            s.wait_included(&[hash])?;
            println!(
                "record {} registered; every other party confirms it",
                hex::encode(key)
            );
        }
        PartyStep::Confirm(record) => {
            let hash = s.send_bud(BudTx::ConfirmPartyRecord { record })?;
            s.wait_included(&[hash])?;
            println!("record {} confirmed", hex::encode(record));
        }
        PartyStep::Mint(record) => {
            // The record key is the sealed metadata commitment: the record
            // names heads, not one content.
            let data = bincode::serialize(&NftMintData {
                object: record,
                meta: NftMeta::Sealed {
                    meta_commitment: record,
                },
            })
            .map_err(|e| e.to_string())?;
            let before = s.nfts_over(&record)?;
            let hash = s.send(TransactionType::NftMint, data)?;
            s.wait_included(&[hash])?;
            let id = s
                .nfts_over(&record)?
                .into_iter()
                .find(|id| !before.contains(id))
                .ok_or("the mint left no NFT over the record")?;
            let hash = s.send_bud(BudTx::BindPartyNft {
                nft: derive_bud_nft_id(id),
                record,
            })?;
            s.wait_included(&[hash])?;
            println!("minted NFT {id} over record {}", hex::encode(record));
        }
        PartyStep::Leave(record) => {
            let hash = s.send_bud(BudTx::LeavePartyRecord { record })?;
            s.wait_included(&[hash])?;
            println!("left record {}", hex::encode(record));
        }
        PartyStep::Renew { record, days } => {
            let extra_epochs = s.plan(1, Lifetime::Days(days))?.lifetime_epochs;
            let hash = s.send_bud(BudTx::RenewPartyRecord {
                record,
                extra_epochs,
            })?;
            s.wait_included(&[hash])?;
            println!(
                "record {} renewed by {extra_epochs} epochs",
                hex::encode(record)
            );
        }
        PartyStep::Unbind(record) => {
            let me = s.address_hex();
            let answer = s.call(
                "bud_storageGetPartyRecords",
                json!({ "record": hex::encode(record) }),
            )?;
            let nft = answer
                .get("records")
                .and_then(Value::as_array)
                .and_then(|records| records.first())
                .and_then(|r| r.get("nfts"))
                .and_then(Value::as_array)
                .and_then(|nfts| {
                    nfts.iter()
                        .find(|n| n.get("holder").and_then(Value::as_str) == Some(me.as_str()))
                })
                .and_then(|n| n.get("nft_id").and_then(Value::as_str))
                .ok_or("this wallet bound no NFT to the record")?;
            let nft = super::hex32(nft, "the bound NFT id")?;
            let hash = s.send_bud(BudTx::UnbindPartyNft { nft })?;
            s.wait_included(&[hash])?;
            println!(
                "NFT {} unbound from record {}",
                hex::encode(nft),
                hex::encode(record)
            );
        }
    }
    Ok(())
}

/// What `bud party promote` uploads and to whom it grants it.
pub(super) struct Promotion<'a> {
    /// The session.
    pub session: [u8; 32],
    /// The session's sealed archive, every link byte for byte.
    pub archive: &'a [u8],
    /// Paid lifetime in days.
    pub days: u64,
    /// The other parties and each one's wallet receive key: a grant each.
    pub grants: &'a [([u8; 32], String)],
}

/// `bud party promote`: the session's archive as an ordinary sealed object
/// (an upload like any other, parts and a map past the object ceiling); the
/// wallet's party NFT over the session's record moves to it; and, when
/// asked, every other party gets a grant to read it back. Returns the
/// object.
pub(super) fn promote(
    rpc_url: &str,
    signer: &V5Signer,
    p: &Promotion<'_>,
) -> Result<ObjectKey, String> {
    let mut s = Session::open(rpc_url, signer, 600)?;
    let name = format!("party-{}", hex::encode(p.session));
    if s.load_catalog()?
        .0
        .view()
        .entries
        .values()
        .any(|e| e.name == name)
    {
        return Err(format!(
            "the wallet already holds {name}: the session was promoted"
        ));
    }
    let path = s.state_dir.join(format!("{name}.archive"));
    write_private(&path, p.archive)?;
    let how = PutHow {
        public: false,
        lifetime: Lifetime::Days(p.days),
        mint: false,
        dictionary: None,
    };
    let uploaded = put(
        &mut s,
        &path,
        &how,
        &name,
        "application/x-bud-party-archive",
    );
    let _ = std::fs::remove_file(&path);
    uploaded?;
    let (mut cat, head) = s.load_catalog()?;
    let mut entry = cat
        .view()
        .entries
        .values()
        .find(|e| e.name == name)
        .cloned()
        .ok_or("the catalog does not list the uploaded archive")?;
    let object = entry.object;

    // The party NFT this wallet bound to a record of the session moves to
    // the object: unbound from the record, then bound like any NFT.
    let me = s.address_hex();
    let records = s.call("bud_storageGetPartyRecords", json!({ "address": me }))?;
    let session_hex = hex::encode(p.session);
    let party_nft = records
        .get("records")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|r| r.get("session").and_then(Value::as_str) == Some(session_hex.as_str()))
        .filter_map(|r| r.get("nfts").and_then(Value::as_array))
        .flatten()
        .find(|n| n.get("holder").and_then(Value::as_str) == Some(me.as_str()))
        .and_then(|n| n.get("nft_id").and_then(Value::as_str))
        .map(|text| super::hex32(text, "the party NFT id"))
        .transpose()?;
    if let Some(nft) = party_nft {
        let hash = s.send_bud(BudTx::UnbindPartyNft { nft })?;
        s.wait_included(&[hash])?;
        let hash = s.send_bud(BudTx::BindNft { nft, object })?;
        s.wait_included(&[hash])?;
        let id = s
            .nfts_over(&object)?
            .into_iter()
            .find(|id| derive_bud_nft_id(*id) == nft)
            .ok_or("the party NFT did not move to the object")?;
        entry.nft = Some(id);
        cat.append(
            s.device,
            CatalogOp::Move {
                from: object,
                to: entry,
            },
        )
        .map_err(|e| e.to_string())?;
        let mut pending = Vec::new();
        let prepared = s.commit_catalog(&cat, head, &mut pending)?;
        s.wait_included(&pending)?;
        s.finish_catalog(&prepared, head)?;
        println!("party NFT {id} moved to {}", hex::encode(object));
    }

    let target = hex::encode(object);
    for (party, receive_key) in p.grants {
        let note = format!("party {}", hex::encode(party));
        grant(
            &mut s,
            &GrantArgs {
                target: &target,
                to: receive_key,
                once: false,
                until: None,
                note: &note,
                out: None,
            },
        )?;
    }
    Ok(object)
}

/// `bud bns publish-site`: the site at `root` as public objects and a
/// manifest the name points at.
pub(super) fn publish_site(
    rpc_url: &str,
    signer: &V5Signer,
    req: &SiteRequest<'_>,
) -> Result<(), String> {
    let mut s = Session::open(rpc_url, signer, req.wait_secs)?;
    let lifetime = req.lifetime.resolve(unix_now())?;
    site::run_publish(
        &mut s,
        req.name,
        req.root,
        lifetime,
        req.csp.clone(),
        req.prune,
    )
}

/// What `bud bns publish-site` was asked for.
pub(super) struct SiteRequest<'a> {
    pub(super) name: &'a str,
    pub(super) root: &'a Path,
    pub(super) lifetime: &'a LifetimeArgs,
    pub(super) csp: Option<String>,
    pub(super) prune: bool,
    pub(super) wait_secs: u64,
}

/// `bud bns renew-site`: every object of the site to one new end.
pub(super) fn renew_site(
    rpc_url: &str,
    signer: &V5Signer,
    name: &str,
    lifetime: &LifetimeArgs,
) -> Result<(), String> {
    if !lifetime.is_given() {
        return Err("name the time to add: --days, --hours, --epochs or --until".into());
    }
    let mut s = Session::open(rpc_url, signer, 600)?;
    site::run_renew(&mut s, name, lifetime.resolve(unix_now())?)
}

/// `bud bns site-status`: each object of a site and when the first lapses.
pub(super) fn site_status(rpc_url: &str, name: &str) -> Result<(), String> {
    site::run_status(rpc_url, name)
}

/// Seconds since the unix epoch on this machine.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Unix seconds of `text`: a plain number of seconds, a date `YYYY-MM-DD`
/// (midnight UTC) or `YYYY-MM-DDTHH:MM[:SS][Z]` in UTC.
fn parse_moment(text: &str) -> Result<u64, String> {
    let bad = || format!("`{text}` is not unix seconds, YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ");
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return text.parse().map_err(|_| bad());
    }
    let text = text.strip_suffix('Z').unwrap_or(text);
    let (date, time) = text.split_once(['T', ' ']).unwrap_or((text, "00:00:00"));
    let mut d = date.splitn(3, '-').map(str::parse::<u64>);
    let (Some(Ok(year)), Some(Ok(month)), Some(Ok(day))) = (d.next(), d.next(), d.next()) else {
        return Err(bad());
    };
    let mut t = time.splitn(3, ':').map(str::parse::<u64>);
    let hour = t.next().ok_or_else(bad)?.map_err(|_| bad())?;
    let minute = t.next().ok_or_else(bad)?.map_err(|_| bad())?;
    let second = t.next().transpose().map_err(|_| bad())?.unwrap_or(0);
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(bad());
    }
    // Days from 1970-01-01 to the civil date (proleptic Gregorian).
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// What is left of a lifetime paid through epoch `expires_at`, at epoch
/// `epoch` and unix time `now`: in epochs, in hours and as the UTC moment
/// it ends.
fn remaining_time(expires_at: u64, epoch: u64, epoch_secs: u64, now: u64) -> Value {
    let epochs = expires_at.saturating_add(1).saturating_sub(epoch);
    let secs = epochs.saturating_mul(epoch_secs);
    json!({
        "epochs": epochs,
        "hours": secs / 3_600,
        "ends_at": format_moment(now.saturating_add(secs)),
    })
}

/// `unix` seconds as `YYYY-MM-DDTHH:MM:SSZ`.
fn format_moment(unix: u64) -> String {
    let days = unix / 86_400;
    let rest = unix % 86_400;
    // Civil date of a day count from 1970-01-01 (proleptic Gregorian).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// A `bud_storagePlan` answer: the plan and the chain's limits it carries.
fn parse_plan(v: &Value) -> Result<(Plan, BudLimits), String> {
    let limits: BudLimits = v
        .get("limits")
        .cloned()
        .ok_or("bud_storagePlan answered no `limits`: the node predates chain limits")
        .and_then(|l| {
            serde_json::from_value(l).map_err(|_| "bud_storagePlan answered unreadable `limits`")
        })?;
    let num = |field: &str| -> Result<u64, String> {
        v.get(field)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("bud_storagePlan answered no `{field}`"))
    };
    let plan = Plan {
        registrable: v
            .get("registrable")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        space: client::space_from_plan(v).map_err(|e| e.to_string())?,
        lifetime_epochs: num("lifetime_epochs")?,
        epoch: num("epoch")?,
        epochs_per_day: num("epochs_per_day")?.max(1),
        min_lifetime_epochs: num("min_lifetime_epochs")?,
        epoch_secs: num("epoch_secs")?.max(1),
        fee_atoms: v
            .pointer("/standalone/fee_atoms")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        full_holders: num("full_holders")?,
        needed_holders: num("needed_holders")?,
    };
    Ok((plan, limits))
}

fn parse_stack(raw: &str) -> Result<u8, String> {
    raw.parse()
        .ok()
        .filter(|n| [1, 3, 6, 9, 24].contains(n))
        .ok_or_else(|| "one of: 1, 3, 6, 9, 24".to_owned())
}

/// `--armor`: b94, z85 or b32768.
fn parse_armor(raw: &str) -> Result<Armor, String> {
    Armor::by_name(raw).ok_or_else(|| "one of: b94, z85, b32768".to_owned())
}

fn parse_class(raw: &str) -> Result<Durability, String> {
    Durability::by_name(raw).ok_or_else(|| "one of: kale, denge, yalin".to_owned())
}

/// `bud storage price`: one plan, printed; nothing is sent.
fn price(rpc_url: &str, len: u64, sealed: bool, lifetime: Lifetime) -> Result<(), String> {
    let object_len = if sealed {
        budlum_core::bud::composite::sealed_object_bound(len)
    } else {
        budlum_core::bud::composite::public_object_bound(len)
    };
    let mut request = json!({ "object_len": object_len, "content_len": len, "sealed": sealed });
    let (field, value) = lifetime.request_field();
    if let Some(map) = request.as_object_mut() {
        map.insert(field.to_string(), json!(value));
    }
    let answer = rpc_call(rpc_url, "bud_storagePlan", json!([request]))?;
    let (plan, limits) = parse_plan(&answer)?;
    let capacity = answer
        .get("capacity_left_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let days = plan.lifetime_epochs.saturating_mul(plan.epoch_secs) / 86_400;
    println!(
        "{len} bytes {} for {} epochs (about {days} days)",
        if sealed { "sealed" } else { "in the open" },
        plan.lifetime_epochs
    );
    match answer.get("composite").filter(|c| !c.is_null()) {
        Some(c) => println!(
            "longer than one object ({} bytes): {} parts under {} level(s) of maps, fee {} atoms",
            limits.max_object_bytes,
            c.get("parts").and_then(Value::as_u64).unwrap_or(0),
            c.get("levels").and_then(Value::as_u64).unwrap_or(0),
            c.get("fee_atoms").and_then(Value::as_u64).unwrap_or(0)
        ),
        None => println!(
            "one object of at most {object_len} bytes: {} physical bytes, fee {} atoms",
            answer
                .pointer("/standalone/user_physical_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            plan.fee_atoms
        ),
    }
    for class in answer
        .get("classes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let read = |field: &str| class.get(field).and_then(Value::as_u64).unwrap_or(0);
        let name = class
            .get("class")
            .cloned()
            .and_then(|c| serde_json::from_value::<Durability>(c).ok())
            .map_or("?", Durability::name);
        println!(
            "  --class {name}: {} holders may vanish, {} physical bytes, fee {} atoms",
            read("fault_tolerance"),
            read("user_physical_bytes"),
            read("fee_atoms")
        );
    }
    let read = |field: &str| answer.get(field).and_then(Value::as_u64).unwrap_or(0);
    let (full, times) = (read("utilization_ppm"), read("price_x100").max(100));
    println!(
        "the network is {}.{} % full; this epoch's price is {}.{:02} times the listed one",
        full / 10_000,
        full / 1_000 % 10,
        times / 100,
        times % 100
    );
    check_lifetime(&plan)?;
    println!(
        "the network takes {capacity} more object bytes; {} of {} Full custodians a \
         registration needs",
        plan.full_holders, plan.needed_holders
    );
    Ok(())
}

/// Refuse a lifetime the chain would refuse, naming its floor.
fn check_lifetime(plan: &Plan) -> Result<(), String> {
    if plan.lifetime_epochs < plan.min_lifetime_epochs {
        return Err(format!(
            "a lifetime of {} epochs is below the chain's floor of {} epochs ({} minutes): \
             pay for longer",
            plan.lifetime_epochs,
            plan.min_lifetime_epochs,
            plan.min_lifetime_epochs
                .saturating_mul(plan.epoch_secs)
                .div_ceil(60)
        ));
    }
    Ok(())
}

/// What `bud_storagePlan` answers, the fields a command reads.
struct Plan {
    registrable: bool,
    /// How a record registered now is coded.
    space: SpacePlan,
    lifetime_epochs: u64,
    epoch: u64,
    epochs_per_day: u64,
    /// The shortest lifetime the chain admits.
    min_lifetime_epochs: u64,
    /// Seconds per epoch on this chain.
    epoch_secs: u64,
    fee_atoms: u64,
    full_holders: u64,
    needed_holders: u64,
}

/// An object a command names, and its catalog entry when the wallet has one.
#[derive(Debug)]
struct Target {
    object: ObjectKey,
    entry: Option<CatalogEntry>,
}

/// How long a delivery waits for placements, whether it said so, and the
/// holders that took nothing in [`PUSH_TRIES`] tries: they are asked once per
/// share after that, and get what they miss from the other holders.
struct Wait {
    deadline: Instant,
    told: bool,
}

impl Wait {
    fn until(deadline: Instant) -> Self {
        Self {
            deadline,
            told: false,
        }
    }
}

/// Merge the catalog version this machine sealed last into `cat`, the one
/// read at `head`. Two devices that write over the same version leave the
/// chain pointing at one of the two; the other still stands as an object of
/// this wallet, and its entries (and the origins that revoke its grants)
/// come back here. A version that is not `live` on the chain never landed,
/// or was replaced by one that carries it, and adds nothing.
fn merge_standing(
    cat: &mut Catalog,
    head: Option<ObjectKey>,
    (object, key): &(Object, ObjectKey),
    root: &DataRoot,
    live: &dyn Fn(&ObjectKey) -> Result<bool, String>,
) -> Result<(), String> {
    if head == Some(*key) || !live(key)? {
        return Ok(());
    }
    let (ours, _) = Catalog::open(object, root).map_err(|e| format!("catalog: {e}"))?;
    cat.merge(&ours);
    Ok(())
}

/// A file removed when this goes out of scope, unless kept.
struct TempFile(Option<PathBuf>);

impl TempFile {
    fn new(path: &Path) -> Self {
        Self(Some(path.to_path_buf()))
    }

    fn keep(mut self) {
        self.0 = None;
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// The most objects open inside one another in one view. The chain admits maps
/// three deep over plain content, or a derivative over its base, and a row of
/// QR videos 64 long; the rest is room.
const MAX_VIEW_NESTING: u8 = 72;

/// How many objects a view is inside of. A node's record, or a container
/// lying beside a played one, can name an object as its own base, and the
/// check of the base's content comes only after the base was viewed.
#[derive(Clone, Default)]
struct Nesting(Arc<AtomicU8>);

/// One object open in a [`Nesting`], closed when dropped.
struct Nested(Nesting);

impl Nesting {
    fn enter(&self) -> Result<Nested, String> {
        let open = self.0.fetch_add(1, Ordering::Relaxed);
        if open >= MAX_VIEW_NESTING {
            self.0.fetch_sub(1, Ordering::Relaxed);
            return Err(format!(
                "more than {MAX_VIEW_NESTING} objects stand on one another: no chain admits that"
            ));
        }
        Ok(Nested(self.clone()))
    }
}

impl Drop for Nested {
    fn drop(&mut self) {
        self.0 .0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// One invocation: the wallet, its Data Root, the node and the nonce run.
struct Session {
    rpc: String,
    key: WalletKey,
    root: DataRoot,
    device: u32,
    state_dir: PathBuf,
    fee: Option<u64>,
    /// The durability class this run stores under.
    class: Durability,
    /// How this run pads what it seals.
    padding: Padding,
    /// Parity segments this run adds to every group of an upload.
    outer: Option<u8>,
    next_nonce: Option<u64>,
    wait: Duration,
    /// The chain's limits, read from the first plan this run asks for: a
    /// client codes within what the chain admits, never a built-in set.
    limits: std::cell::OnceCell<BudLimits>,
    /// The directory a played container sits in: a base's container there
    /// is read before the network.
    local: std::cell::RefCell<Option<PathBuf>>,
    /// The objects the view in progress is inside of.
    nesting: Nesting,
    /// The pace every `bud_storage*` call and push of this run keeps.
    pace: Pace,
    /// What this run asks of the QR video machine.
    film: film::FilmHow,
    /// The machine, looked for once.
    machine: std::cell::OnceCell<Option<budlum_core::bud::film_process::Machine>>,
    /// What the chain lets a QR video lean on, from the first plan.
    refs: std::cell::OnceCell<budlum_core::bud::params::RefParams>,
    /// How many videos deep the running view is.
    playing: std::cell::Cell<usize>,
}

impl Session {
    fn open(rpc_url: &str, signer: &V5Signer, wait_secs: u64) -> Result<Self, String> {
        let (key, entropy) = open_key_entropy(&signer.key_file, signer.password_file.as_deref())?;
        let root = DataRoot::from_seed(&entropy);
        let mut state = signer.key_file.clone().into_os_string();
        state.push(".storage");
        let state_dir = PathBuf::from(state);
        let device = load_device(&state_dir)?;
        Ok(Self {
            rpc: rpc_url.to_owned(),
            key,
            root,
            device,
            state_dir,
            fee: signer.fee,
            class: Durability::Kale,
            padding: Padding::Padme,
            outer: None,
            next_nonce: None,
            wait: Duration::from_secs(wait_secs),
            limits: std::cell::OnceCell::new(),
            local: std::cell::RefCell::new(None),
            nesting: Nesting::default(),
            pace: Pace::new(CALLS_PER_SEC),
            film: film::FilmHow::default(),
            machine: std::cell::OnceCell::new(),
            refs: std::cell::OnceCell::new(),
            playing: std::cell::Cell::new(0),
        })
    }

    /// Call a `bud_storage*` method: its one parameter is a JSON object.
    /// Every call of this run waits its turn on one [`Pace`], so a view of
    /// many pages stays inside the door's budget for one address.
    fn call(&self, method: &str, request: Value) -> Result<Value, String> {
        self.pace.wait();
        rpc_call(&self.rpc, method, json!([request]))
    }

    fn address_hex(&self) -> String {
        hex::encode(self.key.address().0)
    }

    /// The nonce the next transaction of this run is sent with.
    fn nonce(&self) -> Result<u64, String> {
        if let Some(n) = self.next_nonce {
            return Ok(n);
        }
        let value = rpc_call(
            &self.rpc,
            "bud_getNonce",
            json!([self.key.address().to_hex()]),
        )?;
        parse_rpc_u64(&value, "bud_getNonce")
    }

    /// Sign and send a transaction of `tx_type` carrying `data`, at the next
    /// nonce of this run.
    fn send(&mut self, tx_type: TransactionType, data: Vec<u8>) -> Result<String, String> {
        let nonce = self.nonce()?;
        let mut tx = v5_template(tx_type, 0, self.fee);
        tx.data = data;
        let hash = send_v5_hash(&self.rpc, &self.key, tx, Some(nonce))?;
        self.next_nonce = Some(nonce.saturating_add(1));
        Ok(hash)
    }

    fn send_bud(&mut self, tx: BudTx) -> Result<String, String> {
        self.send(TransactionType::Bud(Box::new(tx)), Vec::new())
    }

    /// Wait until every transaction of `hashes` is in a block.
    fn wait_included(&self, hashes: &[String]) -> Result<(), String> {
        let deadline = Instant::now() + self.wait.max(Duration::from_secs(60));
        for hash in hashes {
            loop {
                let receipt = rpc_call(
                    &self.rpc,
                    "bud_getTransactionReceipt",
                    json!([hash.as_str()]),
                )?;
                if !receipt.is_null() {
                    break;
                }
                if Instant::now() > deadline {
                    return Err(format!(
                        "transaction {hash} is not in a block yet; the chain refused it or \
                         is slow (check it with `bud_txPrecheck`)"
                    ));
                }
                std::thread::sleep(POLL);
            }
        }
        Ok(())
    }

    /// The chain's limits: those of the first plan of this run, asked for
    /// here when no command asked yet.
    fn limits(&self) -> Result<&BudLimits, String> {
        if self.limits.get().is_none() {
            self.plan(1, Lifetime::Epochs(1))?;
        }
        self.limits
            .get()
            .ok_or_else(|| String::from("bud_storagePlan answered no `limits`"))
    }

    fn plan(&self, object_len: u64, lifetime: Lifetime) -> Result<Plan, String> {
        let mut request = json!({ "object_len": object_len.max(1) });
        let (field, value) = lifetime.request_field();
        if let Some(map) = request.as_object_mut() {
            map.insert(field.to_string(), json!(value));
            map.insert("class".to_owned(), json!(self.class.name()));
        }
        let answer = self.call("bud_storagePlan", request)?;
        let (plan, limits) = parse_plan(&answer)?;
        lifetime.check_planned(plan.lifetime_epochs)?;
        let _ = self.limits.set(limits);
        if let Some(refs) = answer
            .get("refs")
            .and_then(|r| serde_json::from_value(r.clone()).ok())
        {
            let _ = self.refs.set(refs);
        }
        Ok(plan)
    }

    /// The wallet catalog the chain points at with what this machine wrote
    /// and another device's version left out, and the object pointed at. A
    /// wallet that never wrote one starts empty.
    fn load_catalog(&self) -> Result<(Catalog, Option<ObjectKey>), String> {
        let (mut cat, head) = self.pointed_catalog()?;
        // The copy kept here only adds to what the chain points at: one that
        // does not read is said and left.
        let local = self.local_catalog().unwrap_or_else(|e| {
            eprintln!("note: the catalog copy kept here does not read: {e}");
            None
        });
        if let Some(local) = local {
            merge_standing(&mut cat, head, &local, &self.root, &|key| {
                let answer = self.call(
                    "bud_storageGetObject",
                    json!({ "object": hex::encode(key) }),
                )?;
                Ok(answer.get("status").and_then(Value::as_str) == Some("live"))
            })?;
        }
        Ok((cat, head))
    }

    /// The wallet catalog the chain points at, and that version's object.
    fn pointed_catalog(&self) -> Result<(Catalog, Option<ObjectKey>), String> {
        let ptr = self.call(
            "bud_storageGetCatalog",
            json!({ "tag": hex::encode(self.root.catalog_tag()) }),
        )?;
        let Some(raw) = ptr.get("object").and_then(Value::as_str) else {
            return Ok((Catalog::new(), None));
        };
        let head = parse_key(raw)?;
        match self.open_with(&head, Some(&self.root.catalog_key())) {
            Ok(bytes) => {
                let cat = Catalog::decode(&bytes).map_err(|e| format!("catalog: {e}"))?;
                Ok((cat, Some(head)))
            }
            Err(fetch_err) => {
                // This machine sealed the version the chain points at and
                // its delivery was cut short: read the sealed copy it kept.
                match self.local_catalog()? {
                    Some((object, key)) if key == head => {
                        let (cat, _) = Catalog::open(&object, &self.root)
                            .map_err(|e| format!("catalog: {e}"))?;
                        Ok((cat, Some(head)))
                    }
                    _ => Err(format!(
                        "the wallet catalog {} does not download yet ({fetch_err}); \
                         if this machine wrote it, run `bud storage deliver`",
                        hex::encode(head)
                    )),
                }
            }
        }
    }

    /// The last catalog version this machine sealed, and its commitment.
    fn local_catalog(&self) -> Result<Option<(Object, ObjectKey)>, String> {
        let path = self.state_dir.join("catalog.bof");
        let Ok(raw) = std::fs::read(&path) else {
            return Ok(None);
        };
        let mut meter = Meter::for_object((raw.len() as u64).saturating_mul(8) + (1 << 20));
        let object =
            Object::decode(&raw, &mut meter).map_err(|e| format!("{}: {e:?}", path.display()))?;
        let profile = budlum_core::bud::limits::Profile::P0;
        let key = commit_object(&raw, &profile).ok_or("the local catalog does not commit")?;
        Ok(Some((object, key)))
    }

    /// Seal `cat` as the next catalog version over `prev`, keep a sealed
    /// copy, register it and point the chain at it. Returns what to deliver.
    fn commit_catalog(
        &mut self,
        cat: &Catalog,
        prev: Option<ObjectKey>,
        pending: &mut Vec<String>,
    ) -> Result<PreparedUpload, String> {
        let object = cat
            .seal(&self.root, fresh_sealed_salt(), prev)
            .map_err(|e| format!("catalog: {e}"))?;
        let encoded = object.encode().map_err(|e| format!("catalog: {e:?}"))?;
        let plan = self.plan(encoded.len() as u64, Lifetime::Days(CATALOG_DAYS))?;
        let prepared =
            client::prepare_sealed(&object, plan.space).map_err(|e| format!("catalog: {e}"))?;
        write_private(&self.state_dir.join("catalog.bof"), &encoded)?;
        pending.push(self.send_bud(BudTx::RegisterObject {
            record: prepared.record.clone(),
            lifetime_epochs: plan.lifetime_epochs,
            gateway: None,
            max_fee: Some(fee_bound(plan.fee_atoms)),
            ticket: None,
        })?);
        pending.push(self.send_bud(BudTx::SetCatalog {
            tag: self.root.catalog_tag(),
            object: prepared.record.commitment,
        })?);
        Ok(prepared)
    }

    /// Deliver a new catalog version, then delete the version it replaced:
    /// each version holds every device's whole log.
    /// The key this wallet's registration of `commitment` stands under. The
    /// commitment is public from the moment the transaction is sent, and an
    /// account that registers it first takes the key: the chain then keeps
    /// this wallet's own object under a key scoped to the wallet. Delivering
    /// to the other one would confirm an object its owner can delete.
    fn settled_key(&self, commitment: &ObjectKey) -> Result<ObjectKey, String> {
        settled_key(commitment, &self.key.address().0, &|key| {
            self.call(
                "bud_storageGetObject",
                json!({ "object": hex::encode(key) }),
            )
        })
    }

    fn finish_catalog(
        &mut self,
        prepared: &PreparedUpload,
        prev: Option<ObjectKey>,
    ) -> Result<(), String> {
        self.deliver(prepared, &prepared.record.commitment)?;
        if let Some(prev) = prev.filter(|p| *p != prepared.record.commitment) {
            if let Err(e) = self.send_bud(BudTx::DeleteObject { object: prev }) {
                eprintln!("note: the previous catalog version stays until it expires: {e}");
            }
        }
        Ok(())
    }

    /// Wait for each segment's placement and hand every holder its share.
    fn deliver(&self, prepared: &PreparedUpload, object: &ObjectKey) -> Result<(), String> {
        let started = Instant::now();
        let mut wait = Wait::until(started + self.wait);
        let total = prepared.segments.len();
        let mut hints = prepared.segment_hints().into_iter();
        for (segment, symbols) in (0u64..).zip(&prepared.segments) {
            let hint = hints.next();
            let path = prepared
                .segment_path(segment)
                .ok_or("the upload has no path for a segment")?;
            self.deliver_segment(object, segment, symbols, (&path, hint.as_ref()), &mut wait)?;
            segment_progress(segment, total, started);
        }
        println!("delivered {}", hex::encode(object));
        Ok(())
    }

    /// [`Self::deliver`] for a streaming upload: each segment is coded
    /// again from the source and handed over, one segment in memory.
    /// `roots` are the segment roots [`StreamUpload::record`] returned.
    fn deliver_stream(
        &self,
        stream: &StreamUpload<'_>,
        commitment: &ObjectKey,
        object: &ObjectKey,
        roots: &[[u8; 32]],
    ) -> Result<(), String> {
        let started = Instant::now();
        let mut wait = Wait::until(started + self.wait);
        let mut failure = None;
        let coded = stream.for_each_segment(|segment, symbols, root| {
            let index = usize::try_from(segment).map_err(|_| PipelineError::TooLarge)?;
            let path = (roots.get(index) == Some(root))
                .then(|| prove_segment_root(roots, index))
                .flatten()
                .ok_or(PipelineError::CommitmentMismatch)?;
            let hint = stream.segment_hint(segment);
            self.deliver_segment(object, segment, symbols, (&path, hint.as_ref()), &mut wait)
                .map_err(|e| {
                    failure = Some(e);
                    PipelineError::ContentMismatch
                })?;
            segment_progress(segment, roots.len(), started);
            Ok(())
        });
        if let Some(e) = failure {
            return Err(e);
        }
        match coded {
            Ok(coded) if coded == *commitment => {
                println!("delivered {}", hex::encode(object));
                Ok(())
            }
            Ok(_) | Err(PipelineError::CommitmentMismatch) => {
                Err("the source no longer rebuilds the object".into())
            }
            Err(e) => Err(format!("coding: {e:?}")),
        }
    }

    /// What `rows` parity segments a group cost for the data object of
    /// `record` over `epochs`.
    fn outer_plan(&self, record: &ObjectRecord, rows: u8, epochs: u64) -> Result<Plan, String> {
        let len = Layout::new(record.object_len, &record.profile, rows)
            .and_then(|l| l.parity_len())
            .ok_or("the object has no outer code")?;
        let plan = self.plan(len, Lifetime::Epochs(epochs))?;
        if len > self.limits()?.max_object_bytes {
            return Err("the parity is longer than one object may be".to_owned());
        }
        Ok(plan)
    }

    /// Make the parity of the registered object `record` codes from
    /// `stream`, register it once, and hand it to its holders. Running it
    /// again only delivers.
    fn put_outer(
        &mut self,
        stream: &StreamUpload<'_>,
        record: &ObjectRecord,
        object: &ObjectKey,
        rows: u8,
    ) -> Result<(), String> {
        let layout = Layout::new(record.object_len, &record.profile, rows)
            .ok_or("the object has no outer code")?;
        std::fs::create_dir_all(&self.state_dir)
            .map_err(|e| format!("{}: {e}", self.state_dir.display()))?;
        let spool = Spooled(
            self.state_dir
                .join(format!("{}.parity", hex::encode(object))),
        );
        let file =
            std::fs::File::create(&spool.0).map_err(|e| format!("{}: {e}", spool.0.display()))?;
        let mut writer = ParityWriter::new(layout, std::io::BufWriter::new(file));
        let mut failure: Option<std::io::Error> = None;
        let read = stream.for_each_segment_bytes(|bytes| {
            writer.push(bytes).map_err(|e| {
                failure = Some(e);
                PipelineError::ContentMismatch
            })
        });
        read.map_err(|e| match failure.take() {
            Some(io) => format!("parity: {io}"),
            None => format!("parity: {e:?}"),
        })?;
        writer.finish().map_err(|e| format!("parity: {e}"))?;
        let source =
            FileSource::open(&spool.0).map_err(|e| format!("{}: {e}", spool.0.display()))?;
        let limits = *self.limits()?;
        let parity = StreamUpload::bare(&source, &record.profile, &limits, SpacePlan::from(record))
            .map_err(|e| format!("parity: {e:?}"))?;
        let (parity_record, roots) = parity.record().map_err(|e| format!("parity: {e:?}"))?;
        let key = parity_record.commitment;
        let answer = self.call(
            "bud_storageGetObject",
            json!({ "object": hex::encode(object) }),
        )?;
        let known = answer
            .get("outer")
            .and_then(|o| o.get("object"))
            .and_then(Value::as_str)
            .map(parse_key)
            .transpose()?;
        match known {
            Some(known) if known == key || known == self.settled_key(&key)? => {}
            Some(_) => return Err("the object has another parity on the chain".to_owned()),
            None => {
                let end = answer
                    .get("expires_at_epoch")
                    .and_then(Value::as_u64)
                    .ok_or("the object is not live")?;
                let now = self.outer_plan(record, rows, 1)?.epoch;
                let plan = self.outer_plan(record, rows, end.saturating_sub(now).max(1))?;
                let hash = self.send_bud(BudTx::RegisterOuter {
                    record: parity_record,
                    outer_of: *object,
                    parity: rows,
                    max_fee: Some(fee_bound(plan.fee_atoms)),
                })?;
                self.wait_included(&[hash])?;
            }
        }
        self.deliver_stream(&parity, &key, &self.settled_key(&key)?, &roots)
    }

    /// Hand every holder of `segment` its share of `symbols`, waiting for
    /// the placement to be drawn first.
    fn deliver_segment(
        &self,
        object: &ObjectKey,
        segment: u64,
        symbols: &[Symbol],
        (path, hint): (&[PathStep], Option<&SegmentHint>),
        wait: &mut Wait,
    ) -> Result<(), String> {
        let object_hex = hex::encode(object);
        let shares: Vec<Share> = loop {
            let answer = self.call(
                "bud_storageGetPlacement",
                json!({ "object": object_hex, "segment": segment }),
            )?;
            let shares = client::shares_from_answer(segment, &answer);
            if !shares.is_empty() {
                break shares;
            }
            if Instant::now() > wait.deadline {
                return Err(format!(
                    "the placement of {object_hex} is not drawn yet; run \
                     `bud storage deliver {object_hex} --file <the file>` later"
                ));
            }
            if !wait.told {
                println!("waiting for the placement of {object_hex} ...");
                wait.told = true;
            }
            std::thread::sleep(POLL);
        };
        let cut = client::Cutter::new(symbols, path, hint);
        let pace = &self.pace;
        let next = AtomicUsize::new(0);
        let failure: Mutex<Option<String>> = Mutex::new(None);
        let rpc = self.rpc.as_str();
        // Each worker takes the next share and hands it over batch by
        // batch; the holders store in parallel, and the session's pace keeps
        // the pushes inside the door's budget for one address.
        let worker = || {
            while failure.lock().is_ok_and(|f| f.is_none()) {
                let Some(share) = shares.get(next.fetch_add(1, Ordering::SeqCst)) else {
                    return;
                };
                if let Err(err) = push_share(rpc, &cut, pace, &object_hex, segment, share) {
                    if let Ok(mut slot) = failure.lock() {
                        slot.get_or_insert(err);
                    }
                    return;
                }
            }
        };
        std::thread::scope(|scope| {
            for _ in 0..PUSH_WORKERS.min(shares.len()) {
                scope.spawn(worker);
            }
        });
        match failure.into_inner() {
            Ok(None) => Ok(()),
            Ok(Some(err)) => Err(err),
            Err(_) => Err(String::from("a delivery worker failed")),
        }
    }

    /// The record of a live object and its segmentation.
    fn record_of(&self, object: &ObjectKey) -> Result<(ObjectRecord, Segmentation), String> {
        let object_hex = hex::encode(object);
        let answer = self.call("bud_storageGetObject", json!({ "object": object_hex }))?;
        let record =
            client::record_from_answer(&answer).map_err(|e| format!("{object_hex}: {e}"))?;
        let seg = Segmentation::new(record.object_len, &record.profile)
            .ok_or("the record names no segmentation")?;
        Ok((record, seg))
    }

    /// The record of a live object and enough symbols of every segment to
    /// decode it, Full holders first. Nothing is trusted yet: the caller
    /// checks the symbols against the record. Small objects only: the
    /// whole object is in memory; [`Self::view_to`] streams.
    fn fetch(&self, object: &ObjectKey) -> Result<(ObjectRecord, Vec<Symbol>), String> {
        let (record, seg) = self.record_of(object)?;
        let mut symbols = Vec::new();
        for segment in 0..seg.count() {
            symbols.extend(self.fetch_segment(object, &seg, segment)?.into_symbols());
        }
        Ok((record, symbols))
    }

    /// Enough symbols of one segment to decode it, Full holders first, and
    /// the roots the holders claim for it. Nothing is trusted yet.
    fn fetch_segment(
        &self,
        object: &ObjectKey,
        seg: &Segmentation,
        segment: u64,
    ) -> Result<SegmentFetch, String> {
        client::fetch_segment_via(
            &|method, request| self.call(method, request),
            object,
            seg,
            segment,
        )
    }

    /// View `object`, sealed under `key` or public, segment by segment into
    /// `out`: one segment in memory whatever the object's size. Returns the
    /// content length. Bytes reach `out` as each segment is accepted, so a
    /// failed view leaves a prefix behind: [`Self::view_into`] removes it.
    fn view_to(
        &self,
        object: &ObjectKey,
        key: Option<&ContentKey>,
        out: &mut dyn Write,
    ) -> Result<u64, String> {
        let _nested = self.nesting.enter()?;
        let (record, seg) = self.record_of(object)?;
        // A container beside a played one is read before the network.
        if let Some((file, guard)) = qr::local_object(self, object, &record)? {
            let len = qr::view_local(self, object, &record, key, file, out);
            drop(guard);
            return len;
        }
        // A map reads its bases through one spool file at a time.
        if record.reference.map.is_some() && record.codec != bud_codec::QRV {
            return self.view_map(object, &record, key, None, out);
        }
        // A derivative is small (one base-codec block): its base is viewed
        // first, then its delta rebuilds the content against it. A base up
        // to the bound is held in memory; a longer one is viewed into a
        // private spool file and only the ranges the delta copies are read.
        if let Some(base) = record.reference.base {
            let (base_record, _) = self.record_of(&base)?;
            let mut symbols = Vec::new();
            for segment in 0..seg.count() {
                symbols.extend(self.fetch_segment(object, &seg, segment)?.into_symbols());
            }
            let content = if client::derivative_base_in_memory(base_record.content_id.len) {
                let mut base_content = Vec::new();
                self.view_to(&base, None, &mut base_content)?;
                client::open_view_derived(&record, symbols, &base_content)
                    .map_err(|e| e.to_string())?
            } else {
                let spool = self
                    .state_dir
                    .join(format!(".bud-derived-base-{}", std::process::id()));
                let guard = TempFile::new(&spool);
                self.view_into(&base, None, &spool)?;
                let mut at = FileBase::open(&spool)?;
                let content = client::open_view_derived_at(
                    &record,
                    symbols,
                    &mut at,
                    base_record.content_id.digest,
                )
                .map_err(|e| e.to_string());
                drop(at);
                drop(guard);
                content?
            };
            out.write_all(&content).map_err(|e| e.to_string())?;
            return u64::try_from(content.len()).map_err(|e| e.to_string());
        }
        self.view_played((object, &record), key, out, |segment| {
            self.fetch_segment(object, &seg, segment)
        })
    }

    /// [`Self::view_to`] into a new file at `path`, readable by this user
    /// alone, removed again if the view fails.
    fn view_into(
        &self,
        object: &ObjectKey,
        key: Option<&ContentKey>,
        path: &Path,
    ) -> Result<u64, String> {
        let guard = TempFile::new(path);
        let file = create_private(path)?;
        let mut writer = std::io::BufWriter::new(file);
        let len = self.view_to(object, key, &mut writer)?;
        let file = writer
            .into_inner()
            .map_err(|e| format!("{}: {}", path.display(), e.error()))?;
        file.sync_all()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        guard.keep();
        Ok(len)
    }

    /// [`Self::view_into`] a `.part` file beside `out`, renamed to `out`
    /// once the whole content is checked.
    fn view_to_file(
        &self,
        object: &ObjectKey,
        key: Option<&ContentKey>,
        out: &Path,
    ) -> Result<u64, String> {
        let mut part = out.as_os_str().to_owned();
        part.push(".part");
        let part = PathBuf::from(part);
        let len = self.view_into(object, key, &part)?;
        std::fs::rename(&part, out).map_err(|e| format!("{}: {e}", out.display()))?;
        Ok(len)
    }

    /// Download and open a small `object`, sealed under `key` or public.
    fn open_with(&self, object: &ObjectKey, key: Option<&ContentKey>) -> Result<Vec<u8>, String> {
        let mut content = Vec::new();
        self.view_to(object, key, &mut content)?;
        Ok(content)
    }

    /// The content key of a sealed catalog entry.
    fn key_of(&self, entry: &CatalogEntry) -> Option<ContentKey> {
        (entry.visibility == EntryVisibility::Sealed)
            .then(|| self.root.content_key(entry.device, entry.index))
    }

    fn open_content(&self, t: &Target) -> Result<Vec<u8>, String> {
        let key = t.entry.as_ref().and_then(|e| self.key_of(e));
        self.open_with(&t.object, key.as_ref())
    }

    /// The BOF-1 object itself, checked against the record.
    fn fetch_bof(&self, object: &ObjectKey) -> Result<Object, String> {
        let (record, symbols) = self.fetch(object)?;
        let verified = verify_object_symbols(&record, symbols).map_err(|e| format!("{e:?}"))?;
        let bytes = decode_object(&record, verified).map_err(|e| format!("{e:?}"))?;
        let mut meter = Meter::for_object(record.object_len.saturating_mul(8) + (1 << 20));
        Object::decode(&bytes, &mut meter).map_err(|e| format!("{e:?}"))
    }

    /// Mint a `SocialFi` NFT over `object` and bind it; its id.
    fn mint_and_bind(
        &mut self,
        object: &ObjectKey,
        name: &str,
        visibility: EntryVisibility,
    ) -> Result<u64, String> {
        let meta = match visibility {
            EntryVisibility::Sealed => NftMeta::Sealed {
                meta_commitment: self.root.nft_meta_commitment(object, name),
            },
            EntryVisibility::Public => NftMeta::Public {
                author_name: None,
                tags: Vec::new(),
            },
        };
        let data = bincode::serialize(&NftMintData {
            object: *object,
            meta,
        })
        .map_err(|e| e.to_string())?;
        let before = self.nfts_over(object)?;
        let hash = self.send(TransactionType::NftMint, data)?;
        self.wait_included(&[hash])?;
        let id = self
            .nfts_over(object)?
            .into_iter()
            .find(|id| !before.contains(id))
            .ok_or("the mint left no NFT over the object")?;
        let hash = self.send_bud(BudTx::BindNft {
            nft: derive_bud_nft_id(id),
            object: *object,
        })?;
        self.wait_included(&[hash])?;
        println!("minted NFT {id} over {}", hex::encode(object));
        Ok(id)
    }

    /// Public `source` coded against the shared dictionary object `dict`,
    /// when that pays; `None` stores it alone. The dictionary is viewed and
    /// checked first, so a commitment that names no dictionary is refused.
    fn derive_from_dictionary(
        &self,
        source: &FileSource,
        dict: &ObjectKey,
        space: SpacePlan,
    ) -> Result<Option<PreparedUpload>, String> {
        if source.content_len() > bud_codec::MAX_BLOCK_BYTES {
            return Err("a shared dictionary codes objects of at most 8 MiB".to_owned());
        }
        let mut dictionary = Vec::new();
        self.view_to(dict, None, &mut dictionary)?;
        if !bud_codec::codecs::is_shared_dictionary(&dictionary) {
            return Err(format!("{} is not a shared dictionary", hex::encode(dict)));
        }
        let mut content = Vec::new();
        source
            .reopen()
            .and_then(|mut r| r.read_to_end(&mut content))
            .map_err(|e| format!("cannot read the source: {e}"))?;
        let prepared =
            client::prepare_derived(&content, (&dictionary, *dict), space, self.limits()?)
                .map_err(|e| format!("coding: {e}"))?;
        match &prepared {
            Some(p) => println!(
                "coded against dictionary {}: {} bytes",
                hex::encode(dict),
                p.record.object_len
            ),
            None => println!("the dictionary does not pay for this file: stored alone"),
        }
        Ok(prepared)
    }

    /// A delta of public `source` against a near copy the network already
    /// holds, when one pays: the node's own similarity index names the
    /// candidates, the client views each and keeps the first delta under
    /// half of storing the content alone. `None`: store it alone.
    fn derive_from_base(
        &self,
        source: &FileSource,
        record: &ObjectRecord,
        space: SpacePlan,
    ) -> Result<Option<PreparedUpload>, String> {
        let Some(sketch) = record.reference.sketch else {
            return Ok(None);
        };
        if source.content_len() > bud_codec::MAX_BLOCK_BYTES {
            return Ok(None);
        }
        // A node without the index answers an error: the content is then
        // stored alone, as it always may be.
        let Ok(answer) = self.call(
            "bud_storageFindBase",
            json!({ "sketch": hex::encode(sketch.0) }),
        ) else {
            return Ok(None);
        };
        let candidates: Vec<ObjectKey> = answer
            .get("candidates")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter(|c| {
                        c.get("content_len")
                            .and_then(Value::as_u64)
                            .is_some_and(|l| l <= 2 * bud_codec::MAX_BLOCK_BYTES)
                    })
                    .filter_map(|c| c.get("object").and_then(Value::as_str))
                    .filter_map(|h| hex::decode(h).ok()?.try_into().ok())
                    .take(BASE_CANDIDATES)
                    .collect()
            })
            .unwrap_or_default();
        if candidates.is_empty() {
            return Ok(None);
        }
        let mut content = Vec::new();
        source
            .reopen()
            .and_then(|mut r| r.read_to_end(&mut content))
            .map_err(|e| format!("cannot read the source: {e}"))?;
        for base in candidates {
            // An exact public copy should use the ordinary upload path: its
            // BOF-1 commitment then deduplicates onto the standing object.
            // Treating it as a derivative would instead create a zero-delta
            // map with a different commitment and defeat cross-wallet dedup.
            if self
                .record_of(&base)
                .is_ok_and(|(base_record, _)| base_record.content_id == record.content_id)
            {
                continue;
            }
            let mut base_content = Vec::new();
            if self.view_to(&base, None, &mut base_content).is_err() {
                continue;
            }
            if let Some(prepared) =
                client::prepare_derived(&content, (&base_content, base), space, self.limits()?)
                    .map_err(|e| format!("coding: {e}"))?
            {
                println!(
                    "near copy of {}: storing a {}-byte delta",
                    hex::encode(base),
                    prepared.record.object_len
                );
                return Ok(Some(prepared));
            }
        }
        Ok(None)
    }

    fn nfts_over(&self, object: &ObjectKey) -> Result<Vec<u64>, String> {
        let answer = self.call(
            "bud_storageGetNftObject",
            json!({ "owner": self.address_hex(), "object": hex::encode(object) }),
        )?;
        Ok(answer
            .get("nfts")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|n| n.get("socialfi_id").and_then(Value::as_u64))
                    .collect()
            })
            .unwrap_or_default())
    }
}

/// How `put` stores a file.
/// A spooled base read by position.
struct FileBase {
    file: std::fs::File,
    len: u64,
}

impl FileBase {
    fn open(path: &Path) -> Result<Self, String> {
        let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let len = file
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        Ok(Self { file, len })
    }
}

impl bud_codec::BaseAt for FileBase {
    fn base_len(&self) -> u64 {
        self.len
    }

    fn read_base_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), bud_codec::CodecError> {
        use std::io::Seek;
        self.file
            .seek(std::io::SeekFrom::Start(offset))
            .and_then(|_| self.file.read_exact(buf))
            .map_err(|e| bud_codec::CodecError::Malformed(e.to_string()))
    }
}

struct PutHow {
    /// In the open.
    public: bool,
    /// How long it is paid for.
    lifetime: Lifetime,
    /// Mint and bind an NFT over the object.
    mint: bool,
    /// The shared dictionary a public upload codes against.
    dictionary: Option<ObjectKey>,
}

/// Train a shared dictionary for `class` from `samples` and write it to
/// `out`: each sample joins the class corpus as public content, and the
/// first generation is trained from them.
fn train_dictionary(
    class: &str,
    out: &Path,
    max_bytes: usize,
    samples: &[PathBuf],
) -> Result<(), String> {
    use budlum_core::bud::compression_context::ContextState;
    use budlum_core::bud::content_id::ContentId;
    let mut state = ContextState::default();
    for path in samples {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        state
            .register_corpus_candidate(ContentId::public(&bytes), class, &bytes)
            .map_err(|e| format!("{}: {e:?}", path.display()))?;
    }
    let manifest = state
        .rotate_context(class, max_bytes)
        .map_err(|e| format!("training: {e:?}"))?;
    std::fs::write(out, &manifest.dictionary).map_err(|e| format!("{}: {e}", out.display()))?;
    println!(
        "trained a {}-byte dictionary for {class} from {} samples, manifest {}",
        manifest.dictionary.len(),
        manifest.corpus_ids.len(),
        hex::encode(manifest.manifest_digest)
    );
    println!(
        "publish it with `bud storage put --public {}`, then upload with `--dictionary <its commitment>`",
        out.display()
    );
    Ok(())
}

fn put(s: &mut Session, file: &Path, how: &PutHow, name: &str, kind: &str) -> Result<(), String> {
    let PutHow {
        public,
        lifetime,
        mint,
        dictionary,
    } = *how;
    let source =
        FileSource::open(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let len = source.content_len();
    // Content longer than one object goes as parts and a map.
    let long = budlum_core::bud::composite::needs_parts(len, s.limits()?.max_object_bytes);
    if long || len > budlum_core::bud::film::MAX_FILM_CONTENT && s.machine()?.is_some() {
        if dictionary.is_some() {
            return Err("a shared dictionary codes objects of at most 8 MiB".to_owned());
        }
        return composite_put::put_composite(s, file, how, name, kind);
    }
    let plan = s.plan(len, lifetime)?;
    check_lifetime(&plan)?;
    if !plan.registrable {
        return Err(format!(
            "the network holds {} Full custodians of the {} a registration needs",
            plan.full_holders, plan.needed_holders
        ));
    }
    let (mut cat, head) = s.load_catalog()?;
    let index = cat.next_index(s.device);
    let visibility = if public {
        EntryVisibility::Public
    } else {
        EntryVisibility::Sealed
    };
    let sealed_at = (!public).then_some((s.device, index));
    let (stream, film) = s.code_best(&source, sealed_at, plan.space)?;
    let (record, roots) = stream.record().map_err(|e| format!("coding: {e:?}"))?;
    // Public content coded against a named shared dictionary, or close to
    // a base already held, is stored as a derivative.
    let derived = match (public, dictionary) {
        (true, Some(dict)) => s.derive_from_dictionary(&source, &dict, plan.space)?,
        // Parity keeps the object it is made of, so that is the one stored.
        _ if s.outer.is_some() || film.is_some() => None,
        (true, None) => s.derive_from_base(&source, &record, plan.space)?,
        (false, _) => None,
    };
    let record = derived.as_ref().map_or(record, |d| d.record.clone());
    let commitment = record.commitment;
    let object = s.settled_key(&commitment)?;
    if cat.view().entries.contains_key(&object) {
        return Err(format!(
            "the wallet already holds this object ({}); `bud storage deliver` finishes it",
            hex::encode(object)
        ));
    }
    let (tx, fee) = s.registration(
        &stream,
        (&record, &roots),
        film.as_ref(),
        plan.lifetime_epochs,
    )?;
    println!(
        "{} {} bytes as {} for {} epochs, fee {} atoms",
        if public { "uploading" } else { "sealing" },
        len,
        hex::encode(object),
        plan.lifetime_epochs,
        fee
    );
    // Public content the network already holds under another owner
    // deduplicates onto that object: the uploader stands on it only
    // through an NFT bound to it.
    if public && !mint {
        let held = s.call(
            "bud_storageGetObject",
            json!({ "object": hex::encode(object) }),
        )?;
        let owner = held.get("owner").and_then(Value::as_str);
        if owner.is_some_and(|o| o != s.address_hex()) {
            println!(
                "this content deduplicates onto {}, owned by {}: without an NFT bound to it this \
                 wallet does not stand on it and its owner may delete it; rerun with --mint",
                hex::encode(object),
                owner.unwrap_or_default()
            );
        }
    }
    let parity_fee = match s.outer {
        Some(rows) => s.outer_plan(&record, rows, plan.lifetime_epochs)?.fee_atoms,
        None => 0,
    };
    if parity_fee > 0 {
        println!("and its parity, fee {parity_fee} atoms");
    }
    composite_put::covers(fee.saturating_add(parity_fee), s.spendable()?)?;
    let data_record = record;
    if let Some(film) = &film {
        film.keep_for(s, &object)?;
    }
    let hash = s.send_bud(tx)?;
    s.wait_included(&[hash])?;
    let object = s.settled_key(&commitment)?;
    let nft = if mint {
        Some(s.mint_and_bind(&object, name, visibility)?)
    } else {
        None
    };
    cat.append(
        s.device,
        CatalogOp::Add(CatalogEntry {
            device: s.device,
            index,
            object,
            name: name.to_owned(),
            kind: kind.to_owned(),
            visibility,
            len,
            nft,
        }),
    )
    .map_err(|e| e.to_string())?;
    if !public {
        let leans = film.as_ref().map_or([].as_slice(), |f| &f.sources);
        cat.append(s.device, s.leans(object, file, leans)?)
            .map_err(|e| e.to_string())?;
    }
    let mut pending = Vec::new();
    let cat_prepared = s.commit_catalog(&cat, head, &mut pending)?;
    s.wait_included(&pending)?;
    match &derived {
        Some(prepared) => s.deliver(prepared, &object)?,
        None => {
            s.deliver_stream(&stream, &commitment, &object, &roots)?;
            if let Some(rows) = s.outer {
                s.put_outer(&stream, &data_record, &object, rows)?;
            }
        }
    }
    if film.is_some() {
        let _ = std::fs::remove_file(film::kept(s, &object));
    }
    if public {
        s.leave_traces(&source, &object);
    } else {
        s.keep_traces(&source, &object);
    }
    s.finish_catalog(&cat_prepared, head)?;
    println!("object: {}", hex::encode(object));
    Ok(())
}

/// Stream `source` for upload: sealed at the wallet's path `(device,
/// index)` or public. Coding reads the source again at each pass and keeps
/// one segment in memory; the codec's spool lives in the state directory.
fn code<'a>(
    s: &Session,
    source: &'a dyn Reopen,
    visibility: EntryVisibility,
    path: (u32, u64),
    space: SpacePlan,
) -> Result<StreamUpload<'a>, String> {
    match visibility {
        EntryVisibility::Sealed => {
            let limits = s.limits()?;
            client::seal_stream(
                source,
                &s.root,
                path,
                space,
                limits,
                &s.state_dir,
                s.padding,
            )
        }
        EntryVisibility::Public => {
            client::prepare_upload_stream(source, None, space, s.limits()?, &s.state_dir)
        }
    }
    .map_err(|e| format!("coding: {e}"))
}

fn deliver_cmd(s: &mut Session, target: Option<&str>, file: Option<&Path>) -> Result<(), String> {
    // The catalog first: a version this machine sealed and did not finish.
    if let Some((object, key)) = s.local_catalog()? {
        let answer = s.call(
            "bud_storageGetObject",
            json!({ "object": hex::encode(key) }),
        )?;
        if answer.get("status").and_then(Value::as_str) == Some("live")
            && answer.get("custody_confirmed").and_then(Value::as_bool) != Some(true)
        {
            let space = coded_space(&answer)?;
            let prepared = client::prepare_sealed(&object, space).map_err(|e| e.to_string())?;
            s.deliver(&prepared, &key)?;
        }
    }
    let Some(target) = target else {
        return Ok(());
    };
    let file = file.ok_or("give --file: the object is rebuilt from it")?;
    let (cat, _) = s.load_catalog()?;
    let t = resolve(&cat.view(), target)?;
    let entry = t
        .entry
        .ok_or("the wallet catalog does not list this object")?;
    let source =
        FileSource::open(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let answer = s.call(
        "bud_storageGetObject",
        json!({ "object": hex::encode(t.object) }),
    )?;
    // A QR video waits beside the wallet until its shares are out.
    if let Some(film) = film::Film::waiting(s, &t.object)? {
        let sealed_at =
            (entry.visibility == EntryVisibility::Sealed).then_some((entry.device, entry.index));
        let space = coded_space(&answer)?;
        let mut stream = s.film_at(&film, &source, sealed_at, space)?;
        let (mut record, mut roots) = stream.record().map_err(|e| format!("coding: {e:?}"))?;
        if sealed_at.is_some() && s.settled_key(&record.commitment)? != t.object {
            s.padding = Padding::None;
            stream = s.film_at(&film, &source, sealed_at, space)?;
            (record, roots) = stream.record().map_err(|e| format!("coding: {e:?}"))?;
        }
        if s.settled_key(&record.commitment)? != t.object {
            return Err(format!(
                "{} is not the content of {}",
                file.display(),
                hex::encode(t.object)
            ));
        }
        s.deliver_stream(&stream, &record.commitment, &t.object, &roots)?;
        let _ = std::fs::remove_file(film::kept(s, &t.object));
        return Ok(());
    }
    // A composite is delivered from its file and the journal beside it.
    if answer.get("bases").is_some_and(|b| !b.is_null()) {
        return composite_put::deliver_composite(s, file, &entry);
    }
    // The seal salt derives from the Data Root, the path and the content,
    // so any device of this wallet rebuilds the same object.
    let space = coded_space(&answer)?;
    let path = (entry.device, entry.index);
    let mut stream = code(s, &source, entry.visibility, path, space)?;
    let (mut record, mut roots) = stream.record().map_err(|e| format!("coding: {e:?}"))?;
    // The catalog does not say how the object was padded: the other way is
    // tried before the file is called another one.
    if entry.visibility == EntryVisibility::Sealed && s.settled_key(&record.commitment)? != t.object
    {
        s.padding = Padding::None;
        stream = code(s, &source, entry.visibility, path, space)?;
        (record, roots) = stream.record().map_err(|e| format!("coding: {e:?}"))?;
    }
    if s.settled_key(&record.commitment)? != t.object {
        return Err(format!(
            "{} does not rebuild object {}",
            file.display(),
            hex::encode(t.object)
        ));
    }
    s.deliver_stream(&stream, &record.commitment, &t.object, &roots)?;
    if let Some(rows) = outer_rows(&answer) {
        s.put_outer(&stream, &record, &t.object, rows)?;
    }
    Ok(())
}

/// The parity rows of a live object that has an outer code.
fn outer_rows(answer: &Value) -> Option<u8> {
    answer
        .get("outer")?
        .get("parity")?
        .as_u64()
        .and_then(|n| u8::try_from(n).ok())
}

/// A file of this run, removed when it is dropped.
struct Spooled(PathBuf);

impl Drop for Spooled {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// How a live object was coded, read from its record.
fn coded_space(answer: &Value) -> Result<SpacePlan, String> {
    let record: ObjectRecord = answer
        .get("record")
        .cloned()
        .and_then(|r| serde_json::from_value(r).ok())
        .ok_or("the object is not live")?;
    Ok(SpacePlan::from(&record))
}

/// What `bud storage grant --out` writes for the grantee.
#[derive(serde::Serialize, serde::Deserialize)]
struct GrantToken {
    grant_tag: String,
    object: String,
    capsule: String,
}

/// The object a grant someone gave this wallet names, and its content key
/// once the grant row and the capsule check out.
fn open_granted(
    s: &Session,
    path: &Path,
    target: Option<&str>,
) -> Result<(ObjectKey, ContentKey), String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let token: GrantToken =
        serde_json::from_str(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
    let grant_tag = parse_key(&token.grant_tag)?;
    let capsule_bytes =
        hex::decode(token.capsule.trim_start_matches("0x")).map_err(|e| format!("capsule: {e}"))?;
    let status = s.call(
        "bud_storageGetGrant",
        json!({ "grant_tag": hex::encode(grant_tag) }),
    )?;
    match status.get("status").and_then(Value::as_str) {
        Some("active") => {}
        Some(other) => return Err(format!("the grant is {other}")),
        None => return Err("the chain holds no such grant".into()),
    }
    // The chain's own row, read whole: it must be one grant row long, name
    // this grant and commit to this capsule.
    let row_bytes = status
        .get("row")
        .and_then(Value::as_str)
        .map(hex::decode)
        .transpose()
        .map_err(|e| format!("grant row: {e}"))?
        .ok_or("the chain did not return the grant row")?;
    if row_bytes.len() != budlum_core::bud::grants::GRANT_ROW_BYTES {
        return Err(format!(
            "the grant row is {} bytes, not {}",
            row_bytes.len(),
            budlum_core::bud::grants::GRANT_ROW_BYTES
        ));
    }
    let row = budlum_core::bud::grants::GrantRow::from_bytes(&row_bytes)
        .map_err(|e| format!("grant row: {e:?}"))?;
    if row.grant_tag != grant_tag {
        return Err("the chain returned the row of another grant".into());
    }
    if Some(row.capsule) != budlum_core::bud::grants::capsule_commitment(&capsule_bytes) {
        return Err("the capsule is not the one the grant row commits to".into());
    }
    let capsule = Capsule::from_bytes(&capsule_bytes).map_err(|e| format!("capsule: {e:?}"))?;
    let receive = s
        .root
        .receive_key()
        .map_err(|e| format!("receive key: {e}"))?;
    let (object, key) = capsule
        .open_direct(&receive, &grant_tag)
        .map_err(|_| "the grant was not sealed to this wallet")?;
    if let Some(target) = target {
        if parse_key(target)? != object {
            return Err("the grant opens another object".into());
        }
    }
    Ok((object, key))
}

/// What the chain says of an object's handover: the draw it waits for, or
/// the epoch and the owner it passed to. `None` when it has neither.
fn handover_line(answer: &Value) -> Option<String> {
    if let Some(h) = answer.get("handover").filter(|h| !h.is_null()) {
        let draw = h.get("draw_at").and_then(Value::as_u64).unwrap_or_default();
        return Some(format!("waiting for the successor draw at epoch {draw}"));
    }
    let h = answer.get("handed_over").filter(|h| !h.is_null())?;
    let epoch = h.get("epoch").and_then(Value::as_u64).unwrap_or_default();
    let owner = answer.get("owner").and_then(Value::as_str).unwrap_or("?");
    Some(format!("handed over at epoch {epoch} to {owner}"))
}

fn delete(s: &mut Session, target: &str) -> Result<(), String> {
    let (mut cat, head) = s.load_catalog()?;
    let t = resolve(&cat.view(), target)?;
    let mut pending = vec![s.send_bud(BudTx::DeleteObject { object: t.object })?];
    if t.entry.is_some() {
        cat.append(s.device, CatalogOp::Remove { object: t.object })
            .map_err(|e| e.to_string())?;
        let cat_prepared = s.commit_catalog(&cat, head, &mut pending)?;
        s.wait_included(&pending)?;
        s.finish_catalog(&cat_prepared, head)?;
    } else {
        s.wait_included(&pending)?;
    }
    // Others standing on the object keep it: the chain hands it over
    // instead of deleting it.
    let object_hex = hex::encode(t.object);
    let answer = s.call("bud_storageGetObject", json!({ "object": object_hex }))?;
    match handover_line(&answer) {
        Some(line) => println!("{object_hex}: {line}"),
        None => println!("deleted {object_hex}"),
    }
    Ok(())
}

struct GrantArgs<'a> {
    target: &'a str,
    to: &'a str,
    once: bool,
    until: Option<u64>,
    note: &'a str,
    out: Option<&'a Path>,
}

fn grant(s: &mut Session, args: &GrantArgs<'_>) -> Result<(), String> {
    let (mut cat, head) = s.load_catalog()?;
    let t = resolve(&cat.view(), args.target)?;
    let mut entry = t
        .entry
        .ok_or("the wallet catalog does not list this object")?;
    let content_key = s
        .key_of(&entry)
        .ok_or("a public object needs no grant: anyone reads it")?;
    let receive_public =
        hex::decode(args.to.trim_start_matches("0x")).map_err(|e| format!("--to: {e}"))?;
    let plan = s.plan(1, Lifetime::Epochs(1))?;
    // A grant hangs on an NFT: mint one over the object if it has none.
    let id = match entry.nft {
        Some(id) => id,
        None => {
            let id = s.mint_and_bind(&t.object, &entry.name, entry.visibility)?;
            entry.nft = Some(id);
            cat.append(
                s.device,
                CatalogOp::Move {
                    from: t.object,
                    to: entry.clone(),
                },
            )
            .map_err(|e| e.to_string())?;
            id
        }
    };
    let nft = derive_bud_nft_id(id);
    let mut grant_nonce = [0u8; 32];
    {
        use rand::Rng;
        rand::rng().fill_bytes(&mut grant_nonce);
    }
    let until = args
        .until
        .unwrap_or_else(|| plan.epoch.saturating_add(30 * plan.epochs_per_day));
    let policy = if args.once {
        GrantPolicy::ONCE
    } else {
        GrantPolicy::DIRECT
    };
    let (row, tx) = client::grant(
        &s.root,
        &GrantRequest {
            nft,
            grant_nonce,
            object: t.object,
            content_key: &content_key,
            receive_public: &receive_public,
            policy,
            expires_at_epoch: until,
        },
        plan.epoch,
    )
    .map_err(|e| e.to_string())?;
    let BudTx::IssueViewGrant { capsule, .. } = &tx else {
        return Err("the grant builder made another transaction".into());
    };
    let token = GrantToken {
        grant_tag: hex::encode(row.grant_tag),
        object: hex::encode(t.object),
        capsule: hex::encode(capsule),
    };
    let mut pending = vec![s.send_bud(tx.clone())?];
    cat.append(
        s.device,
        CatalogOp::GrantGiven(CatalogGrant {
            grant_tag: row.grant_tag,
            object: t.object,
            note: args.note.to_owned(),
            until_epoch: until,
            origin: Some(GrantOrigin { nft, grant_nonce }),
            capsule: None,
        }),
    )
    .map_err(|e| e.to_string())?;
    let cat_prepared = s.commit_catalog(&cat, head, &mut pending)?;
    s.wait_included(&pending)?;
    let text = serde_json::to_string_pretty(&token).map_err(|e| e.to_string())?;
    match args.out {
        Some(path) => {
            write_private(path, text.as_bytes())?;
            println!("grant written to {}", path.display());
        }
        None => println!("{text}"),
    }
    s.finish_catalog(&cat_prepared, head)
}

fn revoke(s: &mut Session, grant_tag: &str) -> Result<(), String> {
    let (mut cat, head) = s.load_catalog()?;
    let tag = parse_key(grant_tag)?;
    let given = cat
        .view()
        .given
        .get(&tag)
        .cloned()
        .ok_or("this wallet gave no such grant")?;
    let origin = given
        .origin
        .ok_or("the catalog keeps no origin for this grant")?;
    let mut pending =
        vec![s.send_bud(client::revoke(&s.root, &origin.nft, &origin.grant_nonce))?];
    cat.append(s.device, CatalogOp::GrantRevoked { grant_tag: tag })
        .map_err(|e| e.to_string())?;
    let cat_prepared = s.commit_catalog(&cat, head, &mut pending)?;
    s.wait_included(&pending)?;
    println!("revoked {}", hex::encode(tag));
    s.finish_catalog(&cat_prepared, head)
}

/// What `buy` keeps for `unlock`: the seed opens the posted key and, if the
/// key is wrong, proves the dispute.
#[derive(serde::Serialize, serde::Deserialize)]
struct SaleTicket {
    listing: String,
    sale: String,
    object: String,
    seed: String,
}

/// The terms a node's answer gives for the online listing `id`, taken only if
/// they are the ones the id stands for. A purchase names the id alone, so a
/// node that shows another price or another receive key is found out here,
/// before anything is signed. The bond is not part of the id and reads zero.
fn listing_terms(
    id: &[u8; 32],
    answer: &Value,
) -> Result<budlum_core::data_market::sale::ListingTerms, String> {
    use budlum_core::data_market::sale::{listing_id, ListingTerms, SaleMode};
    if answer.get("mode").and_then(Value::as_str) != Some("online") {
        return Err("no online listing with this id".into());
    }
    let text = |field: &str| {
        answer
            .get(field)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("the listing names no {field}"))
    };
    let terms = ListingTerms {
        object: parse_key(text("object")?)?,
        price_atoms: answer
            .get("price_atoms")
            .and_then(Value::as_u64)
            .ok_or("the listing names no price")?,
        key_digest: parse_key(text("key_digest")?)?,
        mode: SaleMode::Online {
            receive_key: hex::decode(text("receive_key")?)
                .map_err(|_| "a malformed receive key")?,
        },
        bond_atoms: 0,
        preview: match answer.get("preview") {
            None | Some(Value::Null) => None,
            Some(preview) => Some(parse_key(preview.as_str().ok_or("a malformed preview")?)?),
        },
    };
    if listing_id(&parse_key(text("seller")?)?, &terms) != *id {
        return Err("the node's terms are not the ones this listing id stands for".into());
    }
    Ok(terms)
}

fn sell(s: &mut Session, target: &str, price: u64, bond: u64) -> Result<(), String> {
    use budlum_core::data_market::sale::{listing_id, sale_key_digest, ListingTerms, SaleMode};
    let (mut cat, head) = s.load_catalog()?;
    let t = resolve(&cat.view(), target)?;
    let mut entry = t
        .entry
        .ok_or("the wallet catalog does not list this object")?;
    let content_key = s
        .key_of(&entry)
        .ok_or("public content is not sold: anyone reads it already")?;
    let mut pending = Vec::new();
    // A listing hangs on an NFT the seller holds: mint one if it has none.
    let id = match entry.nft {
        Some(id) => id,
        None => {
            let id = s.mint_and_bind(&t.object, &entry.name, entry.visibility)?;
            entry.nft = Some(id);
            cat.append(
                s.device,
                CatalogOp::Move {
                    from: t.object,
                    to: entry.clone(),
                },
            )
            .map_err(|e| e.to_string())?;
            id
        }
    };
    let receive = s
        .root
        .receive_key()
        .map_err(|e| format!("receive key: {e}"))?;
    let receive_key = receive.public_key().to_vec();
    let terms = ListingTerms {
        object: t.object,
        price_atoms: price,
        key_digest: sale_key_digest(&t.object, &content_key.0),
        mode: SaleMode::Online {
            receive_key: receive_key.clone(),
        },
        bond_atoms: bond,
        preview: None,
    };
    pending.push(s.send_bud(BudTx::ListForSale {
        nft: derive_bud_nft_id(id),
        object: t.object,
        price_atoms: price,
        key_digest: terms.key_digest,
        receive_key,
        board_grant: None,
        bond_atoms: bond,
        preview: None,
    })?);
    let cat_prepared = s.commit_catalog(&cat, head, &mut pending)?;
    s.wait_included(&pending)?;
    let mut seller = [0u8; 32];
    seller.copy_from_slice(&s.key.address().0);
    println!("listed {}", hex::encode(listing_id(&seller, &terms)));
    s.finish_catalog(&cat_prepared, head)
}

/// The ticket holds the only seed that opens or disputes its purchase, so a
/// second purchase never replaces it.
fn check_ticket_is_free(ticket: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(ticket) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", ticket.display())),
        Ok(_) => Err(format!(
            "{} exists; the ticket of a purchase is never overwritten: name another file",
            ticket.display()
        )),
    }
}

fn buy(s: &mut Session, listing: &str, ticket: &Path) -> Result<(), String> {
    use budlum_core::crypto::hpke::encapsulate_seeded;
    use budlum_core::data_market::sale::{sale_id, SaleMode};
    let id = parse_key(listing)?;
    check_ticket_is_free(ticket)?;
    let answer = s.call("bud_storageGetSale", json!({ "listing": hex::encode(id) }))?;
    let terms = listing_terms(&id, &answer)?;
    let SaleMode::Online { receive_key } = &terms.mode else {
        return Err("no online listing with this id".into());
    };
    let mut seed = [0u8; 32];
    {
        use rand::Rng;
        rand::rng().fill_bytes(&mut seed);
    }
    let (encapsulated, _) =
        encapsulate_seeded(receive_key, &seed).map_err(|e| format!("encapsulate: {e}"))?;
    let mut buyer = [0u8; 32];
    buyer.copy_from_slice(&s.key.address().0);
    let sale = sale_id(&id, &buyer, &encapsulated, 0);
    let record = SaleTicket {
        listing: hex::encode(id),
        sale: hex::encode(sale),
        object: hex::encode(terms.object),
        seed: hex::encode(seed),
    };
    // The ticket is written before the payment: without its seed the key
    // could neither be opened nor disputed.
    let text = serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?;
    write_private(ticket, text.as_bytes())?;
    let hash = s.send_bud(BudTx::BuySale {
        listing: id,
        encapsulated,
    })?;
    s.wait_included(&[hash])?;
    println!(
        "bought for {} atoms: sale {}, ticket {}",
        terms.price_atoms,
        record.sale,
        ticket.display()
    );
    Ok(())
}

fn answer(s: &mut Session, listing: &str) -> Result<(), String> {
    use budlum_core::data_market::sale::{apply_mask, sale_mask};
    let id = parse_key(listing)?;
    let found = s.call("bud_storageGetSale", json!({ "listing": hex::encode(id) }))?;
    let object = found
        .get("object")
        .and_then(Value::as_str)
        .ok_or("no such listing")?;
    let (cat, _) = s.load_catalog()?;
    let t = resolve(&cat.view(), object)?;
    let content_key = t
        .entry
        .as_ref()
        .and_then(|e| s.key_of(e))
        .ok_or("the wallet catalog holds no key for the listed object")?;
    let receive = s
        .root
        .receive_key()
        .map_err(|e| format!("receive key: {e}"))?;
    let sales: Vec<[u8; 32]> = found
        .get("sales")
        .and_then(Value::as_array)
        .map(|all| {
            all.iter()
                .filter_map(|v| v.get("sale").and_then(Value::as_str))
                .filter_map(|h| parse_key(h).ok())
                .collect()
        })
        .unwrap_or_default();
    let mut pending = Vec::new();
    for sale in sales {
        let state = s.call("bud_storageGetSale", json!({ "sale": hex::encode(sale) }))?;
        if state.get("stage").and_then(Value::as_str) != Some("awaiting_key") {
            continue;
        }
        let enc = state
            .get("encapsulated")
            .and_then(Value::as_str)
            .and_then(|h| hex::decode(h).ok())
            .ok_or("a sale without its encapsulated key")?;
        let secret = receive
            .decapsulate(&enc)
            .map_err(|e| format!("decapsulate: {e}"))?;
        let masked_key = apply_mask(&content_key.0, &sale_mask(&sale, &secret));
        pending.push(s.send_bud(BudTx::AnswerSale { sale, masked_key })?);
        println!("answered {}", hex::encode(sale));
    }
    s.wait_included(&pending)
}

fn unlock(s: &mut Session, ticket: &Path, out: &Path) -> Result<(), String> {
    use budlum_core::crypto::hpke::encapsulate_seeded;
    use budlum_core::data_market::sale::{apply_mask, sale_key_digest, sale_mask, SaleMode};
    let raw = std::fs::read_to_string(ticket)
        .map_err(|e| format!("cannot read {}: {e}", ticket.display()))?;
    let record: SaleTicket =
        serde_json::from_str(&raw).map_err(|e| format!("{}: {e}", ticket.display()))?;
    let (sale, seed, object) = (
        parse_key(&record.sale)?,
        parse_key(&record.seed)?,
        parse_key(&record.object)?,
    );
    // Read against the id the ticket names: a node that shows another key or
    // digest makes the right key look wrong, and the dispute publishes the seed.
    let listing = parse_key(&record.listing)?;
    let answer = s.call(
        "bud_storageGetSale",
        json!({ "listing": hex::encode(listing) }),
    )?;
    let terms = listing_terms(&listing, &answer)?;
    let SaleMode::Online { receive_key } = &terms.mode else {
        return Err("no online listing with this id".into());
    };
    if terms.object != object {
        return Err("the ticket names another object than its listing".into());
    }
    let state = s.call("bud_storageGetSale", json!({ "sale": record.sale }))?;
    if state.get("stage").and_then(Value::as_str) != Some("key_posted") {
        return Err("the seller has not posted the key yet".into());
    }
    let masked = state
        .get("masked_key")
        .and_then(Value::as_str)
        .ok_or("no masked key")
        .and_then(|h| parse_key(h).map_err(|_| "a malformed masked key"))?;
    let (_, secret) =
        encapsulate_seeded(receive_key, &seed).map_err(|e| format!("encapsulate: {e}"))?;
    let key = apply_mask(&masked, &sale_mask(&sale, &secret));
    if sale_key_digest(&object, &key) != terms.key_digest {
        // The key is wrong: the seed proves it and the chain refunds.
        let hash = s.send_bud(BudTx::DisputeSale { sale, seed })?;
        s.wait_included(&[hash])?;
        return Err("the posted key was wrong: disputed, the payment is refunded".into());
    }
    let content = s.open_with(&object, Some(&ContentKey(key)))?;
    write_private(out, &content)?;
    println!("opened {} into {}", hex::encode(object), out.display());
    Ok(())
}

/// See [`Session::settled_key`]; `ask` reads one object's answer.
fn settled_key(
    commitment: &ObjectKey,
    me: &[u8; 32],
    ask: &dyn Fn(&ObjectKey) -> Result<Value, String>,
) -> Result<ObjectKey, String> {
    let mine = |answer: &Value| {
        answer.get("status").and_then(Value::as_str) == Some("live")
            && answer.get("owner").and_then(Value::as_str) == Some(hex::encode(me).as_str())
    };
    if mine(&ask(commitment)?) {
        return Ok(*commitment);
    }
    let scoped = BudRegistry::claimant_scoped_key(commitment, me);
    Ok(if mine(&ask(&scoped)?) {
        scoped
    } else {
        *commitment
    })
}

/// Whether a terminal acts on `c` instead of showing it: a control character
/// other than a tab can move the cursor, rewrite what stands above it or set
/// the window title, and a direction override turns the text after it around.
pub(super) fn steers_terminal(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') || (c.is_control() && c != '\t')
}

/// A line somebody else wrote as a terminal may show it: what would steer
/// the terminal is spelled out.
pub(super) fn shown_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for c in line.chars() {
        if steers_terminal(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Where the new copy of `publish` and `reseal` stands on the chain.
#[derive(Debug, PartialEq, Eq)]
enum NewCopy {
    /// Not registered.
    Absent,
    /// Live and this wallet's own.
    Own { confirmed: bool, expires: u64 },
}

/// Read the chain's answer about the new copy `object`, for the wallet `me`.
///
/// The old object goes only once the new one replaces it for this wallet. A
/// copy another account owns does not: its owner may delete it or let it
/// expire, and the content would be gone with it.
fn new_copy(answer: &Value, object: &ObjectKey, me: &str) -> Result<NewCopy, String> {
    if answer.get("status").and_then(Value::as_str) != Some("live") {
        return Ok(NewCopy::Absent);
    }
    let kept = "the object this wallet holds is left as it is";
    let owner = answer.get("owner").and_then(Value::as_str).unwrap_or("?");
    if owner != me {
        return Err(format!(
            "this content already stands as {}, owned by {owner}, who may delete it or let it \
             expire: {kept}",
            hex::encode(object)
        ));
    }
    if answer.get("retiring").and_then(Value::as_bool) != Some(false) {
        return Err(format!(
            "{} is being handed over to another owner: {kept}",
            hex::encode(object)
        ));
    }
    Ok(NewCopy::Own {
        confirmed: answer.get("custody_confirmed").and_then(Value::as_bool) == Some(true),
        expires: answer
            .get("expires_at_epoch")
            .and_then(Value::as_u64)
            .ok_or("the node names no expiry for the object")?,
    })
}

/// Wait until the holders confirmed the new copy `object`.
fn wait_confirmed(s: &Session, object: &ObjectKey) -> Result<(), String> {
    let object_hex = hex::encode(object);
    let deadline = Instant::now() + s.wait.max(Duration::from_secs(60));
    loop {
        let answer = s.call("bud_storageGetObject", json!({ "object": object_hex }))?;
        match new_copy(&answer, object, &s.address_hex())? {
            NewCopy::Own {
                confirmed: true, ..
            } => return Ok(()),
            NewCopy::Absent => return Err(format!("{object_hex} is not live")),
            NewCopy::Own { .. } => {}
        }
        if Instant::now() > deadline {
            return Err(format!(
                "the holders have not confirmed {object_hex} yet; the old object is kept, run \
                 the same command again to finish"
            ));
        }
        std::thread::sleep(POLL);
    }
}

/// `publish` and `reseal`: the content moves to a new object of the other
/// visibility, the NFT follows, the old object is deleted. Everything of the
/// old object, its catalog line with the key included, stays until the
/// holders confirmed the new one, so a step that fails loses nothing and the
/// same command goes on from there.
fn change_visibility(
    s: &mut Session,
    target: &str,
    lifetime: Lifetime,
    to: EntryVisibility,
) -> Result<(), String> {
    let (mut cat, head) = s.load_catalog()?;
    let t = resolve(&cat.view(), target)?;
    let entry = t
        .entry
        .clone()
        .ok_or("the wallet catalog does not list this object")?;
    // Publishing and resealing always make a new object: what was public
    // is only no longer served, never secret again.
    let step = match to {
        EntryVisibility::Public => visibility::Move::Publish,
        EntryVisibility::Sealed => visibility::Move::Reseal,
    };
    match visibility::step(visibility_of(&cat.view(), &entry), step) {
        Ok(visibility::Landing::NewObject(_)) => {}
        _ => return Err(format!("the object is already {to:?}")),
    }
    // The content passes through a private file in the state directory,
    // removed when this returns: one segment in memory at each step.
    let plain = s
        .state_dir
        .join(format!("view-{}.part", hex::encode(t.object)));
    let _plain_guard = TempFile::new(&plain);
    let key = s.key_of(&entry);
    let len = s.view_into(&t.object, key.as_ref(), &plain)?;
    let source =
        FileSource::open(&plain).map_err(|e| format!("cannot read {}: {e}", plain.display()))?;
    let plan = s.plan(len, lifetime)?;
    check_lifetime(&plan)?;
    let index = cat.next_index(s.device);
    let sealed_at = (to == EntryVisibility::Sealed).then_some((s.device, index));
    let (stream, film) = s.code_best(&source, sealed_at, plan.space)?;
    let (record, roots) = stream.record().map_err(|e| format!("coding: {e:?}"))?;
    let commitment = record.commitment;
    let mut object = s.settled_key(&commitment)?;
    if let Some(held) = cat.view().entries.get(&object) {
        return Err(format!(
            "the wallet already holds this content as `{}` ({}); `bud storage delete` removes \
             the other",
            held.name,
            hex::encode(object)
        ));
    }
    let answer = s.call(
        "bud_storageGetObject",
        json!({ "object": hex::encode(object) }),
    )?;
    let confirmed = match new_copy(&answer, &object, &s.address_hex())? {
        NewCopy::Absent => {
            let (tx, fee) = s.registration(
                &stream,
                (&record, &roots),
                film.as_ref(),
                plan.lifetime_epochs,
            )?;
            composite_put::covers(fee, s.spendable()?)?;
            if let Some(film) = &film {
                film.keep_for(s, &object)?;
            }
            let hash = s.send_bud(tx)?;
            s.wait_included(&[hash])?;
            object = s.settled_key(&commitment)?;
            false
        }
        // An earlier run registered it, or the wallet stored it by itself:
        // it still lives as long as this command promises.
        NewCopy::Own { confirmed, expires } => {
            let end = plan.epoch.saturating_add(plan.lifetime_epochs);
            let extra = end.saturating_sub(expires);
            if extra > 0 {
                composite_put::renew_to(s, &object, end, extra, 0)?;
            }
            confirmed
        }
    };
    if !confirmed {
        s.deliver_stream(&stream, &commitment, &object, &roots)?;
        wait_confirmed(s, &object)?;
    }
    if film.is_some() {
        let _ = std::fs::remove_file(film::kept(s, &object));
    }
    if to == EntryVisibility::Public {
        s.leave_traces(&source, &object);
    } else {
        s.keep_traces(&source, &object);
    }
    let mut pending = Vec::new();
    if let Some(id) = entry.nft {
        pending.push(
            s.send_bud(BudTx::MoveNft {
                nft: derive_bud_nft_id(id),
                object,
                sealed_meta: (to == EntryVisibility::Sealed)
                    .then(|| s.root.nft_meta_commitment(&object, &entry.name)),
            })?,
        );
    }
    let moved = CatalogEntry {
        device: s.device,
        index,
        object,
        visibility: to,
        ..entry
    };
    cat.append(
        s.device,
        CatalogOp::Move {
            from: t.object,
            to: moved,
        },
    )
    .map_err(|e| e.to_string())?;
    // A public one's sources stand on the chain, a sealed one's only here.
    let leans = film
        .as_ref()
        .filter(|_| to == EntryVisibility::Sealed)
        .map_or([].as_slice(), |f| &f.sources);
    cat.append(s.device, s.leans(object, &plain, leans)?)
        .map_err(|e| e.to_string())?;
    let cat_prepared = s.commit_catalog(&cat, head, &mut pending)?;
    s.wait_included(&pending)?;
    s.finish_catalog(&cat_prepared, head)?;
    let hash = s.send_bud(BudTx::DeleteObject { object: t.object })?;
    s.wait_included(&[hash])?;
    println!(
        "{} {} as {}",
        if to == EntryVisibility::Public {
            "published"
        } else {
            "resealed"
        },
        hex::encode(t.object),
        hex::encode(object)
    );
    Ok(())
}

fn status(s: &Session, t: &Target) -> Result<(), String> {
    let object_hex = hex::encode(t.object);
    let answer = s.call("bud_storageGetObject", json!({ "object": object_hex }))?;
    let placement = s.call("bud_storageGetPlacement", json!({ "object": object_hex }))?;
    let plan = s.plan(1, Lifetime::Epochs(1))?;
    let remaining = answer
        .get("expires_at_epoch")
        .and_then(Value::as_u64)
        .map(|expires| remaining_time(expires, plan.epoch, plan.epoch_secs, unix_now()));
    let out = json!({
        "object": object_hex,
        "name": t.entry.as_ref().map(|e| e.name.clone()),
        "status": answer.get("status"),
        "sealed": answer.get("sealed"),
        "object_len": answer.get("object_len"),
        "segments": answer.get("segments"),
        "custody_confirmed": answer.get("custody_confirmed"),
        "expires_at_epoch": answer.get("expires_at_epoch"),
        "remaining": remaining,
        "repairs_due": answer.get("repairs_due"),
        "owner": answer.get("owner"),
        "handover": handover_line(&answer),
        "reencoding": answer.get("reencoding"),
        "placement": placement,
    });
    println!("{}", super::shown_json(&out));
    Ok(())
}

/// Where a catalog entry stands: public, granted while the wallet has
/// given a grant over it, sealed otherwise.
fn visibility_of(view: &CatalogView, entry: &CatalogEntry) -> Visibility {
    match entry.visibility {
        EntryVisibility::Public => Visibility::Public,
        EntryVisibility::Sealed if view.given.values().any(|g| g.object == entry.object) => {
            Visibility::Granted
        }
        EntryVisibility::Sealed => Visibility::Sealed,
    }
}

fn print_catalog(view: &CatalogView, head: Option<ObjectKey>) {
    match head {
        Some(head) => println!("catalog: {}", hex::encode(head)),
        None => println!("catalog: none yet"),
    }
    for entry in view.entries.values() {
        let state = visibility_of(view, entry);
        println!(
            "{}  {:>12}  {:<7}  {:<6}  {}  {}{}",
            hex::encode(entry.object),
            entry.len,
            format!("{state:?}").to_lowercase(),
            match visibility::card(state, false) {
                visibility::Card::Open => "open",
                visibility::Card::Preview => "preview",
                visibility::Card::Sealed => "sealed",
            },
            entry.kind,
            entry.name,
            entry
                .nft
                .map(|id| format!("  nft {id}"))
                .unwrap_or_default()
        );
    }
    for (label, grants) in [("given", &view.given), ("received", &view.received)] {
        for g in grants.values() {
            println!(
                "grant {label}  {}  object {}  until epoch {}  {}",
                hex::encode(g.grant_tag),
                hex::encode(g.object),
                g.until_epoch,
                g.note
            );
        }
    }
}

/// Whether `path` is one PNG that names no layout and no animation: a
/// Single Frame symbol, not a picture of frames.
fn is_single_frame_png(path: &Path) -> Result<bool, String> {
    let png = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(budlum_core::bud::qr::container::recognize(&png)
        == Some(budlum_core::bud::qr::container::ContainerKind::PngDir)
        && budlum_core::bud::qr::layout::read_png(&png).is_ok_and(|r| r.layout.is_none())
        && budlum_core::bud::single_frame::object_from_single_frame_png(
            &png,
            &mut Meter::for_object(1 << 20),
        )
        .is_ok())
}

/// Read a Single Frame picture back into the object's content, checked
/// against the record it names.
fn single_frame_play(s: &Session, t: &Target, png: &Path, out: &Path) -> Result<(), String> {
    let answer = s.call(
        "bud_storageGetObject",
        json!({ "object": hex::encode(t.object) }),
    )?;
    let record = client::record_from_answer(&answer).map_err(|e| e.to_string())?;
    let picture = std::fs::read(png).map_err(|e| format!("{}: {e}", png.display()))?;
    let mut meter = Meter::for_object(1 << 20);
    let object = budlum_core::bud::single_frame::object_from_single_frame_png(&picture, &mut meter)
        .map_err(|e| e.to_string())?;
    let bin = object.encode().map_err(|e| format!("{e:?}"))?;
    if commit_object(&bin, &record.profile) != Some(record.commitment) {
        return Err("the symbol holds another object".into());
    }
    let bytes = match record.content_id.kind {
        ContentIdKind::Public => object.public_content().map_err(|e| format!("{e:?}"))?,
        ContentIdKind::Sealed => {
            let entry = t
                .entry
                .as_ref()
                .ok_or("a sealed object needs its catalog entry")?;
            let key = s.key_of(entry).ok_or("no content key")?;
            budlum_core::bud::seal::open_sealed_object(&object, &key, &mut meter)
                .map_err(|e| format!("{e:?}"))?
        }
    };
    write_private(out, &bytes)?;
    println!(
        "one symbol read, {} bytes to {}",
        bytes.len(),
        out.display()
    );
    Ok(())
}

/// A catalog name, or a commitment in hex.
fn resolve(view: &CatalogView, target: &str) -> Result<Target, String> {
    let named: Vec<&CatalogEntry> = view.entries.values().filter(|e| e.name == target).collect();
    match named.as_slice() {
        [one] => {
            return Ok(Target {
                object: one.object,
                entry: Some((*one).clone()),
            })
        }
        [] => {}
        many => {
            let list: Vec<String> = many.iter().map(|e| hex::encode(e.object)).collect();
            return Err(format!(
                "`{target}` names {} objects; give one commitment: {}",
                many.len(),
                list.join(", ")
            ));
        }
    }
    let object = parse_key(target)
        .map_err(|_| format!("`{target}` is neither a catalog name nor a commitment"))?;
    Ok(Target {
        object,
        entry: view.entries.get(&object).cloned(),
    })
}

/// A binary PGM picture (`P5`, 8-bit): its luminance, width and height.
fn read_pgm(path: &Path) -> Result<(Vec<u8>, usize, usize), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bad = || format!("{}: not a binary 8-bit PGM picture", path.display());
    let mut fields: Vec<&[u8]> = Vec::new();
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
        let start = at;
        while bytes.get(at).is_some_and(|b| !b.is_ascii_whitespace()) {
            at += 1;
        }
        fields.push(
            bytes
                .get(start..at)
                .filter(|f| !f.is_empty())
                .ok_or_else(bad)?,
        );
    }
    let number = |field: &[u8]| -> Result<usize, String> {
        std::str::from_utf8(field)
            .ok()
            .and_then(|t| t.parse().ok())
            .ok_or_else(bad)
    };
    let [magic, width, height, depth] = fields.as_slice() else {
        return Err(bad());
    };
    if *magic != b"P5" || number(depth)? != 255 {
        return Err(bad());
    }
    let (w, h) = (number(width)?, number(height)?);
    let pixels = bytes
        .get(at + 1..)
        .and_then(|rest| rest.get(..w.checked_mul(h)?))
        .ok_or_else(bad)?;
    Ok((pixels.to_vec(), w, h))
}

/// Write a binary PGM picture.
fn write_pgm(path: &Path, luma: &[u8], width: usize, height: usize) -> Result<(), String> {
    let mut bytes = format!("P5\n{width} {height}\n255\n").into_bytes();
    bytes.extend_from_slice(luma);
    std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn parse_key(raw: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(raw.trim().trim_start_matches("0x")).map_err(|e| e.to_string())?;
    bytes
        .try_into()
        .map_err(|_| "expected 32 bytes of hex".to_owned())
}

/// The device id this machine writes under, made on first use. Every
/// content-key path carries it, so two machines never derive one key for
/// two objects.
fn load_device(state_dir: &Path) -> Result<u32, String> {
    let path = state_dir.join("device");
    if let Ok(raw) = std::fs::read_to_string(&path) {
        return raw
            .trim()
            .parse::<u32>()
            .map_err(|e| format!("{}: {e}", path.display()));
    }
    let mut bytes = [0u8; 4];
    {
        use rand::Rng;
        rand::rng().fill_bytes(&mut bytes);
    }
    let device = u32::from_le_bytes(bytes);
    write_private(&path, device.to_string().as_bytes())?;
    Ok(device)
}

/// Write a file only its owner reads, making its directory as needed.
/// A new file at `path`, truncated, readable by this user alone.
/// One HTTP response of the S3 face.
struct S3Reply {
    status: u16,
    content_type: &'static str,
    etag: Option<[u8; 32]>,
    body: S3Body,
}

enum S3Body {
    Bytes(Vec<u8>),
    /// A file streamed back and removed afterwards; `send` false for HEAD.
    File {
        path: PathBuf,
        len: u64,
        send: bool,
    },
}

impl S3Reply {
    fn xml(status: u16, body: String) -> Self {
        Self {
            status,
            content_type: "application/xml",
            etag: None,
            body: S3Body::Bytes(body.into_bytes()),
        }
    }

    fn error(e: &budlum_core::bud::s3_face::S3Error) -> Self {
        Self::xml(e.status, e.xml())
    }

    fn write(self, stream: &mut std::net::TcpStream) -> std::io::Result<()> {
        let reason = match self.status {
            200 => "OK",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            409 => "Conflict",
            411 => "Length Required",
            413 => "Payload Too Large",
            _ => "Error",
        };
        let len = match &self.body {
            S3Body::Bytes(b) => u64::try_from(b.len()).unwrap_or(u64::MAX),
            S3Body::File { len, .. } => *len,
        };
        let mut head = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {len}\r\n\
             X-Content-Type-Options: nosniff\r\nConnection: close\r\n",
            self.status, self.content_type
        );
        if let Some(etag) = self.etag {
            head.push_str(&format!("ETag: \"{}\"\r\n", hex::encode(etag)));
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes())?;
        match self.body {
            S3Body::Bytes(b) => stream.write_all(&b)?,
            S3Body::File { path, send, .. } => {
                let guard = TempFile::new(&path);
                if send {
                    let mut file = std::fs::File::open(&path)?;
                    std::io::copy(&mut file, stream)?;
                }
                drop(guard);
            }
        }
        stream.flush()
    }
}

/// Why a body in `aws-chunked` framing is refused, and what to set.
const CHUNKED: &str = "the face takes a plain body, not aws-chunked: set the client's \
     request checksum calculation to when_required and turn payload signing off";

/// How long the face waits on one read or write: it serves one call at a
/// time, so a silent connection must not hold it.
const FROM_A_PAGE: &str = "the face does not answer a request made by a web page";

const S3_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// The request line, headers and the rest of the stream of one call.
struct S3Request {
    method: String,
    target: String,
    content_length: Option<u64>,
    content_type: String,
    reader: std::io::BufReader<Box<dyn Read>>,
}

/// Whether a `Host` header names this machine's loopback: `localhost` or a
/// loopback address, with or without a port.
fn is_loopback_host(host: &str) -> bool {
    let name = match host.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map_or("", |(name, _)| name),
        None => host.rsplit_once(':').map_or(host, |(name, _)| name),
    };
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Read one call's request line and headers.
///
/// The face opens sealed objects and spends for whoever calls it, so a
/// request must name the loopback it was sent to: a web page whose name was
/// pointed at this machine carries its own name there. A body in `aws-chunked`
/// framing is refused, since its frames would be stored as content.
fn read_s3_request(stream: Box<dyn Read>) -> Result<S3Request, String> {
    use std::io::BufRead as _;
    const MAX_HEAD: u64 = 16 * 1024;
    let mut reader = std::io::BufReader::new(stream);
    let mut head = Read::by_ref(&mut reader).take(MAX_HEAD);
    let mut next_line = || -> Result<String, String> {
        let mut line = String::new();
        head.read_line(&mut line).map_err(|e| e.to_string())?;
        if line.ends_with('\n') {
            Ok(line)
        } else {
            Err(String::from("the request head is cut short or over 16 KiB"))
        }
    };
    let line = next_line()?;
    let mut parts = line.split_whitespace();
    let method = parts.next().ok_or("an empty request")?.to_string();
    let target = parts.next().ok_or("a request with no target")?.to_string();
    let (mut content_length, mut content_type) = (None, String::from("application/octet-stream"));
    let mut host = None;
    loop {
        let header = next_line()?;
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            match name.trim().to_ascii_lowercase().as_str() {
                "content-length" => content_length = value.trim().parse().ok(),
                "content-type" => content_type = value.trim().chars().take(128).collect(),
                "host" if host.is_some() => {
                    return Err(String::from("the request names two hosts"));
                }
                "host" => host = Some(value.trim().to_string()),
                // A page of another site can make the browser on this machine
                // ask, and learn from the outcome which keys exist. A program
                // that speaks S3 sends neither header.
                "origin" => return Err(String::from(FROM_A_PAGE)),
                "sec-fetch-site" if !value.trim().eq_ignore_ascii_case("none") => {
                    return Err(String::from(FROM_A_PAGE));
                }
                "content-encoding" if value.to_ascii_lowercase().contains("aws-chunked") => {
                    return Err(String::from(CHUNKED));
                }
                "x-amz-content-sha256" if value.trim().starts_with("STREAMING-") => {
                    return Err(String::from(CHUNKED));
                }
                _ => {}
            }
        }
    }
    if !host.as_deref().is_some_and(is_loopback_host) {
        return Err(String::from(
            "the request does not name this machine's loopback as its host",
        ));
    }
    Ok(S3Request {
        method,
        target,
        content_length,
        content_type,
        reader,
    })
}

/// `bud storage s3`: serve the S3 face until interrupted.
fn serve_s3(
    s: &mut Session,
    bucket: &str,
    listen: &str,
    lifetime: &LifetimeArgs,
) -> Result<(), String> {
    let addr: std::net::SocketAddr = listen
        .parse()
        .map_err(|e| format!("--listen {listen}: {e}"))?;
    if !addr.ip().is_loopback() {
        return Err(String::from(
            "the S3 face holds the wallet and listens on loopback only",
        ));
    }
    let owner = rpc_call(&s.rpc, "bud_bnsResolve", json!([bucket]))?;
    let owner = owner.as_str().unwrap_or_default().trim_start_matches("0x");
    if !owner.eq_ignore_ascii_case(&s.address_hex()) {
        return Err(format!(
            "{bucket} does not resolve to this wallet; the bucket is the wallet's own BNS name"
        ));
    }
    let listener = std::net::TcpListener::bind(addr).map_err(|e| format!("{listen}: {e}"))?;
    println!("S3 face for {bucket} on http://{addr} (path-style; objects sealed on this machine)");
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let request = stream
            .set_read_timeout(Some(S3_IO_TIMEOUT))
            .and_then(|()| stream.set_write_timeout(Some(S3_IO_TIMEOUT)))
            .and_then(|()| stream.try_clone())
            .map_err(|e| e.to_string())
            .and_then(|reader| read_s3_request(Box::new(reader)));
        let reply = match request {
            Ok(request) => s3_call(s, bucket, lifetime, request),
            Err(e) => S3Reply::xml(
                400,
                budlum_core::bud::s3_face::S3Error {
                    status: 400,
                    code: "BadRequest",
                    message: e,
                }
                .xml(),
            ),
        };
        if let Err(e) = reply.write(&mut stream) {
            eprintln!("s3 face: {e}");
        }
    }
    Ok(())
}

fn s3_call(
    s: &mut Session,
    bucket: &str,
    lifetime: &LifetimeArgs,
    mut request: S3Request,
) -> S3Reply {
    use budlum_core::bud::s3_face::{self, S3Error, S3Op};
    let fail = |status: u16, code: &'static str, message: String| {
        S3Reply::error(&S3Error {
            status,
            code,
            message,
        })
    };
    let op = match s3_face::parse_request(&request.method, &request.target) {
        Ok(op) => op,
        Err(e) => return S3Reply::error(&e),
    };
    let named = match &op {
        S3Op::Put { bucket: b, .. }
        | S3Op::Get { bucket: b, .. }
        | S3Op::Head { bucket: b, .. }
        | S3Op::List { bucket: b, .. } => b.clone(),
    };
    if named != bucket {
        return fail(
            404,
            "NoSuchBucket",
            format!("this face serves {bucket} only"),
        );
    }
    let catalog = match s.load_catalog() {
        Ok((cat, _)) => cat.view(),
        Err(e) => return fail(500, "InternalError", e),
    };
    match op {
        S3Op::List { prefix, .. } => {
            let objects: Vec<s3_face::ListedObject> = catalog
                .entries
                .values()
                .filter_map(|e| {
                    let key = s3_face::key_of(bucket, &e.name)?;
                    key.starts_with(&prefix).then(|| s3_face::ListedObject {
                        key: key.to_string(),
                        size: e.len,
                        commitment: e.object,
                    })
                })
                .collect();
            S3Reply::xml(200, s3_face::list_objects_xml(bucket, &prefix, &objects))
        }
        S3Op::Get { key, .. } | S3Op::Head { key, .. } => {
            let name = s3_face::catalog_name(bucket, &key);
            let Some(entry) = catalog.entries.values().find(|e| e.name == name).cloned() else {
                return fail(404, "NoSuchKey", format!("no object {key}"));
            };
            let content_key = s.key_of(&entry);
            // The opened content stays in the wallet's own folder: a shared
            // one lets another account place the file first.
            let path = s.state_dir.join(format!(
                ".bud-s3-{}-{}",
                std::process::id(),
                hex::encode(entry.object)
            ));
            let len = match s.view_into(&entry.object, content_key.as_ref(), &path) {
                Ok(len) => len,
                Err(e) => return fail(500, "InternalError", e),
            };
            S3Reply {
                status: 200,
                content_type: "application/octet-stream",
                etag: Some(entry.object),
                body: S3Body::File {
                    path,
                    len,
                    send: request.method == "GET",
                },
            }
        }
        S3Op::Put { key, .. } => {
            let name = s3_face::catalog_name(bucket, &key);
            if catalog.entries.values().any(|e| e.name == name) {
                return fail(
                    409,
                    "ObjectExists",
                    format!("{key} exists; an object never changes (delete it first)"),
                );
            }
            let Some(len) = request.content_length else {
                return fail(411, "MissingContentLength", "a PUT names its length".into());
            };
            if len > s3_face::MAX_PUT_BYTES {
                return fail(
                    413,
                    "EntityTooLarge",
                    "a larger file goes through bud storage put".into(),
                );
            }
            let path = s
                .state_dir
                .join(format!(".bud-s3-put-{}", std::process::id()));
            let guard = TempFile::new(&path);
            let copied = create_private(&path).and_then(|mut file| {
                let mut body = (&mut request.reader).take(len);
                std::io::copy(&mut body, &mut file).map_err(|e| e.to_string())
            });
            match copied {
                Ok(n) if n == len => {}
                Ok(_) => return fail(400, "IncompleteBody", "the body ended early".into()),
                Err(e) => return fail(500, "InternalError", e),
            }
            let kind = request.content_type;
            // `--until` is read again at each upload: the time left shrinks.
            let lifetime = match lifetime.resolve(unix_now()) {
                Ok(l) => l,
                Err(e) => return fail(400, "InvalidArgument", e),
            };
            let how = PutHow {
                public: false,
                lifetime,
                mint: false,
                dictionary: None,
            };
            if let Err(e) = put(s, &path, &how, &name, &kind) {
                // A transaction that never landed leaves a gap after it: the
                // next call reads the nonce from the chain again.
                s.next_nonce = None;
                return fail(500, "InternalError", e);
            }
            drop(guard);
            let etag = s.load_catalog().ok().and_then(|(cat, _)| {
                cat.view()
                    .entries
                    .values()
                    .find(|e| e.name == name)
                    .map(|e| e.object)
            });
            S3Reply {
                status: 200,
                content_type: "application/xml",
                etag,
                body: S3Body::Bytes(Vec::new()),
            }
        }
    }
}

/// A new directory only this user reads.
fn create_private_dir(path: &Path) -> Result<(), String> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    let _ = std::fs::remove_dir_all(path);
    builder
        .create(path)
        .map_err(|e| format!("{}: {e}", path.display()))
}

pub(super) fn create_private(path: &Path) -> Result<std::fs::File, String> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let at = |e: std::io::Error| format!("{}: {e}", path.display());
    let file = options.open(path).map_err(at)?;
    // The mode above is for a file made here. One that stood already keeps
    // its own, and would show the new content to whoever could read the old.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = file.metadata().map_err(at)?;
        if meta.is_file() && meta.permissions().mode() & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(at)?;
        }
    }
    Ok(file)
}

/// Write `bytes` to `path` for this user alone. A plain file is replaced in
/// one step: a catalog copy, a resume journal or a device number cut in the
/// middle would stop later commands or name another device.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let plain = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta.is_file(),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    };
    if !plain {
        return create_private(path)?
            .write_all(bytes)
            .map_err(|e| format!("{}: {e}", path.display()));
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    budlum_core::crypto::key_file::write_atomic_owner_only(path, bytes)
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod lifetime_tests {
    use super::*;
    use budlum_core::bud::params::BudParams;

    /// The epochs the chain charges for what the flags name: whole epochs as
    /// given, days and seconds rounded up by the chain's own `epochs_for`.
    fn epochs(args: &LifetimeArgs, now: u64) -> u64 {
        let (field, value) = args.resolve(now).expect("a lifetime").request_field();
        let bud = BudParams::TESTNET;
        match field {
            "lifetime_epochs" => value,
            "lifetime_days" => bud.epochs_for(value.saturating_mul(86_400)),
            "lifetime_secs" => bud.epochs_for(value),
            other => panic!("no lifetime field {other}"),
        }
    }

    #[test]
    fn the_cli_turns_hours_and_dates_into_epochs_rounding_up() {
        let hours = |h| LifetimeArgs {
            hours: Some(h),
            ..LifetimeArgs::default()
        };
        // 150-second epochs: an hour is 24 epochs exactly, a day 576.
        assert_eq!(epochs(&hours(1), 0), 24);
        assert_eq!(epochs(&hours(24), 0), 576);
        let days = LifetimeArgs {
            days: Some(1),
            ..LifetimeArgs::default()
        };
        assert_eq!(epochs(&days, 0), 576);
        assert_eq!(epochs(&LifetimeArgs::default(), 0), 30 * 576);
        // A moment 151 seconds away pays for two epochs, never one.
        let now = parse_moment("2027-03-01T12:00:00Z").expect("a moment");
        let until = |text: &str| LifetimeArgs {
            until: Some(text.to_owned()),
            ..LifetimeArgs::default()
        };
        assert_eq!(epochs(&until("2027-03-01T12:02:31Z"), now), 2);
        assert_eq!(epochs(&until("2027-03-02"), now), 288, "twelve hours");
        assert_eq!(epochs(&until(&(now + 1).to_string()), now), 1);
        assert!(until("2027-03-01T11:59:59Z").resolve(now).is_err());
        assert!(until("2027-13-01").resolve(now).is_err());
        let epochs_arg = LifetimeArgs {
            epochs: Some(16),
            ..LifetimeArgs::default()
        };
        assert_eq!(epochs(&epochs_arg, 0), 16);
    }

    #[test]
    fn the_cli_reads_its_limits_from_the_plan() {
        use budlum_core::bud::registry::BudRegistry;
        let mut params = BudParams::TESTNET;
        params.limits.max_object_bytes = 2 << 20;
        params.limits.upload_session_secs = 60;
        let mut registry = BudRegistry::default();
        registry.set_params(params);
        let answer = registry
            .storage_plan(1, 16, 0, None, Durability::Kale)
            .map_err(|e| format!("{e:?}"))
            .and_then(|plan| serde_json::to_value(plan).map_err(|e| e.to_string()))
            .expect("a plan");
        let (plan, limits) = parse_plan(&answer).expect("the answer reads");
        assert_eq!(
            limits, params.limits,
            "the client codes within the chain's set"
        );
        assert!(limits.admit_object(3 << 20).is_err());
        assert_eq!(plan.min_lifetime_epochs, params.min_lifetime_epochs());
        assert_eq!(plan.epoch_secs, params.epoch_secs);
        let mut old = answer;
        old.as_object_mut().map(|m| m.remove("limits"));
        assert!(parse_plan(&old).is_err(), "no built-in set stands in");
    }

    #[test]
    fn a_date_reads_and_prints_as_the_same_moment() {
        for text in [
            "1970-01-01T00:00:00Z",
            "2000-02-29T23:59:59Z",
            "2027-03-01T12:00:00Z",
        ] {
            assert_eq!(format_moment(parse_moment(text).expect("parses")), text);
        }
        assert_eq!(parse_moment("1970-01-02").expect("a date"), 86_400);
    }

    #[test]
    fn the_remaining_time_counts_the_last_paid_epoch() {
        let left = remaining_time(100, 77, 150, 0);
        assert_eq!(left["epochs"], 24);
        assert_eq!(left["hours"], 1);
        assert_eq!(left["ends_at"], "1970-01-01T01:00:00Z");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_cannot_stretch_the_lifetime_the_wallet_pays_for() {
        // 150 seconds an epoch on the testnet, 600 on mainnet.
        assert_eq!(Lifetime::Days(30).epochs_on(45_261), 17_280);
        assert_eq!(Lifetime::Days(30).epochs_on(45_260), 4_320);
        assert_eq!(Lifetime::Secs(601).epochs_on(45_260), 2);
        assert_eq!(Lifetime::Epochs(16).epochs_on(45_260), 16);
        assert_eq!(Lifetime::Epochs(16).check_planned(16), Ok(()));
        for planned in [0, 15, 17, u64::MAX] {
            let error = Lifetime::Epochs(16)
                .check_planned(planned)
                .expect_err("another lifetime than the one asked for");
            assert!(error.contains("nothing signed"), "{error}");
        }
    }

    #[test]
    fn an_upload_is_delivered_to_the_wallets_own_registration() {
        let (commitment, me, other) = ([7; 32], [1; 32], [2; 32]);
        let scoped = BudRegistry::claimant_scoped_key(&commitment, &me);
        let owned = |owner: Option<[u8; 32]>| match owner {
            Some(o) => json!({ "status": "live", "owner": hex::encode(o) }),
            None => json!({ "status": "unknown" }),
        };
        let settled = |at_commitment, at_scoped| {
            settled_key(&commitment, &me, &|key| {
                Ok(owned(if *key == commitment {
                    at_commitment
                } else {
                    assert_eq!(*key, scoped);
                    at_scoped
                }))
            })
        };
        // The usual registration, whoever else looked at it.
        assert_eq!(settled(Some(me), None), Ok(commitment));
        // Another account got the commitment first: ours is the scoped one,
        // also once the other one is gone.
        assert_eq!(settled(Some(other), Some(me)), Ok(scoped));
        assert_eq!(settled(None, Some(me)), Ok(scoped));
        // Deduplicated onto a public copy, or not registered yet.
        assert_eq!(settled(Some(other), None), Ok(commitment));
        assert_eq!(settled(None, None), Ok(commitment));
        // A node that shows nothing readable is not guessed around.
        assert!(settled_key(&commitment, &me, &|_| Err(String::from("no answer"))).is_err());
    }

    #[test]
    fn a_text_object_cannot_steer_the_terminal() {
        assert_eq!(shown_line("a\tpäivä ☕"), "a\tpäivä ☕");
        assert_eq!(shown_line("a\u{202e}b"), "a\\u{202e}b");
        assert_eq!(
            shown_line("\u{1b}]0;x\u{7}\u{9b}2J\rok"),
            "\\u{1b}]0;x\\u{7}\\u{9b}2J\\rok"
        );
    }

    #[test]
    fn the_old_object_goes_only_for_a_copy_the_wallet_owns() {
        let (object, me) = ([7; 32], hex::encode([1; 32]));
        let read = |answer: &Value| new_copy(answer, &object, &me);
        for absent in [
            Value::Null,
            json!({ "status": "unknown" }),
            json!({ "status": "replaced" }),
        ] {
            assert_eq!(read(&absent), Ok(NewCopy::Absent));
        }
        let own = json!({
            "status": "live",
            "owner": me,
            "retiring": false,
            "custody_confirmed": true,
            "expires_at_epoch": 90,
        });
        let standing = |confirmed| NewCopy::Own {
            confirmed,
            expires: 90,
        };
        assert_eq!(read(&own), Ok(standing(true)));
        for unsaid in [json!(false), Value::Null, json!("true")] {
            let mut shown = own.clone();
            shown["custody_confirmed"] = unsaid;
            assert_eq!(read(&shown), Ok(standing(false)));
        }
        for (field, value) in [
            ("owner", json!(hex::encode([2; 32]))),
            ("owner", Value::Null),
            ("retiring", json!(true)),
            ("retiring", Value::Null),
            ("expires_at_epoch", Value::Null),
        ] {
            let mut shown = own.clone();
            shown[field] = value;
            assert!(read(&shown).is_err(), "{field}: {shown}");
        }
    }

    #[test]
    fn a_second_purchase_never_replaces_a_ticket() {
        let dir = tempfile::tempdir().expect("temp dir");
        let ticket = dir.path().join("ticket.json");
        assert_eq!(check_ticket_is_free(&ticket), Ok(()));
        write_private(&ticket, b"seed").expect("writes");
        let error = check_ticket_is_free(&ticket).expect_err("a ticket stands there");
        assert!(error.contains("never overwritten"), "{error}");
    }

    #[test]
    fn a_node_cannot_show_a_buyer_other_terms() {
        use budlum_core::data_market::sale::{listing_id, ListingTerms, SaleMode};
        let terms = ListingTerms {
            object: [2; 32],
            price_atoms: 700,
            key_digest: [3; 32],
            mode: SaleMode::Online {
                receive_key: vec![4; 1216],
            },
            bond_atoms: 0,
            preview: Some([5; 32]),
        };
        let id = listing_id(&[1; 32], &terms);
        let honest = json!({
            "mode": "online",
            "seller": hex::encode([1; 32]),
            "object": hex::encode([2; 32]),
            "price_atoms": 700,
            "key_digest": hex::encode([3; 32]),
            "receive_key": hex::encode(vec![4; 1216]),
            "preview": hex::encode([5; 32]),
            "bond_atoms": 900,
        });
        assert_eq!(listing_terms(&id, &honest), Ok(terms));
        for (field, value) in [
            ("price_atoms", json!(7)),
            ("receive_key", json!(hex::encode(vec![6; 1216]))),
            ("object", json!(hex::encode([6; 32]))),
            ("key_digest", json!(hex::encode([6; 32]))),
            ("seller", json!(hex::encode([6; 32]))),
            ("preview", Value::Null),
        ] {
            let mut shown = honest.clone();
            shown[field] = value;
            assert!(listing_terms(&id, &shown).is_err(), "{field}");
        }
        assert!(listing_terms(&id, &Value::Null).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_others_could_read_is_closed_before_it_is_written() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o777;
        let open = |name: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, "old and longer").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            path
        };

        let streamed = open("streamed");
        let mut file = create_private(&streamed).unwrap();
        assert_eq!(mode(&streamed), 0o600, "before the first byte");
        file.write_all(b"new").unwrap();
        assert_eq!(std::fs::read(&streamed).unwrap(), b"new");

        // Replaced in one step: who holds the old file open reads the old one.
        let whole = open("whole");
        let mut reader = std::fs::File::open(&whole).unwrap();
        write_private(&whole, b"new").unwrap();
        let mut held = String::new();
        reader.read_to_string(&mut held).unwrap();
        assert_eq!(held, "old and longer");
        assert_eq!(std::fs::read(&whole).unwrap(), b"new");
        assert_eq!(mode(&whole), 0o600);

        // A link is followed, not replaced, and a missing folder is made.
        let target = open("target");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        write_private(&link, b"new").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert_eq!(mode(&target), 0o600);
        let deep = dir.path().join("a/b/deep");
        write_private(&deep, b"new").unwrap();
        assert_eq!(mode(&deep), 0o600);
    }

    #[test]
    fn a_catalog_version_another_device_wrote_past_comes_back() {
        let root = DataRoot::from_seed(&[3; 32]);
        let sealed = |cat: &Catalog, prev| {
            let object = cat.seal(&root, fresh_sealed_salt(), prev).unwrap();
            let bytes = object.encode().unwrap();
            let profile = budlum_core::bud::limits::Profile::P0;
            let key = commit_object(&bytes, &profile).unwrap();
            (object, key)
        };
        let mut base = Catalog::new();
        base.append(1, CatalogOp::Add(entry("base", 1))).unwrap();
        let mut mine = base.clone();
        mine.append(1, CatalogOp::Add(entry("mine", 2))).unwrap();
        let mut theirs = base.clone();
        theirs
            .append(9, CatalogOp::Add(entry("theirs", 3)))
            .unwrap();
        let local = sealed(&mine, None);
        let head = Some([8; 32]);
        let names = |cat: &Catalog| -> Vec<String> {
            cat.view().entries.into_values().map(|e| e.name).collect()
        };

        // Theirs landed last: the chain points past mine, which still stands.
        let mut cat = theirs.clone();
        merge_standing(&mut cat, head, &local, &root, &|_| Ok(true)).unwrap();
        assert_eq!(names(&cat), ["base", "mine", "theirs"]);
        assert!(cat.next_index(1) > 2, "the index of mine is not used again");

        // Mine never landed (or was replaced): nothing of it is shown.
        let mut cat = theirs.clone();
        merge_standing(&mut cat, head, &local, &root, &|_| Ok(false)).unwrap();
        assert_eq!(names(&cat), ["base", "theirs"]);

        // The pointed version is read already; the chain is not asked.
        let mut cat = mine.clone();
        let asked = |_: &ObjectKey| Err(String::from("asked"));
        merge_standing(&mut cat, Some(local.1), &local, &root, &asked).unwrap();
        assert_eq!(names(&cat), ["base", "mine"]);
        assert!(merge_standing(&mut cat, head, &local, &root, &asked).is_err());
    }

    #[test]
    fn the_s3_face_answers_only_a_plain_request_to_loopback() {
        let read = |head: &str| {
            let bytes = std::io::Cursor::new(head.as_bytes().to_vec());
            read_s3_request(Box::new(bytes))
        };
        let with = |headers: &str| read(&format!("PUT /a.bud/k HTTP/1.1\r\n{headers}\r\nbody"));
        for host in [
            "localhost:9000",
            "127.0.0.1:9000",
            "127.0.0.1",
            "[::1]:9000",
        ] {
            let mut request = with(&format!("Host: {host}\r\nContent-Length: 4\r\n")).unwrap();
            assert_eq!(request.content_length, Some(4));
            let mut body = String::new();
            request.reader.read_to_string(&mut body).unwrap();
            assert_eq!(body, "body");
        }
        for headers in [
            "",
            "Host: evil.example:9000\r\n",
            "Host: 127.0.0.1.evil.example\r\n",
            "Host: localhost\r\nHost: evil.example\r\n",
            "Host: localhost\r\nOrigin: https://evil.example\r\n",
            "Host: localhost\r\nOrigin: null\r\n",
            "Host: localhost\r\nSec-Fetch-Site: cross-site\r\n",
            "Host: localhost\r\nsec-fetch-site: same-site\r\n",
            "Host: localhost\r\nContent-Encoding: aws-chunked\r\n",
            "Host: localhost\r\nx-amz-content-sha256: STREAMING-UNSIGNED-PAYLOAD-TRAILER\r\n",
        ] {
            assert!(with(headers).is_err(), "{headers}");
        }
        assert!(with("Host: localhost\r\nSec-Fetch-Site: none\r\n").is_ok());
        // A head that ends early or never ends is no request.
        assert!(read("GET /a.bud/k HTTP/1.1\r\nHost: localhost\r\n").is_err());
        assert!(read(&"x".repeat(1 << 20)).is_err());
    }

    /// A batch the holder refused is offered again until it is taken; one
    /// that is never taken fails the delivery instead of being reported as
    /// handed over. A refusal used to print a note and move on, so the
    /// holder's share stayed short and the object was never confirmed.
    #[test]
    fn a_refused_batch_is_offered_again_and_a_lasting_refusal_fails_the_delivery() {
        let refused = json!({ "relay_error": "RateLimited" });
        let taken = json!({ "relay_error": null, "relayed": 64 });
        let mut answers = vec![taken, refused.clone(), refused.clone()];
        let mut offers = 0;
        let far = Instant::now() + Duration::from_secs(60);
        push_batch(
            &mut || {
                offers += 1;
                answers.pop().ok_or_else(|| String::from("asked too often"))
            },
            far,
            Duration::ZERO,
        )
        .expect("the third offer is taken");
        assert_eq!(offers, 3, "each refusal is followed by one more offer");

        let mut lasting = 0;
        let err = push_batch(
            &mut || {
                lasting += 1;
                Ok(refused.clone())
            },
            Instant::now(),
            Duration::ZERO,
        )
        .expect_err("a batch never taken is an error");
        assert_eq!(err, "RateLimited");
        assert_eq!(lasting, 1, "a passed deadline stops at the first refusal");

        let mut broken = || Err::<Value, String>(String::from("node down"));
        assert_eq!(
            push_batch(&mut broken, far, Duration::ZERO),
            Err(String::from("node down")),
            "an RPC failure is not a refusal to wait out"
        );
    }

    /// The node answers a push only after it relayed the batch and waited
    /// for the holder's receipt. A client whose read gave up first used to
    /// end the whole delivery on a batch the node was still finishing (the
    /// 4 GiB nightly round trip failed that way); the push now waits longer
    /// than the node does, and a timed-out read is offered again.
    #[test]
    fn a_push_waits_out_the_nodes_relay_and_offers_a_timed_out_batch_again() {
        assert!(
            PUSH_CALL_TIMEOUT
                > Duration::from_secs(15) + Duration::from_secs(super::super::RPC_TIMEOUT_SECS),
            "a push must outwait the node's 15 s relay budget plus an ordinary call"
        );
        let timed_out =
            format!("{RESPONSE_READ_ERROR}: Resource temporarily unavailable (os error 11)");
        let taken = json!({ "relay_error": null, "relayed": 64 });
        let mut answers = vec![Ok(taken), Err(timed_out.clone())];
        let mut offers = 0;
        push_batch(
            &mut || {
                offers += 1;
                answers
                    .pop()
                    .unwrap_or_else(|| Err(String::from("asked too often")))
            },
            Instant::now() + Duration::from_secs(60),
            Duration::ZERO,
        )
        .expect("the batch is taken once the node answers");
        assert_eq!(offers, 2, "a timed-out read is followed by one more offer");

        let err = push_batch(
            &mut || Err(timed_out.clone()),
            Instant::now(),
            Duration::ZERO,
        )
        .expect_err("a batch whose answer never arrives is an error");
        assert_eq!(err, timed_out);

        let mut refused_rpc = 0;
        let err = push_batch(
            &mut || {
                refused_rpc += 1;
                Err(String::from("JSON-RPC error: invalid params"))
            },
            Instant::now() + Duration::from_secs(60),
            Duration::ZERO,
        )
        .expect_err("an RPC refusal ends the delivery");
        assert_eq!(err, "JSON-RPC error: invalid params");
        assert_eq!(refused_rpc, 1, "an RPC refusal is not offered again");
    }

    /// A door answers a push past its per-address budget with HTTP 429 and
    /// keeps nothing of it. That push is offered again after a pause, as a
    /// holder's refusal is; it used to end the whole delivery.
    #[test]
    fn a_push_over_the_doors_budget_is_offered_again() {
        let over = String::from("RPC HTTP 429: \"Too many requests\"");
        assert!(over.starts_with(TOO_MANY));
        let taken = json!({ "relay_error": null, "relayed": 64 });
        let mut answers = vec![Ok(taken), Err(over.clone()), Err(over.clone())];
        let mut offers = 0;
        push_batch(
            &mut || {
                offers += 1;
                answers
                    .pop()
                    .unwrap_or_else(|| Err(String::from("asked too often")))
            },
            Instant::now() + Duration::from_secs(60),
            Duration::ZERO,
        )
        .expect("the batch is taken once the door has budget again");
        assert_eq!(offers, 3);
        let err = push_batch(&mut || Err(over.clone()), Instant::now(), Duration::ZERO)
            .expect_err("a push the door never takes is an error");
        assert_eq!(err, over);
    }

    /// The workers of one delivery share one pace: together they send no
    /// more than [`CALLS_PER_SEC`] a second, under the door's 600 a minute
    /// for one address.
    #[test]
    fn the_delivery_workers_share_one_pace_under_the_doors_budget() {
        assert!(u64::from(CALLS_PER_SEC) * 60 < 600);
        let pace = Pace::new(50);
        let start = Instant::now();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..5 {
                        pace.wait();
                    }
                });
            }
        });
        // Twenty turns 20 ms apart: the last starts 380 ms after the first.
        assert!(
            start.elapsed() >= Duration::from_millis(380),
            "twenty paced calls took {:?}",
            start.elapsed()
        );
    }

    /// A push body is written straight from the items, and says what the
    /// `serde_json::Value` it replaced said: the door reads the same call.
    #[test]
    fn a_push_body_is_the_call_the_value_tree_made() {
        let symbols: Vec<budlum_core::bud::fountain::Symbol> = (0..3u32)
            .map(|esi| budlum_core::bud::fountain::Symbol {
                segment: 2,
                esi,
                data: vec![u8::try_from(esi).unwrap(); 40],
            })
            .collect();
        let share = Share {
            mobile: false,
            segment: 2,
            first_esi: 0,
            symbols: 3,
            holder: [5; 32],
        };
        let batch = client::cut_share(&symbols, &[], None, &share)
            .unwrap()
            .remove(0);
        let body = push_body(&hex::encode([5u8; 32]), &hex::encode([6u8; 32]), 2, &batch).unwrap();
        let tree = json!({
            "jsonrpc": "2.0",
            "method": "bud_storagePutSymbols",
            "params": [{
                "holder": hex::encode([5u8; 32]),
                "object": hex::encode([6u8; 32]),
                "segment": 2,
                "items": serde_json::to_value(&batch).unwrap(),
            }],
            "id": 1,
        });
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), tree);
    }

    fn entry(name: &str, b: u8) -> CatalogEntry {
        CatalogEntry {
            device: 1,
            index: u64::from(b),
            object: [b; 32],
            name: name.to_owned(),
            kind: "text/plain".to_owned(),
            visibility: EntryVisibility::Sealed,
            len: 3,
            nft: None,
        }
    }

    #[test]
    fn a_target_is_a_catalog_name_or_a_commitment() {
        let mut view = CatalogView::default();
        view.entries.insert([1; 32], entry("a.txt", 1));
        view.entries.insert([2; 32], entry("twice", 2));
        view.entries.insert([3; 32], entry("twice", 3));
        let t = resolve(&view, "a.txt").unwrap();
        assert_eq!(t.object, [1; 32]);
        assert!(t.entry.is_some());
        assert!(resolve(&view, "twice")
            .unwrap_err()
            .contains("names 2 objects"));
        let t = resolve(&view, &hex::encode([3u8; 32])).unwrap();
        assert_eq!(t.entry.unwrap().index, 3);
        let t = resolve(&view, &format!("0x{}", hex::encode([9u8; 32]))).unwrap();
        assert!(t.entry.is_none());
        assert!(resolve(&view, "nothing").is_err());
    }

    #[test]
    fn the_device_id_is_made_once_and_kept() {
        let dir = std::env::temp_dir().join(format!("bud-storage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let first = load_device(&dir).unwrap();
        assert_eq!(load_device(&dir).unwrap(), first);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
