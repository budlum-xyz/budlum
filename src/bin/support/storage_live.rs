//! `bud storage live`: publish what comes in on standard input as a live
//! stream, watch one, or hand another node's out.
//!
//! The publisher registers and pays each slice, shows it to its own node at
//! once and delivers it to the holders beside that. When the input ends, a
//! map over the slices makes the stream one ordinary content.

use super::{
    parse_key, rpc_call, unix_now, BudTx, CatalogEntry, CatalogOp, EntryVisibility, Lifetime,
    LifetimeArgs, ObjectKey, PreparedUpload, Session, V5Signer, Value,
};
use budlum_core::bud::fees::fee_bound;
use budlum_core::bud::live::{
    read_slice, stream_id, LiveStream, LIVE_SEGMENT_MS, MAX_LIVE_SEGMENT_CONTENT,
};
use budlum_core::bud::pipeline::{prepare_live_upload, SpacePlan};
use serde_json::json;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

/// Epochs a slice outlives the content the stream becomes by: the maps over
/// it are registered after it and must not outlive it.
const SLACK_EPOCHS: u64 = 64;

/// How often a viewer asks for more.
const ASK_EVERY: Duration = Duration::from_millis(500);

/// A slice must be registered to the publisher within this long of being
/// shown.
const REGISTERED_WITHIN: Duration = Duration::from_secs(180);

/// A viewer gives up on a stream that is silent for this long.
const SILENT: Duration = Duration::from_secs(120);

/// `bud storage live` subcommands.
#[derive(clap::Subcommand)]
pub(crate) enum LiveAction {
    /// Publish standard input as a live stream: `ffmpeg ... -f mpegts - |
    /// bud storage live publish --name <name>`. Prints what viewers watch.
    Publish {
        #[command(flatten)]
        signer: V5Signer,
        /// The name the finished stream has in the catalog.
        #[arg(long)]
        name: String,
        /// The content type of the finished stream.
        #[arg(long, default_value = "video/mp2t")]
        kind: String,
        #[command(flatten)]
        lifetime: LifetimeArgs,
        /// Seconds to wait for placements and transactions.
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Write a live stream to standard output or a file as it comes.
    Watch {
        /// `<account>/<nonce>`, as `live publish` printed it.
        stream: String,
        /// Where to write it.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Make this node hand out a stream another node has. The node's
    /// operator only.
    Follow {
        /// `<account>/<nonce>`.
        stream: String,
        /// The other node's peer id.
        #[arg(long, required = true)]
        peer: String,
    },
}

pub(super) fn run(rpc_url: &str, action: &LiveAction) -> Result<(), String> {
    match action {
        LiveAction::Publish {
            signer,
            name,
            kind,
            lifetime,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            let courier = Session::open(rpc_url, signer, *wait_secs)?;
            let lifetime = lifetime.resolve(unix_now())?;
            publish(&mut s, courier, (name, kind), lifetime)
        }
        LiveAction::Watch { stream, out } => {
            let (owner, id) = named(stream)?;
            match out {
                Some(path) => {
                    let mut file = std::fs::File::create(path)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    watch(rpc_url, &owner, &id, &mut file)
                }
                None => watch(rpc_url, &owner, &id, &mut std::io::stdout().lock()),
            }
        }
        LiveAction::Follow { stream, peer } => {
            let (_, id) = named(stream)?;
            rpc_call(rpc_url, "bud_liveFollow", json!([hex::encode(id), peer]))?;
            println!("this node hands the stream out until it ends");
            Ok(())
        }
    }
}

/// The publisher and the stream id of `<account>/<nonce>`.
fn named(stream: &str) -> Result<([u8; 32], [u8; 32]), String> {
    let (owner, nonce) = stream
        .split_once('/')
        .ok_or("a stream is named <account>/<nonce>")?;
    let owner = parse_key(owner)?;
    Ok((owner, stream_id(&owner, &parse_key(nonce)?)))
}

/// Standard input in the pieces it comes in.
fn read_input(to: &Sender<Result<Vec<u8>, String>>) {
    let mut input = std::io::stdin().lock();
    let mut buf = vec![0; 64 << 10];
    loop {
        let piece = match input.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => Ok(buf.get(..n).unwrap_or_default().to_vec()),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => Err(format!("stdin: {e}")),
        };
        let failed = piece.is_err();
        if to.send(piece).is_err() || failed {
            return;
        }
    }
}

/// Cuts what comes in into slices: by time, or where a slice is full.
struct Cutter {
    from: Receiver<Result<Vec<u8>, String>>,
    left: Vec<u8>,
    open: bool,
}

impl Cutter {
    /// The next slice; `None` once the input ended.
    fn next(&mut self) -> Result<Option<Vec<u8>>, String> {
        let until = Instant::now() + Duration::from_millis(LIVE_SEGMENT_MS);
        while self.open && self.left.len() < MAX_LIVE_SEGMENT_CONTENT {
            let wait = until.saturating_duration_since(Instant::now());
            match self.from.recv_timeout(wait) {
                Ok(piece) => self.left.extend_from_slice(&piece?),
                // Nothing came in the whole slice: wait for the next byte.
                Err(RecvTimeoutError::Timeout) if self.left.is_empty() => match self.from.recv() {
                    Ok(piece) => self.left.extend_from_slice(&piece?),
                    Err(_) => self.open = false,
                },
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => self.open = false,
            }
        }
        if self.left.is_empty() {
            return Ok(None);
        }
        let rest = self
            .left
            .split_off(self.left.len().min(MAX_LIVE_SEGMENT_CONTENT));
        Ok(Some(std::mem::replace(&mut self.left, rest)))
    }
}

/// A slice on its way to its holders: its content waits on disk, for its
/// shares are far larger.
struct Parcel {
    content: PathBuf,
    prev: ObjectKey,
    space: SpacePlan,
}

/// Deliver slices as they come, until the publisher is done. The ones that
/// did not go, by their files.
fn carry(s: &Session, parcels: &Receiver<Parcel>) -> Result<Vec<PathBuf>, String> {
    let mut kept = Vec::new();
    for p in parcels {
        let content = std::fs::read(&p.content).map_err(|e| e.to_string())?;
        let upload = prepare_live_upload(&content, p.prev, s.limits()?, p.space)
            .map_err(|e| format!("coding: {e:?}"))?;
        match s.deliver(&upload, &upload.record.commitment) {
            Ok(()) => {
                let _ = std::fs::remove_file(&p.content);
            }
            Err(e) => {
                eprintln!("note: {e}");
                kept.push(p.content);
            }
        }
    }
    Ok(kept)
}

fn publish(
    s: &mut Session,
    courier: Session,
    (name, kind): (&str, &str),
    lifetime: Lifetime,
) -> Result<(), String> {
    let mut nonce = [0u8; 32];
    {
        use rand::Rng;
        rand::rng().fill_bytes(&mut nonce);
    }
    let owner = s.key.address().0;
    let id = stream_id(&owner, &nonce);
    let stream_hex = hex::encode(id);
    println!("stream: {}/{}", hex::encode(owner), hex::encode(nonce));
    let first = s.plan(MAX_LIVE_SEGMENT_CONTENT as u64, lifetime)?;
    super::check_lifetime(&first)?;
    let end = first.epoch.saturating_add(first.lifetime_epochs);

    let (to_cutter, from) = std::sync::mpsc::channel();
    std::thread::spawn(move || read_input(&to_cutter));
    let mut cutter = Cutter {
        from,
        left: Vec::new(),
        open: true,
    };
    let (to_courier, parcels) = std::sync::mpsc::channel();
    let carrying = std::thread::spawn(move || carry(&courier, &parcels));

    let mut stream = LiveStream::begin(id);
    let mut prev = id;
    let mut last = None;
    let mut len = 0u64;
    while let Some(content) = cutter.next()? {
        let index = stream.len() as u64;
        let plan = s.plan(content.len() as u64, lifetime)?;
        let upload = stream
            .push(&content, s.limits()?, plan.space)
            .map_err(|e| e.to_string())?;
        last = Some(s.send_bud(register(
            &upload,
            life_until(end.saturating_add(SLACK_EPOCHS), plan.epoch)?,
            plan.fee_atoms,
            plan.lifetime_epochs,
        ))?);
        let shown = rpc_call(
            &s.rpc,
            "bud_livePush",
            json!([stream_hex, index, hex::encode(object_bytes(&upload)?)]),
        );
        match shown {
            Ok(v) => eprintln!(
                "slice {index}: {} bytes, {} viewers",
                content.len(),
                v.get("viewers").and_then(Value::as_u64).unwrap_or(0)
            ),
            // The first tells whether this node hands streams out at all.
            Err(e) if index == 0 => return Err(e),
            Err(e) => eprintln!("note: slice {index} was not shown: {e}"),
        }
        let path = s.state_dir.join(format!("live-{stream_hex}-{index}"));
        super::write_private(&path, &content)?;
        len = len.saturating_add(content.len() as u64);
        let parcel = Parcel {
            content: path,
            prev,
            space: plan.space,
        };
        prev = upload.record.commitment;
        if to_courier.send(parcel).is_err() {
            break;
        }
    }
    drop(to_courier);
    let last = last.ok_or("nothing came in on standard input")?;
    s.wait_included(&[last])?;
    let top = close(s, stream, end)?;
    rpc_call(&s.rpc, "bud_liveEnd", json!([stream_hex, hex::encode(top)]))?;
    let kept = carrying
        .join()
        .map_err(|_| "delivering stopped".to_owned())??;
    catalog(s, (name, kind), top, len)?;
    println!("object: {}", hex::encode(top));
    if !kept.is_empty() {
        return Err(format!(
            "{} slices are registered and not delivered yet; they are in {}",
            kept.len(),
            kept.first()
                .and_then(|p| p.parent())
                .unwrap_or_else(|| Path::new("."))
                .display()
        ));
    }
    Ok(())
}

/// Epochs from `now` to `end`.
fn life_until(end: u64, now: u64) -> Result<u64, String> {
    end.checked_sub(now)
        .filter(|n| *n > 0)
        .ok_or_else(|| "the stream ran past the lifetime paid for".into())
}

/// Register a slice for `epochs`; `fee` is what `priced` epochs cost.
fn register(upload: &PreparedUpload, epochs: u64, fee: u64, priced: u64) -> BudTx {
    let fee = u128::from(fee) * u128::from(epochs) / u128::from(priced.max(1));
    BudTx::RegisterObject {
        record: upload.record.clone(),
        lifetime_epochs: epochs,
        gateway: None,
        max_fee: Some(fee_bound(u64::try_from(fee).unwrap_or(u64::MAX))),
        ticket: None,
    }
}

/// The bytes of an upload's object: the source symbols of each segment.
fn object_bytes(upload: &PreparedUpload) -> Result<Vec<u8>, String> {
    let r = &upload.record;
    let seg = budlum_core::bud::segment::Segmentation::new(r.object_len, &r.profile)
        .ok_or("the slice has no segments")?;
    let mut out: Vec<u8> = Vec::new();
    for (index, symbols) in (0u64..).zip(&upload.segments) {
        let len = seg.len(index).ok_or("a segment past the slice")?;
        let end = out.len() + usize::try_from(len).map_err(|e| e.to_string())?;
        for symbol in symbols {
            if out.len() >= end {
                break;
            }
            out.extend_from_slice(&symbol.data);
        }
        out.truncate(end);
    }
    Ok(out)
}

/// Register and deliver the maps over the slices: the content the stream
/// became.
fn close(s: &mut Session, stream: LiveStream, end: u64) -> Result<ObjectKey, String> {
    let space = s.plan(1 << 20, Lifetime::Epochs(1))?.space;
    let maps = stream.finish(space).map_err(|e| e.to_string())?;
    let mut top = None;
    for (n, map) in maps.iter().enumerate() {
        let now = s.plan(map.upload.record.object_len, Lifetime::Epochs(1))?;
        let end = if n + 1 == maps.len() {
            end
        } else {
            end.saturating_add(SLACK_EPOCHS / 2)
        };
        let hash = s.send_bud(BudTx::RegisterMap {
            record: map.upload.record.clone(),
            bases: map.bases.clone(),
            parts: map.parts.clone(),
            lifetime_epochs: life_until(end, now.epoch)?,
            gateway: None,
            max_fee: None,
            ticket: None,
        })?;
        s.wait_included(&[hash])?;
        top = Some(map.upload.record.commitment);
    }
    for map in &maps {
        s.deliver(&map.upload, &map.upload.record.commitment)?;
    }
    top.ok_or_else(|| "the stream is empty".into())
}

/// Name the finished stream in the catalog.
fn catalog(
    s: &mut Session,
    (name, kind): (&str, &str),
    object: ObjectKey,
    len: u64,
) -> Result<(), String> {
    let (mut cat, head) = s.load_catalog()?;
    let index = cat.next_index(s.device);
    cat.append(
        s.device,
        CatalogOp::Add(CatalogEntry {
            device: s.device,
            index,
            object,
            name: name.to_owned(),
            kind: kind.to_owned(),
            visibility: EntryVisibility::Public,
            len,
            nft: None,
        }),
    )
    .map_err(|e| e.to_string())?;
    let mut pending = Vec::new();
    let prepared = s.commit_catalog(&cat, head, &mut pending)?;
    s.wait_included(&pending)?;
    s.finish_catalog(&prepared, head)
}

/// Write the stream `id` of `owner` to `out` as it comes. A slice the chain
/// does not come to know as the publisher's ends the watching.
fn watch(rpc: &str, owner: &[u8; 32], id: &[u8; 32], out: &mut dyn Write) -> Result<(), String> {
    let mut token = [0u8; 16];
    {
        use rand::Rng;
        rand::rng().fill_bytes(&mut token);
    }
    let (stream, token) = (hex::encode(id), hex::encode(token));
    let mut at: Option<(u64, ObjectKey)> = None;
    let mut unproven: VecDeque<(ObjectKey, Instant)> = VecDeque::new();
    let mut moved = Instant::now();
    loop {
        let after = at.map(|(n, _)| n);
        let answer = match rpc_call(rpc, "bud_liveNext", json!([stream, token, after])) {
            Ok(answer) => answer,
            Err(e) if moved.elapsed() > SILENT => return Err(e),
            Err(_) => {
                std::thread::sleep(ASK_EVERY);
                continue;
            }
        };
        let first = answer.get("first").and_then(Value::as_u64).unwrap_or(0);
        let slices = answer
            .get("slices")
            .and_then(Value::as_array)
            .ok_or("bud_liveNext answered no `slices`")?;
        for (n, slice) in (first..).zip(slices) {
            let bytes = hex::decode(slice.as_str().unwrap_or_default())
                .map_err(|e| format!("a slice is not hex: {e}"))?;
            let slice = read_slice(&bytes).map_err(|e| format!("slice {n}: {e}"))?;
            let before = if n == 0 { Some(*id) } else { None };
            let before = at
                .filter(|(have, _)| have.checked_add(1) == Some(n))
                .map_or(before, |(_, key)| Some(key));
            if before.is_some_and(|b| b != slice.prev) {
                return Err(format!("slice {n} does not follow the one before it"));
            }
            if let Some((have, _)) = at.filter(|_| before.is_none()) {
                eprintln!("note: slices {} to {} were missed", have + 1, n - 1);
            }
            let content = slice
                .object
                .public_content()
                .map_err(|e| format!("slice {n}: {e:?}"))?;
            out.write_all(&content)
                .and_then(|()| out.flush())
                .map_err(|e| format!("writing: {e}"))?;
            at = Some((n, slice.commitment));
            unproven.push_back((slice.commitment, Instant::now()));
            moved = Instant::now();
        }
        let ended = answer.get("content").and_then(Value::as_str);
        prove(rpc, owner, &mut unproven, ended.is_some())?;
        if let Some(content) = ended {
            eprintln!("the stream ended; it is the object {content}");
            return Ok(());
        }
        if moved.elapsed() > SILENT {
            return Err("the stream fell silent".into());
        }
        std::thread::sleep(ASK_EVERY);
    }
}

/// Ask the chain whether the oldest slices shown are the publisher's; all of
/// them when the stream ended, since every one was registered before that.
fn prove(
    rpc: &str,
    owner: &[u8; 32],
    unproven: &mut VecDeque<(ObjectKey, Instant)>,
    all: bool,
) -> Result<(), String> {
    while let Some((key, shown)) = unproven.front() {
        let answer = rpc_call(
            rpc,
            "bud_storageGetObject",
            json!([{ "object": hex::encode(key) }]),
        );
        let holder = answer
            .ok()
            .and_then(|a| a.get("owner")?.as_str().map(parse_key));
        match holder {
            Some(Ok(who)) if who == *owner => {
                unproven.pop_front();
            }
            None if shown.elapsed() < REGISTERED_WITHIN => {
                if !all {
                    break;
                }
                // The node this viewer asks may be a block behind.
                std::thread::sleep(ASK_EVERY);
                continue;
            }
            _ => {
                return Err(format!(
                    "{} is not registered to the stream's publisher",
                    hex::encode(key)
                ));
            }
        }
        if !all {
            break;
        }
    }
    Ok(())
}
