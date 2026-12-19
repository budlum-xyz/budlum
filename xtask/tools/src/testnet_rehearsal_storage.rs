//! The B.U.D. storage steps of the local rehearsal (`--local`).
//!
//! Each step drives the real `bud storage` commands against the native
//! stack, whose validators run the custody duty worker with their own
//! account keys, and reads the outcome from the chain and from each
//! validator's own RPC:
//!
//! 1. a sealed and a public 1 MiB upload are placed, delivered and
//!    acknowledged by every first holder;
//! 2. both read back byte for byte, and a second wallet reads the sealed one
//!    through a grant;
//! 3. an open audit is answered (the rehearsal genesis audits every Full
//!    holder every epoch);
//! 4. a holder of the public object is stopped: its share is lost, renewed,
//!    rebuilt by the named repairer and acknowledged by the new holder, and
//!    the object still reads;
//! 5. the sealed object is deleted: it is tombstoned and no validator serves
//!    a symbol of it any more;
//! 6. a second wallet uploads the same public content and mints an NFT on
//!    it; the first owner deletes it, the object is handed over to the
//!    second wallet, and it still reads;
//! 7. the owner of the BNS step's name publishes a site; the name gateway
//!    serves it from the holders' symbols, and a changed site published
//!    again is what the gateway serves next.
//!
//! A `--large` run (the nightly job) then sends a public object of
//! 64 MiB + 1 byte and a sealed one of 4 GiB through `put` and `get`, and
//! holds the resident peak of each command under [`PEAK_LIMIT_KIB`].

use super::{
    call, line_value, quantity, rpc, Backend, Wallets, BNS_NAME, GATEWAY_CHECKPOINTS, GATEWAY_PORT,
    GATEWAY_SUFFIX, PAUSE,
};
use crate::json::Value;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

/// The storage steps a `--local` run adds to the chain steps, in order.
pub(super) const STORAGE_STEPS: [&str; 7] = [
    "12. storage put and custody",
    "13. storage get and grant",
    "14. storage audit answered",
    "15. storage loss and repair",
    "16. storage delete",
    "17. storage handover",
    "18. site publish and gateway",
];

/// The round trips a `--large` run adds after the storage steps.
pub(super) const LARGE_STEPS: [&str; 2] = [
    "19. large public round trip (64 MiB + 1)",
    "20. large sealed round trip (4 GiB)",
];

/// One large round trip: its length, its visibility and its content seed.
pub(super) struct Large {
    len: u64,
    public: bool,
    seed: u64,
}

/// A public object one byte past 64 MiB: the last segment holds one byte.
pub(super) const LARGE_PUBLIC: Large = Large {
    len: (64 << 20) + 1,
    public: true,
    seed: 19,
};

/// A sealed object of 4 GiB.
pub(super) const LARGE_SEALED: Large = Large {
    len: 4 << 30,
    public: false,
    seed: 20,
};

/// The resident memory a `put` or a `get` may reach, in KiB: 256 MB.
const PEAK_LIMIT_KIB: u64 = 250_000;

/// The bytes written or compared at a time.
const LARGE_CHUNK: usize = 1 << 20;

/// How many storage steps a `--local` run adds.
pub(super) const STORAGE_SCENARIOS: usize = STORAGE_STEPS.len();

/// Bytes of each rehearsal upload.
const UPLOAD_BYTES: usize = 1 << 20;

/// Rounds of [`PAUSE`] a step waits for the chain: a placement is drawn
/// three epochs after its registration, a loss needs the loss time of the
/// rehearsal genesis, and a handover waits three epochs for its draw.
const STORAGE_TRIES: u32 = 1_200;

/// Days each upload is paid for.
const UPLOAD_DAYS: &str = "2";

/// The B.U.D. parameters the rehearsal genesis sets, so the audit and
/// loss steps happen within the run: every Full holder is audited each
/// epoch, answers within five minutes and is lost after ten. A segment is
/// spread over six Full holders, so two of the eight seats hold none of it
/// and a lost share has a validator to be renewed on: a renewal never goes
/// to a holder of the same segment.
pub(super) const GENESIS_BUD_PARAMS: [&str; 4] = [
    "bud.audit.full_ppm=1000000",
    "bud.audit.full_window_secs=300",
    "bud.audit.full_loss_secs=600",
    "bud.placement.max_full_holders=6",
];

/// The uploads the storage steps share.
pub(super) struct Uploads {
    dir: PathBuf,
    sealed: String,
    public: String,
}

impl Uploads {
    fn file(&self, name: &str) -> String {
        self.dir.join(name).display().to_string()
    }
}

/// `len` bytes no compressor shrinks, the same for the same `seed`.
fn content(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        out.extend_from_slice(&next_word(&mut state).to_le_bytes());
    }
    out.truncate(len);
    out
}

/// The next eight bytes of the content stream at `state`.
fn next_word(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Write [`content`] of `seed` and `len` to `path` a chunk at a time, so a
/// 4 GiB object never sits in this process's memory.
fn write_content(path: &std::path::Path, seed: u64, len: u64) -> Result<(), String> {
    use std::io::Write as _;
    let file =
        fs::File::create(path).map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    let mut out = std::io::BufWriter::new(file);
    let mut state = seed;
    let mut left = len;
    let mut chunk = Vec::with_capacity(LARGE_CHUNK);
    while left > 0 {
        chunk.clear();
        while chunk.len() < LARGE_CHUNK {
            chunk.extend_from_slice(&next_word(&mut state).to_le_bytes());
        }
        let take = usize::try_from(left.min(LARGE_CHUNK as u64)).unwrap_or(LARGE_CHUNK);
        chunk.truncate(take);
        out.write_all(&chunk)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        left -= take as u64;
    }
    out.flush()
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Whether the files at `a` and `b` hold the same bytes, read a chunk at a
/// time.
fn same_bytes(first: &std::path::Path, second: &std::path::Path) -> Result<bool, String> {
    let open = |path: &std::path::Path| {
        fs::File::open(path)
            .map(std::io::BufReader::new)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))
    };
    let (mut left, mut right) = (open(first)?, open(second)?);
    let mut left_buf = vec![0u8; LARGE_CHUNK];
    let mut right_buf = vec![0u8; LARGE_CHUNK];
    loop {
        let left_len = read_full(&mut left, &mut left_buf)
            .map_err(|e| format!("cannot read {}: {e}", first.display()))?;
        let right_len = read_full(&mut right, &mut right_buf)
            .map_err(|e| format!("cannot read {}: {e}", second.display()))?;
        if left_len != right_len || left_buf.get(..left_len) != right_buf.get(..right_len) {
            return Ok(false);
        }
        if left_len == 0 {
            return Ok(true);
        }
    }
}

/// Fill `buf` from `reader` until it is full or the reader ends.
fn read_full(reader: &mut impl std::io::Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let Some(rest) = buf.get_mut(filled..) else {
            break;
        };
        match reader.read(rest)? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

fn wait_long<T>(mut check: impl FnMut() -> Option<T>) -> Option<T> {
    for _ in 0..STORAGE_TRIES {
        if let Some(found) = check() {
            return Some(found);
        }
        std::thread::sleep(PAUSE);
    }
    None
}

fn object(commitment: &str) -> Option<Value> {
    call(
        "bud_storageGetObject",
        &format!("[{{\"object\":\"{commitment}\"}}]"),
    )
}

fn placement(commitment: &str, segment: Option<u64>) -> Option<Value> {
    let params = match segment {
        Some(segment) => format!("[{{\"object\":\"{commitment}\",\"segment\":{segment}}}]"),
        None => format!("[{{\"object\":\"{commitment}\"}}]"),
    };
    call("bud_storageGetPlacement", &params)
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn flag(value: &Value, key: &str) -> bool {
    matches!(value.get(key), Some(Value::Bool(true)))
}

fn number(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(quantity)
}

fn rows<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value.get(key).and_then(Value::as_array).unwrap_or_default()
}

fn confirmed(commitment: &str) -> bool {
    object(commitment).is_some_and(|o| flag(&o, "custody_confirmed"))
}

/// The most characters of a chain read an unconfirmed-object report quotes.
const REPORT_READ_CHARS: usize = 4_000;

/// Why an object is still unconfirmed, in the chain's own words: its record
/// and its placement with each holder's acknowledgement, as the RPC node
/// answers them at the moment the wait gave up. "Not acknowledged by all its
/// holders" alone named no holder, so a red nightly run said nothing about
/// which node had stopped acknowledging.
fn unconfirmed_report(commitment: &str) -> String {
    let quote = |value: Option<Value>| {
        value.map_or_else(
            || String::from("(no answer)"),
            |v| format!("{v:?}").chars().take(REPORT_READ_CHARS).collect(),
        )
    };
    format!(
        "the object {commitment} was not acknowledged by all its holders; \
         record: {}; placement: {}",
        quote(object(commitment)),
        quote(placement(commitment, None)),
    )
}

/// Read `target` with `key_file` into `out` and check it is `expected`.
fn read_back(
    backend: &Backend<'_>,
    key_file: &str,
    args: &[&str],
    out: &str,
    expected: &[u8],
) -> Result<(), String> {
    let _ = fs::remove_file(out);
    let mut full = vec!["storage", "get", "--key-file", key_file, "--out", out];
    full.extend_from_slice(args);
    backend.bud(&full)?;
    let got = fs::read(out).map_err(|e| format!("cannot read {out}: {e}"))?;
    if got == expected {
        Ok(())
    } else {
        Err(format!(
            "{out} holds {} bytes that are not the {} uploaded",
            got.len(),
            expected.len()
        ))
    }
}

fn put(
    backend: &Backend<'_>,
    key_file: &str,
    file: &str,
    extra: &[&str],
) -> Result<String, String> {
    let mut args = vec![
        "storage",
        "put",
        "--key-file",
        key_file,
        file,
        "--days",
        UPLOAD_DAYS,
    ];
    args.extend_from_slice(extra);
    let output = backend.bud(&args)?;
    line_value(&output, "object: ")
        .map(|hex| hex.trim().trim_start_matches("0x").to_string())
        .ok_or_else(|| format!("`bud storage put {file}` printed no object: {output}"))
}

/// Step 1: a sealed and a public upload, each acknowledged by every first
/// holder.
pub(super) fn scenario_put(
    backend: &Backend<'_>,
    wallets: &Wallets,
) -> Result<(Uploads, String), String> {
    let Backend::Local { stack, .. } = backend else {
        return Err("the storage steps run on the --local stack".into());
    };
    let dir = stack.work_dir.join("storage");
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let uploads = Uploads {
        dir,
        sealed: String::new(),
        public: String::new(),
    };
    fs::write(uploads.file("sealed.bin"), content(1, UPLOAD_BYTES))
        .map_err(|e| format!("cannot write sealed.bin: {e}"))?;
    fs::write(uploads.file("public.bin"), content(2, UPLOAD_BYTES))
        .map_err(|e| format!("cannot write public.bin: {e}"))?;
    // The second wallet pays for its own upload in step 6. A transfer pays
    // a cut of its amount on top of the base fee, so the fee is the node's
    // own estimate for this transfer rather than a fixed figure. The
    // uploads below read the account nonce from the chain, so the transfer
    // has to be in a block first: a put signed while it waits in the pool
    // takes its nonce and is refused as an underpriced replacement.
    let share = super::balance(&wallets.alice) / 4;
    if super::balance(&wallets.bob) < share {
        let before = super::nonce(&wallets.alice);
        backend.bud(&[
            "tx",
            "send",
            "--key-file",
            &wallets.alice_file,
            "--to",
            &wallets.bob,
            "--amount",
            &share.to_string(),
        ])?;
        super::wait_for(60, || (super::nonce(&wallets.alice) > before).then_some(()))
            .ok_or("the transfer to the second wallet was not in a block within 120 s")?;
    }
    let sealed = put(
        backend,
        &wallets.alice_file,
        &uploads.file("sealed.bin"),
        &[],
    )?;
    let public = put(
        backend,
        &wallets.alice_file,
        &uploads.file("public.bin"),
        &["--public"],
    )?;
    wait_long(|| (confirmed(&sealed) && confirmed(&public)).then_some(())).ok_or_else(|| {
        [&sealed, &public]
            .into_iter()
            .filter(|o| !confirmed(o))
            .map(|o| unconfirmed_report(o))
            .collect::<Vec<_>>()
            .join(" | ")
    })?;
    let holders = placement(&public, None)
        .map(|p| rows(&p, "holders").len())
        .unwrap_or_default();
    let detail = format!(
        "sealed {sealed} and public {public} confirmed; the public one on {holders} holders"
    );
    Ok((
        Uploads {
            sealed,
            public,
            ..uploads
        },
        detail,
    ))
}

/// Step 2: both uploads read back, and a second wallet reads the sealed one
/// through a grant.
pub(super) fn scenario_read(
    backend: &Backend<'_>,
    wallets: &Wallets,
    uploads: &Uploads,
) -> Result<String, String> {
    let sealed_bytes = content(1, UPLOAD_BYTES);
    let public_bytes = content(2, UPLOAD_BYTES);
    read_back(
        backend,
        &wallets.alice_file,
        &[&uploads.sealed],
        &uploads.file("sealed.out"),
        &sealed_bytes,
    )?;
    read_back(
        backend,
        &wallets.alice_file,
        &[&uploads.public],
        &uploads.file("public.out"),
        &public_bytes,
    )?;
    let receive = backend.bud(&["storage", "receive-key", "--key-file", &wallets.bob_file])?;
    let receive = receive.trim();
    let grant = uploads.file("grant.json");
    backend.bud(&[
        "storage",
        "grant",
        "--key-file",
        &wallets.alice_file,
        &uploads.sealed,
        "--to",
        receive,
        "--out",
        &grant,
    ])?;
    read_back(
        backend,
        &wallets.bob_file,
        &["--grant", &grant],
        &uploads.file("granted.out"),
        &sealed_bytes,
    )?;
    Ok("sealed and public read back byte for byte; the grantee read the sealed one".into())
}

/// Step 3: an open audit is answered by a validator's duty worker.
pub(super) fn scenario_audit(backend: &Backend<'_>) -> Result<String, String> {
    let Backend::Local { stack, .. } = backend else {
        return Err("the storage steps run on the --local stack".into());
    };
    let seats = stack.seats;
    let answered = wait_long(|| {
        let total: u64 = (1..=seats)
            .filter_map(|seat| u16::try_from(seat).ok())
            .filter_map(|seat| {
                rpc::request(
                    "GET",
                    super::LOCAL_VAL_METRICS_BASE + seat,
                    "/metrics",
                    None,
                    Duration::from_secs(2),
                )
                .ok()
            })
            .filter_map(|reply| super::metric_u64(&reply.body, "budlum_bud_duty_proofs_total"))
            .sum();
        (total > 0).then_some(total)
    })
    .ok_or("no validator answered an audit")?;
    Ok(format!("{answered} audit answers included"))
}

/// The seat whose validator address is `address`.
fn seat_of(backend: &Backend<'_>, seats: usize, address: &str) -> Option<usize> {
    (1..=seats).find(|seat| {
        backend
            .validator_address(*seat)
            .is_ok_and(|a| a.eq_ignore_ascii_case(address))
    })
}

/// Whether the placement `p` shows the repair of `lost` settled on `fresh`:
/// no segment is owed a repair (`repairs_due` is a list of segments, and
/// the reply must carry it), every renewal of `lost` is acknowledged (an
/// acknowledged renewal stays in the list), and `fresh` is a holder.
fn repair_settled(p: &Value, lost: &str, fresh: &str) -> bool {
    matches!(p.get("repairs_due"), Some(Value::Array(due)) if due.is_empty())
        && rows(p, "renewals")
            .iter()
            .filter(|r| text(r, "replaces") == Some(lost))
            .all(|r| flag(r, "acked"))
        && rows(p, "holders")
            .iter()
            .any(|h| text(h, "validator") == Some(fresh))
}

/// Step 4: a holder of the public object stops; its share is renewed,
/// rebuilt and acknowledged elsewhere, and the object still reads.
pub(super) fn scenario_repair(
    backend: &mut Backend<'_>,
    wallets: &Wallets,
    uploads: &Uploads,
) -> Result<String, String> {
    let seats = match &*backend {
        Backend::Local { stack, .. } => stack.seats,
        Backend::Compose { .. } => return Err("the storage steps run on the --local stack".into()),
    };
    let held = placement(&uploads.public, None).ok_or("the public object has no placement")?;
    let (lost, seat) = rows(&held, "holders")
        .iter()
        .filter_map(|h| text(h, "validator"))
        .find_map(|v| seat_of(backend, seats, v).map(|seat| (v.to_string(), seat)))
        .ok_or("no holder of the public object is a rehearsal seat")?;
    if let Backend::Local { stack, .. } = backend {
        stack.stop_seat(seat)?;
    }
    let renewed = wait_long(|| {
        let p = placement(&uploads.public, None)?;
        rows(&p, "renewals")
            .iter()
            .find(|r| text(r, "replaces") == Some(lost.as_str()))
            .and_then(|r| text(r, "validator").map(str::to_string))
    });
    // The seat stays stopped until the renewal settles: a holder that
    // returns first reclaims its share, and the reclaim drops every renewal
    // of it not yet acknowledged.
    let settled = renewed.as_ref().map(|fresh| {
        wait_long(|| {
            let p = placement(&uploads.public, None)?;
            repair_settled(&p, &lost, fresh).then_some(())
        })
    });
    let restart = match backend {
        Backend::Local { root, stack } => stack
            .spawn_validator(root, seat)
            .and_then(|()| stack.wait_until_ready(&[seat])),
        Backend::Compose { .. } => Ok(()),
    };
    let fresh = renewed.ok_or_else(|| format!("the share of {lost} was never renewed"))?;
    settled
        .flatten()
        .ok_or_else(|| format!("the renewal to {fresh} was not rebuilt and acknowledged"))?;
    restart?;
    read_back(
        backend,
        &wallets.alice_file,
        &[&uploads.public],
        &uploads.file("repaired.out"),
        &content(2, UPLOAD_BYTES),
    )?;
    Ok(format!(
        "seat {seat} ({lost}) stopped; its share was rebuilt on {fresh}, acknowledged, and the object reads"
    ))
}

/// Every share of segment 0 of `commitment`: its holder and first ESI.
fn shares(commitment: &str) -> Vec<(String, u64)> {
    placement(commitment, Some(0))
        .map(|p| {
            rows(&p, "shares")
                .iter()
                .filter_map(|s| Some((text(s, "validator")?.to_string(), number(s, "first_esi")?)))
                .collect()
        })
        .unwrap_or_default()
}

/// The port and parameters that ask for one symbol of `holder`'s share.
/// A validator opens no JSON-RPC listener, so the request goes to the RPC
/// node: holding nothing of the share, it pulls the range from the holder
/// over the custody protocol before it answers.
fn symbol_probe(holder: &str, commitment: &str, first_esi: u64) -> (u16, String) {
    (
        super::RPC_PORT,
        format!(
            "[{{\"holder\":\"{holder}\",\"object\":\"{commitment}\",\"segment\":0,\"first_esi\":{first_esi},\"count\":1}}]"
        ),
    )
}

/// Whether a `bud_storageGetSymbols` reply serves a symbol: `Some(false)`
/// for an empty answer or a refusal, `None` for a reply that is neither.
fn served_in(reply: &Value) -> Option<bool> {
    if let Some(result) = reply.get("result") {
        return Some(!rows(result, "symbols").is_empty());
    }
    reply.get("error").map(|_| false)
}

/// Whether a symbol of `holder`'s share is served; `None` when the RPC
/// node did not answer.
fn serves(holder: &str, commitment: &str, first_esi: u64) -> Option<bool> {
    let (port, params) = symbol_probe(holder, commitment, first_esi);
    let body = rpc::call(
        port,
        "bud_storageGetSymbols",
        &params,
        Duration::from_mins(1),
    )
    .ok()?;
    served_in(&crate::json::parse(&body).ok()?)
}

/// Step 5: the sealed object is deleted, tombstoned, and no symbol of it is
/// served any more. Each holder's range is asked for through the RPC node,
/// which pulls it from the holder before the deletion.
pub(super) fn scenario_delete(
    backend: &Backend<'_>,
    wallets: &Wallets,
    uploads: &Uploads,
) -> Result<String, String> {
    if let Backend::Compose { .. } = backend {
        return Err("the storage steps run on the --local stack".into());
    }
    let held = shares(&uploads.sealed);
    if held.is_empty() {
        return Err("the sealed object has no share".into());
    }
    // Before the deletion each holder serves its share: the check after it
    // is not empty by construction.
    for (holder, esi) in &held {
        wait_long(|| serves(holder, &uploads.sealed, *esi).filter(|s| *s))
            .ok_or_else(|| format!("{holder} does not serve its share before the deletion"))?;
    }
    let output = backend.bud(&[
        "storage",
        "delete",
        "--key-file",
        &wallets.alice_file,
        &uploads.sealed,
    ])?;
    wait_long(|| {
        object(&uploads.sealed)
            .filter(|o| text(o, "status") == Some("deleted"))
            .map(|_| ())
    })
    .ok_or("the sealed object was not tombstoned")?;
    wait_long(|| {
        held.iter()
            .all(|(holder, esi)| serves(holder, &uploads.sealed, *esi) == Some(false))
            .then_some(())
    })
    .ok_or("a validator still serves a symbol of the deleted object")?;
    Ok(format!(
        "{} ; tombstoned, and none of the {} holders serves a symbol of it",
        output.trim(),
        held.len()
    ))
}

/// Step 6: a second wallet stands on the public object through an NFT; the
/// owner deletes it and the object is handed over, not deleted.
pub(super) fn scenario_handover(
    backend: &Backend<'_>,
    wallets: &Wallets,
    uploads: &Uploads,
) -> Result<String, String> {
    let again = put(
        backend,
        &wallets.bob_file,
        &uploads.file("public.bin"),
        &["--public", "--mint"],
    )?;
    if again != uploads.public {
        return Err(format!(
            "the same public content registered as {again}, not deduplicated onto {}",
            uploads.public
        ));
    }
    let said = backend.bud(&[
        "storage",
        "delete",
        "--key-file",
        &wallets.alice_file,
        &uploads.public,
    ])?;
    // A fast local chain can complete the draw before the CLI reads status
    // back; either the queued message or the completed handover is success.
    if !said.contains("waiting for the successor draw") && !said.contains("handed over at epoch") {
        return Err(format!(
            "the delete did not report handover progress: {said}"
        ));
    }
    let owner = wait_long(|| {
        let o = object(&uploads.public)?;
        o.get("handed_over")
            .filter(|h| !matches!(h, Value::Null))
            .and_then(|_| text(&o, "owner").map(str::to_string))
    })
    .ok_or("the object was not handed over")?;
    if !owner.eq_ignore_ascii_case(&wallets.bob) {
        return Err(format!("handed over to {owner}, not to the NFT holder"));
    }
    let status = backend.bud(&[
        "storage",
        "status",
        "--key-file",
        &wallets.bob_file,
        &uploads.public,
    ])?;
    if !status.contains("handed over at epoch") {
        return Err(format!("status does not say the handover: {status}"));
    }
    read_back(
        backend,
        &wallets.bob_file,
        &[&uploads.public],
        &uploads.file("handed.out"),
        &content(2, UPLOAD_BYTES),
    )?;
    Ok(format!("handed over to {owner}; the new owner reads it"))
}

/// The page of version `version` of the rehearsal site.
fn site_page(version: u32) -> String {
    format!("<!doctype html><html><body><h1>rehearsal site v{version}</h1></body></html>")
}

/// Pin the header the name's proof reads from, as the gateway's operator:
/// the height, the BNS root and the epoch the RPC node answers. Every
/// height pinned so far stays, so a cached resolution keeps its root.
fn pin_checkpoint(file: &std::path::Path, pinned: &mut Vec<String>) -> Result<(), String> {
    let proof = call("bud_bnsGetProof", &format!("[\"{BNS_NAME}\"]"))
        .ok_or("bud_bnsGetProof did not answer")?;
    let height = number(&proof, "height").ok_or("the proof names no height")?;
    let epoch = number(&proof, "epoch").ok_or("the proof names no epoch")?;
    let root = text(&proof, "bns_root").ok_or("the proof names no bns_root")?;
    let entry = format!("[[checkpoints]]\nheight = {height}\nroot = \"{root}\"\nepoch = {epoch}\n");
    if !pinned.contains(&entry) {
        pinned.push(entry);
    }
    fs::write(file, pinned.join("\n")).map_err(|e| format!("cannot write {}: {e}", file.display()))
}

/// The site publisher's wait must cover the same three-epoch placement
/// window as the rehearsal's outer storage-step wait.
fn site_publish_args<'a>(
    key_file: &'a str,
    name: &'a str,
    path: &'a str,
    days: &'a str,
    wait_secs: &'a str,
) -> [&'a str; 12] {
    [
        "bns",
        "publish-site",
        "--key-file",
        key_file,
        "--name",
        name,
        "--path",
        path,
        "--days",
        days,
        "--wait-secs",
        wait_secs,
    ]
}

/// Step 7: publish a site under the BNS step's name, read it through the
/// gateway, change it, publish again and read the change.
pub(super) fn scenario_site(backend: &Backend<'_>, wallets: &Wallets) -> Result<String, String> {
    let Backend::Local { stack, .. } = backend else {
        return Err("the storage steps run on the --local stack".into());
    };
    let site = stack.work_dir.join("site");
    fs::create_dir_all(&site).map_err(|e| format!("cannot create {}: {e}", site.display()))?;
    let checkpoints = stack.work_dir.join(GATEWAY_CHECKPOINTS);
    let label = BNS_NAME.trim_end_matches(".bud");
    let host = format!("{label}.{GATEWAY_SUFFIX}");
    let site_path = site.display().to_string();
    let wait_secs = (u64::from(STORAGE_TRIES) * PAUSE.as_secs()).to_string();
    let mut pinned = Vec::new();
    let mut said = Vec::new();
    for version in 1..=2 {
        let page = site_page(version);
        fs::write(site.join("index.html"), &page)
            .map_err(|e| format!("cannot write index.html: {e}"))?;
        let out = backend.bud(&site_publish_args(
            &wallets.bob_file,
            BNS_NAME,
            &site_path,
            UPLOAD_DAYS,
            &wait_secs,
        ))?;
        said.push(out.lines().last().unwrap_or_default().trim().to_string());
        let mut last = String::new();
        let served = wait_long(|| {
            pin_checkpoint(&checkpoints, &mut pinned).ok()?;
            match rpc::get_with_host(GATEWAY_PORT, &host, "/", Duration::from_secs(30)) {
                Ok(reply) if reply.is_success() && reply.body == page => Some(()),
                Ok(reply) => {
                    last = format!(
                        "HTTP {}: {}",
                        reply.status,
                        reply.body.chars().take(200).collect::<String>()
                    );
                    None
                }
                Err(error) => {
                    last = error;
                    None
                }
            }
        });
        if served.is_none() {
            return Err(format!(
                "the gateway did not serve version {version} of {BNS_NAME}; last answer: {last}"
            ));
        }
    }
    Ok(format!(
        "{BNS_NAME} published twice ({}); the gateway served each version from its symbols",
        said.join(" ; ")
    ))
}

/// A `--large` round trip: `put` the object, wait for every first holder,
/// `get` it back, compare byte for byte, and hold each command's resident
/// peak under [`PEAK_LIMIT_KIB`].
pub(super) fn scenario_large(
    backend: &Backend<'_>,
    wallets: &Wallets,
    large: &Large,
) -> Result<String, String> {
    let Backend::Local { stack, .. } = backend else {
        return Err("the storage steps run on the --local stack".into());
    };
    let dir = stack.work_dir.join("large");
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let input = dir.join(format!("in-{}.bin", large.seed));
    let output = dir.join(format!("out-{}.bin", large.seed));
    write_content(&input, large.seed, large.len)?;
    let input_arg = input.display().to_string();
    let mut put_args = vec![
        "storage",
        "put",
        "--key-file",
        &wallets.alice_file,
        &input_arg,
        "--days",
        UPLOAD_DAYS,
    ];
    if large.public {
        put_args.push("--public");
    }
    let (said, put_peak) = backend.bud_peak(&put_args)?;
    let object = line_value(&said, "object: ")
        .map(|hex| hex.trim().trim_start_matches("0x").to_string())
        .ok_or_else(|| format!("`bud storage put` printed no object: {said}"))?;
    wait_long(|| confirmed(&object).then_some(())).ok_or_else(|| unconfirmed_report(&object))?;
    let output_arg = output.display().to_string();
    let _ = fs::remove_file(&output);
    let (_, get_peak) = backend.bud_peak(&[
        "storage",
        "get",
        "--key-file",
        &wallets.alice_file,
        "--out",
        &output_arg,
        &object,
    ])?;
    let same = same_bytes(&input, &output)?;
    let _ = fs::remove_file(&input);
    let _ = fs::remove_file(&output);
    if !same {
        return Err(format!(
            "{object} did not read back as the {} bytes uploaded",
            large.len
        ));
    }
    if put_peak > PEAK_LIMIT_KIB || get_peak > PEAK_LIMIT_KIB {
        return Err(format!(
            "{object}: put peaked at {put_peak} KiB and get at {get_peak} KiB, above {PEAK_LIMIT_KIB} KiB"
        ));
    }
    Ok(format!(
        "{object}: {} bytes back byte for byte; put peaked at {put_peak} KiB, get at {get_peak} KiB",
        large.len
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_publish_wait_covers_the_outer_three_epoch_placement_window() {
        let wait_secs = (u64::from(STORAGE_TRIES) * PAUSE.as_secs()).to_string();
        assert_eq!(
            site_publish_args("bob.key", BNS_NAME, "site", UPLOAD_DAYS, &wait_secs),
            [
                "bns",
                "publish-site",
                "--key-file",
                "bob.key",
                "--name",
                BNS_NAME,
                "--path",
                "site",
                "--days",
                UPLOAD_DAYS,
                "--wait-secs",
                wait_secs.as_str(),
            ]
        );
    }

    #[test]
    fn the_local_rehearsal_runs_the_seven_storage_steps() {
        assert_eq!(STORAGE_SCENARIOS, 7);
        let numbers: Vec<&str> = STORAGE_STEPS
            .iter()
            .filter_map(|step| step.split_once(". ").map(|(n, _)| n))
            .collect();
        assert_eq!(numbers, ["12", "13", "14", "15", "16", "17", "18"]);
        // The genesis of the run audits every Full holder each epoch and
        // loses one unseen past ten minutes.
        assert!(GENESIS_BUD_PARAMS.contains(&"bud.audit.full_ppm=1000000"));
        assert!(GENESIS_BUD_PARAMS.contains(&"bud.audit.full_loss_secs=600"));
        // Fewer holders a segment than seats: a lost share is renewed on a
        // seat that holds none of the segment.
        assert!(GENESIS_BUD_PARAMS.contains(&"bud.placement.max_full_holders=6"));
    }

    /// A whole-placement reply in the shape `bud_storageGetPlacement`
    /// answers: the renewal list keeps an acknowledged renewal, and
    /// `repairs_due` lists the segments still owed one.
    fn placement_reply(acked: bool, due: &str, holders: &[&str]) -> Value {
        let holders: Vec<String> = holders
            .iter()
            .map(|h| format!("{{\"validator\":\"{h}\",\"class\":\"full\"}}"))
            .collect();
        crate::json::parse(&format!(
            "{{\"renewals\":[{{\"segment\":0,\"replaces\":\"aa\",\"validator\":\"cc\",\
             \"acked\":{acked}}}],\"repairs_due\":{due},\"holders\":[{}]}}",
            holders.join(",")
        ))
        .unwrap()
    }

    #[test]
    fn a_repair_is_settled_once_its_renewal_is_acknowledged() {
        // Acknowledged: the renewal stays listed, nothing is due, and the
        // new holder is among the holders.
        assert!(repair_settled(
            &placement_reply(true, "[]", &["bb", "cc"]),
            "aa",
            "cc"
        ));
        // Not yet acknowledged: the segment is still due.
        assert!(!repair_settled(
            &placement_reply(false, "[0]", &["aa", "bb"]),
            "aa",
            "cc"
        ));
        // Acknowledged on chain, but the new holder is not listed yet.
        assert!(!repair_settled(
            &placement_reply(true, "[]", &["bb"]),
            "aa",
            "cc"
        ));
        // A reply without the field is not read as nothing due.
        let mut bare = placement_reply(true, "[]", &["bb", "cc"]);
        if let Value::Object(map) = &mut bare {
            map.retain(|(k, _)| k != "repairs_due");
        }
        assert!(!repair_settled(&bare, "aa", "cc"));
    }

    #[test]
    fn a_share_is_probed_through_the_rpc_node() {
        // A validator opens no JSON-RPC listener: the probe asks the RPC
        // node, which pulls the holder's range from the holder itself.
        let (port, params) = symbol_probe("bb", "cc", 7);
        assert_eq!(port, super::super::RPC_PORT);
        assert_eq!(
            params,
            "[{\"holder\":\"bb\",\"object\":\"cc\",\"segment\":0,\"first_esi\":7,\"count\":1}]"
        );
        // A refusal is an answer: nothing is served. A reply with neither a
        // result nor an error is no answer.
        let served = |body: &str| served_in(&crate::json::parse(body).unwrap());
        assert_eq!(served(r#"{"result":{"symbols":[{"esi":7}]}}"#), Some(true));
        assert_eq!(served(r#"{"result":{"symbols":[]}}"#), Some(false));
        assert_eq!(
            served(r#"{"error":{"code":-32000,"message":"unknown or tombstoned"}}"#),
            Some(false)
        );
        assert_eq!(served(r#"{"id":1}"#), None);
    }

    #[test]
    fn streamed_content_is_the_content_of_the_same_seed() {
        let dir = std::env::temp_dir().join(format!("budlum-large-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.bin");
        let b = dir.join("b.bin");
        let len = LARGE_CHUNK + 3;
        write_content(&a, 5, len as u64).unwrap();
        assert_eq!(fs::read(&a).unwrap(), content(5, len));
        fs::write(&b, content(5, len)).unwrap();
        assert!(same_bytes(&a, &b).unwrap());
        let mut other = content(5, len);
        if let Some(last) = other.last_mut() {
            *last ^= 1;
        }
        fs::write(&b, other).unwrap();
        assert!(!same_bytes(&a, &b).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_large_run_crosses_a_segment_by_one_byte_and_seals_four_gib() {
        let runs = [&LARGE_PUBLIC, &LARGE_SEALED];
        let shape: Vec<(u64, bool)> = runs.iter().map(|run| (run.len, run.public)).collect();
        assert_eq!(shape, [((64 << 20) + 1, true), (4 << 30, false)]);
        let limit_bytes = [PEAK_LIMIT_KIB].map(|kib| kib * 1024);
        assert_eq!(limit_bytes, [256_000_000]);
    }

    #[test]
    fn each_site_version_is_a_different_page() {
        assert_ne!(site_page(1), site_page(2));
        assert!(site_page(2).contains("v2"));
    }

    #[test]
    fn rehearsal_content_is_fixed_by_its_seed() {
        assert_eq!(content(1, 4096), content(1, 4096));
        assert_ne!(content(1, 4096), content(2, 4096));
        assert_eq!(content(3, 1000).len(), 1000);
    }
}
