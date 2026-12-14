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
//!    second wallet, and it still reads.

use super::{call, line_value, quantity, rpc, Backend, Wallets, LOCAL_VAL_RPC_BASE, PAUSE};
use crate::json::Value;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

/// The storage steps a `--local` run adds to the chain steps, in order.
pub(super) const STORAGE_STEPS: [&str; 6] = [
    "12. storage put and custody",
    "13. storage get and grant",
    "14. storage audit answered",
    "15. storage loss and repair",
    "16. storage delete",
    "17. storage handover",
];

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
/// epoch, answers within five minutes and is lost after ten.
pub(super) const GENESIS_BUD_PARAMS: [&str; 3] = [
    "bud.audit.full_ppm=1000000",
    "bud.audit.full_window_secs=300",
    "bud.audit.full_loss_secs=600",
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
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out.extend_from_slice(&z.to_le_bytes());
    }
    out.truncate(len);
    out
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
    // The second wallet pays for its own upload in step 6.
    let share = super::balance(&wallets.alice) / 4;
    if super::balance(&wallets.bob) < share {
        backend.bud(&[
            "tx",
            "send",
            "--key-file",
            &wallets.alice_file,
            "--to",
            &wallets.bob,
            "--amount",
            &share.to_string(),
            "--fee",
            "1000",
        ])?;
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
    wait_long(|| (confirmed(&sealed) && confirmed(&public)).then_some(()))
        .ok_or("the uploads were not acknowledged by all their holders")?;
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
    let restart = match backend {
        Backend::Local { root, stack } => stack
            .spawn_validator(root, seat)
            .and_then(|()| stack.wait_until_ready(&[seat])),
        Backend::Compose { .. } => Ok(()),
    };
    let fresh = renewed.ok_or_else(|| format!("the share of {lost} was never renewed"))?;
    restart?;
    wait_long(|| {
        let p = placement(&uploads.public, None)?;
        let settled = rows(&p, "renewals").is_empty()
            && number(&p, "repairs_due") == Some(0)
            && rows(&p, "holders")
                .iter()
                .any(|h| text(h, "validator") == Some(fresh.as_str()));
        settled.then_some(())
    })
    .ok_or_else(|| format!("the renewal to {fresh} was not rebuilt and acknowledged"))?;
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

/// Whether the validator at `seat` serves symbols of `holder`'s share.
fn serves(seat: usize, holder: &str, commitment: &str, first_esi: u64) -> Option<bool> {
    let port = LOCAL_VAL_RPC_BASE + u16::try_from(seat).ok()?;
    let params = format!(
        "[{{\"holder\":\"{holder}\",\"object\":\"{commitment}\",\"segment\":0,\"first_esi\":{first_esi},\"count\":1}}]"
    );
    let body = rpc::call(
        port,
        "bud_storageGetSymbols",
        &params,
        Duration::from_secs(5),
    )
    .ok()?;
    let reply = crate::json::parse(&body).ok()?;
    Some(
        reply
            .get("result")
            .is_some_and(|r| !rows(r, "symbols").is_empty()),
    )
}

/// Step 5: the sealed object is deleted, tombstoned, and no validator serves
/// a symbol of it any more.
pub(super) fn scenario_delete(
    backend: &Backend<'_>,
    wallets: &Wallets,
    uploads: &Uploads,
) -> Result<String, String> {
    let seats = match backend {
        Backend::Local { stack, .. } => stack.seats,
        Backend::Compose { .. } => return Err("the storage steps run on the --local stack".into()),
    };
    let held: Vec<(usize, String, u64)> = shares(&uploads.sealed)
        .into_iter()
        .filter_map(|(holder, esi)| Some((seat_of(backend, seats, &holder)?, holder, esi)))
        .collect();
    if held.is_empty() {
        return Err("no rehearsal seat holds a share of the sealed object".into());
    }
    // Before the deletion each holder serves its share: the check after it
    // is not empty by construction.
    for (seat, holder, esi) in &held {
        if serves(*seat, holder, &uploads.sealed, *esi) != Some(true) {
            return Err(format!(
                "seat {seat} does not serve its share before the deletion"
            ));
        }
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
            .all(|(seat, holder, esi)| serves(*seat, holder, &uploads.sealed, *esi) == Some(false))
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
    if !said.contains("waiting for the successor draw") {
        return Err(format!(
            "the delete did not say it waits for the draw: {said}"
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_local_rehearsal_runs_the_six_storage_steps() {
        assert_eq!(STORAGE_SCENARIOS, 6);
        let numbers: Vec<&str> = STORAGE_STEPS
            .iter()
            .filter_map(|step| step.split_once(". ").map(|(n, _)| n))
            .collect();
        assert_eq!(numbers, ["12", "13", "14", "15", "16", "17"]);
        // The genesis of the run audits every Full holder each epoch and
        // loses one unseen past ten minutes.
        assert!(GENESIS_BUD_PARAMS.contains(&"bud.audit.full_ppm=1000000"));
        assert!(GENESIS_BUD_PARAMS.contains(&"bud.audit.full_loss_secs=600"));
    }

    #[test]
    fn rehearsal_content_is_fixed_by_its_seed() {
        assert_eq!(content(1, 4096), content(1, 4096));
        assert_ne!(content(1, 4096), content(2, 4096));
        assert_eq!(content(3, 1000).len(), 1000);
    }
}
