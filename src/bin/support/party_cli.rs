//! `bud party`: messages and calls kept by their parties alone, through the
//! operator RPC of the validator node this machine runs.
//!
//! A session's links are sealed by the node; this command hands it content
//! and takes content back. Nothing of a session reaches any node other than
//! its parties'.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::rpc_call;

/// The most content one `bud_partySend` carries, so its hex stays well
/// inside the RPC body bound.
const SEND_CHUNK: usize = 3 << 20;

/// The longest call segment record `bud party call` reads.
const MAX_SEGMENT: u32 = 1 << 20;

/// The call window when none is named, in milliseconds.
const DEFAULT_SEGMENT_MS: u64 = 250;

/// The shortest and the longest call window, in milliseconds.
const SEGMENT_MS_RANGE: std::ops::RangeInclusive<u64> = 100..=2_000;

#[derive(clap::Subcommand, Debug, Clone)]
pub(super) enum PartyAction {
    /// Open a session with other validators: prints its id.
    Open {
        /// The other parties' validator addresses, comma separated or
        /// repeated; up to seven.
        #[arg(long = "with", required = true, value_delimiter = ',')]
        with: Vec<String>,
        /// A call instead of messages.
        #[arg(long)]
        call: bool,
    },
    /// Send a file (a voice message is one) or a text.
    Send {
        /// The session id.
        session: String,
        /// The file to send, cut into links of at most 4 MiB.
        #[arg(conflicts_with = "text", required_unless_present = "text")]
        file: Option<PathBuf>,
        /// A text to send.
        #[arg(long)]
        text: Option<String>,
    },
    /// Take the messages waiting: each a file in `--out`, or the next one
    /// to stdout.
    Recv {
        /// The session id.
        session: String,
        /// The folder to write every waiting message into, one file each.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Wait up to this many seconds for one.
        #[arg(long, default_value_t = 0)]
        wait: u64,
    },
    /// Every session this node keeps.
    Ls,
    /// Where a session stands.
    Status {
        /// The session id.
        session: String,
    },
    /// Close a session with every other party, comparing heads.
    Close {
        /// The session id.
        session: String,
    },
    /// Remove this node's copy of a session; the others keep theirs.
    Delete {
        /// The session id.
        session: String,
    },
    /// Write every message of the session, opened, for yourself; with
    /// `--sealed`, the session's archive, every link byte for byte.
    Export {
        /// The session id.
        session: String,
        /// The file.
        #[arg(long)]
        out: PathBuf,
        /// Write the sealed archive instead.
        #[arg(long)]
        sealed: bool,
    },
    /// Fetch back from the other parties the links this node lost.
    Refill {
        /// The session id.
        session: String,
    },
    /// Stream a call: length-prefixed segments (u32 little endian, then the
    /// bytes) from stdin go to the other parties, every window's segments in
    /// one link; theirs come out on stdout in sender order, the same way.
    Call {
        /// The session id.
        session: String,
        /// The window, 100 to 2000 milliseconds: the segments read in one
        /// window travel as one link.
        #[arg(long, default_value_t = DEFAULT_SEGMENT_MS)]
        segment_ms: u64,
    },
}

fn print(v: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string())
    );
}

fn content_of(v: &serde_json::Value) -> Result<Vec<u8>, String> {
    hex::decode(v["content_hex"].as_str().unwrap_or_default())
        .map_err(|e| format!("the node answered content that is not hex: {e}"))
}

pub(super) fn run(rpc_url: &str, action: &PartyAction) -> Result<(), String> {
    match action.clone() {
        PartyAction::Open { with, call } => {
            let kind = if call { "call" } else { "message" };
            print(&rpc_call(
                rpc_url,
                "bud_partyOpen",
                serde_json::json!([with, kind]),
            )?);
        }
        PartyAction::Send {
            session,
            file,
            text,
        } => {
            let content = match (file, text) {
                (Some(path), _) => std::fs::read(&path)
                    .map_err(|e| format!("cannot read {}: {e}", path.display()))?,
                (None, Some(text)) => text.into_bytes(),
                (None, None) => return Err(String::from("pass --file or --text")),
            };
            let mut chunks: Vec<&[u8]> = content.chunks(SEND_CHUNK).collect();
            if chunks.is_empty() {
                chunks.push(&[]);
            }
            let count = chunks.len();
            let mut first = None;
            let mut last = serde_json::Value::Null;
            for (i, chunk) in chunks.into_iter().enumerate() {
                let more = i + 1 < count;
                let r = rpc_call(
                    rpc_url,
                    "bud_partySend",
                    serde_json::json!([session, hex::encode(chunk), more]),
                )?;
                first.get_or_insert_with(|| r["first_seq"].clone());
                last = r["last_seq"].clone();
            }
            print(&serde_json::json!({
                "session": session,
                "first_seq": first,
                "last_seq": last,
                "bytes": content.len(),
            }));
        }
        PartyAction::Recv { session, out, wait } => {
            let deadline = Instant::now() + Duration::from_secs(wait);
            let message = loop {
                let m = rpc_call(rpc_url, "bud_partyNext", serde_json::json!([session]))?;
                if !m.is_null() || Instant::now() >= deadline {
                    break m;
                }
                std::thread::sleep(Duration::from_millis(250));
            };
            if message.is_null() {
                return Err(String::from("no message waiting"));
            }
            match out {
                Some(dir) => {
                    std::fs::create_dir_all(&dir)
                        .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
                    let mut written = Vec::new();
                    let mut m = message;
                    while !m.is_null() {
                        written.push(write_message(&dir, &m)?);
                        m = rpc_call(rpc_url, "bud_partyNext", serde_json::json!([session]))?;
                    }
                    print(&serde_json::json!({ "messages": written }));
                }
                None => std::io::stdout()
                    .write_all(&content_of(&message)?)
                    .map_err(|e| format!("stdout: {e}"))?,
            }
        }
        PartyAction::Ls => print(&rpc_call(rpc_url, "bud_partyList", serde_json::json!([]))?),
        PartyAction::Status { session } => print(&rpc_call(
            rpc_url,
            "bud_partyStatus",
            serde_json::json!([session]),
        )?),
        PartyAction::Close { session } => print(&rpc_call(
            rpc_url,
            "bud_partyClose",
            serde_json::json!([session]),
        )?),
        PartyAction::Delete { session } => print(&rpc_call(
            rpc_url,
            "bud_partyDelete",
            serde_json::json!([session]),
        )?),
        PartyAction::Refill { session } => print(&rpc_call(
            rpc_url,
            "bud_partyRefill",
            serde_json::json!([session]),
        )?),
        PartyAction::Export {
            session,
            out,
            sealed,
        } => {
            let r = rpc_call(
                rpc_url,
                "bud_partyExport",
                serde_json::json!([session, sealed]),
            )?;
            let bytes = if sealed {
                hex::decode(r["archive_hex"].as_str().unwrap_or_default())
                    .map_err(|e| format!("the node answered an archive that is not hex: {e}"))?
            } else {
                serde_json::to_vec_pretty(&r).map_err(|e| format!("export: {e}"))?
            };
            std::fs::write(&out, &bytes)
                .map_err(|e| format!("cannot write {}: {e}", out.display()))?;
            print(&serde_json::json!({ "out": out.display().to_string(), "bytes": bytes.len() }));
        }
        PartyAction::Call {
            session,
            segment_ms,
        } => call(rpc_url, &session, segment_ms)?,
    }
    Ok(())
}

/// Write one message into `dir` as `<sender>-<first seq>`: what was
/// written.
fn write_message(
    dir: &std::path::Path,
    m: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let content = content_of(m)?;
    let sender = m["sender"]
        .as_str()
        .unwrap_or_default()
        .trim_start_matches("0x");
    let name = format!("{sender}-{}", m["first_seq"]);
    let path = dir.join(&name);
    std::fs::write(&path, &content).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(serde_json::json!({
        "sender": m["sender"],
        "first_seq": m["first_seq"],
        "last_seq": m["last_seq"],
        "bytes": content.len(),
        "out": path.display().to_string(),
    }))
}

/// Read one length-prefixed record: `None` at the end of the input.
pub(super) fn read_record(input: &mut dyn Read) -> Result<Option<Vec<u8>>, String> {
    let mut len = [0u8; 4];
    match input.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(format!("stdin: {e}")),
    }
    let len = u32::from_le_bytes(len);
    if len > MAX_SEGMENT {
        return Err(format!("a segment of {len} bytes is over {MAX_SEGMENT}"));
    }
    let mut buf = vec![0u8; usize::try_from(len).unwrap_or(0)];
    input
        .read_exact(&mut buf)
        .map_err(|e| format!("stdin: {e}"))?;
    Ok(Some(buf))
}

/// Write one length-prefixed record.
pub(super) fn write_record(out: &mut dyn Write, record: &[u8]) -> Result<(), String> {
    let len = u32::try_from(record.len()).map_err(|_| String::from("a segment over 4 GiB"))?;
    out.write_all(&len.to_le_bytes())
        .and_then(|()| out.write_all(record))
        .and_then(|()| out.flush())
        .map_err(|e| format!("stdout: {e}"))
}

fn call(rpc_url: &str, session: &str, segment_ms: u64) -> Result<(), String> {
    if !SEGMENT_MS_RANGE.contains(&segment_ms) {
        return Err(format!(
            "--segment-ms {segment_ms} is outside {}..={}",
            SEGMENT_MS_RANGE.start(),
            SEGMENT_MS_RANGE.end()
        ));
    }
    let window = Duration::from_millis(segment_ms);
    // The reader hands records over as they come; the window loop pushes
    // what one window gathered as one link, still in record form, so the
    // other side writes it out unchanged.
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let reader = std::thread::spawn(move || -> Result<(), String> {
        let mut stdin = std::io::stdin().lock();
        while let Some(segment) = read_record(&mut stdin)? {
            let mut framed = Vec::with_capacity(segment.len() + 4);
            write_record(&mut framed, &segment)?;
            if tx.send(framed).is_err() {
                break;
            }
        }
        Ok(())
    });
    let url = rpc_url.to_string();
    let id = session.to_string();
    let sender = std::thread::spawn(move || -> Result<(), String> {
        let mut open = true;
        while open {
            let until = Instant::now() + window;
            let mut link = Vec::new();
            while let Some(left) = until.checked_duration_since(Instant::now()) {
                match rx.recv_timeout(left) {
                    Ok(framed) => link.extend_from_slice(&framed),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        open = false;
                        break;
                    }
                }
            }
            if !link.is_empty() {
                rpc_call(
                    &url,
                    "bud_partyCallPush",
                    serde_json::json!([id, hex::encode(&link)]),
                )?;
            }
        }
        Ok(())
    });
    let mut stdout = std::io::stdout().lock();
    let tick = window;
    let mut quiet_since: Option<Instant> = None;
    loop {
        let r = rpc_call(
            rpc_url,
            "bud_partyCallNext",
            serde_json::json!([session, null]),
        )?;
        let segments = r["segments"].as_array().cloned().unwrap_or_default();
        for s in &segments {
            // Already records: written as they came.
            stdout
                .write_all(&content_of(s)?)
                .and_then(|()| stdout.flush())
                .map_err(|e| format!("stdout: {e}"))?;
        }
        if sender.is_finished() {
            // The caller hung up: drain what is on its way, then stop.
            let since = *quiet_since.get_or_insert_with(Instant::now);
            if !segments.is_empty() {
                quiet_since = Some(Instant::now());
            } else if since.elapsed() >= tick.saturating_mul(20) {
                break;
            }
        }
        std::thread::sleep(tick);
    }
    reader
        .join()
        .map_err(|_| String::from("the reading thread failed"))??;
    sender
        .join()
        .map_err(|_| String::from("the sending thread failed"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_records_round_trip_and_an_oversized_one_is_refused() {
        let mut wire = Vec::new();
        for r in [&b""[..], b"one segment", &[7u8; 2_000]] {
            write_record(&mut wire, r).unwrap();
        }
        let mut input = wire.as_slice();
        assert_eq!(read_record(&mut input).unwrap().unwrap(), b"");
        assert_eq!(read_record(&mut input).unwrap().unwrap(), b"one segment");
        assert_eq!(read_record(&mut input).unwrap().unwrap(), vec![7u8; 2_000]);
        assert_eq!(read_record(&mut input).unwrap(), None);
        let over = (MAX_SEGMENT + 1).to_le_bytes();
        assert!(read_record(&mut over.as_slice()).is_err());
        // A record cut short is an error, not the end.
        let mut cut = Vec::new();
        write_record(&mut cut, b"cut").unwrap();
        cut.pop();
        assert!(read_record(&mut cut.as_slice()).is_err());
    }
}
