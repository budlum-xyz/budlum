//! `bud party`: messages and calls kept by their parties alone, through the
//! operator RPC of the validator node this machine runs.
//!
//! A session's links are sealed by the node; this command hands it content
//! and takes content back. Nothing of a session reaches any node other than
//! its parties'.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::storage_cli::{party_step, PartyStep};
use super::{hex32, rpc_call, V5Signer};

/// What `bud party record` says before it puts a record on chain.
const PUBLIC_WARNING: &str = "A party record is public: anyone reads the session id, \
which validators were its parties, and how many links and bytes each sent. \
The content stays sealed with the parties.";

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
    /// Put the session's heads on chain as a party record, paid for `--days`
    /// (the minimum fee for every started year). The record is public:
    /// anyone reads which validators talked and how many links each sent.
    /// Every other party confirms it with `bud party confirm`.
    Record {
        /// The session id.
        session: String,
        /// Paid lifetime in days.
        #[arg(long)]
        days: u64,
        /// Consent to the record being public without being asked.
        #[arg(long)]
        yes_public: bool,
        #[command(flatten)]
        signer: V5Signer,
    },
    /// Confirm a party record another party registered.
    Confirm {
        /// The record key.
        record: String,
        #[command(flatten)]
        signer: V5Signer,
    },
    /// Mint an NFT over a record every party confirmed and bind it: one a
    /// party, and it does not transfer while bound.
    Mint {
        /// The record key.
        record: String,
        #[command(flatten)]
        signer: V5Signer,
    },
    /// Take your NFT off a record, so it transfers again.
    Unbind {
        /// The record key.
        record: String,
        #[command(flatten)]
        signer: V5Signer,
    },
    /// Extend a record by `--days`, at the registration rate.
    Renew {
        /// The record key.
        record: String,
        /// Days added.
        #[arg(long)]
        days: u64,
        #[command(flatten)]
        signer: V5Signer,
    },
    /// Leave a record: your confirmation and your NFT binding go; a record
    /// no party confirms any more is deleted.
    Leave {
        /// The record key.
        record: String,
        #[command(flatten)]
        signer: V5Signer,
    },
    /// The party records an address is a party to.
    Records {
        /// The address, 32 bytes of hex.
        address: String,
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
        PartyAction::Record {
            session,
            days,
            yes_public,
            signer,
        } => {
            eprintln!("{PUBLIC_WARNING}");
            if !yes_public && !consents(&mut std::io::stdin().lock())? {
                return Err(String::from("no record: the consent was not given"));
            }
            let status = rpc_call(rpc_url, "bud_partyStatus", serde_json::json!([session]))?;
            let (parties, heads) = parties_and_heads(&status)?;
            party_step(
                rpc_url,
                &signer,
                PartyStep::Register {
                    session: hex32(&session, "the session id")?,
                    parties,
                    heads,
                    days,
                },
            )?;
        }
        PartyAction::Confirm { record, signer } => {
            party_step(
                rpc_url,
                &signer,
                PartyStep::Confirm(hex32(&record, "the record")?),
            )?;
        }
        PartyAction::Mint { record, signer } => {
            party_step(
                rpc_url,
                &signer,
                PartyStep::Mint(hex32(&record, "the record")?),
            )?;
        }
        PartyAction::Unbind { record, signer } => {
            party_step(
                rpc_url,
                &signer,
                PartyStep::Unbind(hex32(&record, "the record")?),
            )?;
        }
        PartyAction::Renew {
            record,
            days,
            signer,
        } => party_step(
            rpc_url,
            &signer,
            PartyStep::Renew {
                record: hex32(&record, "the record")?,
                days,
            },
        )?,
        PartyAction::Leave { record, signer } => {
            party_step(
                rpc_url,
                &signer,
                PartyStep::Leave(hex32(&record, "the record")?),
            )?;
        }
        PartyAction::Records { address } => {
            hex32(&address, "the address")?;
            print(&rpc_call(
                rpc_url,
                "bud_storageGetPartyRecords",
                serde_json::json!([{ "address": address }]),
            )?);
        }
    }
    Ok(())
}

/// Ask for consent on `input`: only `yes` gives it.
fn consents(input: &mut dyn std::io::BufRead) -> Result<bool, String> {
    eprint!("Type yes to put this record on chain: ");
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the answer: {e}"))?;
    Ok(line.trim() == "yes")
}

/// The parties and their heads of a `bud_partyStatus` answer, in party
/// order.
fn parties_and_heads(
    status: &serde_json::Value,
) -> Result<
    (
        Vec<[u8; 32]>,
        Vec<budlum_core::bud::party::chain::PartyHead>,
    ),
    String,
> {
    let rows = status["parties"]
        .as_array()
        .ok_or("the node answered no parties")?;
    let mut parties = Vec::with_capacity(rows.len());
    let mut heads = Vec::with_capacity(rows.len());
    for row in rows {
        parties.push(hex32(
            row["address"].as_str().unwrap_or_default(),
            "a party",
        )?);
        heads.push(budlum_core::bud::party::chain::PartyHead {
            head: hex32(row["head"].as_str().unwrap_or_default(), "a head")?,
            objects: row["objects"]
                .as_u64()
                .ok_or("a head without its link count")?,
            bytes: row["bytes"]
                .as_u64()
                .ok_or("a head without its byte count")?,
        });
    }
    Ok((parties, heads))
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
    fn a_party_record_needs_consent_and_reads_its_heads_in_party_order() {
        assert!(consents(&mut "yes\n".as_bytes()).unwrap());
        assert!(!consents(&mut "y\n".as_bytes()).unwrap());
        assert!(!consents(&mut "".as_bytes()).unwrap());
        let status = serde_json::json!({
            "parties": [
                { "address": hex::encode([1u8; 32]), "head": hex::encode([5u8; 32]), "objects": 2, "bytes": 30 },
                { "address": hex::encode([2u8; 32]), "head": hex::encode([6u8; 32]), "objects": 3, "bytes": 40 },
            ]
        });
        let (parties, heads) = parties_and_heads(&status).unwrap();
        assert_eq!(parties, vec![[1u8; 32], [2u8; 32]]);
        assert_eq!(heads[1].head, [6u8; 32]);
        assert_eq!((heads[1].objects, heads[1].bytes), (3, 40));
        let broken = serde_json::json!({ "parties": [{ "address": "00" }] });
        assert!(parties_and_heads(&broken).is_err());
    }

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
