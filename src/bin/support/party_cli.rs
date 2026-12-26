//! `bud party`: messages and calls kept by their parties alone, through the
//! operator RPC of the validator node this machine runs.
//!
//! A session's links are sealed by the node; this command hands it content
//! and takes content back. Nothing of a session reaches any node other than
//! its parties'.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::storage_cli::{create_private, party_step, promote, PartyStep, Promotion};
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
    /// Confirm a party record another party registered, once this node's
    /// heads of the session are the record's.
    Confirm {
        /// The record key.
        record: String,
        #[command(flatten)]
        signer: V5Signer,
    },
    /// Mint an NFT over a record every party confirmed and bind it: one a
    /// party, and it does not transfer while bound.
    Mint {
        /// The record key, or the session id: its latest confirmed record.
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
    /// Put the session on the network: its sealed archive as an ordinary
    /// object paid for `--days`, your party NFT moved from the record to it,
    /// and with `--grant-all` a grant to every other party.
    Promote {
        /// The session id.
        session: String,
        /// Paid lifetime in days.
        #[arg(long)]
        days: u64,
        /// Grant every other party the object.
        #[arg(long, requires = "receive_keys")]
        grant_all: bool,
        /// The other parties' wallet receive keys (`bud storage
        /// receive-key`), comma separated, in party order.
        #[arg(long, value_delimiter = ',')]
        receive_keys: Vec<String>,
        #[command(flatten)]
        signer: V5Signer,
    },
    /// Check an archive read back from the network (`bud storage get` with
    /// a grant): it names the session, makes the heads this node keeps, and
    /// every link opens.
    Check {
        /// The session id.
        session: String,
        /// The archive file.
        archive: PathBuf,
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

/// The field `key` of a JSON answer, or `null` when the answer has none.
fn at<'a>(value: &'a serde_json::Value, key: &str) -> &'a serde_json::Value {
    value.get(key).unwrap_or(&serde_json::Value::Null)
}

fn content_of(v: &serde_json::Value) -> Result<Vec<u8>, String> {
    hex::decode(
        v.get("content_hex")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default(),
    )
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
                first.get_or_insert_with(|| at(&r, "first_seq").clone());
                last = at(&r, "last_seq").clone();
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
                None => {
                    let content = content_of(&message)?;
                    let stdout = std::io::stdout();
                    let content = if std::io::IsTerminal::is_terminal(&stdout) {
                        shown(&content).into_bytes()
                    } else {
                        content
                    };
                    stdout
                        .lock()
                        .write_all(&content)
                        .map_err(|e| format!("stdout: {e}"))?;
                }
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
                hex::decode(at(&r, "archive_hex").as_str().unwrap_or_default())
                    .map_err(|e| format!("the node answered an archive that is not hex: {e}"))?
            } else {
                serde_json::to_vec_pretty(&r).map_err(|e| format!("export: {e}"))?
            };
            // Unsealed, this is what the parties told each other.
            create_private(&out)?
                .write_all(&bytes)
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
            let key = hex32(&record, "the record")?;
            let found = party_records(rpc_url, serde_json::json!({ "record": record }))?;
            let row = found.first().ok_or("no such record on chain")?;
            let session = at(row, "session").as_str().unwrap_or_default();
            let status = rpc_call(rpc_url, "bud_partyStatus", serde_json::json!([session]))?;
            check_heads(row, &status)?;
            party_step(rpc_url, &signer, PartyStep::Confirm(key))?;
        }
        PartyAction::Mint { record, signer } => {
            let key = record_or_session(rpc_url, &record)?;
            party_step(rpc_url, &signer, PartyStep::Mint(key))?;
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
        PartyAction::Promote {
            session,
            days,
            grant_all,
            receive_keys,
            signer,
        } => {
            let r = rpc_call(
                rpc_url,
                "bud_partyExport",
                serde_json::json!([session, true]),
            )?;
            let archive = hex::decode(at(&r, "archive_hex").as_str().unwrap_or_default())
                .map_err(|e| format!("the node answered an archive that is not hex: {e}"))?;
            let status = rpc_call(rpc_url, "bud_partyStatus", serde_json::json!([session]))?;
            let others = other_parties(&status)?;
            let grants = if grant_all {
                grant_pairs(&others, &receive_keys)?
            } else {
                Vec::new()
            };
            let object = promote(
                rpc_url,
                &signer,
                &Promotion {
                    session: hex32(&session, "the session id")?,
                    archive: &archive,
                    days,
                    grants: &grants,
                },
            )?;
            print(&serde_json::json!({
                "object": hex::encode(object),
                "archive_bytes": archive.len(),
                "granted": grants.len(),
            }));
        }
        PartyAction::Check { session, archive } => {
            let bytes = std::fs::read(&archive)
                .map_err(|e| format!("cannot read {}: {e}", archive.display()))?;
            print(&rpc_call(
                rpc_url,
                "bud_partyCheckArchive",
                serde_json::json!([session, hex::encode(bytes)]),
            )?);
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

/// The records a `bud_storageGetPartyRecords` query answers.
fn party_records(
    rpc_url: &str,
    query: serde_json::Value,
) -> Result<Vec<serde_json::Value>, String> {
    let answer = rpc_call(
        rpc_url,
        "bud_storageGetPartyRecords",
        serde_json::json!([query]),
    )?;
    Ok(at(&answer, "records")
        .as_array()
        .cloned()
        .unwrap_or_default())
}

/// The record `arg` names: a record key on chain, or else a session id this
/// node keeps, whose latest record every party confirmed.
fn record_or_session(rpc_url: &str, arg: &str) -> Result<[u8; 32], String> {
    let key = hex32(arg, "the record or session")?;
    if !party_records(rpc_url, serde_json::json!({ "record": arg }))?.is_empty() {
        return Ok(key);
    }
    let status = rpc_call(rpc_url, "bud_partyStatus", serde_json::json!([arg]))?;
    let me = at(&status, "parties")
        .as_array()
        .into_iter()
        .flatten()
        .find(|row| at(row, "me").as_bool().unwrap_or(false))
        .and_then(|row| at(row, "address").as_str())
        .ok_or("the node names no party of its own in this session")?
        .to_owned();
    let records = party_records(rpc_url, serde_json::json!({ "address": me }))?;
    latest_confirmed(&records, &hex::encode(key))
}

/// The confirmed record of `session` registered last.
fn latest_confirmed(records: &[serde_json::Value], session: &str) -> Result<[u8; 32], String> {
    records
        .iter()
        .filter(|r| at(r, "session").as_str() == Some(session))
        .filter(|r| at(r, "fully_confirmed").as_bool().unwrap_or(false))
        .max_by_key(|r| at(r, "registered_at").as_u64().unwrap_or(0))
        .and_then(|r| at(r, "record").as_str())
        .ok_or_else(|| String::from("no record of this session that every party confirmed"))
        .and_then(|text| hex32(text, "the record"))
}

/// A record's parties and heads are the ones this node keeps.
fn check_heads(record: &serde_json::Value, status: &serde_json::Value) -> Result<(), String> {
    let (parties, heads) = parties_and_heads(status)?;
    let named: Vec<String> = parties.iter().map(hex::encode).collect();
    let on_chain_parties: Vec<String> = at(record, "parties")
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p.as_str().map(str::to_owned))
        .collect();
    if on_chain_parties != named {
        return Err(String::from(
            "the record names other parties than this session",
        ));
    }
    let rows = at(record, "heads")
        .as_array()
        .ok_or("the record has no heads")?;
    let same = rows.len() == heads.len()
        && rows.iter().zip(&heads).all(|(row, head)| {
            at(row, "head").as_str() == Some(hex::encode(head.head).as_str())
                && at(row, "objects").as_u64() == Some(head.objects)
                && at(row, "bytes").as_u64() == Some(head.bytes)
        });
    if same {
        Ok(())
    } else {
        Err(String::from(
            "this node's heads differ from the record's: refill or wait for the links, then confirm",
        ))
    }
}

/// The parties of a `bud_partyStatus` answer other than this node, in
/// party order.
fn other_parties(status: &serde_json::Value) -> Result<Vec<[u8; 32]>, String> {
    at(status, "parties")
        .as_array()
        .ok_or("the node answered no parties")?
        .iter()
        .filter(|row| !at(row, "me").as_bool().unwrap_or(false))
        .map(|row| hex32(at(row, "address").as_str().unwrap_or_default(), "a party"))
        .collect()
}

/// One receive key for each other party, in party order.
fn grant_pairs(others: &[[u8; 32]], keys: &[String]) -> Result<Vec<([u8; 32], String)>, String> {
    if keys.len() != others.len() {
        return Err(format!(
            "--grant-all needs one receive key for each of the {} other parties, got {}",
            others.len(),
            keys.len()
        ));
    }
    Ok(others.iter().copied().zip(keys.iter().cloned()).collect())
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
    let rows = at(status, "parties")
        .as_array()
        .ok_or("the node answered no parties")?;
    let mut parties = Vec::with_capacity(rows.len());
    let mut heads = Vec::with_capacity(rows.len());
    for row in rows {
        parties.push(hex32(
            at(row, "address").as_str().unwrap_or_default(),
            "a party",
        )?);
        heads.push(budlum_core::bud::party::chain::PartyHead {
            head: hex32(at(row, "head").as_str().unwrap_or_default(), "a head")?,
            objects: at(row, "objects")
                .as_u64()
                .ok_or("a head without its link count")?,
            bytes: at(row, "bytes")
                .as_u64()
                .ok_or("a head without its byte count")?,
        });
    }
    Ok((parties, heads))
}

/// Create a new file `<name>` in `dir`, or `<name>.1`, `<name>.2`, ... where
/// a file of that name stands: the node hands a message out once, so an
/// earlier one (another session has the same sender and number) is never
/// written over.
fn create_beside(dir: &std::path::Path, name: &str) -> Result<(PathBuf, std::fs::File), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut path = dir.join(name);
    for n in 1..=u32::MAX {
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                path = dir.join(format!("{name}.{n}"));
            }
            Err(e) => return Err(format!("cannot write {}: {e}", path.display())),
        }
    }
    Err(format!("no free name for {name} in {}", dir.display()))
}

/// Another party's message as a terminal may show it.
fn shown(content: &[u8]) -> String {
    let mut out = String::with_capacity(content.len());
    for line in String::from_utf8_lossy(content).split_inclusive('\n') {
        let text = line.strip_suffix('\n');
        out.push_str(&super::storage_cli::shown_line(text.unwrap_or(line)));
        if text.is_some() {
            out.push('\n');
        }
    }
    out
}

/// Write one message into `dir` as `<sender>-<first seq>`: what was
/// written. The two come from the node's answer and make a file name, so
/// they are read as an address and a number, never taken as text.
fn write_message(
    dir: &std::path::Path,
    m: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let content = content_of(m)?;
    let sender = hex32(at(m, "sender").as_str().unwrap_or_default(), "the sender")?;
    let first_seq = at(m, "first_seq")
        .as_u64()
        .ok_or("the node answered a message without its number")?;
    let (path, mut file) = create_beside(dir, &format!("{}-{first_seq}", hex::encode(sender)))?;
    file.write_all(&content)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(serde_json::json!({
        "sender": at(m, "sender"),
        "first_seq": at(m, "first_seq"),
        "last_seq": at(m, "last_seq"),
        "bytes": content.len(),
        "out": path.display().to_string(),
    }))
}

/// Read one length-prefixed record: `None` at the end of the input.
fn read_record(input: &mut dyn Read) -> Result<Option<Vec<u8>>, String> {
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
fn write_record(out: &mut dyn Write, record: &[u8]) -> Result<(), String> {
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
        let segments = at(&r, "segments").as_array().cloned().unwrap_or_default();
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
    fn a_message_cannot_steer_the_terminal() {
        assert_eq!(shown(b"one\ntwo\n"), "one\ntwo\n");
        assert_eq!(shown(b"a\r\x1b[2Jb\n\xff"), "a\\r\\u{1b}[2Jb\n\u{fffd}");
    }

    #[test]
    fn a_message_lands_in_its_folder_and_never_on_another_message() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("in");
        std::fs::create_dir(&dir).unwrap();
        let sender = "ab".repeat(32);
        let message = |sender: &str, seq: serde_json::Value, content: &str| {
            serde_json::json!({
                "sender": sender,
                "first_seq": seq,
                "last_seq": seq,
                "content_hex": hex::encode(content),
            })
        };
        let written = |m: &serde_json::Value| {
            let out = write_message(&dir, m).unwrap();
            std::fs::read_to_string(at(&out, "out").as_str().unwrap()).unwrap()
        };
        let one = message(&format!("0x{sender}"), 0.into(), "one");
        let two = message(&sender, 0.into(), "two");
        assert_eq!(written(&one), "one");
        assert_eq!(written(&two), "two");
        let read = |name: String| std::fs::read_to_string(dir.join(name)).unwrap();
        assert_eq!(read(format!("{sender}-0")), "one");
        assert_eq!(read(format!("{sender}-0.1")), "two");
        // What a party sent is for this user alone, not for every account of
        // the machine.
        #[cfg(unix)]
        for name in [format!("{sender}-0"), format!("{sender}-0.1")] {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.join(name)).unwrap().permissions();
            assert_eq!(mode.mode() & 0o077, 0);
        }

        // A node that answers a path instead writes nothing anywhere.
        let outside = root.path().join("out").display().to_string();
        for bad in ["../out", outside.as_str(), ""] {
            assert!(write_message(&dir, &message(bad, 0.into(), "x")).is_err());
        }
        assert!(write_message(&dir, &message(&sender, "/../../out".into(), "x")).is_err());
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
    }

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
    fn a_party_confirms_only_the_heads_it_keeps_and_mints_the_latest_confirmed_record() {
        let a = hex::encode([1u8; 32]);
        let b = hex::encode([2u8; 32]);
        let status = serde_json::json!({
            "parties": [
                { "address": a, "head": hex::encode([5u8; 32]), "objects": 2, "bytes": 30 },
                { "address": b, "head": hex::encode([6u8; 32]), "objects": 3, "bytes": 40 },
            ]
        });
        let record = serde_json::json!({
            "parties": [a, b],
            "heads": [
                { "head": hex::encode([5u8; 32]), "objects": 2, "bytes": 30 },
                { "head": hex::encode([6u8; 32]), "objects": 3, "bytes": 40 },
            ]
        });
        check_heads(&record, &status).unwrap();
        let mut behind = record;
        behind["heads"][1]["objects"] = serde_json::json!(4);
        assert!(check_heads(&behind, &status).is_err());

        let session = hex::encode([9u8; 32]);
        let records = vec![
            serde_json::json!({ "session": session, "record": hex::encode([7u8; 32]), "fully_confirmed": true, "registered_at": 3 }),
            serde_json::json!({ "session": session, "record": hex::encode([8u8; 32]), "fully_confirmed": true, "registered_at": 9 }),
            serde_json::json!({ "session": session, "record": hex::encode([4u8; 32]), "fully_confirmed": false, "registered_at": 12 }),
        ];
        assert_eq!(latest_confirmed(&records, &session).unwrap(), [8u8; 32]);
        assert!(latest_confirmed(&records, &hex::encode([1u8; 32])).is_err());
    }

    #[test]
    fn a_promotion_grants_each_other_party_once() {
        let status = serde_json::json!({
            "parties": [
                { "address": hex::encode([1u8; 32]), "me": true },
                { "address": hex::encode([2u8; 32]), "me": false },
                { "address": hex::encode([3u8; 32]), "me": false },
            ]
        });
        let others = other_parties(&status).unwrap();
        assert_eq!(others, vec![[2u8; 32], [3u8; 32]]);
        let keys = vec![String::from("aa"), String::from("bb")];
        let pairs = grant_pairs(&others, &keys).unwrap();
        assert_eq!(pairs[1], ([3u8; 32], String::from("bb")));
        assert!(grant_pairs(&others, &keys[..1]).is_err());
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
