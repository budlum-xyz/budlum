//! The phone's own Garden library, driven from a terminal.
//!
//! This is not a second implementation of anything. It calls `GardenPhone`,
//! the exact type the Android app reaches through UniFFI, so a Garden the
//! app would join can be joined here and watched. It exists because an
//! emulator cannot be run where this is developed, and a claim that the
//! phone joins a real chain is worth no more than the run that shows it.
//!
//! Usage:
//!   garden-phone self-test <dir>
//!   garden-phone read <dir> <record>
//!   garden-phone create <dir> <title> [name] [listen multiaddr]
//!   garden-phone join <dir> <record> <name>
//!   garden-phone serve <dir> <port> [record] [name]
//!   garden-phone return-check <dir> <record> [name]
//!   garden-phone cleanup-check <dir> <record> [name]
//!   garden-phone status <dir>
//!   garden-phone send <dir> <text> [caption]
//!   garden-phone send-file <dir> <file> [mime]
//!   garden-phone file-check <dir> <file> [mime] [address]
//!   garden-phone room-check <dir> [file] [address]
//!   garden-phone join-check <dir> [second dir] [address]
//!   garden-phone wallet-check <dir> [second dir]
//!   garden-phone feed <dir> [limit]
//!   garden-phone fetch <dir> <content id>
//!   garden-phone trace <dir> <id>
//!   garden-phone leave <dir>

use std::io::BufRead;
use std::io::BufReader;
use std::io::Read;
use std::io::Write;
use std::net::TcpListener;
use std::net::TcpStream;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use budlum_garden_ffi::GardenPhone;

/// The address the status door opens on.
///
/// Loopback, and not a configurable value: this door answers with the phone's
/// own Garden view and it has no caller authentication, so the only thing that
/// keeps it closed is the address it is bound to. A flag that widened it would
/// be an admin key by another name, and a host that could reach the port could
/// read the Garden without ever holding an invite.
const STATUS_DOOR_ADDRESS: &str = "127.0.0.1";

/// Bytes read from one caller before the door gives up on the request line.
///
/// The listener answers one caller at a time, so a caller that never sends a
/// newline would otherwise hold the door forever.
const STATUS_REQUEST_LINE_LIMIT: u64 = 1024;

/// Socket read and write timeout, for the same reason: a stalled reader must
/// not become the next caller's outage.
const STATUS_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// How many records `/feed` answers with when the caller names no limit, and
/// the ceiling a caller cannot raise.
const FEED_LIMIT_DEFAULT: u32 = 50;
const FEED_LIMIT_MAX: u32 = 500;

/// How many times `send` asks the Garden for the verdict before it gives up,
/// and how long it waits between two asks.
///
/// The budget is a count and not a deadline: a deadline makes the refusal
/// depend on how loaded the machine is, so the same transaction would be
/// reported committed on an idle host and refused on a busy one. Six hundred
/// asks a hundred milliseconds apart is a minute of consensus rounds.
const FINALITY_ASKS: u32 = 600;
const FINALITY_ASK_INTERVAL: Duration = Duration::from_millis(100);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let command = args.get(1).map(String::as_str).unwrap_or("");
    let dir = args.get(2).cloned().unwrap_or_default();
    if command.is_empty() || dir.is_empty() {
        eprintln!(
            "usage: garden-phone \
<self-test|read|create|join|serve|return-check|cleanup-check|status|send|send-file|file-check|room-check|join-check|wallet-check|feed|fetch|trace|leave> \
<dir> [...]"
        );
        return ExitCode::from(2);
    }

    let phone = match GardenPhone::new(dir.clone()) {
        Ok(phone) => phone,
        Err(e) => {
            eprintln!("the phone did not start: {e}");
            return ExitCode::FAILURE;
        }
    };

    match command {
        "self-test" => {
            let report = phone.self_test();
            for step in &report.steps {
                println!(
                    "{} {}{}",
                    if step.passed { "pass" } else { "FAIL" },
                    step.name,
                    if step.detail.is_empty() {
                        String::new()
                    } else {
                        format!("  ({})", step.detail)
                    }
                );
            }
            println!(
                "{} in {} ms",
                if report.passed {
                    "all four passed"
                } else {
                    "a step failed"
                },
                report.elapsed_ms
            );
            if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "read" => say(args.get(3).map_or_else(
            || Err("a record is needed".to_string()),
            |record| phone.read_record(record.clone()).map_err(|e| e.to_string()),
        )),
        // Founding a Garden from the phone's own library. The app runs this
        // when somebody taps "Start my own network", and nothing outside the
        // app had ever run it, so a person reporting that starting a network
        // does not work could not be answered with anything but a guess.
        "create" => {
            let title = args.get(3).cloned().unwrap_or_default();
            let name = args.get(4).cloned().unwrap_or_else(|| "Phone".to_string());
            if title.is_empty() {
                eprintln!("usage: garden-phone create <dir> <title> [name] [listen multiaddr]");
                return ExitCode::from(2);
            }
            if !gate(&phone) {
                return ExitCode::FAILURE;
            }
            let address = args.get(5).cloned();
            say(phone
                .create(title, name, address)
                .map_err(|e| e.to_string()))
        }
        "join" => {
            let record = args.get(3).cloned().unwrap_or_default();
            let name = args.get(4).cloned().unwrap_or_else(|| "Phone".to_string());
            if record.is_empty() {
                eprintln!("a record is needed");
                return ExitCode::from(2);
            }
            if !gate(&phone) {
                return ExitCode::FAILURE;
            }
            say(phone.join(record, name).map_err(|e| e.to_string()))
        }
        // A join that ends when the command ends is not a validator. The
        // app holds the Garden open for as long as the screen is up, so
        // this holds it open for as long as the process lives, and answers
        // the same status over HTTP so a watcher can see it from outside.
        "serve" => {
            let port = args.get(3).and_then(|p| p.parse::<u16>().ok()).unwrap_or(0);
            if port == 0 {
                eprintln!("a port is needed: garden-phone serve <dir> <port> [record] [name]");
                return ExitCode::from(2);
            }
            let record = args.get(4).cloned().unwrap_or_default();
            let name = args.get(5).cloned().unwrap_or_else(|| "Phone".to_string());
            if !gate(&phone) {
                return ExitCode::FAILURE;
            }
            // Returning is tried first: a phone that already has a seat
            // keeps it, and only a phone with none needs the record.
            match phone.rejoin() {
                Ok(answer) => println!("returned to the Garden: {}", answer.json),
                Err(back) => {
                    if record.is_empty() {
                        eprintln!("no Garden to return to ({back}), and no record was given");
                        return ExitCode::FAILURE;
                    }
                    match phone.join(record, name) {
                        Ok(answer) => println!("joined: {}", answer.json),
                        Err(e) => {
                            eprintln!("refused: {e}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
            }
            serve(&phone, port)
        }
        // The Status screen offers Leave, and then a way back. Both are
        // one tap on the phone, so both are run here in one process -
        // against the real Garden, in the order a person would tap them.
        "return-check" => {
            let record = args.get(3).cloned().unwrap_or_default();
            let name = args.get(4).cloned().unwrap_or_else(|| "Phone".to_string());
            if record.is_empty() {
                eprintln!("a record is needed");
                return ExitCode::from(2);
            }
            if !gate(&phone) {
                return ExitCode::FAILURE;
            }
            match round_trip(&phone, record, name) {
                Ok(()) => {
                    println!("the phone left and came back");
                    ExitCode::SUCCESS
                }
                Err(reason) => {
                    eprintln!("the way back is broken: {reason}");
                    ExitCode::FAILURE
                }
            }
        }
        "cleanup-check" => {
            let record = args.get(3).cloned().unwrap_or_default();
            let name = args.get(4).cloned().unwrap_or_else(|| "Phone".to_string());
            if record.is_empty() {
                eprintln!("a record is needed");
                return ExitCode::from(2);
            }
            if !gate(&phone) {
                return ExitCode::FAILURE;
            }
            match cleanup_round_trip(&phone, std::path::Path::new(&dir), record, name) {
                Ok(()) => {
                    println!("the phone wiped its Garden content on leave");
                    ExitCode::SUCCESS
                }
                Err(reason) => {
                    eprintln!("the cleanup check failed: {reason}");
                    ExitCode::FAILURE
                }
            }
        }
        "status" => say(phone.status().map_err(|e| e.to_string())),
        // The Room's taps. A Garden is a group that sends data over its own
        // chain and reads it back verified, so the phone has to be able to
        // do all of it from the command line the app's own library answers.
        // Each of these is one command in one process, and a phone that
        // closed its process has stepped out of its Garden with its seat
        // kept. So the door does what the Status screen does on the way up:
        // it returns first, then acts. A phone with no seat is told so.
        "send" => {
            let text = match args.get(3) {
                Some(text) => text.clone(),
                None => {
                    eprintln!("usage: garden-phone send <dir> <text> [caption]");
                    return ExitCode::from(2);
                }
            };
            let caption = args.get(4).cloned().unwrap_or_default();
            if !gate(&phone) || !return_first(&phone) {
                return ExitCode::FAILURE;
            }
            settle(&phone, phone.send(text, caption))
        }
        // The same path the Room's paperclip takes: read the bytes, hex
        // them, publish, and stay on the network until the block carrying
        // them is final, for the same reason `send` does.
        "send-file" => {
            let file = match args.get(3) {
                Some(path) => path.clone(),
                None => {
                    eprintln!("usage: garden-phone send-file <dir> <file> [mime]");
                    return ExitCode::from(2);
                }
            };
            let mime = args
                .get(4)
                .cloned()
                .unwrap_or_else(|| "application/octet-stream".to_string());
            let bytes = match std::fs::read(&file) {
                Ok(bytes) => bytes,
                Err(reason) => {
                    eprintln!("that file could not be read: {reason}");
                    return ExitCode::FAILURE;
                }
            };
            let name = std::path::Path::new(&file)
                .file_name()
                .map_or_else(|| "file".to_string(), |n| n.to_string_lossy().into_owned());
            if !gate(&phone) || !return_first(&phone) {
                return ExitCode::FAILURE;
            }
            settle(&phone, phone.send_file(hex_of(&bytes), mime, name))
        }
        // The whole invite story in one place: a host opens a six digit
        // code, a second phone in another directory asks the network for
        // it and joins, the host sees it waiting and admits it, and both
        // ends agree it is seated. Run where no two phones are.
        "join-check" => {
            let second = args.get(3).cloned().unwrap_or_else(|| {
                std::env::temp_dir()
                    .join("garden-join-check")
                    .to_string_lossy()
                    .into_owned()
            });
            let address = args.get(4).cloned();
            match join_round_trip(&phone, &second, address) {
                Ok(()) => {
                    println!("the code let a second phone in, and the host admitted it");
                    ExitCode::SUCCESS
                }
                Err(reason) => {
                    eprintln!("the invite is broken: {reason}");
                    ExitCode::FAILURE
                }
            }
        }
        // The wallet story end to end, with no phone and no network: make
        // one, read its address back without the password, put it back from
        // its own words in a second directory and get the same address, and
        // watch the wrong password and a twelve word phrase both get
        // refused.
        "wallet-check" => {
            let second = args.get(3).cloned().unwrap_or_else(|| {
                std::env::temp_dir()
                    .join("garden-wallet-check")
                    .to_string_lossy()
                    .into_owned()
            });
            match wallet_round_trip(&phone, &dir, &second) {
                Ok(()) => {
                    println!("the wallet was made, read back and restored to the same address");
                    ExitCode::SUCCESS
                }
                Err(reason) => {
                    eprintln!("the wallet path is broken: {reason}");
                    ExitCode::FAILURE
                }
            }
        }
        // What the Room does, in one process: found a Garden, type two
        // lines, send a file, then read the whole thing back off the chain
        // the way the screen reads it - feed for what was sent, fetch for
        // the words themselves.
        "room-check" => {
            let file = args.get(3).cloned();
            let address = args.get(4).cloned();
            match room_round_trip(&phone, file, address) {
                Ok(()) => {
                    println!("the room came back off the chain in the order it was said");
                    ExitCode::SUCCESS
                }
                Err(reason) => {
                    eprintln!("the room is broken: {reason}");
                    ExitCode::FAILURE
                }
            }
        }
        // One process, the whole file path: found a Garden, send a real
        // file into it, read it back off the chain and compare the bytes
        // to what went in.
        "file-check" => {
            let file = match args.get(3) {
                Some(path) => path.clone(),
                None => {
                    eprintln!("usage: garden-phone file-check <dir> <file> [mime] [address]");
                    return ExitCode::from(2);
                }
            };
            let mime = args
                .get(4)
                .cloned()
                .unwrap_or_else(|| "application/octet-stream".to_string());
            let address = args.get(5).cloned();
            match file_round_trip(&phone, &file, mime, address) {
                Ok(()) => {
                    println!("the file went onto the chain and came back the same");
                    ExitCode::SUCCESS
                }
                Err(reason) => {
                    eprintln!("the file path is broken: {reason}");
                    ExitCode::FAILURE
                }
            }
        }
        "feed" => {
            let limit = args
                .get(3)
                .and_then(|n| n.parse::<u32>().ok())
                .unwrap_or(20);
            if !return_first(&phone) {
                return ExitCode::FAILURE;
            }
            say(phone.feed(limit).map_err(|e| e.to_string()))
        }
        "fetch" => {
            let content_id = match args.get(3) {
                Some(id) => id.clone(),
                None => {
                    eprintln!("usage: garden-phone fetch <dir> <content id>");
                    return ExitCode::from(2);
                }
            };
            if !return_first(&phone) {
                return ExitCode::FAILURE;
            }
            say(phone.fetch(content_id).map_err(|e| e.to_string()))
        }
        "trace" => {
            let id = match args.get(3) {
                Some(id) => id.clone(),
                None => {
                    eprintln!("usage: garden-phone trace <dir> <tx id or content id>");
                    return ExitCode::from(2);
                }
            };
            if !return_first(&phone) {
                return ExitCode::FAILURE;
            }
            say(phone.trace(id).map_err(|e| e.to_string()))
        }
        "leave" => say(phone.leave().map_err(|e| e.to_string())),
        other => {
            eprintln!("no such command: {other}");
            ExitCode::from(2)
        }
    }
}

/// The self test is the gate the app puts in front of joining, so it is the
/// gate here too.
fn gate(phone: &Arc<GardenPhone>) -> bool {
    let report = phone.self_test();
    if !report.passed {
        for step in report.steps.iter().filter(|s| !s.passed) {
            eprintln!("self test failed: {} - {}", step.name, step.detail);
        }
    }
    report.passed
}

/// Put a phone that stepped out back into its Garden, and say plainly when
/// there is no Garden to return to.
///
/// A phone command is one process. The process that joined kept a seat and
/// ended, so the seat is "away" until something returns it; the app does this
/// on the way up, and a data command has to do the same. A phone that never
/// joined is refused rather than left to fail deeper in with a less useful
/// message.
fn return_first(phone: &Arc<GardenPhone>) -> bool {
    match phone.rejoin() {
        Ok(answer) => {
            println!(
                "returned to the Garden: {}",
                one_line(&answer.json, "status")
            );
            true
        }
        Err(back) => {
            eprintln!("no Garden to return to: {back}");
            false
        }
    }
}

/// Print a publish answer, then hold the process until the block is final.
///
/// What the core answers is a mempool acceptance, not a block. Because a
/// CLI command is one process whose mempool and validator swarm stop when
/// main returns, exiting before a block is agreed on would drop the
/// transaction before the Garden ever committed it. So the mempool receipt
/// is printed first, and this process stays on the network until `trace`
/// settles `stage: final`; a transaction that never gets there is a
/// refusal, never a `sent`.
fn settle(
    phone: &Arc<GardenPhone>,
    published: Result<budlum_garden_ffi::GardenAnswer, budlum_garden_ffi::GardenError>,
) -> ExitCode {
    match published {
        Ok(answer) => {
            println!("accepted into the mempool, not yet in a block");
            println!("{}", answer.json);
            let Some(tx_id) = json_field_str(&answer.json, "tx_id") else {
                eprintln!("refused: the publish answer carried no tx_id");
                return ExitCode::FAILURE;
            };
            match wait_until_final(phone, &tx_id) {
                Ok(final_json) => {
                    println!("committed in a final block");
                    println!("{final_json}");
                    ExitCode::SUCCESS
                }
                Err(reason) => {
                    eprintln!("refused: {reason}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(reason) => {
            eprintln!("refused: {reason}");
            ExitCode::FAILURE
        }
    }
}

/// Join, leave, and return - the three taps the Status screen allows.
fn round_trip(phone: &Arc<GardenPhone>, record: String, name: String) -> Result<(), String> {
    let joined = phone.join(record, name).map_err(|e| e.to_string())?;
    println!("joined:   {}", one_line(&joined.json, "status"));
    let left = phone.leave().map_err(|e| e.to_string())?;
    println!("left:     {}", left.json);
    if !left.json.contains("\"can_return\":true") {
        return Err("the seat was not kept, so there is nothing to return to".into());
    }
    let back = phone.rejoin().map_err(|e| e.to_string())?;
    println!("returned: {}", one_line(&back.json, "status"));
    let now = phone.status().map_err(|e| e.to_string())?;
    if !now.json.contains("\"status\":\"Active\"") {
        return Err("the phone came back to something that is not an active Garden".into());
    }
    Ok(())
}

fn json_field_str(json: &str, key: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(json)
        .ok()?
        .get(key)?
        .as_str()
        .map(str::to_owned)
}

/// Ask for a verdict until the Garden says the transaction is final.
///
/// `trace` is a parameter, not the phone, so both halves of the contract can
/// be run without a chain: a transaction that reaches a block answers with the
/// final verdict, and one that never does is refused by name after the budget
/// runs out. The refusal is the half that matters here. `send` reports success
/// only because this function returned `Ok`, so a transaction that is still
/// in the mempool has to end in an error that says so, never in a `sent`.
fn final_within<F>(tx_id: &str, asks: u32, mut trace: F) -> Result<String, String>
where
    F: FnMut() -> Result<String, String>,
{
    let mut last_reason = String::from("the transaction has not been traced yet");
    for asked in 1..=asks {
        match trace() {
            Ok(answer) => {
                if json_field_str(&answer, "stage").as_deref() == Some("final") {
                    return Ok(answer);
                }
                last_reason = answer;
            }
            Err(reason) => {
                last_reason = reason;
            }
        }
        if asked < asks {
            std::thread::sleep(FINALITY_ASK_INTERVAL);
        }
    }
    Err(format!(
        "transaction {tx_id} did not reach a final block in {asks} asks \
         ({last_reason}); it is not published"
    ))
}

/// Hold the validator online until `tx_id` reaches a finalized Garden block.
///
/// A CLI command is one process, and the mempool and the validator swarm stop
/// with it, so returning while the transaction is still in the mempool drops
/// it before any block carries it. Nothing is persisted to resume a pending
/// publication: a later run starts a fresh mempool and a fresh service, which
/// deletes the content tree it did not write. Waiting here is the whole
/// durability contract, and the refusal above is the failure the caller sees
/// instead of a success it cannot keep.
fn wait_until_final(phone: &Arc<GardenPhone>, tx_id: &str) -> Result<String, String> {
    final_within(tx_id, FINALITY_ASKS, || {
        let answer = phone.trace(tx_id.to_owned()).map_err(|e| e.to_string())?;
        Ok(answer.json)
    })
}

/// Join, publish to finality, verify non-empty `garden/` on disk, and verify
/// that `leave` wipes `garden/` inside a single live process without relying
/// on `GardenService::new`'s startup cleanup.
fn cleanup_round_trip(
    phone: &Arc<GardenPhone>,
    dir: &std::path::Path,
    record: String,
    name: String,
) -> Result<(), String> {
    phone.join(record, name).map_err(|e| e.to_string())?;
    let sent = phone
        .send("live cleanup content".into(), "live cleanup".into())
        .map_err(|e| e.to_string())?;
    let parsed: serde_json::Value = serde_json::from_str(&sent.json).map_err(|e| e.to_string())?;
    if parsed.get("published") != Some(&serde_json::Value::Bool(false)) {
        return Err(format!(
            "send claimed publication before block: {}",
            sent.json
        ));
    }
    let tx_id = json_field_str(&sent.json, "tx_id")
        .ok_or_else(|| String::from("send returned no tx_id"))?;
    wait_until_final(phone, &tx_id)?;

    let garden_dir = dir.join("garden");
    if !has_any_file(&garden_dir) {
        return Err(String::from(
            "garden/ held no stored content before leave, so leave would prove nothing",
        ));
    }
    let left = phone.leave().map_err(|e| e.to_string())?;
    if has_any_file(&garden_dir) {
        return Err(String::from("Garden content under garden/ survived leave"));
    }
    let left_val: serde_json::Value =
        serde_json::from_str(&left.json).map_err(|e| e.to_string())?;
    let keeps_seat = left_val.get("can_return") == Some(&serde_json::Value::Bool(true));
    let seat_exists = dir.join("seat.json").is_file();
    if seat_exists != keeps_seat {
        return Err(format!(
            "seat.json ({seat_exists}) disagrees with can_return ({keeps_seat})"
        ));
    }
    Ok(())
}

fn has_any_file(root: &std::path::Path) -> bool {
    let mut stack = vec![root.to_path_buf()];
    while let Some(next) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&next) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                return true;
            }
        }
    }
    false
}

/// The one field worth printing out of a long status answer.
fn one_line(json: &str, field: &str) -> String {
    let needle = format!("\"{field}\":");
    json.find(&needle).map_or_else(
        || format!("{} bytes", json.len()),
        |at| {
            let rest = &json[at + needle.len()..];
            let end = rest.find(',').unwrap_or(rest.len());
            format!("{field} {}", rest[..end].trim_matches('"'))
        },
    )
}

/// Open a code, let a second phone in with it, and admit it.
fn join_round_trip(
    host: &Arc<GardenPhone>,
    second_dir: &str,
    address: Option<String>,
) -> Result<(), String> {
    let _ = std::fs::remove_dir_all(second_dir);
    let made = host
        .create("Kitchen table".to_string(), "Host".to_string(), address)
        .map_err(|e| e.to_string())?;
    println!("founded:  {}", one_line(&made.json, "chain_id"));

    let status = host.status().map_err(|e| e.to_string())?;
    let admission = field(&status.json, "admission").unwrap_or_default();
    println!("admission: {admission}");
    if admission != "host_approval" {
        return Err(format!(
            "this Garden admits on {admission:?}, not on the host's word"
        ));
    }

    let code = host.open_code().map_err(|e| e.to_string())?;
    println!(
        "code:     {} good for {} seconds",
        code.code, code.seconds_left
    );
    if code.code.len() != 6 || !code.code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{:?} is not six digits", code.code));
    }

    // A second phone, with its own directory and its own key.
    let guest = GardenPhone::new(second_dir.to_string()).map_err(|e| e.to_string())?;
    let joined = guest
        .join_with_code(code.code.clone(), "Guest".to_string())
        .map_err(|e| e.to_string())?;
    println!("asked:    {}", one_line(&joined.json, "status"));

    // The guest is in the waiting row, and must not be seated yet.
    let guest_status = guest.status().map_err(|e| e.to_string())?;
    let member = field(&guest_status.json, "member").unwrap_or_default();
    println!("guest is: {member}");
    if member != "Waiting" {
        return Err(format!(
            "the guest is {member:?} before anybody admitted it"
        ));
    }

    // The host sees somebody waiting, and knows which key.
    let waiting = wait_until(host, "waiting_for_host", "1")?;
    println!(
        "host sees: {} waiting",
        field(&waiting, "waiting_for_host").unwrap_or_default()
    );
    let key = field(&guest_status.json, "key").ok_or("the guest has no key to admit")?;

    host.admit(key.clone(), true).map_err(|e| e.to_string())?;
    println!("admitted: {key}");

    // Both ends have to agree, because only one of them was asked.
    let seated = deadline_loop(|| {
        let answer = guest.status().ok()?;
        (field(&answer.json, "member").as_deref() == Some("Active")).then_some(())
    });
    if seated.is_none() {
        return Err("the guest was admitted and never became active".into());
    }
    let host_sees = wait_until(host, "active_validators", "2")?;
    println!(
        "network:  {} validators",
        field(&host_sees, "active_validators").unwrap_or_default()
    );
    Ok(())
}

/// Poll a phone's status until one field reads `want`.
fn wait_until(phone: &Arc<GardenPhone>, key: &str, want: &str) -> Result<String, String> {
    deadline_loop(|| {
        let answer = phone.status().ok()?;
        (field(&answer.json, key).as_deref() == Some(want)).then_some(answer.json)
    })
    .ok_or_else(|| format!("{key} never reached {want}"))
}

/// Try something twice a second for half a minute.
fn deadline_loop<T>(mut attempt: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(got) = attempt() {
            return Some(got);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Make a wallet, read it back, restore it elsewhere, and check that the
/// two refusals that matter are actually refusals.
///
/// Nothing here touches the network or a Garden: a wallet is the person's
/// own key, and it has to work before any of the rest is worth starting.
fn wallet_round_trip(phone: &Arc<GardenPhone>, first: &str, second: &str) -> Result<(), String> {
    const PASSWORD: &str = "a phone that holds a key";

    // A check has to be runnable twice. Both directories here are the
    // caller's scratch ones, so a wallet left by the last run is cleared
    // rather than being a reason to stop.
    for dir in [first.to_owned(), second.to_owned()] {
        let file = std::path::Path::new(&dir).join("wallet.json");
        if file.is_file() {
            std::fs::remove_file(&file)
                .map_err(|e| format!("the last run's wallet is in the way: {e}"))?;
            println!("cleared the wallet left by an earlier run in {dir}");
        }
    }

    let seed = phone
        .wallet_create(PASSWORD.to_owned())
        .map_err(|e| format!("the wallet would not be made: {e}"))?;

    let words: Vec<&str> = seed.mnemonic.split_whitespace().collect();
    let wanted = usize::try_from(phone.wallet_word_count()).unwrap_or(24);
    if words.len() != wanted {
        return Err(format!(
            "the mnemonic has {} words, not {wanted}",
            words.len()
        ));
    }
    if seed.address.is_empty() {
        return Err("the wallet came back with no address".to_owned());
    }
    println!("made: {} words, address {}", words.len(), seed.address);

    if !phone.wallet_exists() {
        return Err("the wallet was made but the file is not there".to_owned());
    }

    let read_back = phone
        .wallet_address()
        .map_err(|e| format!("the address would not be read without a password: {e}"))?;
    if read_back != seed.address {
        return Err(format!(
            "the file names {read_back}, the wallet derived {}",
            seed.address
        ));
    }
    println!("read back without a password: {read_back}");

    let opened = phone
        .wallet_open(PASSWORD.to_owned())
        .map_err(|e| format!("the password did not open the wallet it sealed: {e}"))?;
    if opened != seed.address {
        return Err(format!("opening gave {opened}, not {}", seed.address));
    }

    match phone.wallet_open("not the password".to_owned()) {
        Err(_) => println!("a wrong password is refused"),
        Ok(_) => return Err("a wrong password opened the wallet".to_owned()),
    }

    // A second directory stands in for a second phone.
    let other = GardenPhone::new(second.to_owned())
        .map_err(|e| format!("the second directory would not open: {e}"))?;
    let restored = other
        .wallet_restore(seed.mnemonic.clone(), PASSWORD.to_owned())
        .map_err(|e| format!("the words would not restore the wallet: {e}"))?;
    if restored != seed.address {
        return Err(format!(
            "the same words gave {restored} on the second phone, not {}",
            seed.address
        ));
    }
    println!("restored on a second phone to the same address: {restored}");

    let twelve: String = words
        .iter()
        .take(12)
        .copied()
        .collect::<Vec<&str>>()
        .join(" ");
    match other.wallet_restore(twelve, PASSWORD.to_owned()) {
        Err(_) => println!("a twelve word phrase is refused"),
        Ok(_) => return Err("a twelve word phrase was accepted".to_owned()),
    }

    match other.wallet_restore(seed.mnemonic.clone(), "short".to_owned()) {
        Err(_) => println!("a short password is refused"),
        Ok(_) => return Err("a short password was accepted".to_owned()),
    }

    Ok(())
}

/// Say two lines and send a file, then read the room back off the chain.
///
/// This is the Room screen's whole job written out: publish, wait for
/// the block the group agreed on, read the feed, and fetch the words
/// back rather than trusting what this phone remembers typing.
fn room_round_trip(
    phone: &Arc<GardenPhone>,
    file: Option<String>,
    address: Option<String>,
) -> Result<(), String> {
    let made = phone
        .create("Kitchen table".to_string(), "Phone".to_string(), address)
        .map_err(|e| e.to_string())?;
    println!("founded:  {}", one_line(&made.json, "chain_id"));

    let first = "this is the first thing anybody said here";
    let second = "and this is the second, so the order can be checked";
    let one = phone
        .send(first.to_string(), String::new())
        .map_err(|e| e.to_string())?;
    let first_id = field(&one.json, "content_id").ok_or("the first line has no content id")?;
    println!("said:     {first}");
    let two = phone
        .send(second.to_string(), String::new())
        .map_err(|e| e.to_string())?;
    let second_id = field(&two.json, "content_id").ok_or("the second line has no content id")?;
    println!("said:     {second}");

    let mut file_id = None;
    if let Some(path) = file {
        let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
        let name = std::path::Path::new(&path)
            .file_name()
            .map_or_else(|| "file".to_string(), |n| n.to_string_lossy().into_owned());
        let sent = phone
            .send_file(hex_of(&bytes), "image/png".to_string(), name.clone())
            .map_err(|e| e.to_string())?;
        println!("sent:     {name}, {} bytes", bytes.len());
        file_id = field(&sent.json, "content_id");
    }

    let wanted = file_id.clone().map_or(2, |_| 3);
    let feed = wait_for_feed(phone, wanted)?;
    println!("feed:     {feed}");

    // The screen fetches the words of a text line rather than echoing
    // what was typed, so that is what is checked here.
    let back = phone.fetch(first_id.clone()).map_err(|e| e.to_string())?;
    println!("fetched:  {}", back.json);
    if !back.json.contains(first) {
        return Err("the first line did not come back off the chain".into());
    }
    if !feed.contains(&second_id) {
        return Err("the second line is not in the feed".into());
    }
    if let Some(id) = file_id {
        if !feed.contains(&id) {
            return Err("the file is not in the feed".into());
        }
        if !feed.contains("image/png") {
            return Err("the feed does not say the file is an image".into());
        }
    }
    // Order is by the block a line landed in, which is what the screen
    // sorts on. The feed hands them back newest first, so the second
    // line has to come before the first one in it.
    let newest = feed.find(&second_id).ok_or("the second line vanished")?;
    let oldest = feed.find(&first_id).ok_or("the first line vanished")?;
    if newest > oldest {
        return Err("the chain put the lines in the wrong order".into());
    }
    Ok(())
}

/// Wait until the group has agreed on blocks carrying `wanted` items.
fn wait_for_feed(phone: &Arc<GardenPhone>, wanted: usize) -> Result<String, String> {
    let deadline = std::time::Instant::now() + Duration::from_secs(90);
    loop {
        let feed = phone.feed(20).map_err(|e| e.to_string())?;
        let got = feed.json.matches("\"content_id\"").count();
        if got >= wanted {
            return Ok(feed.json);
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "only {got} of {wanted} reached a block in ninety seconds"
            ));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Found a Garden, publish a file into it, and read it back verified.
///
/// Byte for byte, because a content id that matches a payload nobody
/// checked proves nothing. The Garden is founded in this same process
/// because a one-member chain lives in the process that runs it.
fn file_round_trip(
    phone: &Arc<GardenPhone>,
    file: &str,
    mime: String,
    address: Option<String>,
) -> Result<(), String> {
    let bytes = std::fs::read(file).map_err(|e| e.to_string())?;
    let name = std::path::Path::new(file)
        .file_name()
        .map_or_else(|| "file".to_string(), |n| n.to_string_lossy().into_owned());
    println!("file:     {name}, {} bytes, {mime}", bytes.len());

    let made = phone
        .create("File check".to_string(), "Phone".to_string(), address)
        .map_err(|e| e.to_string())?;
    println!("founded:  {}", one_line(&made.json, "chain_id"));

    let sent = phone
        .send_file(hex_of(&bytes), mime.clone(), name.clone())
        .map_err(|e| e.to_string())?;
    println!("sent:     {}", sent.json);
    let content_id =
        field(&sent.json, "content_id").ok_or("the publish answer carried no content id")?;

    // Publishing hands the file to the group; the feed only shows it
    // once a block carrying it has been agreed on. At a three second
    // round that is a wait, not a failure, and the Room waits the same
    // way by re-reading the chain rather than echoing what was typed.
    let mut feed = phone.feed(10).map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !feed.json.contains(&content_id) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        feed = phone.feed(10).map_err(|e| e.to_string())?;
    }
    println!("feed:     {}", feed.json);
    if !feed.json.contains(&content_id) {
        return Err("the file never reached a block the group agreed on".into());
    }
    if !feed.json.contains(&mime) {
        return Err("the feed does not carry the file's type".into());
    }
    if !feed.json.contains(&name) {
        return Err("the feed does not carry the file's name".into());
    }

    let got = phone.fetch(content_id).map_err(|e| e.to_string())?;
    let size = field(&got.json, "size").ok_or("the fetch answer carried no size")?;
    println!("fetched:  {}", one_line(&got.json, "size"));
    if size != bytes.len().to_string() {
        return Err(format!(
            "what came back is {size} bytes and what went in is {}",
            bytes.len()
        ));
    }

    // The size matching is not the claim worth making. A picture that
    // comes back the right length and the wrong bytes is still a broken
    // picture, and the phone decodes these bytes into something a person
    // looks at, so they are compared one by one.
    let hex = field(&got.json, "hex").ok_or("the fetch answer carried no bytes")?;
    let back = bytes_of(&hex)?;
    if back != bytes {
        let at = back
            .iter()
            .zip(bytes.iter())
            .position(|(a, b)| a != b)
            .unwrap_or(0);
        return Err(format!("what came back differs from the file at byte {at}"));
    }
    println!("compared: every one of {} bytes is the same", bytes.len());

    // A picture is only a picture if its header survived the trip.
    if mime == "image/png" && !back.starts_with(&[0x89, b'P', b'N', b'G']) {
        return Err("the bytes came back without a PNG header".into());
    }
    if field(&got.json, "verified").as_deref() != Some("true") {
        return Err("the chain did not vouch for what it handed back".into());
    }
    Ok(())
}

/// The value of one JSON field, read without a parser the binary lacks.
fn field(json: &str, key: &str) -> Option<String> {
    let at = json.find(&format!("\"{key}\":"))? + key.len() + 3;
    let rest = json.get(at..)?.trim_start();
    if let Some(text) = rest.strip_prefix('"') {
        text.find('"')
            .and_then(|end| text.get(..end))
            .map(str::to_string)
    } else {
        let end = rest.find([',', '}']).unwrap_or(rest.len());
        rest.get(..end).map(|n| n.trim().to_string())
    }
}

/// Bytes from the hex the core hands back.
fn bytes_of(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("the hex came back with an odd number of digits".into());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let digits = hex.as_bytes();
    for pair in digits.chunks(2) {
        let text = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
        out.push(u8::from_str_radix(text, 16).map_err(|e| e.to_string())?);
    }
    Ok(out)
}

/// Hex, the one binary encoding the core's publish takes.
fn hex_of(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Hold the Garden open and answer the phone's own status on `port`.
///
/// Only the phone's view is served, exactly as `status` prints it. Nothing
/// can be changed through this door: it reads, and that is all. It is bound to
/// [`STATUS_DOOR_ADDRESS`], not to every interface, because it asks the caller
/// for nothing.
fn serve(phone: &Arc<GardenPhone>, port: u16) -> ExitCode {
    let listener = match open_status_door(port) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("the status door would not open on {STATUS_DOOR_ADDRESS}:{port}: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!("the phone is in the Garden; its status is on {STATUS_DOOR_ADDRESS}:{port}");
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => answer_one(phone, stream),
            Err(e) => eprintln!("a status reader dropped: {e}"),
        }
    }
    ExitCode::SUCCESS
}

/// Open the status door on loopback only.
///
/// A separate function so the address policy is one thing to read and one
/// thing to test, rather than a literal buried in `serve`.
fn open_status_door(port: u16) -> std::io::Result<TcpListener> {
    TcpListener::bind((STATUS_DOOR_ADDRESS, port))
}

/// What one request line asks the door for.
#[derive(Debug, PartialEq, Eq)]
enum DoorRoute {
    Status,
    Feed(u32),
    Fetch(String),
}

/// The method and target of a request line, or why the door refuses it.
///
/// Only `GET` is answered. The door reads, so a write method is refused with a
/// status of its own instead of being served the status answer, which is what
/// an unrecognised path does.
fn parse_request_line(line: &str) -> Result<(&str, &str), &'static str> {
    let mut parts = line.split_whitespace();
    let method = parts.next().ok_or("the request line is empty")?;
    let target = parts.next().ok_or("the request line names no path")?;
    if method != "GET" {
        return Err("only GET is answered");
    }
    Ok((method, target))
}

/// Which answer a path asks for.
///
/// `/feed` and `/fetch/<id>` are the two the Data screen reads; anything else
/// is the status, which is what this door always answered. A `/fetch/` with an
/// empty id is not a read of content id `""`, so it falls back to status the
/// same way an unknown path does.
fn route_for_path(path: &str) -> DoorRoute {
    match path {
        "/feed" => DoorRoute::Feed(FEED_LIMIT_DEFAULT),
        _ => {
            if let Some(rest) = path.strip_prefix("/feed/") {
                return rest
                    .parse::<u32>()
                    .map_or(DoorRoute::Feed(FEED_LIMIT_DEFAULT), |limit| {
                        DoorRoute::Feed(limit.min(FEED_LIMIT_MAX))
                    });
            }
            if let Some(content_id) = path.strip_prefix("/fetch/") {
                if !content_id.is_empty() {
                    return DoorRoute::Fetch(content_id.to_string());
                }
            }
            DoorRoute::Status
        }
    }
}

/// The response head, with no wildcard origin grant.
///
/// `Access-Control-Allow-Origin: *` let any page a person had open read the
/// Garden through their own browser. The door has no cross-origin caller that
/// needs it, so the grant is gone; `nosniff` and `no-store` are here because
/// the body is a live view of a private group and must not be cached or
/// reinterpreted as another content type.
fn response_head(status: &str, body_len: usize) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n"
    )
}

/// Read the first request line, bounded in size and in time.
///
/// A stream that ends, errors, or sends [`STATUS_REQUEST_LINE_LIMIT`] bytes
/// without a newline is not a request and gets no answer.
fn read_request_line<R: Read>(input: R) -> Option<String> {
    let mut first = String::new();
    let mut reader = BufReader::new(input.take(STATUS_REQUEST_LINE_LIMIT));
    match reader.read_line(&mut first) {
        Ok(0) | Err(_) => None,
        Ok(_) if !first.ends_with('\n') => None,
        Ok(_) => Some(first),
    }
}

fn answer_one(phone: &Arc<GardenPhone>, mut stream: TcpStream) {
    // Both timeouts are set before a byte is read, so a caller cannot hold the
    // single-threaded accept loop by opening a connection and saying nothing.
    let _ = stream.set_read_timeout(Some(STATUS_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(STATUS_IO_TIMEOUT));
    // The first line names what is being asked for. Nothing here writes to
    // the Garden: `status` is the phone's view, `feed` is what the Garden
    // holds and `fetch` reads one object back out by content id. A path this
    // door does not know answers the status, which is what it always did.
    let first = match read_request_line(&stream) {
        Some(first) => first,
        None => return,
    };
    let (status, body) = match parse_request_line(&first) {
        Err(reason) => (
            "405 METHOD NOT ALLOWED",
            format!("{{\"error\":{}}}", json_string(reason)),
        ),
        Ok((_method, path)) => {
            let answer = match route_for_path(path) {
                DoorRoute::Feed(limit) => phone.feed(limit),
                DoorRoute::Fetch(content_id) => phone.fetch(content_id),
                DoorRoute::Status => phone.status(),
            };
            // A refusal is not a success with a sad body. A caller that only
            // reads the status line - which is most of them - would take
            // `{"error":...}` for an answer and go on to parse a Garden that
            // was never read. The status says which it was, and the body says
            // why.
            match answer {
                Ok(answer) => ("200 OK", answer.json),
                Err(e) => (
                    "409 CONFLICT",
                    format!("{{\"error\":{}}}", json_string(&e.to_string())),
                ),
            }
        }
    };
    let head = response_head(status, body.len());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn say(result: Result<budlum_garden_ffi::GardenAnswer, String>) -> ExitCode {
    match result {
        Ok(answer) => {
            println!("{}", answer.json);
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("refused: {reason}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod status_door_tests {
    use super::*;

    /// The door must not be reachable from another host: the address it binds
    /// is the whole of its access control.
    #[test]
    fn the_status_door_opens_on_loopback_and_nothing_else() {
        assert_eq!(STATUS_DOOR_ADDRESS, "127.0.0.1");
        let bound = open_status_door(0).map(|listener| listener.local_addr().map(|a| a.ip()));
        assert!(
            matches!(bound, Ok(Ok(ip)) if ip.is_loopback()),
            "the status door bound to {bound:?}, not to loopback"
        );
    }

    /// The wildcard grant is what let a page read the Garden; it must not come
    /// back through another spelling of the same header.
    #[test]
    fn the_response_head_grants_no_cross_origin_reader() {
        let head = response_head("200 OK", 7);
        assert!(
            !head.to_ascii_lowercase().contains("access-control"),
            "the head still carries a CORS grant: {head:?}"
        );
        assert!(
            head.to_ascii_lowercase()
                .contains("x-content-type-options: nosniff"),
            "the head does not refuse a sniffed content type: {head:?}"
        );
        assert!(
            head.to_ascii_lowercase()
                .contains("cache-control: no-store"),
            "the head does not refuse a cached Garden view: {head:?}"
        );
    }

    /// The declared length is the body a caller reads; an off-by-one here is a
    /// truncated or hung reader.
    #[test]
    fn the_response_head_declares_the_exact_body_length() {
        let head = response_head("200 OK", 11);
        assert!(
            head.contains("Content-Length: 11\r\n"),
            "the head declares another length: {head:?}"
        );
    }

    /// A caller that writes a write method is refused, and the door says so
    /// with a status: serving it the status answer would report success for a
    /// request that was never allowed.
    #[test]
    fn a_write_method_is_refused_with_its_own_status() {
        assert!(parse_request_line("POST /feed HTTP/1.1\r\n").is_err());
        assert!(parse_request_line("DELETE / HTTP/1.1\r\n").is_err());
        assert!(parse_request_line("GET /feed/3 HTTP/1.1\r\n").is_ok());
        assert!(parse_request_line("\r\n").is_err());
    }

    /// The three reads the Data screen makes, and the fallback for everything
    /// else that has always answered the status.
    #[test]
    fn the_route_splits_the_three_reads_from_everything_else() {
        assert_eq!(route_for_path("/"), DoorRoute::Status);
        assert_eq!(route_for_path("/status"), DoorRoute::Status);
        assert_eq!(route_for_path("/feed"), DoorRoute::Feed(FEED_LIMIT_DEFAULT));
        assert_eq!(route_for_path("/feed/3"), DoorRoute::Feed(3));
        assert_eq!(
            route_for_path("/feed/999999"),
            DoorRoute::Feed(FEED_LIMIT_MAX)
        );
        assert_eq!(
            route_for_path("/feed/two"),
            DoorRoute::Feed(FEED_LIMIT_DEFAULT)
        );
        assert_eq!(route_for_path("/fetch/abc"), DoorRoute::Fetch("abc".into()));
        assert_eq!(route_for_path("/fetch/"), DoorRoute::Status);
        assert_eq!(route_for_path("/../etc/passwd"), DoorRoute::Status);
    }

    /// A request line that never ends must not hold the door: the limit is the
    /// reason the accept loop cannot be stalled by one silent caller.
    #[test]
    fn an_unterminated_request_line_is_refused() {
        assert!(read_request_line(&b"GET / HTTP/1.1\r\n"[..]).is_some());
        assert!(read_request_line(&[b'A'; 4096][..]).is_none());
        assert!(read_request_line(&b""[..]).is_none());
    }

    /// The half that lets `send` say "committed": the verdict arrives on the
    /// ask that carries it, and no earlier answer is treated as one.
    #[test]
    fn a_final_verdict_is_the_only_answer_that_ends_the_wait() {
        let mut answers = [
            r#"{"stage":"mempool","tx_id":"ab"}"#.to_string(),
            r#"{"stage":"voted","tx_id":"ab"}"#.to_string(),
            r#"{"stage":"final","tx_id":"ab","height":7}"#.to_string(),
        ]
        .into_iter();
        let mut asks = 0;
        let answer = final_within("ab", 10, || {
            asks += 1;
            Ok(answers.next().unwrap_or_default())
        })
        .unwrap();
        assert_eq!(asks, 3, "the wait stopped before the final answer");
        assert!(
            answer.contains(r#""stage":"final""#),
            "the wait returned a non-final answer: {answer}"
        );
    }

    /// The case the review asked for: a transaction that stays in the mempool.
    /// The command has to fail, name the handle it could not settle, and say
    /// the bytes are not published, because the process is about to end and
    /// nothing will carry the transaction into a block afterwards.
    #[test]
    fn a_transaction_that_never_reaches_a_block_is_refused_and_not_called_published() {
        let reason = final_within("cd", 4, || {
            Ok(r#"{"stage":"mempool","tx_id":"cd"}"#.to_string())
        })
        .unwrap_err();
        assert!(
            reason.contains("cd") && reason.contains("did not reach a final block"),
            "the refusal does not name what it could not settle: {reason}"
        );
        assert!(
            reason.contains("in 4 asks"),
            "the refusal does not say how long it waited: {reason}"
        );
        assert!(
            reason.contains("not published"),
            "the refusal does not say the bytes are not published: {reason}"
        );
    }

    /// A trace that itself refuses is not a finality, and a node that answers
    /// errors for the whole budget must not be able to talk the wait into
    /// returning a string that looks like a verdict.
    #[test]
    fn a_refusing_trace_is_carried_into_the_refusal() {
        let reason =
            final_within("ef", 2, || Err(String::from("the Garden is not running"))).unwrap_err();
        assert!(
            reason.contains("the Garden is not running"),
            "the refusal lost the reason the trace gave: {reason}"
        );
        assert!(
            !reason.contains(r#""stage""#),
            "a refusal was dressed as a verdict: {reason}"
        );
    }

    /// Zero asks is not a quiet success: a budget of nothing can settle
    /// nothing, so the caller is told rather than handed an empty answer.
    #[test]
    fn an_empty_budget_settles_nothing() {
        assert!(final_within("gh", 0, || Ok(String::from(r#"{"stage":"final"}"#))).is_err());
    }

    /// The value reader the check verbs lean on: a quoted field, a bare
    /// number, and a key that is not there.
    #[test]
    fn the_field_reader_takes_quoted_and_bare_values() {
        let json = r#"{"member":"Waiting","active_validators":2,"ok":true}"#;
        assert_eq!(field(json, "member").as_deref(), Some("Waiting"));
        assert_eq!(field(json, "active_validators").as_deref(), Some("2"));
        assert_eq!(field(json, "ok").as_deref(), Some("true"));
        assert_eq!(field(json, "missing"), None);
    }

    /// Hex in, bytes out, and an odd digit count is a refusal rather than a
    /// silently truncated picture.
    #[test]
    fn hex_round_trips_and_odd_lengths_are_refused() {
        let bytes = [0x89, b'P', b'N', b'G', 0x00, 0xff];
        assert_eq!(bytes_of(&hex_of(&bytes)).unwrap(), bytes);
        assert!(bytes_of("abc").is_err());
        assert!(bytes_of("zz").is_err());
    }
}
