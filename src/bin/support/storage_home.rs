//! The commands of a person's home: circles, files, tickets, receipts.
//!
//! They run in `bud-home`, a program of its own beside this one, because the
//! circles' group encryption is no part of a node. This side hands over what
//! only the wallet has: the Data Root, for the few commands that need it, and
//! signatures for what the account buys.

use super::{resolve, write_private, Session};
use crate::V5Signer;
use budlum_core::bud::registry::NftId;
use budlum_core::bud::ticket::{purchase_id, Price};
use budlum_core::bud::tx::BudTx;
use budlum_core::socialfi::nft_folders::derive_bud_nft_id;
use serde_json::{json, Value};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The variable that names the program, when it does not lie beside `bud`.
const HELPER_ENV: &str = "BUD_HOME_HELPER";

/// The words after a command, for `bud-home`.
///
/// Convenience: the words of a command `src/bin/bud.rs` hands on through
/// `storage_home`.
#[derive(clap::Args)]
pub(crate) struct Words {
    /// `--help` lists them.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    words: Vec<String>,
}

/// The wallet, for a command that may go without.
#[derive(clap::Args)]
pub(crate) struct Wallet {
    /// The wallet key file; it stands before the other words.
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// A file holding the wallet password; else `BUD_WALLET_PASSWORD`.
    #[arg(long, requires = "key_file")]
    password_file: Option<PathBuf>,
}

/// What `bud-home` does.
#[derive(clap::Subcommand)]
pub(crate) enum HomeAction {
    /// Make this device a home: `bud home start --key-file <wallet> --relay
    /// <url>=<address>` or `--own <node>`; `restore` brings everything back
    /// with the wallet, `--sheet` or `--share`; `way` changes how it reaches
    /// the network.
    Home {
        /// `start`, `restore` or `way`.
        what: String,
        #[command(flatten)]
        wallet: Wallet,
        #[command(flatten)]
        words: Words,
    },
    /// Circles: `new`, `join`, `invite`, `remove`, `leave`, `list`.
    #[command(disable_help_flag = true)]
    Circle(Words),
    /// Files of a circle: `put`, `get`, `list`, `flush`, `bin`, `restore`,
    /// `grant`, `revoke`; `taker`, `hand-over`, `take-over` for its NFT.
    #[command(disable_help_flag = true)]
    File(Words),
    /// Do everything that is due: send, read, tidy, renew, seal the hour.
    #[command(disable_help_flag = true)]
    Tick(Words),
    /// Hold a folder and a circle to the same files.
    #[command(disable_help_flag = true)]
    Sync(Words),
    /// Search names and texts on this device.
    #[command(disable_help_flag = true)]
    Search(Words),
    /// Write a circle as an ordinary archive.
    #[command(disable_help_flag = true)]
    Export(Words),
    /// Take in another service's archives, or an edit list.
    #[command(disable_help_flag = true)]
    Import(Words),
    /// Where each second of a video comes from.
    #[command(disable_help_flag = true)]
    Lineage(Words),
    /// Prove which hour of the network a file existed by.
    #[command(disable_help_flag = true)]
    Receipt(Words),
    /// Check a receipt with `--hours-root <root>` (`budlum-light --receipt`
    /// takes the root from a finality certificate).
    #[command(disable_help_flag = true)]
    VerifyReceipt(Words),
    /// Report one file to validators without opening another.
    #[command(disable_help_flag = true)]
    Report(Words),
    /// Links to one file for somebody without a wallet: `new`, `list`,
    /// `revoke`.
    #[command(disable_help_flag = true)]
    Link(Words),
    /// The files as a network drive on this device.
    #[command(disable_help_flag = true)]
    Drive(Words),
    /// Apps and their spaces: `give`, `invite`, `take`, `list`.
    #[command(disable_help_flag = true)]
    App(Words),
    /// A file from this screen to a camera: `send`, `receive`.
    #[command(disable_help_flag = true)]
    Air(Words),
    /// Tickets: what the network is paid with, without a name on it.
    Tickets {
        #[command(subcommand)]
        action: TicketAction,
    },
    /// Guardians: `add` and `remove` need `--key-file` first; `test`, `list`.
    Guardians {
        #[command(flatten)]
        wallet: Wallet,
        #[command(flatten)]
        words: Words,
    },
    /// Print the recovery sheet: `bud sheet --key-file <wallet> -- --out
    /// <picture> --passphrase-file <file>`.
    Sheet {
        #[command(flatten)]
        wallet: Wallet,
        #[command(flatten)]
        words: Words,
    },
    /// Who inherits.
    Heirs {
        #[command(subcommand)]
        action: HeirAction,
    },
}

/// Tickets.
#[derive(clap::Subcommand)]
pub(crate) enum TicketAction {
    /// The tickets in hand, and how many last month's use suggests.
    List,
    /// Buy tickets: the account pays, and nobody can tell later which volume
    /// they opened.
    Buy {
        #[command(flatten)]
        signer: V5Signer,
        /// The class, as `list` names them.
        #[arg(required_unless_present_any = ["renew", "hand_over"])]
        class: Option<String>,
        /// How many, at most 64. Buy a season's worth at once: the more
        /// tickets are around, the less one says.
        #[arg(default_value_t = 16)]
        count: u8,
        /// Those the volumes that end soon need, all classes.
        #[arg(long, conflicts_with = "class")]
        renew: bool,
        /// The one that hands the NFT of this file over.
        #[arg(long, conflicts_with_all = ["class", "renew"])]
        hand_over: Option<String>,
    },
    /// Vote for the prices of the next season, as a validator.
    Price {
        #[command(flatten)]
        signer: V5Signer,
        /// Atoms for a terabyte carried once.
        #[arg(long)]
        carry_tb: u64,
        /// Atoms for a terabyte kept for a month.
        #[arg(long)]
        keep_tb_month: u64,
    },
}

/// Heirs.
#[derive(clap::Subcommand)]
pub(crate) enum HeirAction {
    /// Name the circle that inherits, and the days of silence.
    #[command(disable_help_flag = true)]
    Set(Words),
    /// Write this month's will and take the last one back.
    Write {
        #[command(flatten)]
        signer: V5Signer,
        /// An NFT of the account, 64 hex digits; else the first one the
        /// wallet's catalog names.
        #[arg(long)]
        nft: Option<String>,
    },
    /// Open the will that lies in a circle.
    #[command(disable_help_flag = true)]
    Open(Words),
}

fn helper() -> Result<PathBuf, String> {
    let name = format!("bud-home{}", std::env::consts::EXE_SUFFIX);
    // Whoever can start this program under another path can start any program:
    // where it lies decides nothing but which helper is found.
    let beside = std::env::current_exe() // nosemgrep: rust.lang.security.current-exe.current-exe
        .ok()
        .and_then(|p| Some(p.parent()?.join(&name)));
    std::env::var_os(HELPER_ENV)
        .map(PathBuf::from)
        .into_iter()
        .chain(beside)
        .find(|p| p.is_file())
        .ok_or_else(|| {
            format!("{name} is not beside `bud`: build it in crates/bud-home, or name it in {HELPER_ENV}")
        })
}

/// Whether this device is a home and its program is here.
pub(super) fn is_home() -> bool {
    let dir = std::env::var_os("BUD_HOME").map(PathBuf::from).or_else(|| {
        let base = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
        Some(PathBuf::from(base).join(".bud"))
    });
    dir.is_some_and(|d| d.join("device.key").is_file()) && helper().is_ok()
}

fn over(status: std::process::ExitStatus) -> Result<(), String> {
    // The program said what went wrong itself.
    if status.success() {
        Ok(())
    } else {
        Err("bud-home did not finish".into())
    }
}

/// Hands `words` over.
pub(super) fn hand(words: &[&str]) -> Result<(), String> {
    let status = Command::new(helper()?).args(words).status();
    over(status.map_err(|e| e.to_string())?)
}

/// Hands `words` over with `secret` on standard input.
fn hand_with(words: &[&str], secret: &str) -> Result<(), String> {
    let mut child = Command::new(helper()?)
        .args(words)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut input) = child.stdin.take() {
        // A program that refused its words reads nothing.
        let _ = input.write_all(secret.as_bytes());
    }
    over(child.wait().map_err(|e| e.to_string())?)
}

/// Hands `words` over and reads the JSON that comes back.
fn ask(words: &[&str]) -> Result<Value, String> {
    let out = Command::new(helper()?)
        .args(words)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| e.to_string())?;
    over(out.status)?;
    serde_json::from_slice(&out.stdout).map_err(|e| format!("bud-home answered no JSON: {e}"))
}

fn with_wallet(rpc_url: &str, first: &str, wallet: &Wallet, words: &Words) -> Result<(), String> {
    let all: Vec<&str> = std::iter::once(first)
        .chain(words.words.iter().map(String::as_str))
        .collect();
    let Some(key_file) = &wallet.key_file else {
        return hand(&all);
    };
    let signer = V5Signer {
        key_file: key_file.clone(),
        password_file: wallet.password_file.clone(),
        fee: None,
    };
    let s = Session::open(rpc_url, &signer, 0)?;
    let root = zeroize::Zeroizing::new(hex::encode(s.root.to_bytes()));
    let mut handed = json!({ "root": root.as_str() });
    if first == "start" {
        // The files the wallet has are the first book of its own circle.
        let (catalog, _) = s.load_catalog()?;
        if let Some(map) = handed.as_object_mut() {
            map.insert(
                "catalog".into(),
                serde_json::to_value(&catalog).map_err(|e| e.to_string())?,
            );
        }
    }
    hand_with(&all, &zeroize::Zeroizing::new(handed.to_string()))
}

/// Runs a home command.
pub(crate) fn run(rpc_url: &str, action: &HomeAction) -> Result<(), String> {
    let on = |first: &str, words: &Words| {
        let all = std::iter::once(first).chain(words.words.iter().map(String::as_str));
        hand(&all.collect::<Vec<_>>())
    };
    match action {
        HomeAction::Home {
            what,
            wallet,
            words,
        } => match what.as_str() {
            "start" | "restore" | "way" => with_wallet(rpc_url, what, wallet, words),
            _ => Err("a home is made with `start` or `restore`, and changed with `way`".into()),
        },
        HomeAction::Circle(w) => on("circle", w),
        HomeAction::File(w) => on("file", w),
        HomeAction::Tick(w) => on("tick", w),
        HomeAction::Sync(w) => on("sync", w),
        HomeAction::Search(w) => on("search", w),
        HomeAction::Export(w) => on("export", w),
        HomeAction::Import(w) => on("import", w),
        HomeAction::Lineage(w) => on("lineage", w),
        HomeAction::Receipt(w) => on("receipt", w),
        HomeAction::VerifyReceipt(w) => on("verify-receipt", w),
        HomeAction::Report(w) => on("report", w),
        HomeAction::Link(w) => on("link", w),
        HomeAction::Drive(w) => on("drive", w),
        HomeAction::App(w) => on("app", w),
        HomeAction::Air(w) => on("air", w),
        HomeAction::Guardians { wallet, words } => with_wallet(rpc_url, "guardians", wallet, words),
        HomeAction::Sheet { wallet, words } => with_wallet(rpc_url, "sheet", wallet, words),
        HomeAction::Tickets { action } => tickets(rpc_url, action),
        HomeAction::Heirs { action } => match action {
            HeirAction::Set(w) => {
                let all = ["heirs", "set"].into_iter();
                hand(
                    &all.chain(w.words.iter().map(String::as_str))
                        .collect::<Vec<_>>(),
                )
            }
            HeirAction::Open(w) => {
                let all = ["heirs", "open"].into_iter();
                hand(
                    &all.chain(w.words.iter().map(String::as_str))
                        .collect::<Vec<_>>(),
                )
            }
            HeirAction::Write { signer, nft } => write_will(rpc_url, signer, nft.as_deref()),
        },
    }
}

fn tickets(rpc_url: &str, action: &TicketAction) -> Result<(), String> {
    match action {
        TicketAction::List => hand(&["tickets", "list"]),
        TicketAction::Price {
            signer,
            carry_tb,
            keep_tb_month,
        } => {
            let mut s = Session::open(rpc_url, signer, 600)?;
            let hash = s.send_bud(BudTx::VoteTicketPrice {
                price: Price {
                    carry_tb: *carry_tb,
                    keep_tb_month: *keep_tb_month,
                },
                stake: 0,
                electorate: 0,
            })?;
            s.wait_included(&[hash])
        }
        TicketAction::Buy {
            signer,
            class,
            count,
            renew,
            hand_over,
        } => {
            let mut s = Session::open(rpc_url, signer, 600)?;
            let count = count.to_string();
            loop {
                let order = match (class, hand_over) {
                    (Some(class), _) if !renew => ask(&["tickets", "ask", class, &count])?,
                    (_, Some(file)) => ask(&["tickets", "ask", "--hand-over", file])?,
                    _ => ask(&["tickets", "ask", "--renew"])?,
                };
                if order.is_null() {
                    println!("no volume waits for a ticket");
                    return Ok(());
                }
                buy(&mut s, &order)?;
                if !renew {
                    return Ok(());
                }
            }
        }
    }
}

fn number(order: &Value, name: &str) -> Result<u64, String> {
    order
        .get(name)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("bud-home named no {name}"))
}

/// Buys what `bud-home` drew. It has to learn the purchase's id, or that
/// there is none, before it draws again: the blinds of the tickets are there.
fn buy(s: &mut Session, order: &Value) -> Result<(), String> {
    let parts = || -> Result<BudTx, String> {
        let points = order.get("blinded").and_then(Value::as_str);
        Ok(BudTx::BuyTickets {
            season: u16::try_from(number(order, "season")?).map_err(|e| e.to_string())?,
            class: u8::try_from(number(order, "class")?).map_err(|e| e.to_string())?,
            blinded: hex::decode(points.unwrap_or_default()).map_err(|e| e.to_string())?,
            max_fee: Some(number(order, "most_atoms")?),
            nonce: 0,
        })
    };
    let sent = parts().and_then(|tx| {
        let nonce = s.nonce()?;
        let id = hex::encode(purchase_id(&s.key.address().0, nonce));
        println!("purchase {id}");
        Ok((id, s.send_bud(tx)))
    });
    let (id, hash) = match sent {
        Ok((id, Ok(hash))) => (id, hash),
        Ok((id, Err(e))) => {
            // The answer may have been lost on its way back, and the purchase
            // not: the blinds of a paid one are never thrown away.
            std::thread::sleep(std::time::Duration::from_secs(15));
            let there = s.call("bud_ticketPurchase", json!({ "purchase": &id }));
            let word = match there {
                Ok(Value::Null) => return hand(&["tickets", "not-bought"]).and(Err(e)),
                Ok(_) => "the purchase stands, though its sending failed",
                Err(_) => "whether the purchase stands is not known: `bud tick` takes the tickets in if it does",
            };
            hand(&["tickets", "bought", &id])?;
            println!("{word}: {e}");
            return Ok(());
        }
        Err(e) => {
            hand(&["tickets", "not-bought"])?;
            return Err(e);
        }
    };
    hand(&["tickets", "bought", &id])?;
    s.wait_included(&[hash])?;
    println!("the board signs them now: `bud tick` takes them in");
    Ok(())
}

fn first_nft(s: &Session) -> Result<NftId, String> {
    let (catalog, _) = s.load_catalog()?;
    let view = catalog.view();
    let id = view.entries.values().find_map(|e| e.nft);
    id.map(derive_bud_nft_id).ok_or_else(|| {
        "a will hangs on an NFT of the account: store one object with `bud storage put --mint`, \
         or name one with --nft"
            .into()
    })
}

fn bytes32(value: &Value, name: &str) -> Result<[u8; 32], String> {
    let mut out = [0; 32];
    let text = value.get(name).and_then(Value::as_str).unwrap_or_default();
    hex::decode_to_slice(text, &mut out).map_err(|_| format!("bud-home named no {name}"))?;
    Ok(out)
}

fn write_will(rpc_url: &str, signer: &V5Signer, nft: Option<&str>) -> Result<(), String> {
    let mut s = Session::open(rpc_url, signer, 600)?;
    let nft = match nft {
        Some(text) => super::parse_key(text)?,
        None => first_nft(&s)?,
    };
    let grant = ask(&["heirs", "will", "--nft", &hex::encode(nft)])?;
    let row = grant.get("row").cloned().unwrap_or_default();
    let capsule = grant.get("capsule").and_then(Value::as_str);
    let hash = s.send_bud(BudTx::IssueViewGrant {
        nft,
        grant_nonce: bytes32(&grant, "nonce")?,
        row: serde_json::from_value(row).map_err(|e| e.to_string())?,
        capsule: hex::decode(capsule.unwrap_or_default()).map_err(|e| e.to_string())?,
    })?;
    s.wait_included(&[hash])?;
    hand(&["heirs", "willed"])?;
    // The last one goes only when the new one stands: there is always one.
    if let Some(old) = grant.get("take_back").filter(|v| !v.is_null()) {
        let hash = s.send_bud(BudTx::RevokeViewGrant {
            grant_tag: bytes32(old, "tag")?,
            revoke_secret: bytes32(old, "secret")?,
        })?;
        s.wait_included(&[hash])?;
    }
    println!("the will is in force");
    Ok(())
}

/// `bud storage get` of a file in a circle; `false` when none is called that.
pub(super) fn get(name: &str, out: &Path) -> Result<bool, String> {
    let path = out.to_string_lossy();
    let done = Command::new(helper()?)
        .args(["file", "get", name, "--out", &path])
        .output()
        .map_err(|e| e.to_string())?;
    Ok(done.status.success())
}

/// `bud storage to-volume`: an object of its own goes into the open volume.
/// It stays where it is until its time is over.
pub(super) fn to_volume(s: &Session, target: &str) -> Result<(), String> {
    let (catalog, _) = s.load_catalog()?;
    let found = resolve(&catalog.view(), target)?;
    let name = found
        .entry
        .as_ref()
        .map_or_else(|| target.to_owned(), |e| e.name.clone());
    let content = s.open_content(&found)?;
    let path = s.state_dir.join("to-volume.part");
    write_private(&path, &content)?;
    let put = hand(&["file", "put", &path.to_string_lossy(), "--name", &name]);
    std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    put?;
    println!(
        "{name} is in the open volume; the old object {} ends by itself when it is not renewed",
        hex::encode(found.object)
    );
    Ok(())
}
