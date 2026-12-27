//! `bud-home`: a person's circles, files, tickets and receipts on this
//! device. `bud` hands these commands over to it.
//!
//! It signs nothing for the person's account. What the account has to sign
//! is printed as JSON, and `bud` signs it. The Data Root comes over standard
//! input, for the few commands that need it, and is written nowhere.

use bud_circle::recovery::{open_sheet, sheet};
use bud_core::lane::Receipt;
use bud_core::shown::Shown;
use bud_core::wallet_data::{Catalog, DataRoot};
use bud_home::acts::{self, print_code, read_code, Fates};
use bud_home::kept::write_private;
use bud_home::serve::{self, Rig};
use bud_home::ways::{Http, Node, RelayAt, Route};
use bud_home::{Did, Home, HomeError};
use clap::{Args, Parser, Subcommand};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "bud-home",
    version,
    about = "Your files, circles and tickets on this device"
)]
struct Cli {
    /// Where this device keeps them; else `BUD_HOME`, else `~/.bud`.
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Ways {
    /// Your own node: it sees what you ask.
    #[arg(long)]
    own: Option<String>,
    /// A relay, `<url>=<address of its operator>`: it sees that you ask and
    /// not what. Name several, of different operators.
    #[arg(long)]
    relay: Vec<String>,
}

#[derive(Args)]
struct In {
    /// The circle, by its name or the start of its id; else the personal one.
    #[arg(long = "in")]
    circle: Option<String>,
}

#[derive(Args)]
struct Screen {
    /// The directory whose `code.png` a viewer shows on this screen.
    #[arg(long)]
    screen: PathBuf,
    /// The directory a camera program saves pictures into, as PNG.
    #[arg(long)]
    camera: PathBuf,
    /// Milliseconds one code stands.
    #[arg(long, default_value_t = 100)]
    stands_ms: u64,
    /// Seconds without a new code after which it gives up.
    #[arg(long, default_value_t = 120)]
    patience: u64,
}

impl Screen {
    fn rig(self) -> Rig {
        Rig {
            screen: self.screen,
            camera: self.camera,
            stands: Duration::from_millis(self.stands_ms),
            patience: Duration::from_secs(self.patience),
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Make this device a home (`bud` hands the Data Root over).
    Start {
        #[command(flatten)]
        ways: Ways,
    },
    /// Bring every circle back onto a new device, with the Data Root `bud`
    /// hands over, a recovery sheet or guardians' shares.
    Restore {
        #[command(flatten)]
        ways: Ways,
        /// The recovery sheet, a picture of its code.
        #[arg(long, conflicts_with = "share")]
        sheet: Option<PathBuf>,
        /// The file that holds the sheet's passphrase.
        #[arg(long, requires = "sheet")]
        passphrase_file: Option<PathBuf>,
        /// A guardian's share; name as many as it takes.
        #[arg(long)]
        share: Vec<PathBuf>,
    },
    /// How this device reaches the network.
    Way {
        #[command(flatten)]
        ways: Ways,
    },
    /// Everything that is due: send, read, tidy, renew, seal the hour.
    Tick,
    /// Circles.
    Circle {
        #[command(subcommand)]
        action: CircleAction,
    },
    /// Files.
    File {
        #[command(subcommand)]
        action: FileAction,
    },
    /// Hold a folder and a circle to the same files.
    Sync {
        /// The folder; known after the first time.
        folder: Option<PathBuf>,
        #[command(flatten)]
        within: In,
    },
    /// Search names and texts; the words stay on this device.
    Search {
        /// The words.
        #[arg(required = true)]
        words: Vec<String>,
        #[command(flatten)]
        within: In,
    },
    /// Write a circle as an ordinary archive (`.tar`).
    Export {
        /// The new archive.
        out: PathBuf,
        #[command(flatten)]
        within: In,
    },
    /// Take in the archives of another service, or an edit list (`.edl`,
    /// `.xml`, `.fcpxml`, `.otio`).
    Import {
        /// The archives, in any order.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        #[command(flatten)]
        within: In,
    },
    /// Where each second of a video comes from.
    Lineage {
        /// The video or edit.
        file: String,
        #[command(flatten)]
        within: In,
    },
    /// Prove which hour of the network a file existed by.
    Receipt {
        /// The file.
        file: String,
        #[command(flatten)]
        within: In,
        /// Where the receipt goes.
        #[arg(long)]
        out: PathBuf,
        /// The receipt's seal as one code, to be printed.
        #[arg(long)]
        qr: Option<PathBuf>,
    },
    /// Check a receipt against a root of the network's hours.
    VerifyReceipt {
        /// The receipt, or a photo or scan of its printed code (PNG).
        receipt: PathBuf,
        /// The network's number, for a printed code, which does not name it.
        #[arg(long, default_value_t = 45_261)]
        chain_id: u64,
        /// The file it speaks of; without it the receipt alone is checked.
        #[arg(long)]
        file: Option<PathBuf>,
        /// The root, from a finalized block or a checkpoint.
        #[arg(long)]
        hours_root: String,
    },
    /// Report one file to validators, without opening another.
    Report {
        /// The file.
        file: String,
        #[command(flatten)]
        within: In,
        /// Why.
        #[arg(long, default_value = "")]
        reason: String,
        /// A validator that shall see it; name several.
        #[arg(long, required_unless_present = "out")]
        to: Vec<String>,
        /// Write the report into a file.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Links to one file for somebody without a wallet.
    Link {
        #[command(subcommand)]
        action: LinkAction,
    },
    /// Tickets: what the network is paid with, without a name on it.
    Tickets {
        #[command(subcommand)]
        action: TicketAction,
    },
    /// Guardians: three of them restore everything.
    Guardians {
        #[command(subcommand)]
        action: GuardianAction,
    },
    /// Print the recovery sheet.
    Sheet {
        /// The picture to print.
        #[arg(long)]
        out: PathBuf,
        /// The file that holds the passphrase, of twelve characters or more.
        #[arg(long)]
        passphrase_file: PathBuf,
    },
    /// Who inherits.
    Heirs {
        #[command(subcommand)]
        action: HeirAction,
    },
    /// The files as a network drive, and the apps' door, on this device.
    Drive {
        /// The port on this device.
        #[arg(long, default_value_t = 7_473)]
        port: u16,
        #[command(flatten)]
        within: In,
    },
    /// Apps and their spaces.
    App {
        #[command(subcommand)]
        action: AppAction,
    },
    /// A file from this screen to a camera, without any network.
    Air {
        #[command(subcommand)]
        action: AirAction,
    },
}

#[derive(Subcommand)]
enum CircleAction {
    /// Found a circle.
    New {
        /// What it is called.
        name: String,
    },
    /// Ask to be let in: hand the picture or file to a member.
    Join {
        /// What the member needs, as a file.
        #[arg(long, required_unless_present = "with")]
        ask: Option<PathBuf>,
        /// The invitation that came back.
        #[arg(long, conflicts_with = "ask")]
        with: Option<PathBuf>,
    },
    /// Let the device that asked into the circle.
    Invite {
        /// What it wrote with `join --ask`.
        asked: PathBuf,
        #[command(flatten)]
        within: In,
        /// The invitation, for that device alone.
        #[arg(long)]
        out: PathBuf,
        /// Let it read what was there before.
        #[arg(long)]
        history: bool,
    },
    /// Take devices out.
    Remove {
        /// Their numbers, as `list` shows them.
        #[arg(required = true)]
        devices: Vec<u32>,
        #[command(flatten)]
        within: In,
    },
    /// Seal again what this device wrote before the last change of the
    /// members, with new volumes. What a removed device has read already
    /// stays read, and whoever joined since can read it too.
    SealAgain {
        #[command(flatten)]
        within: In,
    },
    /// Leave a circle.
    Leave {
        /// Which.
        name: String,
    },
    /// The circles of this device.
    List,
}

#[derive(Subcommand)]
enum FileAction {
    /// Put a file in; it waits for a volume with others.
    Put {
        /// The file.
        path: PathBuf,
        /// What it is called there.
        #[arg(long)]
        name: Option<String>,
        #[command(flatten)]
        within: In,
        /// Record the volume at once.
        #[arg(long)]
        now: bool,
    },
    /// Read a file.
    Get {
        /// Which.
        name: String,
        /// Where it goes.
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        within: In,
    },
    /// The files.
    List {
        #[command(flatten)]
        within: In,
    },
    /// Record what waits.
    Flush {
        #[command(flatten)]
        within: In,
    },
    /// Into the bin, for thirty days.
    Bin {
        /// Which.
        name: String,
        #[command(flatten)]
        within: In,
        /// Delete it for good instead.
        #[arg(long)]
        for_good: bool,
    },
    /// Back from the bin.
    Restore {
        /// Which.
        name: String,
        #[command(flatten)]
        within: In,
    },
    /// Give a file to another circle.
    Grant {
        /// Which.
        name: String,
        /// The circle that gets it.
        #[arg(long)]
        to: String,
        #[command(flatten)]
        within: In,
    },
    /// Take it back.
    Revoke {
        /// Which.
        name: String,
        /// The circle that has it.
        #[arg(long)]
        to: String,
        #[command(flatten)]
        within: In,
    },
    /// Name yourself to somebody who will hand an NFT over: good for one.
    Taker {
        /// Where it goes.
        #[arg(long)]
        out: PathBuf,
    },
    /// Hand the NFT of a file over. The network learns neither which nor to
    /// whom. Needs a ticket: `bud tickets buy --hand-over <file>`.
    HandOver {
        /// The file.
        name: String,
        /// What the one who takes wrote with `taker`.
        #[arg(long)]
        to: PathBuf,
        /// The sealed letter for them.
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        within: In,
    },
    /// Take the NFT a letter brings, once all of it is checked.
    TakeOver {
        /// The letter.
        letter: PathBuf,
        #[command(flatten)]
        within: In,
    },
}

#[derive(Subcommand)]
enum LinkAction {
    /// Make a link.
    New {
        /// The file.
        file: String,
        #[command(flatten)]
        within: In,
        /// The file that holds a passphrase the reader has to know.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Days it opens for.
        #[arg(long)]
        days: Option<u64>,
        /// The gateway the link leads to.
        #[arg(long, default_value = "")]
        gateway: String,
    },
    /// The links given out.
    List,
    /// Take the links of a file back.
    Revoke {
        /// The file.
        file: String,
    },
}

#[derive(Subcommand)]
enum TicketAction {
    /// The tickets in hand, and how many last month suggests.
    List,
    /// Draw tickets for the wallet to buy (used by `bud tickets buy`).
    Ask {
        /// The class.
        #[arg(required_unless_present_any = ["renew", "hand_over"])]
        class: Option<String>,
        /// How many.
        #[arg(default_value_t = 16)]
        count: usize,
        /// Those that volumes which end soon need.
        #[arg(long, conflicts_with = "class")]
        renew: bool,
        /// The one that hands the NFT of this file over.
        #[arg(long, conflicts_with_all = ["class", "renew"])]
        hand_over: Option<String>,
        #[command(flatten)]
        within: In,
    },
    /// The wallet bought them under this id.
    Bought {
        /// The id.
        id: String,
    },
    /// The wallet did not.
    NotBought,
}

#[derive(Subcommand)]
enum GuardianAction {
    /// Add guardians: every one gets a new share.
    Add {
        /// Their names.
        #[arg(required = true)]
        names: Vec<String>,
        /// Where the shares go, one picture for each.
        #[arg(long)]
        out: PathBuf,
    },
    /// Remove guardians: the others get new shares.
    Remove {
        /// Their names.
        #[arg(required = true)]
        names: Vec<String>,
        /// Where the shares go.
        #[arg(long)]
        out: PathBuf,
    },
    /// See whether a guardian still has the right share.
    Test {
        /// Who.
        name: String,
        /// The share they show.
        share: PathBuf,
    },
    /// The guardians, and when each was tested.
    List,
}

#[derive(Subcommand)]
enum HeirAction {
    /// Name the circle that inherits.
    Set {
        /// Which.
        circle: String,
        /// Days without a word from you after which it opens.
        #[arg(long, default_value_t = 180)]
        silence_days: u64,
    },
    /// Write this month's will (used by `bud heirs write`).
    Will {
        /// An NFT of the wallet, 64 hex digits.
        #[arg(long)]
        nft: String,
    },
    /// The wallet put it in force.
    Willed,
    /// Open the will that lies in a circle, once its silence is over.
    Open {
        /// Which.
        circle: String,
    },
}

#[derive(Subcommand)]
enum AppAction {
    /// Give an app a space of its own; its pass is shown once.
    Give {
        /// The app.
        app: String,
        /// A circle this device joined for the app.
        #[arg(long)]
        from: Option<String>,
    },
    /// Let your other device into the app's space.
    Invite {
        /// The app.
        app: String,
        /// What the device wrote with `circle join --ask`.
        asked: PathBuf,
        /// The invitation.
        #[arg(long)]
        out: PathBuf,
    },
    /// Take the space away from this device.
    Take {
        /// The app.
        app: String,
    },
    /// The apps.
    List,
}

#[derive(Subcommand)]
enum AirAction {
    /// Show a file.
    Send {
        /// Which.
        file: String,
        #[command(flatten)]
        within: In,
        #[command(flatten)]
        screen: Screen,
        /// Bytes one code carries: fewer for a poor camera.
        #[arg(long, default_value_t = 1_200)]
        symbol: u16,
    },
    /// Take in a file another screen shows.
    Receive {
        #[command(flatten)]
        within: In,
        #[command(flatten)]
        screen: Screen,
    },
}

/// What `bud` hands over on standard input.
#[derive(Deserialize)]
struct Handed {
    /// The Data Root, hex.
    root: Zeroizing<String>,
    /// The network's number.
    chain_id: Option<u64>,
    /// The catalog the wallet had before there were circles.
    catalog: Option<Catalog>,
}

fn wrong(e: impl core::fmt::Display) -> HomeError {
    HomeError::Asked(e.to_string())
}

fn disk(path: &Path) -> impl FnOnce(std::io::Error) -> HomeError + '_ {
    move |e| HomeError::Disk(path.display().to_string(), e)
}

fn handed() -> Did<(DataRoot, Handed)> {
    let mut text = Zeroizing::new(String::new());
    std::io::stdin()
        .take(64 << 20)
        .read_to_string(&mut text)
        .map_err(disk(Path::new("standard input")))?;
    let handed: Handed = serde_json::from_str(&text)
        .map_err(|_| wrong("this command needs the wallet: run it as `bud …`"))?;
    let mut bytes = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(&*handed.root, &mut *bytes).map_err(wrong)?;
    Ok((DataRoot::from_bytes(*bytes), handed))
}

fn hash(text: &str) -> Did<[u8; 32]> {
    let mut out = [0; 32];
    hex::decode_to_slice(text.trim_start_matches("0x"), &mut out)
        .map_err(|_| wrong(format!("{text} is not 64 hex digits")))?;
    Ok(out)
}

fn passphrase(path: &Path) -> Did<Zeroizing<String>> {
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(disk(path))?);
    Ok(Zeroizing::new(
        text.trim_end_matches(['\r', '\n']).to_owned(),
    ))
}

fn route(ways: &Ways) -> Did<Route> {
    let relays = ways
        .relay
        .iter()
        .map(|text| {
            let (url, address) = text
                .rsplit_once('=')
                .ok_or_else(|| wrong(format!("{text}: write <url>=<address>")))?;
            Ok(RelayAt {
                url: url.to_owned(),
                address: hash(address)?,
            })
        })
        .collect::<Did<Vec<_>>>()?;
    if ways.own.is_none() && relays.is_empty() {
        return Err(wrong("name a way: --own <node> or --relay <url>=<address>"));
    }
    if ways.own.is_none() && relays.len() < 2 {
        eprintln!("note: with one relay there is nobody to go to when it fails");
    }
    Ok(Route {
        own: ways.own.clone(),
        relays,
    })
}

fn chain_id(node: &dyn Node, route: &Route) -> Did<u64> {
    let url = route
        .own
        .as_ref()
        .or_else(|| route.relays.first().map(|r| &r.url))
        .ok_or_else(|| wrong("no way"))?;
    let answer = node
        .ask(url, "bud_chainId", &json!([]))
        .map_err(HomeError::Net)?;
    let hexed = |t: &str| u64::from_str_radix(t.strip_prefix("0x")?, 16).ok();
    answer
        .as_u64()
        .or_else(|| answer.as_str().and_then(hexed))
        .ok_or_else(|| wrong("the node does not say which network it is on"))
}

fn say(value: &Value) {
    println!("{value:#}");
}

fn told(upkeep: &bud_home::home::Upkeep) {
    if upkeep.on_the_way > 0 {
        println!("{} volumes are still on their way", upkeep.on_the_way);
    }
    if upkeep.tickets > 0 {
        println!("{} tickets came", upkeep.tickets);
    }
    if !upkeep.to_renew.is_empty() {
        println!(
            "{} volumes end soon: `bud tickets buy --renew`",
            upkeep.to_renew.len()
        );
    }
    if upkeep.will_due {
        println!("this month's will is due: `bud heirs write`");
    }
    for name in &upkeep.to_test {
        println!(
            "nobody has seen {name}'s share for half a year: `bud guardians test {name} <share>`"
        );
    }
    for later in &upkeep.later {
        eprintln!("later: {later}");
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bud-home: {e}");
            ExitCode::FAILURE
        }
    }
}

fn dir_of(home: Option<PathBuf>) -> Did<PathBuf> {
    home.or_else(|| std::env::var_os("BUD_HOME").map(PathBuf::from))
        .or_else(|| {
            let base = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
            Some(PathBuf::from(base).join(".bud"))
        })
        .ok_or_else(|| wrong("name the directory: --home"))
}

fn run(cli: Cli) -> Did<()> {
    let dir = dir_of(cli.home)?;
    let node = Http::default();
    match cli.command {
        Command::Start { ways } => {
            let route = route(&ways)?;
            let (root, handed) = handed()?;
            let id = match handed.chain_id {
                Some(id) => id,
                None => chain_id(&node, &route)?,
            };
            let mut home = Home::make(&dir, (id, route), &root)?;
            let catalog = handed.catalog.unwrap_or_default();
            home.found(true, "personal", &catalog)?;
            println!("this device is a home: {}", dir.display());
            Ok(())
        }
        Command::Restore {
            ways,
            sheet,
            passphrase_file,
            share,
        } => {
            let route = route(&ways)?;
            let id = chain_id(&node, &route)?;
            let root = if let Some(path) = &sheet {
                let words = passphrase_file
                    .as_deref()
                    .ok_or_else(|| wrong("name --passphrase-file"))?;
                open_sheet(&read_code(path)?, &passphrase(words)?)
                    .ok_or_else(|| wrong("the sheet does not open with this passphrase"))?
            } else if share.is_empty() {
                handed()?.0
            } else {
                acts::from_guardians(&share)?
            };
            let mut home = Home::make(&dir, (id, route), &root)?;
            let names = home.online(&node, |work| acts::restore(work, &root))?;
            println!("{} circles are back: {}", names.len(), names.join(", "));
            println!("this device reads them; a device that is in them has to invite it to write");
            if !home.circles.iter().any(bud_circle::Circle::is_personal) {
                home.found(true, "personal", &Catalog::default())?;
            }
            Ok(())
        }
        Command::VerifyReceipt {
            receipt,
            chain_id,
            file,
            hours_root,
        } => {
            let bytes = read_code(&receipt)?;
            let root = hash(&hours_root)?;
            if let Ok(alone) = Receipt::decode(&bytes) {
                let hour = alone
                    .verify(chain_id, &root)
                    .map_err(|e| wrong(format!("the receipt does not hold: {e:?}")))?;
                say(&json!({
                    "hour": hour,
                    "piece": hex::encode(alone.piece.digest),
                    "file_checked": false,
                }));
                return Ok(());
            }
            let shown: Shown =
                serde_json::from_slice(&bytes).map_err(|_| wrong("this is no receipt"))?;
            let content = file
                .map(|p| std::fs::read(&p).map_err(disk(&p)))
                .transpose()?;
            let says = shown.verify(&root, content.as_deref()).map_err(wrong)?;
            say(&json!({
                "hour": says.hour,
                "content": hex::encode(says.digest),
                "len": says.len,
                "volume": hex::encode(says.volume),
                "file_checked": content.is_some(),
            }));
            Ok(())
        }
        command => {
            let mut home = Home::open(&dir)?;
            at_home(&mut home, &node, command)
        }
    }
}

fn at_home(home: &mut Home, node: &dyn Node, command: Command) -> Did<()> {
    match command {
        Command::Way { ways } => {
            let route = route(&ways)?;
            home.kept.borrow_mut().route = route;
            home.save()
        }
        Command::Tick => {
            let upkeep = home.online(node, |w| w.round())?;
            told(&upkeep);
            Ok(())
        }
        Command::Circle { action } => circle(home, node, action),
        Command::File { action } => file(home, node, action),
        Command::Sync { folder, within } => {
            let did = home.online(node, |work| {
                let did = acts::sync(work, within.circle.as_deref(), folder)?;
                told(&work.round()?);
                Ok(did)
            })?;
            say(&did);
            Ok(())
        }
        Command::Search { words, within } => {
            let found = home.online(node, |w| {
                w.search(within.circle.as_deref(), &words.join(" "))
            })?;
            for name in found {
                println!("{name}");
            }
            Ok(())
        }
        Command::Export { out, within } => {
            let did = home.online(node, |w| acts::export(w, within.circle.as_deref(), &out))?;
            say(&did);
            Ok(())
        }
        Command::Import { files, within } => {
            let did = home.online(node, |w| acts::import(w, within.circle.as_deref(), &files))?;
            say(&did);
            Ok(())
        }
        Command::Lineage { file, within } => {
            let did = home.online(node, |w| acts::lineage(w, within.circle.as_deref(), &file))?;
            say(&did);
            Ok(())
        }
        Command::Receipt {
            file,
            within,
            out,
            qr,
        } => {
            let shown = home.online(node, |w| acts::receipt(w, within.circle.as_deref(), &file))?;
            write_private(&out, &serde_json::to_vec_pretty(&shown).map_err(wrong)?)?;
            if let Some(qr) = qr {
                print_code(&shown.scene().map_err(wrong)?, &qr)?;
            }
            println!("the receipt is in {}", out.display());
            Ok(())
        }
        Command::Report {
            file,
            within,
            reason,
            to,
            out,
        } => {
            let to = to.iter().map(|a| hash(a)).collect::<Did<Vec<_>>>()?;
            home.online(node, |w| {
                let report = acts::report(w, within.circle.as_deref(), (&file, &reason))?;
                if let Some(out) = &out {
                    write_private(out, &serde_json::to_vec(&report).map_err(wrong)?)?;
                }
                if !to.is_empty() {
                    for (who, said) in acts::send_report(w, &report, &to)? {
                        println!("{}: {said}", hex::encode(who));
                    }
                }
                println!("the volume: {}", hex::encode(report.object));
                Ok(())
            })
        }
        Command::Link { action } => link(home, node, action),
        Command::Tickets { action } => tickets(home, node, action),
        Command::Guardians { action } => guardians(home, action),
        Command::Sheet {
            out,
            passphrase_file,
        } => {
            let words = passphrase(&passphrase_file)?;
            let (root, _) = handed()?;
            print_code(&sheet(&root, &words)?, &out)?;
            println!("print {} and delete it from this device", out.display());
            Ok(())
        }
        Command::Heirs { action } => heirs(home, node, action),
        Command::Drive { port, within } => {
            let mut served = serve::open(home, port)?;
            println!("{}", served.address);
            let within = within.circle.as_deref();
            serve::run(home, node, (within, &mut served), &|| false)
        }
        Command::App { action } => app(home, node, action),
        Command::Air { action } => match action {
            AirAction::Send {
                file,
                within,
                screen,
                symbol,
            } => home.anywhere(node, |w| {
                serve::send(w, within.circle.as_deref(), (&file, symbol), &screen.rig())
            }),
            AirAction::Receive { within, screen } => {
                let name = home.anywhere(node, |w| {
                    serve::receive(w, within.circle.as_deref(), &screen.rig())
                })?;
                println!("{name} came");
                Ok(())
            }
        },
        // Handled before the home was opened.
        Command::Start { .. } | Command::Restore { .. } | Command::VerifyReceipt { .. } => Ok(()),
    }
}

fn circle(home: &mut Home, node: &dyn Node, action: CircleAction) -> Did<()> {
    match action {
        CircleAction::New { name } => {
            if home.circles.iter().any(|c| c.called() == name) {
                return Err(wrong(format!("{name} is there already")));
            }
            let id = home.found(false, &name, &Catalog::default())?;
            println!("{}", hex::encode(id));
            Ok(())
        }
        CircleAction::Join { ask, with } => {
            if let Some(path) = with {
                let called = acts::enter(home, &read_code(&path)?)?;
                println!("this device is in {called}");
                return home.save();
            }
            if let Some(path) = ask {
                hand_over(&acts::wish(home)?, &path)?;
            }
            Ok(())
        }
        CircleAction::Invite {
            asked,
            within,
            out,
            history,
        } => {
            let asked = read_code(&asked)?;
            let invitation = home.online(node, |w| {
                acts::invite(w, within.circle.as_deref(), &asked, history)
            })?;
            hand_over(&invitation, &out)
        }
        CircleAction::Remove { devices, within } => {
            home.online(node, |w| acts::remove(w, within.circle.as_deref(), devices))
        }
        CircleAction::SealAgain { within } => {
            let volumes = home.online(node, |w| acts::seal_again(w, within.circle.as_deref()))?;
            say(&json!({ "volumes_let_go": volumes }));
            Ok(())
        }
        CircleAction::Leave { name } => home.online(node, |w| acts::leave(w, &name)),
        CircleAction::List => {
            for c in &home.circles {
                say(&json!({
                    "name": c.called(),
                    "id": hex::encode(c.id()),
                    "personal": c.is_personal(),
                    "this_device": c.device(),
                    "devices": c.devices(),
                    "epoch": c.epoch(),
                }));
            }
            Ok(())
        }
    }
}

/// Writes `bytes` as a code when the path ends in `.png` and they fit, and
/// as a file otherwise.
fn hand_over(bytes: &[u8], path: &Path) -> Did<()> {
    if path.extension().is_some_and(|e| e == "png") {
        print_code(bytes, path)?;
    } else {
        write_private(path, bytes)?;
    }
    println!("hand over {}", path.display());
    Ok(())
}

fn file(home: &mut Home, node: &dyn Node, action: FileAction) -> Did<()> {
    match action {
        FileAction::Put {
            path,
            name,
            within,
            now,
        } => {
            let name = match name {
                Some(name) => name,
                None => path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .ok_or_else(|| wrong("name it: --name"))?,
            };
            home.online(node, |w| {
                let within = within.circle.as_deref();
                acts::put(w, within, &path, &name)?;
                if now {
                    acts::flush(w, within)?;
                }
                Ok(())
            })
        }
        FileAction::Get { name, out, within } => {
            let content = home.online(node, |w| acts::get(w, within.circle.as_deref(), &name))?;
            write_private(&out, &content)
        }
        FileAction::List { within } => {
            for f in acts::list(home, within.circle.as_deref())? {
                let waits = if f.waits {
                    "  (waits for a volume)"
                } else {
                    ""
                };
                println!("{:>14}  {}{waits}", f.len, f.name);
            }
            Ok(())
        }
        FileAction::Flush { within } => {
            home.online(node, |w| acts::flush(w, within.circle.as_deref()))
        }
        FileAction::Bin {
            name,
            within,
            for_good,
        } => {
            let what = if for_good { Fates::Gone } else { Fates::Bin };
            home.online(node, |w| {
                acts::fate(w, within.circle.as_deref(), &name, what)
            })
        }
        FileAction::Restore { name, within } => home.online(node, |w| {
            acts::fate(w, within.circle.as_deref(), &name, Fates::Back)
        }),
        FileAction::Grant { name, to, within } => home.online(node, |w| {
            acts::grant(w, within.circle.as_deref(), &name, &to)
        }),
        FileAction::Taker { out } => {
            write_private(&out, &acts::taker(home)?)?;
            println!("give {} to who hands the NFT over", out.display());
            Ok(())
        }
        FileAction::HandOver {
            name,
            to,
            out,
            within,
        } => {
            let to = read_code(&to)?;
            let letter = home.online(node, |w| {
                acts::hand_over(w, within.circle.as_deref(), (&name, &to))
            })?;
            let letter = letter.ok_or_else(|| {
                wrong("the network is not done: say the same again in a few minutes")
            })?;
            write_private(&out, &letter)?;
            println!("the NFT is theirs: give them {}", out.display());
            Ok(())
        }
        FileAction::TakeOver { letter, within } => {
            let bytes = std::fs::read(&letter).map_err(disk(&letter))?;
            let name = home.online(node, |w| {
                let name = acts::take_over(w, within.circle.as_deref(), &bytes)?;
                acts::flush(w, within.circle.as_deref())?;
                Ok(name)
            })?;
            println!("{name} is yours");
            Ok(())
        }
        FileAction::Revoke { name, to, within } => home.online(node, |w| {
            acts::revoke(w, within.circle.as_deref(), &name, &to)
        }),
    }
}

fn link(home: &mut Home, node: &dyn Node, action: LinkAction) -> Did<()> {
    match action {
        LinkAction::New {
            file,
            within,
            passphrase_file,
            days,
            gateway,
        } => {
            let words = passphrase_file
                .as_deref()
                .map(passphrase)
                .transpose()?
                .unwrap_or_default();
            let path = home.online(node, |w| {
                acts::link(w, within.circle.as_deref(), (&file, &words, days))
            })?;
            println!("{}{path}", gateway.trim_end_matches('/'));
            Ok(())
        }
        LinkAction::List => {
            for l in &home.kept.borrow().links {
                say(&json!({
                    "file": l.name,
                    "volume": hex::encode(l.object),
                    "until": l.until,
                }));
            }
            Ok(())
        }
        LinkAction::Revoke { file } => {
            let closed = home.online(node, |w| acts::unlink(w, &file))?;
            println!("{closed} links closed; who has opened one keeps what they read");
            Ok(())
        }
    }
}

fn tickets(home: &mut Home, node: &dyn Node, action: TicketAction) -> Did<()> {
    match action {
        TicketAction::List => {
            say(&acts::tickets(home));
            Ok(())
        }
        TicketAction::Ask {
            class,
            count,
            renew,
            hand_over,
            within,
        } => {
            let order = home.online(node, |w| match (&class, &hand_over) {
                (Some(class), _) if !renew => acts::ask_tickets(w, acts::ticket(class)?, count),
                (_, Some(name)) => acts::ask_holder(w, within.circle.as_deref(), name),
                _ => acts::ask_renewals(w),
            })?;
            say(&order);
            Ok(())
        }
        TicketAction::Bought { id } => {
            acts::bought(home, Some(hash(&id)?));
            home.save()
        }
        TicketAction::NotBought => {
            acts::bought(home, None);
            home.save()
        }
    }
}

fn guardians(home: &Home, action: GuardianAction) -> Did<()> {
    let (add, remove, out) = match action {
        GuardianAction::Add { names, out } => (names, Vec::new(), out),
        GuardianAction::Remove { names, out } => (Vec::new(), names, out),
        GuardianAction::Test { name, share } => {
            acts::test_guardian(home, &name, &share)?;
            println!("{name} has the right share");
            return Ok(());
        }
        GuardianAction::List => {
            for (name, (when, _)) in &home.kept.borrow().guardians.names {
                println!("{name}, last seen {when}");
            }
            return Ok(());
        }
    };
    let (root, _) = handed()?;
    for path in acts::guardians(home, &root, (&add, &remove), &out)? {
        println!("{}", path.display());
    }
    println!("give each guardian their picture and delete it from this device");
    println!("shares given before still open together with one another: ask for them back");
    Ok(())
}

fn heirs(home: &mut Home, node: &dyn Node, action: HeirAction) -> Did<()> {
    match action {
        HeirAction::Set {
            circle,
            silence_days,
        } => home.online(node, |w| acts::set_heirs(w, &circle, silence_days)),
        HeirAction::Will { nft } => {
            let nft = hash(&nft)?;
            let grant = home.online(node, |w| acts::will(w, &nft))?;
            say(&grant);
            Ok(())
        }
        HeirAction::Willed => {
            acts::willed(home);
            home.save()
        }
        HeirAction::Open { circle } => {
            let names = home.online(node, |w| acts::inherit(w, &circle))?;
            println!("{} circles open: {}", names.len(), names.join(", "));
            Ok(())
        }
    }
}

fn app(home: &mut Home, node: &dyn Node, action: AppAction) -> Did<()> {
    match action {
        AppAction::Give { app, from } => {
            let pass = serve::give(home, &app, from.as_deref())?;
            println!("{pass}");
            Ok(())
        }
        AppAction::Invite { app, asked, out } => {
            let asked = read_code(&asked)?;
            let invitation = home.online(node, |w| serve::invite(w, &app, &asked))?;
            hand_over(&invitation, &out)
        }
        AppAction::Take { app } => serve::take(home, &app),
        AppAction::List => {
            for app in home.kept.borrow().apps.keys() {
                println!("{app}");
            }
            Ok(())
        }
    }
}
