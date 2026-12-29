//! `bud storage coll`: tables that grow by their changes
//! (`bud_core::table`), under a pointer of the wallet's account.
//!
//! A run first brings the copy it keeps beside the key file up to date with
//! what the chain names, asking for the values after its own only, then
//! reads it or writes the next value. Two devices of one person can do that
//! over a screen and a camera with no network between them: one shows what
//! it has as a QR code, the other plays the values after it.

use super::{
    client, composite_put, fresh_sealed_salt, parse_key, qr, unix_now, write_private, BudTx,
    ContentKey, LifetimeArgs, Meter, Object, ObjectKey, PreparedUpload, Session, V5Signer, Value,
};
use budlum_core::bud::fees::fee_bound;
use budlum_core::bud::limits::Profile;
use budlum_core::bud::pipeline::prepare_public_upload;
use budlum_core::bud::qr::matrix::QrMatrix;
use budlum_core::bud::qr::optical::png_to_optical_frame;
use budlum_core::bud::qr::png::matrix_to_png;
use budlum_core::bud::seal::{open_sealed_object, seal_object};
use budlum_core::bud::table::{members_tag, public_tag, table_id, Change, Members, Shape, Table};
use serde_json::json;
use std::io::Write;
use std::path::{Path, PathBuf};

/// The first word of the QR code that says what a reader has.
const HAVE: &str = "BUD-HAVE-1";

/// `bud storage coll` subcommands.
#[derive(clap::Subcommand)]
pub(crate) enum TableAction {
    /// Write to a collection of this wallet: keys and their values, or rows.
    /// The first write makes it.
    Put {
        #[command(flatten)]
        signer: V5Signer,
        /// The collection.
        name: String,
        /// `key=value`, or with `--rows` one row each.
        entries: Vec<String>,
        /// Take more of them from a file, one a line.
        #[arg(long)]
        from: Option<PathBuf>,
        /// Keys to remove.
        #[arg(long)]
        delete: Vec<String>,
        /// The collection holds rows, not keys.
        #[arg(long, conflicts_with = "delete")]
        rows: bool,
        /// Anyone may read it: neither its name nor its values are sealed.
        #[arg(long)]
        public: bool,
        #[command(flatten)]
        lifetime: LifetimeArgs,
        /// Seconds to wait for the placement and the transactions.
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Print the value of a key.
    Get {
        #[command(flatten)]
        signer: V5Signer,
        #[command(flatten)]
        of: Of,
        /// The key.
        key: String,
    },
    /// Print every entry or row.
    Scan {
        #[command(flatten)]
        signer: V5Signer,
        #[command(flatten)]
        of: Of,
        /// Only keys that start with this.
        #[arg(long, default_value = "")]
        prefix: String,
    },
    /// Let somebody read a sealed collection of this wallet. Prints what
    /// they name it by. Everything written later opens for them too.
    Share {
        #[command(flatten)]
        signer: V5Signer,
        /// The collection.
        name: String,
        /// Their receive key (`bud storage receive-key`), hex.
        #[arg(long, required = true)]
        to: Vec<String>,
        #[command(flatten)]
        lifetime: LifetimeArgs,
        /// Seconds to wait for the placement and the transactions.
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
    },
    /// Show what this machine has of a collection as one QR code, for the
    /// device that will play what is missing. Asks no node.
    Have {
        #[command(flatten)]
        signer: V5Signer,
        #[command(flatten)]
        of: Of,
        /// The picture.
        #[arg(long, required = true)]
        out: PathBuf,
    },
    /// Draw the values after what a reader has as QR codes, a directory a
    /// value, for its camera.
    Play {
        #[command(flatten)]
        signer: V5Signer,
        #[command(flatten)]
        of: Of,
        /// The reader's QR code (`coll have`), or the value it has, hex.
        #[arg(long)]
        have: Option<String>,
        /// Where the pictures go.
        #[arg(long, required = true)]
        out_dir: PathBuf,
    },
    /// Take the values another device played. Asks no node: a sealed
    /// collection proves itself by its key, a public one is held to the
    /// chain at the next `get` or `scan`.
    Take {
        #[command(flatten)]
        signer: V5Signer,
        #[command(flatten)]
        of: Of,
        /// The pictures, as `coll play` laid them out.
        input: PathBuf,
    },
}

/// Which collection a command reads.
#[derive(clap::Args)]
pub(crate) struct Of {
    /// A collection of this wallet by its name; another account's public one
    /// as `<account>/<name>`; one somebody shared as they named it.
    name: String,
    /// The name is that of a public collection of this wallet.
    #[arg(long)]
    public: bool,
}

/// Where a collection stands and what opens it.
struct Place {
    owner: [u8; 32],
    tag: [u8; 32],
    key: Option<ContentKey>,
}

impl Place {
    fn own(s: &Session, name: &str, public: bool) -> Self {
        Self {
            owner: s.key.address().0,
            tag: if public {
                public_tag(name)
            } else {
                s.root.table_tag(name)
            },
            key: (!public).then(|| s.root.table_key(name)),
        }
    }

    fn find(s: &Session, of: &Of) -> Result<Self, String> {
        let Some((owner, name)) = of.name.split_once('/') else {
            return Ok(Self::own(s, &of.name, of.public));
        };
        let owner = parse_key(owner)?;
        let Some(tag) = name.strip_prefix("sealed-") else {
            return Ok(Self {
                owner,
                tag: public_tag(name),
                key: None,
            });
        };
        let tag = parse_key(tag)?;
        let kept = s.state_dir.join(format!("table-key-{}", hex::encode(tag)));
        // The grant is asked for once: what it opens stays with the wallet.
        let key = if let Ok(raw) = std::fs::read_to_string(&kept) {
            ContentKey(parse_key(raw.trim())?)
        } else {
            let members = members_of(s, &owner, &tag)?.0;
            let receive = s
                .root
                .receive_key()
                .map_err(|e| format!("receive key: {e}"))?;
            let key = members.open(&tag, &receive).map_err(|e| e.to_string())?;
            write_private(&kept, hex::encode(key.0).as_bytes())?;
            key
        };
        Ok(Self {
            owner,
            tag,
            key: Some(key),
        })
    }

    fn id(&self) -> [u8; 32] {
        table_id(&self.owner, &self.tag)
    }

    fn copy(&self, s: &Session) -> PathBuf {
        s.state_dir
            .join(format!("table-{}.bcl", hex::encode(self.id())))
    }

    /// What this machine has of it.
    fn kept(&self, s: &Session) -> Option<Table> {
        Table::kept(self.id(), &std::fs::read(self.copy(s)).ok()?)
    }

    fn keep(&self, s: &Session, table: &Table) -> Result<(), String> {
        write_private(&self.copy(s), &table.keep())
    }

    /// `bud_storageSince`: the values after `have`, and whether they start
    /// over from a whole one. `None` for a pointer nobody set.
    fn since(
        &self,
        s: &Session,
        have: Option<ObjectKey>,
    ) -> Result<Option<(bool, Vec<ObjectKey>)>, String> {
        since(s, &self.owner, &self.tag, have)
    }

    /// The table as the chain names it now.
    fn read(&self, s: &Session) -> Result<Option<Table>, String> {
        let kept = self.kept(s);
        let have = kept.as_ref().and_then(Table::at).map(|(k, _)| k);
        let Some((whole, values)) = self.since(s, have)? else {
            return Ok(None);
        };
        let mut table = match kept {
            Some(t) if !whole => t,
            _ => Table::new(self.id(), Shape::KeyValue),
        };
        for value in &values {
            let bytes = s.open_with(value, self.key.as_ref())?;
            table
                .apply(*value, &bytes)
                .map_err(|e| format!("{}: {e}", hex::encode(value)))?;
        }
        if !values.is_empty() {
            self.keep(s, &table)?;
        }
        Ok(Some(table))
    }

    fn must_read(&self, s: &Session) -> Result<Table, String> {
        self.read(s)?
            .ok_or_else(|| "no such collection stands".to_owned())
    }
}

fn since(
    s: &Session,
    owner: &[u8; 32],
    tag: &[u8; 32],
    have: Option<ObjectKey>,
) -> Result<Option<(bool, Vec<ObjectKey>)>, String> {
    let answer = s.call(
        "bud_storageSince",
        json!({
            "owner": hex::encode(owner),
            "tag": hex::encode(tag),
            "have": have.map(hex::encode),
        }),
    )?;
    if answer.is_null() {
        return Ok(None);
    }
    let values = answer
        .get("values")
        .and_then(Value::as_array)
        .ok_or("bud_storageSince answered no `values`")?
        .iter()
        .map(|v| parse_key(v.as_str().unwrap_or_default()))
        .collect::<Result<_, _>>()?;
    let whole = answer.get("whole").and_then(Value::as_bool) == Some(true);
    Ok(Some((whole, values)))
}

/// Whom the collection at `tag` is shared with, and the object that says so.
fn members_of(
    s: &Session,
    owner: &[u8; 32],
    tag: &[u8; 32],
) -> Result<(Members, Option<ObjectKey>), String> {
    let Some((_, row)) = since(s, owner, &members_tag(tag), None)? else {
        return Ok((Members::default(), None));
    };
    let Some(last) = row.last() else {
        return Ok((Members::default(), None));
    };
    let bytes = s.open_with(last, None)?;
    let members = Members::decode(&bytes).map_err(|e| e.to_string())?;
    Ok((members, Some(*last)))
}

pub(super) fn run(rpc_url: &str, action: &TableAction) -> Result<(), String> {
    match action {
        TableAction::Put {
            signer,
            name,
            entries,
            from,
            delete,
            rows,
            public,
            lifetime,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            let changes = changes(entries, from.as_deref(), delete, *rows)?;
            put(&mut s, name, *public, *rows, &changes, lifetime)
        }
        TableAction::Get { signer, of, key } => {
            let s = Session::open(rpc_url, signer, 0)?;
            let table = Place::find(&s, of)?.must_read(&s)?;
            let value = table
                .get(key.as_bytes())
                .ok_or_else(|| format!("`{key}` has no value"))?;
            print_line(&[value])
        }
        TableAction::Scan { signer, of, prefix } => {
            let s = Session::open(rpc_url, signer, 0)?;
            let table = Place::find(&s, of)?.must_read(&s)?;
            for (key, value) in table.scan(prefix.as_bytes()) {
                print_line(&[key, b"=", value])?;
            }
            for row in table.rows() {
                print_line(&[row])?;
            }
            Ok(())
        }
        TableAction::Share {
            signer,
            name,
            to,
            lifetime,
            wait_secs,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            share(&mut s, name, to, lifetime)
        }
        TableAction::Have { signer, of, out } => {
            let s = Session::open(rpc_url, signer, 0)?;
            let place = Place::find(&s, of)?;
            let have = place.kept(&s).as_ref().and_then(Table::at);
            std::fs::write(out, have_code(&place, have.map(|(k, _)| k))?)
                .map_err(|e| format!("{}: {e}", out.display()))?;
            match have {
                Some((_, serial)) => println!("this machine has value {serial}"),
                None => println!("this machine has nothing of it yet"),
            }
            Ok(())
        }
        TableAction::Play {
            signer,
            of,
            have,
            out_dir,
        } => {
            let s = Session::open(rpc_url, signer, 0)?;
            let place = Place::find(&s, of)?;
            let have = match have {
                Some(h) if Path::new(h).is_file() => read_have(&place, Path::new(h))?,
                Some(h) => Some(parse_key(h)?),
                None => None,
            };
            let (_, values) = place.since(&s, have)?.ok_or("no such collection stands")?;
            let shown = qr::Presentation::SCREEN;
            for (n, value) in values.iter().enumerate() {
                let dir = out_dir.join(format!("{n:03}-{}", hex::encode(value)));
                qr::render(&s, value, &dir, &shown)?;
            }
            println!("{} values after what the reader has", values.len());
            Ok(())
        }
        TableAction::Take { signer, of, input } => {
            let s = Session::open(rpc_url, signer, 0)?;
            take(&s, &Place::find(&s, of)?, input)
        }
    }
}

fn print_line(parts: &[&[u8]]) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    parts
        .iter()
        .try_for_each(|p| out.write_all(p))
        .and_then(|()| out.write_all(b"\n"))
        .map_err(|e| e.to_string())
}

fn changes(
    entries: &[String],
    from: Option<&Path>,
    delete: &[String],
    rows: bool,
) -> Result<Vec<Change>, String> {
    let file = match from {
        Some(path) => {
            std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?
        }
        None => String::new(),
    };
    let lines = entries.iter().map(String::as_str).chain(file.lines());
    let mut out: Vec<Change> = lines
        .map(|line| {
            if rows {
                return Ok(Change::Row(line.into()));
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("`{line}` is not key=value"))?;
            Ok(Change::Put(key.into(), value.into()))
        })
        .collect::<Result<_, String>>()?;
    out.extend(delete.iter().map(|k| Change::Delete(k.as_bytes().into())));
    if out.is_empty() {
        return Err("nothing to write".into());
    }
    Ok(out)
}

fn put(
    s: &mut Session,
    name: &str,
    public: bool,
    rows: bool,
    changes: &[Change],
    lifetime: &LifetimeArgs,
) -> Result<(), String> {
    if name.is_empty() || name.contains('/') {
        return Err("a collection's name has no `/` in it".into());
    }
    let place = Place::own(s, name, public);
    let shape = if rows { Shape::Rows } else { Shape::KeyValue };
    let mut table = place
        .read(s)?
        .unwrap_or_else(|| Table::new(place.id(), shape));
    let value = table.next(changes).map_err(|e| e.to_string())?;
    let row = place.since(s, None)?.map_or_else(Vec::new, |(_, row)| row);
    let prev = table.at().map(|(k, _)| k);
    let object = store(s, &place.tag, &value, place.key.as_ref(), prev, lifetime)?;
    table.apply(object, &value).map_err(|e| e.to_string())?;
    place.keep(s, &table)?;
    let (_, serial) = table.at().unwrap_or_default();
    let whole = serial.is_multiple_of(budlum_core::bud::table::WHOLE_EVERY);
    settle(s, &row, whole, lifetime)?;
    println!(
        "value {serial} of `{name}` is {} ({} bytes{})",
        hex::encode(object),
        value.len(),
        if whole { ", the whole collection" } else { "" }
    );
    Ok(())
}

/// The values before the one just written: a whole value makes them
/// needless, a log needs them as long as itself.
fn settle(
    s: &mut Session,
    row: &[ObjectKey],
    whole: bool,
    lifetime: &LifetimeArgs,
) -> Result<(), String> {
    let plan = s.plan(1, lifetime.resolve(unix_now())?)?;
    let end = plan.epoch.saturating_add(plan.lifetime_epochs);
    for value in row {
        if whole {
            if let Err(e) = s.send_bud(BudTx::DeleteObject { object: *value }) {
                eprintln!("note: {} stays until it expires: {e}", hex::encode(value));
            }
        } else {
            composite_put::renew_to(s, value, end, plan.lifetime_epochs, 0)?;
        }
    }
    Ok(())
}

/// Store `value` and move the pointer `tag` onto it from `prev`.
fn store(
    s: &mut Session,
    tag: &[u8; 32],
    value: &[u8],
    key: Option<&ContentKey>,
    prev: Option<ObjectKey>,
    lifetime: &LifetimeArgs,
) -> Result<ObjectKey, String> {
    let lifetime = lifetime.resolve(unix_now())?;
    let space = s.plan(value.len() as u64, lifetime)?.space;
    let prepared: PreparedUpload = match key {
        Some(key) => {
            let object = seal_object(value, key, fresh_sealed_salt())
                .map_err(|e| format!("sealing: {e:?}"))?;
            client::prepare_sealed(&object, space).map_err(|e| format!("coding: {e}"))?
        }
        None => prepare_public_upload(value, &Profile::P0, s.limits()?, space)
            .map_err(|e| format!("coding: {e:?}"))?,
    };
    let object = prepared.record.commitment;
    let plan = s.plan(prepared.record.object_len, lifetime)?;
    let register = s.send_bud(BudTx::RegisterObject {
        record: prepared.record.clone(),
        lifetime_epochs: plan.lifetime_epochs,
        gateway: None,
        max_fee: Some(fee_bound(plan.fee_atoms)),
        ticket: None,
    })?;
    let point = s.send_bud(BudTx::SetPointer {
        tag: *tag,
        object,
        prev,
    })?;
    s.wait_included(&[register, point])?;
    s.deliver(&prepared, &object)?;
    Ok(object)
}

fn share(
    s: &mut Session,
    name: &str,
    to: &[String],
    lifetime: &LifetimeArgs,
) -> Result<(), String> {
    let place = Place::own(s, name, false);
    let key = place.key.as_ref().ok_or("a sealed collection has a key")?;
    if place.since(s, None)?.is_none() {
        return Err(format!("no collection `{name}` of this wallet stands"));
    }
    let (mut members, prev) = members_of(s, &place.owner, &place.tag)?;
    for receive in to {
        let receive = hex::decode(receive.trim_start_matches("0x"))
            .map_err(|e| format!("receive key: {e}"))?;
        members
            .grant(&place.tag, key, &receive)
            .map_err(|e| e.to_string())?;
    }
    let tag = members_tag(&place.tag);
    store(s, &tag, &members.encode(), None, prev, lifetime)?;
    if let Some(prev) = prev {
        settle(s, &[prev], true, lifetime)?;
    }
    println!(
        "they read it as {}/sealed-{}",
        hex::encode(place.owner),
        hex::encode(place.tag)
    );
    Ok(())
}

fn have_code(place: &Place, have: Option<ObjectKey>) -> Result<Vec<u8>, String> {
    let text = format!(
        "{HAVE} {} {}",
        hex::encode(place.id()),
        have.map_or_else(|| "-".to_owned(), hex::encode)
    );
    let matrix = QrMatrix::encode(text.as_bytes()).map_err(|e| e.to_string())?;
    matrix_to_png(&matrix).map_err(|e| e.to_string())
}

fn read_have(place: &Place, path: &Path) -> Result<Option<ObjectKey>, String> {
    let png = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let said = png_to_optical_frame(&png).map_err(|e| format!("{}: {e}", path.display()))?;
    let text = String::from_utf8(said).map_err(|_| "the QR code says something else")?;
    let words: Vec<&str> = text.split(' ').collect();
    let [HAVE, id, have] = words.as_slice() else {
        return Err("the QR code says something else".into());
    };
    if parse_key(id)? != place.id() {
        return Err("the reader asks for another collection".into());
    }
    if *have == "-" {
        return Ok(None);
    }
    parse_key(have).map(Some)
}

fn take(s: &Session, place: &Place, input: &Path) -> Result<(), String> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(input)
        .map_err(|e| format!("{}: {e}", input.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    dirs.sort();
    let table = place.kept(s);
    let (table, taken) = follow(&s.state_dir, place, table, &dirs)?;
    if taken == 0 {
        return Err(format!("{}: no value was played", input.display()));
    }
    place.keep(s, &table)?;
    println!(
        "{taken} values taken; this machine has value {}",
        table.at().map_or(0, |(_, n)| n)
    );
    Ok(())
}

/// Apply the values played into `dirs` (`<n>-<commitment>`), in order.
fn follow(
    room: &Path,
    place: &Place,
    table: Option<Table>,
    dirs: &[PathBuf],
) -> Result<(Table, usize), String> {
    let mut table = table.unwrap_or_else(|| Table::new(place.id(), Shape::KeyValue));
    let mut taken = 0;
    for dir in dirs {
        let named = dir
            .file_name()
            .and_then(|n| n.to_str()?.split_once('-'))
            .and_then(|(_, hex)| parse_key(hex).ok());
        let Some(value) = named else { continue };
        let bof = qr::played_object(room, dir, &value)?;
        let mut meter = Meter::for_object((bof.len() as u64).saturating_mul(8) + (1 << 24));
        let object = Object::decode(&bof, &mut meter).map_err(|e| format!("{e:?}"))?;
        let bytes = match &place.key {
            Some(key) => open_sealed_object(&object, key, &mut meter)
                .map_err(|e| format!("{}: {e:?}", hex::encode(value)))?,
            None => object
                .public_content()
                .map_err(|e| format!("{}: {e:?}", hex::encode(value)))?,
        };
        table
            .apply(value, &bytes)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        taken += 1;
    }
    Ok((table, taken))
}

#[cfg(test)]
mod tests {
    use super::*;
    use budlum_core::bud::segment::commit_object;
    use budlum_core::bud::wallet_data::DataRoot;

    #[test]
    fn a_camera_sync_plays_only_the_scenes_after_have() {
        let room = std::env::temp_dir().join(format!("bud-table-sync-{}", std::process::id()));
        std::fs::create_dir_all(&room).unwrap();
        let root = DataRoot::from_seed(&[4; 32]);
        let place = Place {
            owner: [1; 32],
            tag: root.table_tag("notes"),
            key: Some(root.table_key("notes")),
        };
        // Four values; the other device has the first two.
        let mut writer = Table::new(place.id(), Shape::KeyValue);
        let mut reader = None;
        let mut row: Vec<(ObjectKey, Vec<u8>)> = Vec::new();
        for n in 0..4u8 {
            let change = Change::Put(vec![b'k', n], vec![b'v'; 3_000]);
            let value = writer.next(&[change]).unwrap();
            let bof = seal_object(&value, &root.table_key("notes"), [n + 1; 32])
                .unwrap()
                .encode()
                .unwrap();
            let object = commit_object(&bof, &Profile::P0).unwrap();
            writer.apply(object, &value).unwrap();
            row.push((object, bof));
            if n == 1 {
                reader = Some(writer.clone());
            }
        }
        // It shows what it has; the QR code says it.
        let code = room.join("have.png");
        let have = reader.as_ref().and_then(Table::at).map(|(k, _)| k);
        std::fs::write(&code, have_code(&place, have).unwrap()).unwrap();
        let read = read_have(&place, &code).unwrap();
        assert_eq!(read, have);
        let other = Place {
            tag: root.table_tag("photos"),
            owner: place.owner,
            key: None,
        };
        assert!(read_have(&other, &code).is_err());
        // Only what came after it is played.
        let from = row.iter().position(|(k, _)| Some(*k) == read).unwrap() + 1;
        assert_eq!(from, 2);
        let dirs: Vec<PathBuf> = row[from..]
            .iter()
            .enumerate()
            .map(|(n, (object, bof))| {
                let dir = room.join(format!("{n:03}-{}", hex::encode(object)));
                qr::draw_object(bof, object, &dir, &qr::Presentation::SCREEN).unwrap();
                dir
            })
            .collect();
        let (synced, taken) = follow(&room, &place, reader.clone(), &dirs).unwrap();
        assert_eq!((taken, &synced), (2, &writer));
        // A device with nothing cannot start from a difference.
        assert!(follow(&room, &place, None, &dirs).is_err());
        // Nor can the second one stand on the first it did not see.
        assert!(follow(&room, &place, reader, &dirs[1..]).is_err());
        std::fs::remove_dir_all(&room).unwrap();
    }
}
