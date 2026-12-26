//! `BUD-COLLECTION-1`: a table that grows by its changes.
//!
//! A pointer on the chain (`BudTx::SetPointer`) names the latest value of a
//! table. Every [`WHOLE_EVERY`]th value, from the first on, is a checkpoint:
//! the whole table. The values between two checkpoints are logs: each is only
//! what changed since the value before it. A reader takes the last
//! checkpoint and the logs after it, and one that has a value already takes
//! the logs after that one.
//!
//! A value is one line of text and a body:
//!
//! ```text
//! BUD-COLLECTION-1 <id> <kv|rows> <serial> <whole|log> <previous value or ->
//! ```
//!
//! The id is [`table_id`] of the account and the pointer, so a value of one
//! table is never taken for another's.
//!
//! The body of a key and value table is entries in ascending order of their
//! keys: `1 key value` or, in a log, `0 key` for a key that is gone; each
//! field is a varint length and its bytes. The body of a row table is lines,
//! the form codec 4 packs column by column.
//!
//! A shared table is sealed under one key for all its values. Its owner
//! publishes [`Members`]: that key, sealed to each member's receive key.

use super::content_id::ContentKey;
use super::ids::ObjectKey;
use super::varint;
use super::wallet_data::DataRoot;
use crate::hash::hash_fields_bytes;
use crate::hpke::{HpkeEnvelope, HpkeKeyPair};
use std::collections::BTreeMap;

/// Values from one checkpoint to the next.
pub const WHOLE_EVERY: u64 = 64;
/// The longest value read, a checkpoint included.
const MAX_VALUE_BYTES: usize = 256 << 20;
/// The longest key.
pub const MAX_KEY_BYTES: usize = 1_024;
/// The most members one table is shared with.
const MAX_MEMBERS: usize = 1_024;

const MAGIC: &str = "BUD-COLLECTION-1";
const COPY: &str = "BUD-COLLECTION-COPY-1";
const ID_TAG: &[u8] = b"bud/table/id/v1";
const PUBLIC_TAG: &[u8] = b"bud/table/public/v1";
const MEMBERS_TAG: &[u8] = b"bud/table/members/v1";
const GRANT_INFO: &[u8] = b"bud/table/grant/v1";

/// Why a value was refused.
///
/// Convenience: the refusal of `Table`, which
/// `src/bin/support/storage_table.rs` drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableError {
    /// Not a value of this format, or one that is not in its canonical form.
    Malformed(&'static str),
    /// A log that follows another value than the one at hand.
    OutOfOrder,
    /// A change the table's shape does not take.
    Change(&'static str),
    /// Past a bound of this module.
    TooLarge,
    /// No grant opens for this reader.
    NotShared,
}

impl std::fmt::Display for TableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(what) => write!(f, "not a collection value: {what}"),
            Self::OutOfOrder => f.write_str("the value follows another one"),
            Self::Change(what) => f.write_str(what),
            Self::TooLarge => f.write_str("too large for one collection"),
            Self::NotShared => f.write_str("the collection is not shared with this key"),
        }
    }
}

impl std::error::Error for TableError {}

/// What a table holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// Values by key.
    KeyValue,
    /// Lines, in the order they came.
    Rows,
}

impl Shape {
    const fn word(self) -> &'static str {
        match self {
            Self::KeyValue => "kv",
            Self::Rows => "rows",
        }
    }
}

/// One change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// A key has this value from now on.
    Put(Vec<u8>, Vec<u8>),
    /// A key is gone.
    Delete(Vec<u8>),
    /// One more line, without its end.
    Row(Vec<u8>),
}

/// A table at one of its values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    id: [u8; 32],
    shape: Shape,
    /// The value it stands at, and how many came before that one.
    at: Option<(ObjectKey, u64)>,
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    rows: Vec<Vec<u8>>,
}

struct Head {
    id: [u8; 32],
    shape: Shape,
    serial: u64,
    whole: bool,
    prev: Option<ObjectKey>,
}

impl Head {
    fn line(&self) -> String {
        format!(
            "{MAGIC} {} {} {} {} {}\n",
            hex::encode(self.id),
            self.shape.word(),
            self.serial,
            if self.whole { "whole" } else { "log" },
            self.prev.map_or_else(|| "-".to_owned(), hex::encode)
        )
    }

    fn read(value: &[u8]) -> Result<(Self, &[u8]), TableError> {
        const BAD: TableError = TableError::Malformed("its first line");
        if value.len() > MAX_VALUE_BYTES {
            return Err(TableError::TooLarge);
        }
        let end = value
            .iter()
            .take(256)
            .position(|b| *b == b'\n')
            .ok_or(BAD)?;
        let (line, body) = value.split_at_checked(end + 1).ok_or(BAD)?;
        let text = std::str::from_utf8(line).map_err(|_| BAD)?;
        let mut words = text.trim_end_matches('\n').split(' ');
        let mut word = || words.next().ok_or(BAD);
        if word()? != MAGIC {
            return Err(BAD);
        }
        let id = key_of(word()?).ok_or(BAD)?;
        let shape = match word()? {
            "kv" => Shape::KeyValue,
            "rows" => Shape::Rows,
            _ => return Err(BAD),
        };
        let serial = word()?.parse().map_err(|_| BAD)?;
        let whole = word()? == "whole";
        let prev = match word()? {
            "-" => None,
            raw => Some(key_of(raw).ok_or(BAD)?),
        };
        let head = Self {
            id,
            shape,
            serial,
            whole,
            prev,
        };
        // One spelling, and checkpoints where they belong.
        let first = serial == 0;
        if head.line().as_bytes() != line
            || first != prev.is_none()
            || whole != serial.is_multiple_of(WHOLE_EVERY)
        {
            return Err(BAD);
        }
        Ok((head, body))
    }
}

fn key_of(hex: &str) -> Option<[u8; 32]> {
    hex::decode(hex).ok()?.try_into().ok()
}

fn put_field(out: &mut Vec<u8>, field: &[u8]) {
    varint::write(out, field.len() as u64);
    out.extend_from_slice(field);
}

fn take_field<'a>(from: &mut &'a [u8]) -> Result<&'a [u8], TableError> {
    const CUT: TableError = TableError::Malformed("cut short");
    let (len, used) = varint::read(from, 5).map_err(|_| CUT)?;
    let rest = from.get(used..).ok_or(CUT)?;
    let len = usize::try_from(len).map_err(|_| CUT)?;
    let (field, rest) = rest.split_at_checked(len).ok_or(CUT)?;
    *from = rest;
    Ok(field)
}

/// Entries in their order: what a key becomes, or that it is gone.
type Entries<'a> = Vec<(&'a [u8], Option<&'a [u8]>)>;

fn entries_of(mut body: &[u8], whole: bool) -> Result<Entries<'_>, TableError> {
    let mut out: Entries<'_> = Vec::new();
    while let Some((kind, rest)) = body.split_first() {
        body = rest;
        let key = take_field(&mut body)?;
        if key.len() > MAX_KEY_BYTES || out.last().is_some_and(|(last, _)| *last >= key) {
            return Err(TableError::Malformed("its keys"));
        }
        let value = match (kind, whole) {
            (1, _) => Some(take_field(&mut body)?),
            (0, false) => None,
            _ => return Err(TableError::Malformed("an entry")),
        };
        out.push((key, value));
    }
    Ok(out)
}

fn rows_of(body: &[u8]) -> Result<impl Iterator<Item = &[u8]>, TableError> {
    if body.last().is_some_and(|b| *b != b'\n') {
        return Err(TableError::Malformed("its last line"));
    }
    Ok(body
        .split_inclusive(|b| *b == b'\n')
        .map(|line| line.strip_suffix(b"\n").unwrap_or(line)))
}

impl Table {
    /// The table `id` ([`table_id`]) before anybody wrote to it.
    #[must_use]
    pub const fn new(id: [u8; 32], shape: Shape) -> Self {
        Self {
            id,
            shape,
            at: None,
            entries: BTreeMap::new(),
            rows: Vec::new(),
        }
    }

    /// What it holds.
    #[must_use]
    pub const fn shape(&self) -> Shape {
        self.shape
    }

    /// The value it stands at, and that value's serial number.
    #[must_use]
    pub const fn at(&self) -> Option<(ObjectKey, u64)> {
        self.at
    }

    /// The value of `key`.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.entries.get(key).map(Vec::as_slice)
    }

    /// The entries whose keys start with `prefix`, in the order of the keys.
    pub fn scan<'a>(&'a self, prefix: &'a [u8]) -> impl Iterator<Item = (&'a [u8], &'a [u8])> {
        self.entries
            .range(prefix.to_vec()..)
            .take_while(move |(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
    }

    /// The rows, oldest first.
    #[must_use]
    pub fn rows(&self) -> &[Vec<u8>] {
        &self.rows
    }

    /// The bytes of the value after this one: the table with `changes` made,
    /// whole when a checkpoint is due, else the changes alone. The table
    /// itself moves by [`Self::apply`], once the value is stored.
    ///
    /// # Errors
    ///
    /// [`TableError::Change`] for a change of the other shape, a long key or
    /// a row with a line end in it, and [`TableError::TooLarge`].
    pub fn next(&self, changes: &[Change]) -> Result<Vec<u8>, TableError> {
        let serial = self.at.map_or(0, |(_, n)| n + 1);
        let head = Head {
            id: self.id,
            shape: self.shape,
            serial,
            whole: serial.is_multiple_of(WHOLE_EVERY),
            prev: self.at.map(|(k, _)| k),
        };
        let mut out = head.line().into_bytes();
        // The last word on a key is the one that counts.
        let mut keyed: BTreeMap<&[u8], Option<&[u8]>> = BTreeMap::new();
        let mut added: Vec<&[u8]> = Vec::new();
        if head.whole {
            keyed.extend(self.scan(&[]).map(|(k, v)| (k, Some(v))));
            added.extend(self.rows.iter().map(Vec::as_slice));
        }
        for change in changes {
            match (change, self.shape) {
                (Change::Put(k, v), Shape::KeyValue) => {
                    if k.len() > MAX_KEY_BYTES {
                        return Err(TableError::Change("a key is at most 1024 bytes"));
                    }
                    keyed.insert(k, Some(v));
                }
                (Change::Delete(k), Shape::KeyValue) => {
                    if head.whole {
                        keyed.remove(k.as_slice());
                    } else if k.len() <= MAX_KEY_BYTES {
                        keyed.insert(k, None);
                    }
                }
                (Change::Row(row), Shape::Rows) => {
                    if row.contains(&b'\n') {
                        return Err(TableError::Change("a row is one line"));
                    }
                    added.push(row);
                }
                _ => return Err(TableError::Change("the collection has the other shape")),
            }
        }
        for (key, value) in keyed {
            out.push(u8::from(value.is_some()));
            put_field(&mut out, key);
            if let Some(value) = value {
                put_field(&mut out, value);
            }
        }
        for row in added {
            out.extend_from_slice(row);
            out.push(b'\n');
        }
        if out.len() > MAX_VALUE_BYTES {
            return Err(TableError::TooLarge);
        }
        Ok(out)
    }

    /// The whole table as a copy to keep beside the program, and where it
    /// stands. [`Self::kept`] reads it back.
    #[must_use]
    pub fn keep(&self) -> Vec<u8> {
        let (object, serial) = self.at.unwrap_or_default();
        let mut out = format!(
            "{COPY} {} {} {} {serial}\n",
            hex::encode(self.id),
            self.shape.word(),
            hex::encode(object),
        )
        .into_bytes();
        for (key, value) in &self.entries {
            out.push(1);
            put_field(&mut out, key);
            put_field(&mut out, value);
        }
        for row in &self.rows {
            out.extend_from_slice(row);
            out.push(b'\n');
        }
        out
    }

    /// The table `id` from a copy [`Self::keep`] wrote; `None` for anything
    /// else.
    #[must_use]
    pub fn kept(id: [u8; 32], copy: &[u8]) -> Option<Self> {
        let end = copy.iter().take(256).position(|b| *b == b'\n')?;
        let (line, body) = copy.split_at_checked(end)?;
        let body = body.get(1..)?;
        let mut words = std::str::from_utf8(line).ok()?.split(' ');
        if words.next()? != COPY || key_of(words.next()?)? != id {
            return None;
        }
        let shape = match words.next()? {
            "kv" => Shape::KeyValue,
            _ => Shape::Rows,
        };
        let object = key_of(words.next()?)?;
        let mut table = Self::new(id, shape);
        table.at = Some((object, words.next()?.parse().ok()?));
        match shape {
            Shape::KeyValue => {
                for (key, value) in entries_of(body, true).ok()? {
                    table.entries.insert(key.to_vec(), value?.to_vec());
                }
            }
            Shape::Rows => table.rows.extend(rows_of(body).ok()?.map(<[u8]>::to_vec)),
        }
        Some(table)
    }

    /// Move to `value`, stored as `object`: a checkpoint from anywhere, a
    /// log only from the value it names. A refused value changes nothing.
    ///
    /// # Errors
    ///
    /// [`TableError::Malformed`], [`TableError::OutOfOrder`] and
    /// [`TableError::TooLarge`].
    pub fn apply(&mut self, object: ObjectKey, value: &[u8]) -> Result<(), TableError> {
        let (head, body) = Head::read(value)?;
        if head.id != self.id {
            return Err(TableError::Malformed("another collection's"));
        }
        if !head.whole {
            let follows = self.at.is_some_and(|(k, n)| {
                Some(k) == head.prev && n + 1 == head.serial && self.shape == head.shape
            });
            if !follows {
                return Err(TableError::OutOfOrder);
            }
        }
        match head.shape {
            Shape::KeyValue => {
                let entries = entries_of(body, head.whole)?;
                if head.whole {
                    *self = Self::new(self.id, head.shape);
                }
                for (key, value) in entries {
                    match value {
                        Some(v) => {
                            self.entries.insert(key.to_vec(), v.to_vec());
                        }
                        None => {
                            self.entries.remove(key);
                        }
                    }
                }
            }
            Shape::Rows => {
                let rows = rows_of(body)?;
                if head.whole {
                    *self = Self::new(self.id, head.shape);
                }
                self.rows.extend(rows.map(<[u8]>::to_vec));
            }
        }
        self.at = Some((object, head.serial));
        Ok(())
    }
}

/// What the values of the table at `tag` of the account `owner` name
/// themselves by.
#[must_use]
pub fn table_id(owner: &[u8; 32], tag: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[ID_TAG, owner, tag])
}

/// The pointer tag anyone finds the public collection `name` under.
#[must_use]
pub fn public_tag(name: &str) -> [u8; 32] {
    hash_fields_bytes(&[PUBLIC_TAG, name.as_bytes()])
}

/// The pointer tag of the [`Members`] of the collection at `tag`.
#[must_use]
pub fn members_tag(tag: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[MEMBERS_TAG, tag])
}

/// Whom a sealed collection is shared with: its key, sealed to each of them.
/// Public; it says how many there are and nothing else.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Members(Vec<HpkeEnvelope>);

impl Members {
    /// Let the holder of `receive_key` read the collection at `tag`.
    ///
    /// # Errors
    ///
    /// [`TableError::TooLarge`] past [`MAX_MEMBERS`] and
    /// [`TableError::Change`] for bytes that are no receive key.
    pub fn grant(
        &mut self,
        tag: &[u8; 32],
        key: &ContentKey,
        receive_key: &[u8],
    ) -> Result<(), TableError> {
        if self.0.len() >= MAX_MEMBERS {
            return Err(TableError::TooLarge);
        }
        let grant = HpkeEnvelope::seal(receive_key, GRANT_INFO, tag, &key.0)
            .map_err(|_| TableError::Change("not a receive key"))?;
        self.0.push(grant);
        Ok(())
    }

    /// The key of the collection at `tag`, for whom it was granted.
    ///
    /// # Errors
    ///
    /// [`TableError::NotShared`].
    pub fn open(&self, tag: &[u8; 32], receive: &HpkeKeyPair) -> Result<ContentKey, TableError> {
        self.0
            .iter()
            .find_map(|grant| {
                let key = receive.open(GRANT_INFO, tag, grant).ok()?;
                <[u8; 32]>::try_from(key.as_slice()).ok().map(ContentKey)
            })
            .ok_or(TableError::NotShared)
    }

    /// The bytes the owner stores.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for grant in &self.0 {
            put_field(&mut out, &grant.to_bytes());
        }
        out
    }

    /// Parse [`Self::encode`]'s bytes.
    ///
    /// # Errors
    ///
    /// [`TableError::Malformed`] and [`TableError::TooLarge`].
    pub fn decode(mut bytes: &[u8]) -> Result<Self, TableError> {
        let mut out = Vec::new();
        while !bytes.is_empty() {
            if out.len() >= MAX_MEMBERS {
                return Err(TableError::TooLarge);
            }
            let grant = take_field(&mut bytes)?;
            out.push(
                HpkeEnvelope::from_bytes(grant).map_err(|_| TableError::Malformed("a grant"))?,
            );
        }
        Ok(Self(out))
    }
}

impl DataRoot {
    /// The pointer tag of the wallet's sealed collection `name`: nobody else
    /// can tell the name from it.
    #[must_use]
    pub fn table_tag(&self, name: &str) -> [u8; 32] {
        self.derive(b"bud/table/tag/v1", name.as_bytes())
    }

    /// The key every value of the wallet's collection `name` is sealed
    /// under. Each value draws its own salt.
    #[must_use]
    pub fn table_key(&self, name: &str) -> ContentKey {
        ContentKey(self.derive(b"bud/table/key/v1", name.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meter::Meter;
    use crate::seal::{open_sealed_object, seal_object};

    const ID: [u8; 32] = [9; 32];

    fn key(n: u64) -> ObjectKey {
        hash_fields_bytes(&[b"test value", &n.to_le_bytes()])
    }

    fn put(k: &str, v: &str) -> Change {
        Change::Put(k.into(), v.into())
    }

    #[test]
    fn a_collection_reads_back_after_a_thousand_appends() {
        let mut writer = Table::new(ID, Shape::Rows);
        let mut values: Vec<(ObjectKey, Vec<u8>)> = Vec::new();
        for n in 0..1_000u64 {
            let row = Change::Row(format!("{{\"n\":{n},\"kind\":\"append\"}}").into_bytes());
            let value = writer.next(&[row]).unwrap();
            writer.apply(key(n), &value).unwrap();
            values.push((key(n), value));
        }
        // A cold reader: the last checkpoint and what came after it.
        let from = 999 / 64 * 64;
        assert_eq!(from, 960);
        let mut reader = Table::new(ID, Shape::Rows);
        for (object, value) in &values[from..] {
            reader.apply(*object, value).unwrap();
        }
        assert_eq!(reader, writer);
        assert_eq!(reader.rows().len(), 1_000);
        assert_eq!(reader.at(), Some((key(999), 999)));
        // A log is its change, whatever the table weighs.
        assert!(values[999].1.len() < 160);
        assert!(values[960].1.len() > 20_000);
        // Without the checkpoint nothing opens, and no log is skipped.
        let mut cold = Table::new(ID, Shape::Rows);
        assert_eq!(
            cold.apply(key(961), &values[961].1),
            Err(TableError::OutOfOrder)
        );
        cold.apply(key(960), &values[960].1).unwrap();
        assert_eq!(
            cold.apply(key(962), &values[962].1),
            Err(TableError::OutOfOrder)
        );
    }

    #[test]
    fn a_follower_applies_only_the_new_difference() {
        let mut writer = Table::new(ID, Shape::KeyValue);
        let first = writer.next(&[put("a", "1"), put("b", "2")]).unwrap();
        writer.apply(key(0), &first).unwrap();
        let mut follower = writer.clone();
        let second = writer
            .next(&[put("c", "3"), Change::Delete(b"a".to_vec()), put("b", "4")])
            .unwrap();
        writer.apply(key(1), &second).unwrap();
        // It has the first value and takes the second alone.
        follower.apply(key(1), &second).unwrap();
        assert_eq!(follower, writer);
        assert_eq!(follower.get(b"a"), None);
        assert_eq!(follower.get(b"b"), Some(b"4".as_slice()));
        let all: Vec<_> = follower.scan(b"").map(|(k, _)| k.to_vec()).collect();
        assert_eq!(all, [b"b".to_vec(), b"c".to_vec()]);
        // The same difference twice is refused, and nothing moved.
        assert_eq!(follower.apply(key(1), &second), Err(TableError::OutOfOrder));
        assert_eq!(follower, writer);
    }

    #[test]
    fn a_shared_catalog_opens_for_each_member_grant() {
        let root = DataRoot::from_seed(&[3; 32]);
        let (tag, group) = (root.table_tag("photos"), root.table_key("photos"));
        assert_ne!(tag, root.table_tag("music"));
        assert_ne!(tag, public_tag("photos"));
        let people = [HpkeKeyPair::generate(), HpkeKeyPair::generate()];
        let mut members = Members::default();
        for person in &people {
            members.grant(&tag, &group, person.public_key()).unwrap();
        }
        let members = Members::decode(&members.encode()).unwrap();

        let mut writer = Table::new(ID, Shape::KeyValue);
        let mut sealed = Vec::new();
        for n in 0..3u64 {
            let value = writer
                .next(&[put(&format!("photo {n}"), "object")])
                .unwrap();
            writer.apply(key(n), &value).unwrap();
            sealed.push((
                key(n),
                seal_object(&value, &group, [n as u8 + 1; 32]).unwrap(),
            ));
        }
        for person in &people {
            let opened = members.open(&tag, person).unwrap();
            let mut table = Table::new(ID, Shape::KeyValue);
            for (object, bof) in &sealed {
                let mut meter = Meter::for_object(1 << 24);
                let value = open_sealed_object(bof, &opened, &mut meter).unwrap();
                table.apply(*object, &value).unwrap();
            }
            assert_eq!(table, writer);
        }
        let stranger = HpkeKeyPair::generate();
        assert!(matches!(
            members.open(&tag, &stranger),
            Err(TableError::NotShared)
        ));
        // A grant of one collection opens no other.
        assert!(members.open(&root.table_tag("music"), &people[0]).is_err());
    }

    #[test]
    fn a_value_has_one_spelling() {
        let mut table = Table::new(ID, Shape::KeyValue);
        let value = table.next(&[put("b", "2"), put("a", "1")]).unwrap();
        table.apply(key(0), &value).unwrap();
        let log = table.next(&[Change::Delete(b"a".to_vec())]).unwrap();
        let id = "09".repeat(32);
        let line = |rest: &str| format!("BUD-COLLECTION-1 {rest}").into_bytes();
        let whole = |body: &[u8]| [&line(&format!("{id} kv 0 whole -\n")), body].concat();
        for bad in [
            value[..value.len() - 1].to_vec(),
            [value.as_slice(), &[1]].concat(),
            line(&format!("{id} kv 00 whole -\n")),
            line(&format!("{id} kv 1 whole -\n")),
            line(&format!("{id} kv 0 log -\n")),
            line(&format!("{id} kv 0 whole - \n")),
            line(&format!("{id} rows 0 whole -\nno end")),
            line(&format!("{} kv 0 whole -\n", "0a".repeat(32))),
            Vec::new(),
            // A checkpoint holds no deletions, and keys ascend.
            whole(&[0, 1, b'a']),
            whole(&[1, 1, b'a', 0, 1, 1, b'a', 0]),
        ] {
            assert!(table.clone().apply(key(1), &bad).is_err());
        }
        assert!(table
            .clone()
            .apply(key(1), &whole(&[1, 1, b'a', 0]))
            .is_ok());
        // A copy kept beside the program is the same table.
        assert_eq!(Table::kept(ID, &table.keep()), Some(table.clone()));
        assert_eq!(Table::kept([8; 32], &table.keep()), None);
        table.apply(key(1), &log).unwrap();
        assert!(table.next(&[Change::Row(b"x".to_vec())]).is_err());
        assert!(Table::new(ID, Shape::Rows)
            .next(&[Change::Row(b"x\ny".to_vec())])
            .is_err());
    }
}
