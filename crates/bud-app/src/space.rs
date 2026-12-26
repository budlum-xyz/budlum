//! The space of one app.
//!
//! A record under two kilobytes travels in an envelope; what changes within
//! two seconds travels in one. A larger one is a file in a volume, and its
//! record names it. Once a day the small ones are written into a volume
//! too: an envelope is kept for thirty days only.
//!
//! Every record has one newest state, decided the same way on every device:
//! the higher count, then the higher device number.

use bud_call::tunnel::End;
use bud_call::CallError;
use bud_circle::circle::{Circle, CircleError, New};
use bud_circle::shelf::{Kit, ShelfError};
use bud_core::circle_book::Id;
use bud_core::hash::hash_fields_bytes as h;
use bud_core::mailbox::{BoxKey, DAY_SECS, KEPT_DAYS, LONGEST_ENVELOPE};
use bud_core::sealed_volume::Hash;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;

/// A record of this length or more is a file.
pub const SMALL: usize = 2_048;
/// Changes within this time leave together, milliseconds.
///
/// Convenience: `crates/bud-app/tests/app.rs` moves its clock by it.
pub const TOGETHER_MS: u64 = 2_000;
/// The longest name of a record.
pub const LONGEST_NAME: usize = 512;
/// The media type of the volume of small records.
const RECORDS_KIND: &str = "application/vnd.budlum.records";
/// The media type of a large record.
const LARGE_KIND: &str = "application/vnd.budlum.record";
/// What one envelope of records holds at most, with room for its frame.
const MOST: usize = LONGEST_ENVELOPE - 256;

/// Where envelopes wait: the mailboxes of the network, behind the line.
pub trait Post {
    /// Leaves an envelope under a tag.
    ///
    /// # Errors
    ///
    /// [`ShelfError`] when nobody took it.
    fn leave(&mut self, tag: &Hash, envelope: Vec<u8>) -> Result<(), ShelfError>;

    /// The envelopes under a tag.
    ///
    /// # Errors
    ///
    /// [`ShelfError`] when nobody answered.
    fn waiting(&mut self, tag: &Hash) -> Result<Vec<Vec<u8>>, ShelfError>;
}

/// Why a space could not do it.
#[derive(Debug, thiserror::Error)]
pub enum SpaceError {
    /// The circle.
    #[error(transparent)]
    Circle(#[from] CircleError),
    /// The mailboxes.
    #[error("the network: {0}")]
    Post(#[from] ShelfError),
    /// The live stream.
    #[error(transparent)]
    Live(#[from] CallError),
    /// A name that is empty or too long.
    #[error("a record's name has 1 to {LONGEST_NAME} bytes")]
    Name,
    /// An app that was given no space, or a wrong pass.
    #[error("no such space")]
    NoSpace,
}

/// What a record holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Held {
    #[serde(with = "hex_bytes")]
    Small(Vec<u8>),
    Large(Id),
    Gone,
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        hex::decode(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// A record's newest state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    count: u64,
    device: u32,
    held: Held,
}

impl Record {
    const fn rank(&self) -> (u64, u32) {
        (self.count, self.device)
    }
}

/// One change, as `watch` tells it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// Its place in this device's order: ask for what comes after it.
    pub at: u64,
    /// The record.
    pub name: String,
    /// Whether it is there now.
    pub there: bool,
}

/// The space of one app on this device.
#[derive(Serialize, Deserialize)]
struct Kept {
    records: BTreeMap<String, Record>,
    /// Changed here and not sent yet.
    unsent: BTreeSet<String>,
    count: u64,
    /// The last day whose envelopes were read.
    day: u64,
    /// When the small records were last written into a volume, in seconds.
    written: u64,
    /// Whether they changed since.
    changed: bool,
}

/// The space of one app.
pub struct Space {
    circle: Circle,
    kept: Kept,
    /// When the first unsent change was made, milliseconds.
    since: Option<u64>,
    /// Record to the place of its last change.
    order: BTreeMap<u64, String>,
    at: u64,
    read: BTreeSet<Id>,
}

impl Space {
    /// The space whose circle is `circle`: founded for the app, or joined.
    #[must_use]
    pub fn new(circle: Circle) -> Self {
        Self {
            circle,
            kept: Kept {
                records: BTreeMap::new(),
                unsent: BTreeSet::new(),
                count: 0,
                day: 0,
                written: 0,
                changed: false,
            },
            since: None,
            order: BTreeMap::new(),
            at: 0,
            read: BTreeSet::new(),
        }
    }

    /// The circle its devices are in.
    pub const fn circle(&mut self) -> &mut Circle {
        &mut self.circle
    }

    /// Everything the device keeps, sealed under its own key.
    ///
    /// # Errors
    ///
    /// [`CircleError::State`].
    pub fn save(&self, device_key: &Hash) -> Result<(Vec<u8>, Vec<u8>), CircleError> {
        let records = serde_json::to_vec(&self.kept)
            .map_err(|_| CircleError::State("the app's records".into()))?;
        let key = BoxKey(h(&[b"BDLM_APP_STATE_V1", device_key]));
        // The records are as long as an app makes them: pieces of an
        // envelope each, all sealed alike.
        let mut out = Vec::new();
        for piece in records.chunks(MOST) {
            out.extend(
                key.seal(0, piece)
                    .map_err(|_| CircleError::State("the app's records".into()))?,
            );
        }
        Ok((self.circle.save(device_key)?, out))
    }

    /// The space [`Self::save`] kept.
    ///
    /// # Errors
    ///
    /// [`CircleError::State`] for another key or changed bytes.
    pub fn load(device_key: &Hash, circle: &[u8], records: &[u8]) -> Result<Self, CircleError> {
        let mut space = Self::new(Circle::load(device_key, circle)?);
        let key = BoxKey(h(&[b"BDLM_APP_STATE_V1", device_key]));
        let mut bytes = Vec::new();
        let mut rest = records;
        while !rest.is_empty() {
            // All but the last are of the largest length.
            let len = rest.len().min(LONGEST_ENVELOPE);
            let (piece, tail) = rest
                .split_at_checked(len)
                .ok_or(CircleError::State("the app's records".into()))?;
            bytes.extend(
                key.open(0, piece)
                    .map_err(|_| CircleError::State("the app's records".into()))?,
            );
            rest = tail;
        }
        space.kept = serde_json::from_slice(&bytes)
            .map_err(|_| CircleError::State("the app's records".into()))?;
        let names: Vec<String> = space.kept.records.keys().cloned().collect();
        for name in names {
            space.moved(&name);
        }
        Ok(space)
    }

    fn moved(&mut self, name: &str) {
        self.order.retain(|_, n| n != name);
        self.at = self.at.saturating_add(1);
        self.order.insert(self.at, name.to_owned());
    }

    fn change(&mut self, name: &str, held: Held, now_ms: u64) {
        self.kept.count = self.kept.count.saturating_add(1);
        let record = Record {
            count: self.kept.count,
            device: self.circle.device(),
            held,
        };
        self.kept.records.insert(name.to_owned(), record);
        self.kept.unsent.insert(name.to_owned());
        self.kept.changed = true;
        self.since.get_or_insert(now_ms);
        self.moved(name);
    }

    /// Writes a record.
    ///
    /// # Errors
    ///
    /// [`SpaceError::Name`]; [`SpaceError::Circle`] for a large one that
    /// could not be taken in.
    pub fn put(
        &mut self,
        kit: &mut Kit<'_>,
        name: &str,
        value: Vec<u8>,
        now_ms: u64,
    ) -> Result<(), SpaceError> {
        if name.is_empty() || name.len() > LONGEST_NAME {
            return Err(SpaceError::Name);
        }
        let before = match self.kept.records.get(name).map(|r| &r.held) {
            Some(Held::Large(version)) => Some(*version),
            _ => None,
        };
        let held = if value.len() < SMALL {
            if let Some(version) = before {
                self.drop_large(version, kit.now)?;
            }
            Held::Small(value)
        } else {
            let new = New {
                name: name.to_owned(),
                kind: LARGE_KIND.to_owned(),
                time: kit.now,
                over: before.into_iter().collect(),
            };
            Held::Large(self.circle.add(kit, new, value)?)
        };
        self.change(name, held, now_ms);
        Ok(())
    }

    fn drop_large(&mut self, version: Id, now: u64) -> Result<(), CircleError> {
        match self.circle.delete(&[version], now) {
            // Another device's, in a space shared with somebody: its own
            // device lets go of it.
            Ok(()) | Err(CircleError::NotYours | CircleError::Unknown | CircleError::Deleted) => {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Takes a record away.
    ///
    /// # Errors
    ///
    /// [`SpaceError::Circle`].
    pub fn remove(&mut self, name: &str, now_ms: u64) -> Result<(), SpaceError> {
        match self.kept.records.get(name).map(|r| r.held.clone()) {
            None | Some(Held::Gone) => return Ok(()),
            Some(Held::Large(version)) => self.drop_large(version, now_ms / 1_000)?,
            Some(Held::Small(_)) => {}
        }
        self.change(name, Held::Gone, now_ms);
        Ok(())
    }

    /// A record; `None` when there is none.
    ///
    /// # Errors
    ///
    /// [`SpaceError::Circle`] for a large one that is not here yet.
    pub fn get(&mut self, kit: &mut Kit<'_>, name: &str) -> Result<Option<Vec<u8>>, SpaceError> {
        match self.kept.records.get(name).map(|r| r.held.clone()) {
            None | Some(Held::Gone) => Ok(None),
            Some(Held::Small(value)) => Ok(Some(value)),
            Some(Held::Large(version)) => Ok(Some(self.circle.read(kit, &version)?)),
        }
    }

    /// The names that begin with `prefix`.
    pub fn list<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = &'a str> {
        self.kept
            .records
            .range(prefix.to_owned()..)
            .take_while(move |(name, _)| name.starts_with(prefix))
            .filter(|(_, r)| r.held != Held::Gone)
            .map(|(name, _)| name.as_str())
    }

    /// What changed after the place `after`, here or elsewhere, among the
    /// records that begin with `prefix`. A record that changed twice is told
    /// once.
    #[must_use]
    pub fn watch(&self, prefix: &str, after: u64) -> Vec<Change> {
        self.order
            .range(after.saturating_add(1)..)
            .filter(|(_, name)| name.starts_with(prefix))
            .map(|(at, name)| Change {
                at: *at,
                name: name.clone(),
                there: self
                    .kept
                    .records
                    .get(name)
                    .is_some_and(|r| r.held != Held::Gone),
            })
            .collect()
    }

    /// The app's live line to its other devices, for what is not kept: each
    /// piece is sealed as a packet of a call is.
    ///
    /// # Errors
    ///
    /// [`SpaceError::NoSpace`] when this device was taken out.
    pub fn stream(&self) -> Result<End, SpaceError> {
        let key = self.circle.call_key().ok_or(SpaceError::NoSpace)?;
        let secret = bud_call::talk::CallSecret::new(&key, b"bud app stream 1");
        let seat = self
            .circle
            .seat(self.circle.device())
            .ok_or(SpaceError::NoSpace)?;
        Ok(End::new(secret, seat))
    }

    /// The boxes of this epoch and of the one before: a device that has not
    /// seen the last change of the members still writes to the older.
    fn boxes(&self) -> Vec<BoxKey> {
        self.circle.boxes(b"BDLM_APP_BOX_V1")
    }

    /// Sends what waited two seconds, in as few envelopes as hold it, and
    /// says how many. Once a day the small records go into a volume.
    ///
    /// # Errors
    ///
    /// [`SpaceError`]; what was not sent still waits.
    pub fn tick(
        &mut self,
        kit: &mut Kit<'_>,
        post: &mut dyn Post,
        now_ms: u64,
    ) -> Result<usize, SpaceError> {
        let mut sent = 0usize;
        let due = self
            .since
            .is_some_and(|since| now_ms.saturating_sub(since) >= TOGETHER_MS);
        // A space that was loaded with something unsent sends it now.
        if due || (self.since.is_none() && !self.kept.unsent.is_empty()) {
            let day = kit.now / DAY_SECS;
            let key = self.boxes().into_iter().next().ok_or(SpaceError::NoSpace)?;
            while !self.kept.unsent.is_empty() {
                let (names, message) = self.letter();
                let envelope = key
                    .seal(day, &message)
                    .map_err(|e| ShelfError(e.to_string()))?;
                post.leave(&key.tag(day), envelope)?;
                for name in names {
                    self.kept.unsent.remove(&name);
                }
                sent = sent.saturating_add(1);
            }
            self.since = None;
        }
        if self.kept.changed && kit.now.saturating_sub(self.kept.written) >= DAY_SECS {
            self.write(kit)?;
        }
        self.circle.tick(kit)?;
        Ok(sent)
    }

    /// The first unsent records that fit into one envelope.
    fn letter(&self) -> (Vec<String>, Vec<u8>) {
        let mut names = Vec::new();
        let mut message = b"[".to_vec();
        for name in &self.kept.unsent {
            let Some(record) = self.kept.records.get(name) else {
                names.push(name.clone());
                continue;
            };
            let Ok(line) = serde_json::to_vec(&(name, record)) else {
                continue;
            };
            if message.len() + line.len() + 2 > MOST && message.len() > 1 {
                break;
            }
            if message.len() > 1 {
                message.push(b',');
            }
            message.extend(line);
            names.push(name.clone());
        }
        message.push(b']');
        (names, message)
    }

    /// Writes the small records into a volume, over the ones before.
    fn write(&mut self, kit: &mut Kit<'_>) -> Result<(), SpaceError> {
        let me = self.circle.device();
        let over: Vec<Id> = self
            .circle
            .files()
            .standing()
            .filter(|row| row.version.kind == RECORDS_KIND && row.device == me)
            .map(|row| row.version.version)
            .collect();
        let all: Vec<(&String, &Record)> = self.kept.records.iter().collect();
        let body =
            serde_json::to_vec(&all).map_err(|_| CircleError::State("the app's records".into()))?;
        let new = New {
            name: "records".into(),
            kind: RECORDS_KIND.into(),
            time: kit.now,
            over: Vec::new(),
        };
        let version = self.circle.add(kit, new, body)?;
        self.read.insert(version);
        if !over.is_empty() {
            self.circle.delete(&over, kit.now)?;
        }
        self.kept.written = kit.now;
        self.kept.changed = false;
        Ok(())
    }

    /// Takes in what the app's other devices wrote. Returns the changes.
    ///
    /// # Errors
    ///
    /// [`SpaceError`].
    pub fn refresh(&mut self, kit: &mut Kit<'_>, post: &mut dyn Post) -> Result<usize, SpaceError> {
        let before = self.at;
        self.circle.sync(kit)?;
        let written: Vec<Id> = self
            .circle
            .files()
            .standing()
            .filter(|row| row.version.kind == RECORDS_KIND)
            .map(|row| row.version.version)
            .filter(|version| !self.read.contains(version))
            .collect();
        for version in written {
            let body = self.circle.read(kit, &version)?;
            self.take(&body);
            self.read.insert(version);
        }
        let today = kit.now / DAY_SECS;
        // Yesterday's once more: an envelope of its last minute may have
        // come after it was read.
        let first = self
            .kept
            .day
            .saturating_sub(1)
            .max(today.saturating_sub(KEPT_DAYS));
        for key in self.boxes() {
            for day in first..=today {
                for envelope in post.waiting(&key.tag(day))? {
                    // Anybody can leave bytes under a tag they saw.
                    if let Ok(message) = key.open(day, &envelope) {
                        self.take(&message);
                    }
                }
            }
        }
        self.kept.day = today;
        Ok(usize::try_from(self.at.saturating_sub(before)).unwrap_or(usize::MAX))
    }

    fn take(&mut self, body: &[u8]) {
        let Ok(all) = serde_json::from_slice::<Vec<(String, Record)>>(body) else {
            return;
        };
        for (name, record) in all {
            if name.is_empty() || name.len() > LONGEST_NAME {
                continue;
            }
            let newer = self
                .kept
                .records
                .get(&name)
                .is_none_or(|old| record.rank() > old.rank());
            if newer {
                // A count near its end would leave no higher one.
                if record.count > u64::MAX / 2 {
                    continue;
                }
                self.kept.count = self.kept.count.max(record.count);
                self.kept.records.insert(name.clone(), record);
                self.kept.unsent.remove(&name);
                self.kept.changed = true;
                self.moved(&name);
            }
        }
    }
}

/// What an app was given: its name and the pass it shows with every ask.
pub struct Given {
    /// The app.
    pub app: String,
    /// The pass. It is shown once.
    pub pass: String,
}

/// The spaces of this device's apps.
#[derive(Default)]
pub struct Apps {
    spaces: BTreeMap<String, (Hash, Space)>,
}

fn pass_digest(pass: &str) -> Hash {
    h(&[b"BDLM_APP_PASS_V1", pass.as_bytes()])
}

impl Apps {
    /// Gives `app` a space. The person said yes to it.
    ///
    /// # Errors
    ///
    /// [`SpaceError::Name`] when an app of that name has one.
    pub fn give(&mut self, app: &str, space: Space) -> Result<Given, SpaceError> {
        if app.is_empty() || app.len() > 64 || self.spaces.contains_key(app) {
            return Err(SpaceError::Name);
        }
        let secret: [u8; 32] = rand::random();
        let pass = hex::encode(secret);
        self.spaces
            .insert(app.to_owned(), (pass_digest(&pass), space));
        Ok(Given {
            app: app.to_owned(),
            pass,
        })
    }

    /// Puts a space back that was kept with the digest of its pass.
    pub fn keep(&mut self, app: &str, pass: Hash, space: Space) {
        self.spaces.insert(app.to_owned(), (pass, space));
    }

    /// Every app, the digest of its pass and its space.
    pub fn all(&mut self) -> impl Iterator<Item = (&str, &Hash, &mut Space)> {
        self.spaces
            .iter_mut()
            .map(|(app, (pass, space))| (app.as_str(), &*pass, space))
    }

    /// The space of the app that shows `pass`. Every space is compared, so
    /// the time says nothing.
    ///
    /// # Errors
    ///
    /// [`SpaceError::NoSpace`].
    pub fn space(&mut self, pass: &str) -> Result<&mut Space, SpaceError> {
        let digest = pass_digest(pass);
        let mut found = None;
        for (known, space) in self.spaces.values_mut() {
            if bool::from(known.ct_eq(&digest)) {
                found = Some(space);
            }
        }
        found.ok_or(SpaceError::NoSpace)
    }
}
