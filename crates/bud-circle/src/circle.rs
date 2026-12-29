//! A circle on one of its devices: the tree, the keys of its epochs, its
//! journal and its volumes.
//!
//! Nothing outside tells that a circle is there. Every record goes into a
//! volume under a tag the epoch's name key gives, and the network's own rule
//! puts them in order: the first who writes a tag has it. Number 0 of an
//! epoch is the record that ends it, so of two changes at once one is made
//! and the other device looks at the new epoch and asks again.
//!
//! What a device writes goes through [`Circle::flush`]; what the others wrote
//! comes with [`Circle::sync`]; [`Circle::tidy`] joins small volumes, empties
//! the ones with deleted files and forgets their keys.

use crate::shelf::{Found, Kit, Put, ShelfError, Standing};
use crate::tree::{Applied, Change, EpochSecrets, Joiner, Tree, TreeError};
use bud_core::circle_book::{
    CircleOp, Fate, Files, Hands, Holder, Id, PartAt, Place, Version, VolumeAt, DAY, FORGET_DAYS,
};
use bud_core::content_id::{ContentId, ContentKey};
use bud_core::hash::hash_fields_bytes;
use bud_core::mailbox::BoxKey;
use bud_core::sealed_volume::{
    birth_proof, circle_tag, decode_items, encode_items, item_kind, open, seal, BirthProof, Class,
    Frame, Hash, Item, RefKind, VolumeKeys, VolumeRefusal, CODEC_FILM, SLOTS,
};
use bud_core::wallet_data::{Catalog, CatalogOp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::slice;
use zeroize::Zeroizing;

/// The circles that stop taking in what others wrote after a year away.
///
/// Convenience: `crates/bud-circle/tests/circle.rs` moves its clock by it.
pub const AWAY_SECS: u64 = 365 * DAY;
/// A finished volume leaves within six hours, at a moment nobody can tell.
///
/// Convenience: `crates/bud-circle/tests/circle.rs` moves its clock by it.
pub const DELAY_SECS: u64 = 6 * 3_600;
/// So many volumes of a class are written as one of the next.
const JOIN: usize = 8;
/// A volume is renewed within this time before its end.
///
/// Convenience: the window `renewal_is_due` draws from.
pub const RENEW_SECS: u64 = 30 * DAY;
/// So many empty tags in a row end an epoch for a device that reads it from
/// its start.
///
/// Convenience: `crates/bud-circle/tests/circle.rs` counts with it.
pub const LAST_TAGS: u32 = 1_024;
/// The volumes one body leans on.
const MAX_LEANS: usize = 3;
/// How far a chain of leaning volumes goes.
const MAX_DEPTH: usize = 6;
/// A device that was away longer than this may find holes where volumes
/// were joined and let go.
const HOLES_AFTER: u64 = 60 * DAY;

/// Why a circle could not do it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CircleError {
    /// The network.
    #[error("the network: {0}")]
    Shelf(#[from] ShelfError),
    /// The key tree.
    #[error(transparent)]
    Tree(#[from] TreeError),
    /// A volume did not open.
    #[error("a volume: {0}")]
    Volume(#[from] VolumeRefusal),
    /// The device was taken out of the circle.
    #[error("this device is not in the circle any more")]
    Out,
    /// The device was away too long.
    #[error("this device was away too long and is invited again")]
    Away,
    /// No such version.
    #[error("the circle has no such file")]
    Unknown,
    /// Only the device that added a file takes it away.
    #[error("only the device that added it does that")]
    NotYours,
    /// The content is deleted, or its key is forgotten.
    #[error("the content is deleted")]
    Deleted,
    /// The bytes are not those the journal names.
    #[error("the content is not what the journal names")]
    Content,
    /// The QR video does not play here.
    #[error("the content does not play: {0}")]
    Machine(String),
    /// What is kept on the device is not a circle.
    #[error("the kept state is not a circle: {0}")]
    State(String),
}

/// What the private part of an NFT says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemMeta {
    /// The version it is.
    pub version: Id,
    /// Its name.
    pub name: String,
    /// Its media type.
    pub kind: String,
    /// When it was changed, in seconds.
    pub time: u64,
}

/// One epoch of the circle as this device knows it.
#[derive(Clone, Serialize, Deserialize)]
struct Epoch {
    epoch: u64,
    keys: VolumeKeys,
    name: Zeroizing<Hash>,
    call: Zeroizing<Hash>,
    /// The next number to look at.
    next: u32,
    /// The record that ended it was taken in.
    ended: bool,
}

impl Epoch {
    fn new(s: &EpochSecrets) -> Self {
        Self {
            epoch: s.epoch,
            keys: VolumeKeys::new(&s.archive),
            name: s.name.clone(),
            call: s.call.clone(),
            next: 1,
            ended: false,
        }
    }
}

/// A volume the device knows of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Volume {
    at: VolumeAt,
    standing: Standing,
    /// The device that wrote it, when it carries a journal.
    writer: Option<u32>,
    /// The rows it carries.
    rows: Vec<(u32, u64)>,
    /// The volumes and the public objects its body leans on.
    refs: Vec<(u8, Hash)>,
}

/// A record of the members, kept on the network until every device has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    epoch: u64,
    standing: Standing,
    written: u64,
    mine: bool,
}

/// A file that waits for its volume.
#[derive(Clone, Serialize, Deserialize)]
struct Staged {
    version: Version,
    /// The device added it before: only its bytes move.
    moves: bool,
    owner: Hash,
    owner_blind: [u8; 16],
    salt: [u8; 16],
    meta: Vec<u8>,
    #[serde(with = "b64")]
    body: Vec<u8>,
}

/// The journal of one volume.
#[derive(Serialize, Deserialize)]
struct Journal {
    writer: u32,
    /// The rows, each with its place in its device's log.
    rows: Vec<(u32, u64, CatalogOp)>,
}

/// A file to put into a circle.
#[derive(Debug, Clone, Default)]
pub struct New {
    /// Its path in the archive.
    pub name: String,
    /// Its media type.
    pub kind: String,
    /// When it was changed, in seconds.
    pub time: u64,
    /// The versions it replaces; none for a new file.
    pub over: Vec<Id>,
}

/// What a sync brought.
///
/// Convenience: what `Circle::sync` returns; `crates/bud-home/src/home.rs`
/// calls it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct News {
    /// Volumes read.
    pub volumes: usize,
    /// Epochs begun.
    pub epochs: usize,
}

/// What lets a device into a circle. It goes sealed to that device alone.
#[derive(Serialize, Deserialize)]
struct Invitation {
    welcome: Vec<u8>,
    personal: bool,
    called: String,
    earlier: Vec<Epoch>,
}

/// The keys of an epoch as they go into the recovery box.
#[derive(Clone, Serialize, Deserialize)]
pub struct EpochKeys {
    /// The circle.
    pub circle: Hash,
    /// Whether it is the person's own.
    pub personal: bool,
    /// What the person calls it.
    pub called: String,
    epoch: Epoch,
}

impl EpochKeys {
    /// The epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch.epoch
    }
}

/// A circle, as one device keeps it.
pub struct Circle {
    /// `None` for a circle read with the keys of a recovery box.
    tree: Option<Tree>,
    kept: Kept,
    /// Opened volumes, newest last; only in memory.
    open: Vec<(Hash, Vec<u8>)>,
}

#[derive(Serialize, Deserialize)]
struct Kept {
    circle: Hash,
    personal: bool,
    called: String,
    device: u32,
    epochs: Vec<Epoch>,
    /// Every row by its device and its place in the device's log.
    book: BTreeMap<u32, BTreeMap<u64, CatalogOp>>,
    /// The rows no volume carries yet.
    unsaid: BTreeSet<(u32, u64)>,
    volumes: Vec<Volume>,
    records: Vec<Record>,
    staged: Vec<Staged>,
    /// When the staged files leave.
    due: Option<u64>,
    /// The newest epoch each device wrote in.
    seen: BTreeMap<u32, u64>,
    synced: u64,
    /// The signing key of every device this one has seen in the circle.
    signers: BTreeMap<u32, Vec<u8>>,
    /// What this device draws the days of its renewals with.
    #[serde(default = "rand::random")]
    dice: Hash,
    out: bool,
}

mod b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        hex::decode(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// The opened volumes a device keeps in memory.
const OPEN: usize = 4;

const STATE_TAG: &[u8] = b"BDLM_CIRCLE_STATE_V1";
const RENEWAL_TAG: &[u8] = b"BDLM_CIRCLE_RENEWAL_V1";
const JOURNAL_TAG: &[u8] = b"BDLM_CIRCLE_JOURNAL_V1";
/// The bytes of files one volume is filled with, before they are coded.
const ROOM: usize = Class::M.inner_len() - (1 << 16);
/// The bytes of rows one volume carries.
const MAX_ROWS_BYTES: usize = 4 << 20;

impl Circle {
    // ------------------------------------------------------------ members

    /// A circle with this device alone. A personal one takes the wallet's
    /// catalog as the start of its journal.
    ///
    /// # Errors
    ///
    /// [`CircleError::Tree`].
    pub fn found(
        personal: bool,
        called: &str,
        catalog: &Catalog,
        now: u64,
    ) -> Result<Self, CircleError> {
        let (tree, device) = Tree::found()?;
        let mut kept = Kept {
            circle: *tree.circle(),
            personal,
            called: called.to_owned(),
            device,
            epochs: vec![Epoch::new(&tree.secrets()?)],
            book: BTreeMap::new(),
            unsaid: BTreeSet::new(),
            volumes: Vec::new(),
            records: Vec::new(),
            staged: Vec::new(),
            due: None,
            seen: BTreeMap::new(),
            synced: now,
            signers: tree.signers(),
            dice: rand::random(),
            out: false,
        };
        for (device, log) in &catalog.logs {
            for (at, op) in (0u64..).zip(log) {
                kept.book.entry(*device).or_default().insert(at, op.clone());
                kept.unsaid.insert((*device, at));
            }
        }
        Ok(Self {
            tree: Some(tree),
            kept,
            open: Vec::new(),
        })
    }

    /// A circle read with the keys of a recovery box: every file is there
    /// and nothing can be written.
    #[must_use]
    pub fn recovered(mut keys: Vec<EpochKeys>, now: u64) -> Option<Self> {
        keys.sort_by_key(EpochKeys::epoch);
        let first = keys.first()?;
        let (circle, personal, called) = (first.circle, first.personal, first.called.clone());
        if keys.iter().any(|k| k.circle != circle) {
            return None;
        }
        Some(Self {
            tree: None,
            kept: Kept {
                circle,
                personal,
                called,
                device: 0,
                epochs: keys.into_iter().map(|k| k.epoch).collect(),
                book: BTreeMap::new(),
                unsaid: BTreeSet::new(),
                volumes: Vec::new(),
                records: Vec::new(),
                staged: Vec::new(),
                due: None,
                seen: BTreeMap::new(),
                // Reads every epoch from its start, across the holes.
                synced: now.saturating_sub(HOLES_AFTER),
                signers: BTreeMap::new(),
                dice: rand::random(),
                out: false,
            },
            open: Vec::new(),
        })
    }

    /// Enters a circle with what an inviting device sent.
    ///
    /// # Errors
    ///
    /// [`CircleError::Tree`] for an invitation that is not for this device.
    pub fn join(joiner: Joiner, invitation: &[u8], now: u64) -> Result<Self, CircleError> {
        let invitation: Invitation =
            serde_json::from_slice(invitation).map_err(|e| CircleError::State(e.to_string()))?;
        let device = joiner.device;
        let tree = joiner.enter(&invitation.welcome)?;
        let mut epochs = invitation.earlier;
        for epoch in &mut epochs {
            epoch.next = 1;
            epoch.ended = true;
        }
        let history = !epochs.is_empty();
        epochs.push(Epoch::new(&tree.secrets()?));
        Ok(Self {
            kept: Kept {
                circle: *tree.circle(),
                personal: invitation.personal,
                called: invitation.called,
                device,
                epochs,
                book: BTreeMap::new(),
                unsaid: BTreeSet::new(),
                volumes: Vec::new(),
                records: Vec::new(),
                staged: Vec::new(),
                due: None,
                seen: BTreeMap::new(),
                synced: if history {
                    now.saturating_sub(HOLES_AFTER)
                } else {
                    now
                },
                signers: tree.signers(),
                dice: rand::random(),
                out: false,
            },
            tree: Some(tree),
            open: Vec::new(),
        })
    }

    /// The circle's name. It never leaves the circle.
    #[must_use]
    pub const fn id(&self) -> &Hash {
        &self.kept.circle
    }

    /// What the person calls it.
    #[must_use]
    pub fn called(&self) -> &str {
        &self.kept.called
    }

    /// Whether its devices are one person's.
    #[must_use]
    pub const fn is_personal(&self) -> bool {
        self.kept.personal
    }

    /// This device's number in it.
    #[must_use]
    pub const fn device(&self) -> u32 {
        self.kept.device
    }

    /// The epoch it is in.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.kept.epochs.last().map_or(0, |e| e.epoch)
    }

    /// The devices in it.
    #[must_use]
    pub fn devices(&self) -> Vec<u32> {
        self.tree.as_ref().map(Tree::devices).unwrap_or_default()
    }

    /// The place of `device` among the members of this epoch, which every one
    /// of them counts alike: where it sits in a call. It holds as long as
    /// [`Self::call_key`] does; a device's own number is longer than a unit
    /// on the line has room for.
    #[must_use]
    pub fn seat(&self, device: u32) -> Option<u16> {
        let place = self.devices().iter().position(|d| *d == device)?;
        u16::try_from(place).ok()
    }

    /// The key of the calls of this epoch.
    #[must_use]
    pub fn call_key(&self) -> Option<Zeroizing<Hash>> {
        self.kept.epochs.last().map(|e| e.call.clone())
    }

    /// The mailboxes of the circle for one purpose, a tag of its own: that
    /// of this epoch, and that of the one before for a device that has not
    /// seen the last change of the members.
    #[must_use]
    pub fn boxes(&self, purpose: &[u8]) -> Vec<BoxKey> {
        self.kept
            .epochs
            .iter()
            .rev()
            .take(2)
            .map(|e| BoxKey(hash_fields_bytes(&[purpose, &*e.name])))
            .collect()
    }

    /// The keys of every epoch, for the recovery box.
    #[must_use]
    pub fn epoch_keys(&self) -> Vec<EpochKeys> {
        self.kept
            .epochs
            .iter()
            .map(|epoch| EpochKeys {
                circle: self.kept.circle,
                personal: self.kept.personal,
                called: self.kept.called.clone(),
                // Whoever opens these keys has read nothing yet.
                epoch: Epoch {
                    next: 1,
                    ended: false,
                    ..epoch.clone()
                },
            })
            .collect()
    }

    /// Changes the members: one record, in the volume of number 0. When
    /// another device was first, its record is taken in and the change is
    /// asked again. Returns what each new device needs to enter; `history`
    /// gives them the epochs before as well.
    ///
    /// # Errors
    ///
    /// [`CircleError`]; the circle is then as it was.
    pub fn change(
        &mut self,
        kit: &mut Kit<'_>,
        change: &Change,
        history: bool,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, CircleError> {
        self.sync(kit)?;
        loop {
            // A device that is gone already asks for nothing.
            let here = self.devices();
            let mut change = change.clone();
            let asked = change.remove.len();
            change.remove.retain(|d| here.contains(d));
            if asked > 0 && change.remove.is_empty() && change.add.is_empty() {
                return Ok(None);
            }
            let tree = self.tree.as_mut().ok_or(CircleError::Out)?;
            // A change that was cut off did not stand, or the sync took it in.
            tree.withdraw()?;
            let proposed = tree.propose(&change)?;
            let epoch = tree.epoch();
            let put = self.put_record(kit, epoch, &proposed.commit);
            let tree = self.tree.as_mut().ok_or(CircleError::Out)?;
            match put {
                Ok(Put::Stands(standing)) => {
                    let earlier = if history {
                        self.kept.epochs.clone()
                    } else {
                        Vec::new()
                    };
                    tree.settle()?;
                    let secrets = tree.secrets()?;
                    self.begin(&secrets);
                    self.kept.records.push(Record {
                        epoch,
                        standing,
                        written: kit.now,
                        mine: true,
                    });
                    return proposed
                        .welcome
                        .map(|welcome| {
                            serde_json::to_vec(&Invitation {
                                welcome,
                                personal: self.kept.personal,
                                called: self.kept.called.clone(),
                                earlier,
                            })
                            .map(Zeroizing::new)
                            .map_err(|e| CircleError::State(e.to_string()))
                        })
                        .transpose();
                }
                Ok(Put::Taken) => {
                    tree.withdraw()?;
                    self.sync(kit)?;
                }
                // Nobody knows whether it stands: the pending change stays,
                // and the next sync finds out.
                Err(e) => return Err(e),
            }
        }
    }

    /// Lets devices in.
    ///
    /// # Errors
    ///
    /// [`CircleError`].
    pub fn invite(
        &mut self,
        kit: &mut Kit<'_>,
        packages: Vec<Vec<u8>>,
        history: bool,
    ) -> Result<Zeroizing<Vec<u8>>, CircleError> {
        let change = Change {
            add: packages,
            remove: Vec::new(),
        };
        self.change(kit, &change, history)?
            .ok_or_else(|| CircleError::State("nobody was invited".into()))
    }

    /// Takes devices out: they open no volume of the epochs to come.
    ///
    /// # Errors
    ///
    /// [`CircleError`].
    pub fn remove(&mut self, kit: &mut Kit<'_>, devices: Vec<u32>) -> Result<(), CircleError> {
        let change = Change {
            add: Vec::new(),
            remove: devices,
        };
        self.change(kit, &change, false).map(|_| ())
    }

    /// Writes what this device looks after and stands in earlier epochs into
    /// volumes of this one, under keys a device that was taken out never had.
    /// The old volumes are not renewed. Two things stay as they are: what the
    /// device took out has read before, and, among people, who joined later
    /// reads what is written again here. Returns how many volumes were let go.
    ///
    /// # Errors
    ///
    /// [`CircleError`].
    pub fn seal_again(&mut self, kit: &mut Kit<'_>) -> Result<usize, CircleError> {
        self.sync(kit)?;
        let mut count = 0_usize;
        while let Some(group) = self.oldest_group() {
            count = count.saturating_add(group.len());
            self.rewrite(kit, self.epoch(), &group, 2 * Class::L.inner_len())?;
        }
        Ok(count)
    }

    /// The oldest volume of an earlier epoch this device looks after, and
    /// every other one that holds a part of what lies in it. The oldest goes
    /// first, so that what leaned on it leans on its new place.
    fn oldest_group(&self) -> Option<Vec<VolumeAt>> {
        let files = self.files();
        let mut group: BTreeSet<VolumeAt> = self
            .kept
            .volumes
            .iter()
            .filter(|v| {
                v.at.epoch < self.epoch()
                    && !files.forgetting.contains_key(&v.at)
                    && self
                        .writer(&files, v)
                        .is_some_and(|device| self.looks_after(device))
            })
            .map(|v| v.at)
            .min()
            .into_iter()
            .collect();
        loop {
            let whole: BTreeSet<VolumeAt> = group
                .iter()
                .flat_map(|at| files.held(*at))
                .flat_map(|row| row.version.at.volumes())
                .chain(group.iter().copied())
                .collect();
            if whole.len() == group.len() {
                break;
            }
            group = whole;
        }
        (!group.is_empty()).then(|| group.into_iter().collect())
    }

    /// Asks to leave: another device takes this one out.
    pub fn leave(&mut self, now: u64) {
        self.say(CircleOp::Leaving { when: now });
    }

    /// Takes out the devices that asked to leave.
    ///
    /// # Errors
    ///
    /// [`CircleError`].
    pub fn let_go(&mut self, kit: &mut Kit<'_>) -> Result<usize, CircleError> {
        let here = self.devices();
        let leaving: Vec<u32> = self
            .files()
            .leaving
            .into_iter()
            .filter(|d| here.contains(d) && *d != self.kept.device)
            .collect();
        let count = leaving.len();
        if count > 0 {
            self.remove(kit, leaving)?;
        }
        Ok(count)
    }

    fn put_record(&self, kit: &mut Kit<'_>, epoch: u64, commit: &[u8]) -> Result<Put, CircleError> {
        let at = self.epoch_at(epoch)?;
        let item = plain_item(item_kind::COMMIT, commit.to_vec());
        let frame = Frame {
            volume_no: 0,
            blind: rand::random(),
            refs: Vec::new(),
            codec: 0,
            raw_len: 0,
            payload: Vec::new(),
        };
        let (volume, meta) = sealed(frame, &[item], None, &key_of(at, 0)?, Class::S)?;
        Ok(kit.shelf.put(&circle_tag(&at.name, 0), &meta, &volume)?)
    }

    fn begin(&mut self, secrets: &EpochSecrets) {
        if let Some(last) = self.kept.epochs.last_mut() {
            last.ended = true;
        }
        self.kept.epochs.push(Epoch::new(secrets));
        if let Some(tree) = &self.tree {
            self.kept.signers.extend(tree.signers());
        }
    }

    fn epoch_at(&self, epoch: u64) -> Result<&Epoch, CircleError> {
        self.kept
            .epochs
            .iter()
            .find(|e| e.epoch == epoch)
            .ok_or(CircleError::Deleted)
    }

    // ------------------------------------------------------------ journal

    /// The journal as a catalog: every device's own log.
    #[must_use]
    pub fn catalog(&self) -> Catalog {
        let mut catalog = Catalog::new();
        for (device, log) in &self.kept.book {
            catalog
                .logs
                .insert(*device, log.values().cloned().collect());
        }
        catalog
    }

    /// The files of the circle.
    #[must_use]
    pub fn files(&self) -> Files {
        Files::of(&self.catalog(), self.hands())
    }

    const fn hands(&self) -> Hands {
        if self.kept.personal {
            Hands::Any
        } else {
            Hands::Own
        }
    }

    /// Writes a row into this device's log.
    pub fn say(&mut self, op: CircleOp) {
        let device = self.kept.device;
        let log = self.kept.book.entry(device).or_default();
        let at = log
            .last_key_value()
            .map_or(0, |(at, _)| at.saturating_add(1));
        log.insert(at, CatalogOp::Circle(op));
        self.kept.unsaid.insert((device, at));
    }

    /// Puts files into the bin.
    ///
    /// # Errors
    ///
    /// [`CircleError::Unknown`] and [`CircleError::NotYours`].
    pub fn bin(&mut self, versions: &[Id], now: u64) -> Result<(), CircleError> {
        self.mine(versions)?;
        self.say(CircleOp::Bin {
            versions: versions.to_vec(),
            when: now,
        });
        Ok(())
    }

    /// Takes files out of the bin.
    ///
    /// # Errors
    ///
    /// [`CircleError::Unknown`], [`CircleError::NotYours`] and
    /// [`CircleError::Deleted`].
    pub fn back(&mut self, versions: &[Id], now: u64) -> Result<(), CircleError> {
        self.mine(versions)?;
        self.say(CircleOp::Back {
            versions: versions.to_vec(),
            when: now,
        });
        Ok(())
    }

    /// Deletes versions for good. What shares a volume with them moves out
    /// within seven days, and then no device has the key.
    ///
    /// # Errors
    ///
    /// [`CircleError::Unknown`] and [`CircleError::NotYours`].
    pub fn delete(&mut self, versions: &[Id], now: u64) -> Result<(), CircleError> {
        self.mine(versions)?;
        self.kept
            .staged
            .retain(|s| !versions.contains(&s.version.version));
        self.say(CircleOp::Gone {
            versions: versions.to_vec(),
            when: now,
        });
        self.open.clear();
        Ok(())
    }

    fn mine(&self, versions: &[Id]) -> Result<(), CircleError> {
        let files = self.files();
        for version in versions {
            if self.staged(version).is_some() {
                continue;
            }
            let row = files.row(version).ok_or(CircleError::Unknown)?;
            if matches!(row.fate, Fate::Gone(_)) {
                return Err(CircleError::Deleted);
            }
            if !self.kept.personal && row.device != self.kept.device {
                return Err(CircleError::NotYours);
            }
        }
        Ok(())
    }

    fn staged(&self, version: &Id) -> Option<&Staged> {
        self.kept
            .staged
            .iter()
            .find(|s| s.version.version == *version)
    }

    /// The files that wait for a volume.
    pub fn waiting(&self) -> impl Iterator<Item = &Version> {
        self.kept.staged.iter().map(|s| &s.version)
    }

    // ------------------------------------------------------------ writing

    /// Takes a file in. It is in the open volume until [`Self::flush`]; when
    /// the network keeps the same content in the open, only a row that names
    /// it is written.
    ///
    /// # Errors
    ///
    /// [`CircleError::Shelf`] when the wallet gives no owner.
    pub fn add(
        &mut self,
        kit: &mut Kit<'_>,
        new: New,
        content: Vec<u8>,
    ) -> Result<Id, CircleError> {
        let digest = ContentId::public(&content).digest;
        let version: Id = rand::random();
        let files = self.files();
        let file = new
            .over
            .iter()
            .find_map(|v| files.row(v).map(|r| r.version.file))
            .or_else(|| {
                new.over
                    .iter()
                    .find_map(|v| self.staged(v).map(|s| s.version.file))
            })
            .unwrap_or_else(rand::random);
        let prefix: String = hex::encode(digest).chars().take(5).collect();
        // The network not answering only costs the saving.
        let public = kit
            .shelf
            .basket(&prefix)
            .unwrap_or_default()
            .into_iter()
            .find(|(d, _)| *d == digest);
        let len = content.len() as u64;
        let (at, traces, looks, body) = if let Some((_, object)) = public {
            (Place::Public { object }, Vec::new(), Vec::new(), Vec::new())
        } else {
            let (traces, looks) = kit.machine.traces(&content);
            (Place::Volumes(Vec::new()), traces, looks, content)
        };
        let version = Version {
            file,
            version,
            over: new.over,
            name: new.name,
            kind: new.kind,
            digest,
            len,
            time: new.time,
            said: kit.now,
            at,
            traces,
            looks,
        };
        let id = version.version;
        let staged = staged_file(kit, version, body)?;
        self.stage(staged, kit.now);
        Ok(id)
    }

    fn stage(&mut self, staged: Staged, now: u64) {
        self.kept.staged.push(staged);
        let waiting: usize = self.kept.staged.iter().map(|s| s.body.len()).sum();
        if waiting >= Class::S.inner_len() {
            self.hurry(now);
        }
    }

    /// The staged files leave within six hours.
    pub fn hurry(&mut self, now: u64) {
        let delay = rand::random_range(0..=DELAY_SECS);
        self.kept.due.get_or_insert(now.saturating_add(delay));
    }

    /// When the staged files leave.
    #[must_use]
    pub const fn due(&self) -> Option<u64> {
        self.kept.due
    }

    /// Whether something waits to be written.
    #[must_use]
    pub fn has_unsaid(&self) -> bool {
        !self.kept.staged.is_empty() || !self.kept.unsaid.is_empty()
    }

    /// Writes what waits when its moment has come.
    ///
    /// # Errors
    ///
    /// [`CircleError`].
    pub fn tick(&mut self, kit: &mut Kit<'_>) -> Result<bool, CircleError> {
        if self.kept.due.is_none_or(|due| due > kit.now) {
            return Ok(false);
        }
        self.flush(kit)?;
        Ok(true)
    }

    /// Seals and registers everything that waits, now.
    ///
    /// # Errors
    ///
    /// [`CircleError`]; what was not written still waits.
    pub fn flush(&mut self, kit: &mut Kit<'_>) -> Result<(), CircleError> {
        self.sync(kit)?;
        // A device that stopped half way finds its own volume there.
        let files = self.files();
        self.kept
            .staged
            .retain(|s| s.moves || files.row(&s.version.version).is_none());
        for (row, volume) in self
            .kept
            .volumes
            .iter()
            .flat_map(|v| v.rows.iter().map(move |r| (r, v.at)))
        {
            if !files.forgetting.contains_key(&volume) {
                self.kept.unsaid.remove(row);
            }
        }
        let epoch = self.epoch();
        self.write_staged(kit, epoch, ROOM)?;
        self.kept.due = None;
        Ok(())
    }

    /// Writes the staged files into volumes of `epoch`, largest first, and
    /// the rows that wait into the last of them.
    fn write_staged(
        &mut self,
        kit: &mut Kit<'_>,
        epoch: u64,
        most: usize,
    ) -> Result<(), CircleError> {
        // A file that does not fit into an S volume has volumes of its own;
        // small ones fill what its last volume leaves.
        while let Some(at) = self
            .kept
            .staged
            .iter()
            .position(|s| s.body.len() > small() || is_stream(&s.version.kind))
        {
            let big = self
                .kept
                .staged
                .get(at)
                .ok_or(CircleError::Unknown)?
                .clone();
            self.write_big(kit, epoch, &big)?;
        }
        while self.has_unsaid() {
            let mut room = most;
            let mut few = Vec::new();
            for staged in &self.kept.staged {
                let len = staged.body.len().saturating_add(512);
                if few.len() + 2 >= SLOTS || (len > room && !few.is_empty()) {
                    break;
                }
                room = room.saturating_sub(len);
                few.push(staged.version.version);
            }
            self.write_small(kit, epoch, &few)?;
        }
        Ok(())
    }

    /// One file over the volumes it needs.
    fn write_big(
        &mut self,
        kit: &mut Kit<'_>,
        epoch: u64,
        big: &Staged,
    ) -> Result<(), CircleError> {
        let mut parts = Vec::new();
        let mut refs = self.leans(kit, &big.version)?;
        // A whole film may fit where the file does not.
        let whole = item_of(big, 0, 1, big.body.clone());
        let mut body = Body::write(kit, slice::from_ref(&whole), &refs);
        // Who plays a film that leans on others fetches those first: a cut
        // of an earlier one is worth it, a small gain is not.
        if is_stream(&big.version.kind) && !refs.0.is_empty() && !body.is_mostly_known() {
            refs = Leans::default();
            body = Body::write(kit, &[whole], &refs);
        }
        if Class::L.inner_len() >= body.frame_len(&refs) {
            let slot = self.put_volume(kit, epoch, &body, &refs.names(), None)?;
            parts.push(slot);
        } else {
            refs = Leans::default();
            let mut from = 0usize;
            let mut cuts = Vec::new();
            while from < big.body.len() {
                let left = big.body.len().saturating_sub(from);
                let class = if left >= Class::Xl.inner_len() {
                    Class::Xl
                } else {
                    Class::L
                };
                let len = left.min(class.inner_len().saturating_sub(4_096));
                cuts.push(from..from.saturating_add(len));
                from = from.saturating_add(len);
            }
            let count = u32::try_from(cuts.len()).map_err(|_| CircleError::Content)?;
            for (part, cut) in (0u32..).zip(cuts) {
                let bytes = big.body.get(cut).unwrap_or_default().to_vec();
                let item = item_of(big, part, count, bytes);
                let body = Body::write(kit, &[item], &refs);
                parts.push(self.put_volume(kit, epoch, &body, &refs.names(), None)?);
            }
        }
        let at = Place::Volumes(
            parts
                .into_iter()
                .flat_map(|(at, slots)| {
                    slots.into_iter().map(move |slot| PartAt {
                        volume: Holder::Own(at),
                        slot,
                    })
                })
                .collect(),
        );
        self.kept
            .staged
            .retain(|s| s.version.version != big.version.version);
        self.say_placed(big, at, kit.now);
        Ok(())
    }

    fn say_placed(&mut self, staged: &Staged, at: Place, now: u64) {
        if staged.moves {
            self.say(CircleOp::Moved {
                version: staged.version.version,
                at,
                when: now,
            });
        } else {
            self.say(CircleOp::File(Version {
                at,
                ..staged.version.clone()
            }));
        }
    }

    /// Small files and the journal in one volume.
    fn write_small(
        &mut self,
        kit: &mut Kit<'_>,
        epoch: u64,
        few: &[Id],
    ) -> Result<(), CircleError> {
        let book = &self.kept.book;
        self.kept
            .unsaid
            .retain(|(d, n)| book.get(d).is_some_and(|log| log.contains_key(n)));
        let staged: Vec<Staged> = self
            .kept
            .staged
            .iter()
            .filter(|s| few.contains(&s.version.version))
            .cloned()
            .collect();
        let mut refs = Leans::default();
        for one in &staged {
            refs.join(self.leans(kit, &one.version)?);
        }
        let mut slots = Slots::default();
        let mut items = Vec::with_capacity(staged.len().saturating_add(1));
        let mut rows: Vec<(u32, u64, CatalogOp)> = Vec::new();
        let device = self.kept.device;
        let mut next = self
            .kept
            .book
            .get(&device)
            .and_then(|log| log.last_key_value())
            .map_or(0, |(at, _)| at.saturating_add(1));
        for one in &staged {
            let mut item = item_of(one, 0, 1, one.body.clone());
            item.slot = slots.draw();
            let place = match &one.version.at {
                Place::Volumes(_) => Place::Volumes(vec![PartAt {
                    volume: Holder::Own(VolumeAt::HERE),
                    slot: item.slot,
                }]),
                other => other.clone(),
            };
            let op = if one.moves {
                CircleOp::Moved {
                    version: one.version.version,
                    at: place,
                    when: kit.now,
                }
            } else {
                CircleOp::File(Version {
                    at: place,
                    ..one.version.clone()
                })
            };
            rows.push((device, next, CatalogOp::Circle(op)));
            next = next.saturating_add(1);
            items.push(item);
        }
        let mut said = 0usize;
        for (device, at) in &self.kept.unsaid {
            if said > MAX_ROWS_BYTES {
                break;
            }
            if let Some(op) = self.kept.book.get(device).and_then(|log| log.get(at)) {
                said = said.saturating_add(serde_json::to_vec(op).map_or(0, |b| b.len()));
                rows.push((*device, *at, op.clone()));
            }
        }
        let journal = Journal {
            writer: device,
            rows,
        };
        let bytes = self.signed(epoch, &journal)?;
        let mut item = plain_item(item_kind::JOURNAL, bytes);
        item.slot = slots.draw();
        items.push(item);
        let mut body = Body::write(kit, &items, &refs);
        if body.frame_len(&refs) > Class::L.inner_len() {
            // Standing alone costs more bytes and never more than it is.
            refs = Leans::default();
            body = Body::write(kit, &items, &refs);
        }
        if body.frame_len(&refs) > Class::L.inner_len() && few.len() > 1 {
            let (left, right) = few.split_at(few.len() / 2);
            self.write_small(kit, epoch, left)?;
            return self.write_small(kit, epoch, right);
        }
        let (at, _) = self.put_volume(kit, epoch, &body, &refs.names(), Some(device))?;
        // Only now does the journal say so here too.
        let said: Vec<(u32, u64)> = journal.rows.iter().map(|(d, n, _)| (*d, *n)).collect();
        self.take_rows(journal.rows, at);
        for row in &said {
            self.kept.unsaid.remove(row);
        }
        if let Some(volume) = self.kept.volumes.iter_mut().find(|v| v.at == at) {
            volume.rows = said;
        }
        self.kept
            .staged
            .retain(|s| !few.contains(&s.version.version));
        Ok(())
    }

    /// Seals a body under the next free number of `epoch`.
    fn put_volume(
        &mut self,
        kit: &mut Kit<'_>,
        epoch: u64,
        body: &Body,
        refs: &[(RefKind, Hash)],
        writer: Option<u32>,
    ) -> Result<(VolumeAt, Vec<u16>), CircleError> {
        let blind: Hash = rand::random();
        loop {
            let at = self.epoch_at(epoch)?;
            let number = at.next;
            let tag = circle_tag(&at.name, u64::from(number));
            let frame = Frame {
                volume_no: u64::from(number),
                blind,
                refs: refs.to_vec(),
                codec: 0,
                raw_len: 0,
                payload: Vec::new(),
            };
            let (volume, meta) = sealed(
                frame,
                &body.items,
                body.film.as_deref(),
                &key_of(at, number)?,
                Class::S,
            )?;
            match kit.shelf.put(&tag, &meta, &volume)? {
                Put::Stands(standing) => {
                    let place = VolumeAt { epoch, number };
                    self.kept.volumes.push(Volume {
                        at: place,
                        standing,
                        writer,
                        rows: Vec::new(),
                        refs: refs.iter().map(|(k, o)| (*k as u8, *o)).collect(),
                    });
                    self.next(epoch, number);
                    return Ok((place, body.items.iter().map(|i| i.slot).collect()));
                }
                // Another device has this number, or this one had it before
                // it stopped: the volume there is read, and the next number
                // is tried.
                Put::Taken => {
                    self.read_number(kit, epoch, number)?;
                    self.next(epoch, number);
                }
            }
        }
    }

    fn next(&mut self, epoch: u64, number: u32) {
        if let Some(e) = self.kept.epochs.iter_mut().find(|e| e.epoch == epoch) {
            e.next = e.next.max(number.saturating_add(1));
        }
    }

    /// The volumes a new version leans on: the one of the version before,
    /// then those with the most traces in common. Only volumes this device
    /// may write again are leaned on, so a deletion never waits for others.
    fn leans(&mut self, kit: &mut Kit<'_>, version: &Version) -> Result<Leans, CircleError> {
        if !matches!(version.at, Place::Volumes(_)) {
            return Ok(Leans::default());
        }
        let files = self.files();
        let mine: BTreeSet<&String> = version.traces.iter().collect();
        let mut near: Vec<(usize, VolumeAt)> = Vec::new();
        for row in files.living() {
            if !self.kept.personal && row.device != self.kept.device {
                continue;
            }
            let common = row
                .version
                .traces
                .iter()
                .filter(|t| mine.contains(t))
                .count();
            let looks = row
                .version
                .looks
                .iter()
                .filter(|l| version.looks.contains(l))
                .count();
            let before = version.over.contains(&row.version.version)
                || version.version == row.version.version;
            if version.version == row.version.version {
                continue;
            }
            let score =
                common
                    .saturating_add(looks)
                    .saturating_add(if before { 1 << 20 } else { 0 });
            // A trace in common by chance is not worth a volume.
            if score >= 4 {
                near.extend(row.version.at.volumes().map(|at| (score, at)));
            }
        }
        near.sort_by(|a, b| b.cmp(a));
        let mut out = Leans::default();
        for (_, at) in near {
            if out.0.len() >= MAX_LEANS {
                break;
            }
            let Some(volume) = self.kept.volumes.iter().find(|v| v.at == at) else {
                continue;
            };
            let object = volume.standing.object;
            if out.0.iter().any(|(o, _)| *o == object)
                || files.forgetting.contains_key(&at)
                || volume.standing.class == Class::Xl
                || self.depth(&object, 0) >= MAX_DEPTH
            {
                continue;
            }
            // A volume that does not come now is not leaned on.
            if let Ok(raw) = self.raw(kit, &object, 0) {
                out.0.push((object, raw));
            }
        }
        Ok(out)
    }

    fn depth(&self, object: &Hash, from: usize) -> usize {
        if from > MAX_DEPTH {
            return from;
        }
        self.kept
            .volumes
            .iter()
            .find(|v| v.standing.object == *object)
            .into_iter()
            .flat_map(|v| &v.refs)
            .filter(|(kind, _)| *kind == RefKind::Circle as u8)
            .map(|(_, o)| self.depth(o, from.saturating_add(1)))
            .max()
            .unwrap_or(from)
            .max(from)
    }

    // ------------------------------------------------------------ reading

    /// Takes in what the others wrote.
    ///
    /// # Errors
    ///
    /// [`CircleError::Out`] when this device was taken out,
    /// [`CircleError::Away`] when it was away for more than a year.
    pub fn sync(&mut self, kit: &mut Kit<'_>) -> Result<News, CircleError> {
        if self.kept.out {
            return Err(CircleError::Out);
        }
        let away = kit.now.saturating_sub(self.kept.synced);
        if away > AWAY_SECS && self.devices().len() > 1 {
            return Err(CircleError::Away);
        }
        // Where volumes were joined and let go there are holes.
        let patience = if away >= HOLES_AFTER { LAST_TAGS } else { 1 };
        let mut news = News::default();
        let mut turn = 0usize;
        while let Some(epoch) = self.kept.epochs.get(turn).map(|e| e.epoch) {
            let mut empty = 0u32;
            while empty < patience {
                let at = self.epoch_at(epoch)?;
                let number = at.next.saturating_add(empty);
                match self.read_number(kit, epoch, number)? {
                    Found::Volume(_) => {
                        self.next(epoch, number);
                        news.volumes = news.volumes.saturating_add(1);
                        empty = 0;
                    }
                    Found::Lapsed => {
                        self.next(epoch, number);
                        empty = 0;
                    }
                    Found::Nothing => empty = empty.saturating_add(1),
                }
            }
            if !self.epoch_at(epoch)?.ended && self.read_record(kit, epoch)? {
                news.epochs = news.epochs.saturating_add(1);
            }
            turn = turn.saturating_add(1);
        }
        self.kept.synced = kit.now;
        Ok(news)
    }

    /// The record that ends `epoch`, if it is there.
    fn read_record(&mut self, kit: &mut Kit<'_>, epoch: u64) -> Result<bool, CircleError> {
        let Some(tree) = self.tree.as_mut() else {
            return Ok(false);
        };
        let at = self
            .kept
            .epochs
            .iter()
            .find(|e| e.epoch == epoch)
            .ok_or(CircleError::Deleted)?;
        let standing = match kit.shelf.find(&circle_tag(&at.name, 0))? {
            Found::Nothing => return Ok(false),
            // The others went on and what leads there is gone.
            Found::Lapsed => return Err(CircleError::Away),
            Found::Volume(standing) => standing,
        };
        let bytes = kit.shelf.read(&standing.object)?;
        let frame = open(&bytes, &key_of(at, 0)?)?;
        let items = decode_items(&frame.payload)?;
        let commit = items
            .iter()
            .find(|i| i.kind == item_kind::COMMIT)
            .ok_or(CircleError::Content)?;
        match tree.apply(&commit.body)? {
            Applied::Out => {
                self.kept.out = true;
                Err(CircleError::Out)
            }
            Applied::Epoch(_) => {
                let secrets = tree.secrets()?;
                self.begin(&secrets);
                self.kept.records.push(Record {
                    epoch,
                    standing,
                    written: kit.now,
                    mine: false,
                });
                Ok(true)
            }
        }
    }

    /// Looks at one number of an epoch and takes in the journal of what is
    /// there. A volume that is not a circle's is passed over: whoever holds
    /// the key can write one.
    fn read_number(
        &mut self,
        kit: &mut Kit<'_>,
        epoch: u64,
        number: u32,
    ) -> Result<Found, CircleError> {
        let place = VolumeAt { epoch, number };
        let at = self.epoch_at(epoch)?;
        let tag = circle_tag(&at.name, u64::from(number));
        let found = kit.shelf.find(&tag)?;
        let Found::Volume(standing) = found else {
            return Ok(found);
        };
        if self.kept.volumes.iter().any(|v| v.at == place) {
            return Ok(found);
        }
        let mut volume = Volume {
            at: place,
            standing,
            writer: None,
            rows: Vec::new(),
            refs: Vec::new(),
        };
        // Large volumes hold files alone, and a row says so elsewhere.
        if matches!(standing.class, Class::S | Class::M | Class::L) {
            // A key that is forgotten opens nothing, and nothing is missed:
            // its rows stand in a later volume.
            if let Some(key) = at.keys.key(number) {
                let bytes = kit.shelf.read(&standing.object)?;
                if let Ok(frame) = open(&bytes, &key) {
                    volume.refs = frame.refs.iter().map(|(k, o)| (*k as u8, *o)).collect();
                    self.kept.volumes.push(volume.clone());
                    if let Ok(raw) = self.raw_of(kit, &standing.object, &frame, 0) {
                        if let Some(journal) = self.journal_of(epoch, &raw) {
                            volume.writer = Some(journal.writer);
                            volume.rows = journal.rows.iter().map(|(d, n, _)| (*d, *n)).collect();
                            self.take_journal(journal, place);
                        }
                    }
                    self.kept.volumes.pop();
                }
            }
        }
        self.kept.volumes.push(volume);
        Ok(found)
    }

    /// The bytes of a journal: this device's signature, then the rows.
    fn signed(&self, epoch: u64, journal: &Journal) -> Result<Vec<u8>, CircleError> {
        let rows = serde_json::to_vec(journal).map_err(|e| CircleError::State(e.to_string()))?;
        let tree = self.tree.as_ref().ok_or(CircleError::Out)?;
        let mut out = tree.sign(&journal_digest(&self.kept.circle, epoch, &rows))?;
        out.extend_from_slice(&rows);
        Ok(out)
    }

    /// The journal in an opened volume, if the device it names wrote it.
    fn journal_of(&self, epoch: u64, raw: &[u8]) -> Option<Journal> {
        let items = decode_items(raw).ok()?;
        let item = items.iter().find(|i| i.kind == item_kind::JOURNAL)?;
        let (signature, rows) = item.body.split_first_chunk::<64>()?;
        let journal: Journal = serde_json::from_slice(rows).ok()?;
        let digest = journal_digest(&self.kept.circle, epoch, rows);
        let true_word = match (&self.tree, self.kept.signers.get(&journal.writer)) {
            (Some(tree), Some(key)) => tree.is_signed(key, &digest, signature),
            // A device that left before this one came: among one person's
            // own devices its word is taken.
            _ => self.kept.personal || self.tree.is_none(),
        };
        true_word.then_some(journal)
    }

    fn take_journal(&mut self, journal: Journal, at: VolumeAt) {
        let seen = self.kept.seen.entry(journal.writer).or_default();
        *seen = (*seen).max(at.epoch);
        let writer = journal.writer;
        // Among people a device speaks for itself alone.
        let personal = self.kept.personal;
        let rows = journal
            .rows
            .into_iter()
            .filter(|(device, _, _)| personal || *device == writer)
            .collect();
        self.take_rows(rows, at);
    }

    fn take_rows(&mut self, rows: Vec<(u32, u64, CatalogOp)>, at: VolumeAt) {
        for (device, number, op) in rows {
            let op = match op {
                CatalogOp::Circle(op) => CatalogOp::Circle(op.settled(at)),
                other => other,
            };
            self.kept
                .book
                .entry(device)
                .or_default()
                .entry(number)
                .or_insert(op);
        }
    }

    /// Table and bodies of a volume of this circle.
    fn raw(
        &mut self,
        kit: &mut Kit<'_>,
        object: &Hash,
        depth: usize,
    ) -> Result<Vec<u8>, CircleError> {
        if let Some((_, raw)) = self.open.iter().find(|(o, _)| o == object) {
            return Ok(raw.clone());
        }
        let place = self
            .kept
            .volumes
            .iter()
            .find(|v| v.standing.object == *object)
            .map(|v| v.at)
            .ok_or(CircleError::Unknown)?;
        let key = key_of(self.epoch_at(place.epoch)?, place.number)?;
        let bytes = kit.shelf.read(object)?;
        let frame = open(&bytes, &key)?;
        self.raw_of(kit, object, &frame, depth)
    }

    fn raw_of(
        &mut self,
        kit: &mut Kit<'_>,
        object: &Hash,
        frame: &Frame,
        depth: usize,
    ) -> Result<Vec<u8>, CircleError> {
        let raw = if frame.codec == CODEC_FILM {
            if depth > MAX_DEPTH {
                return Err(CircleError::Machine("it leans too far".into()));
            }
            let mut sources = Vec::with_capacity(frame.refs.len());
            for (kind, source) in &frame.refs {
                sources.push(match kind {
                    RefKind::Circle => self.raw(kit, source, depth.saturating_add(1))?,
                    RefKind::Public => kit.shelf.public(source)?,
                });
            }
            kit.machine
                .play(&frame.payload, &sources)
                .map_err(CircleError::Machine)?
        } else {
            frame.payload.clone()
        };
        if raw.len() as u64 != frame.raw_len {
            return Err(CircleError::Content);
        }
        if raw.len() <= 4 * Class::L.object_len() {
            self.open.push((*object, raw.clone()));
            if self.open.len() > OPEN {
                self.open.remove(0);
            }
        }
        Ok(raw)
    }

    /// The content of a version.
    ///
    /// # Errors
    ///
    /// [`CircleError::Deleted`] for a version that is gone, and
    /// [`CircleError::Content`] when the bytes are not those of the row.
    pub fn read(&mut self, kit: &mut Kit<'_>, version: &Id) -> Result<Vec<u8>, CircleError> {
        if let Some(staged) = self.staged(version) {
            if matches!(staged.version.at, Place::Volumes(_)) {
                return Ok(staged.body.clone());
            }
        }
        let row = match self.staged(version) {
            Some(staged) => staged.version.clone(),
            None => {
                let files = self.files();
                let row = files.row(version).ok_or(CircleError::Unknown)?;
                if matches!(row.fate, Fate::Gone(_)) {
                    return Err(CircleError::Deleted);
                }
                row.version.clone()
            }
        };
        let content = match &row.at {
            Place::Public { object } => kit.shelf.public(object)?,
            Place::Shared { .. } => return Err(CircleError::Unknown),
            Place::Volumes(parts) => {
                let mut content = Vec::new();
                for part in parts {
                    content.extend(self.part(kit, part)?.0.body);
                }
                content
            }
        };
        if content.len() as u64 != row.len || ContentId::public(&content).digest != row.digest {
            return Err(CircleError::Content);
        }
        Ok(content)
    }

    /// In how many pieces a file lies: each opens without the others, so a
    /// long film starts before its end is here. 0 for a public one, which
    /// is read by its object.
    ///
    /// # Errors
    ///
    /// [`CircleError::Unknown`].
    pub fn pieces(&self, version: &Id) -> Result<usize, CircleError> {
        let files = self.files();
        let row = files.row(version).ok_or(CircleError::Unknown)?;
        Ok(match &row.version.at {
            Place::Volumes(parts) => parts.len(),
            _ => 0,
        })
    }

    /// One piece of a file, in the order they are played.
    ///
    /// # Errors
    ///
    /// [`CircleError`].
    pub fn piece(
        &mut self,
        kit: &mut Kit<'_>,
        version: &Id,
        n: usize,
    ) -> Result<Vec<u8>, CircleError> {
        let files = self.files();
        let row = files.row(version).ok_or(CircleError::Unknown)?;
        let Place::Volumes(parts) = &row.version.at else {
            return Err(CircleError::Unknown);
        };
        let part = parts.get(n).ok_or(CircleError::Unknown)?;
        Ok(self.part(kit, part)?.0.body)
    }

    /// Whether the network gives back what this device holds: every volume
    /// of the file is there to stay, and a random piece of it, fetched now
    /// and from nowhere else, is a piece of `local`, which is the file.
    ///
    /// # Errors
    ///
    /// [`CircleError`] when the piece did not come or does not open.
    pub fn is_kept(
        &mut self,
        kit: &mut Kit<'_>,
        version: &Id,
        local: &[u8],
    ) -> Result<bool, CircleError> {
        if self.staged(version).is_some() {
            return Ok(false);
        }
        let files = self.files();
        let row = files.row(version).ok_or(CircleError::Unknown)?;
        if row.fate != Fate::Kept || ContentId::public(local).digest != row.version.digest {
            return Ok(false);
        }
        let Place::Volumes(parts) = &row.version.at else {
            // An open object can end without this person's word.
            return Ok(false);
        };
        let mut objects = Vec::new();
        for part in parts {
            objects.push(match &part.volume {
                Holder::Given { object, .. } => *object,
                Holder::Own(at) => self
                    .kept
                    .volumes
                    .iter()
                    .find(|v| v.at == *at)
                    .map(|v| v.standing.object)
                    .ok_or(CircleError::Unknown)?,
            });
        }
        for object in objects {
            if !kit.shelf.is_safe(&object)? {
                return Ok(false);
            }
        }
        if parts.is_empty() {
            return Ok(false);
        }
        self.open.clear();
        let n = rand::random_range(0..parts.len());
        let piece = self.piece(kit, version, n)?;
        let first = piece.first().copied();
        Ok(piece.is_empty()
            || local
                .windows(piece.len())
                .any(|w| w.first().copied() == first && w == piece.as_slice()))
    }

    /// One item, and the volume it lies in.
    /// The object that holds the first bytes of a file.
    #[must_use]
    pub fn object_of(&self, version: &Version) -> Option<Hash> {
        let Place::Volumes(parts) = &version.at else {
            return None;
        };
        match &parts.first()?.volume {
            Holder::Own(at) => {
                let volume = self.kept.volumes.iter().find(|v| v.at == *at)?;
                Some(volume.standing.object)
            }
            Holder::Given { object, .. } => Some(*object),
        }
    }

    fn part(&mut self, kit: &mut Kit<'_>, part: &PartAt) -> Result<(Item, Hash), CircleError> {
        let (object, raw) = match &part.volume {
            Holder::Own(at) => {
                let object = self
                    .kept
                    .volumes
                    .iter()
                    .find(|v| v.at == *at)
                    .map(|v| v.standing.object)
                    .ok_or(CircleError::Unknown)?;
                (object, self.raw(kit, &object, 0)?)
            }
            Holder::Given { object, key } => {
                let frame = open(&kit.shelf.read(object)?, &key.key())?;
                if frame.refs.iter().any(|(k, _)| *k == RefKind::Circle) {
                    return Err(CircleError::Content);
                }
                (*object, self.raw_of(kit, object, &frame, 0)?)
            }
        };
        decode_items(&raw)?
            .into_iter()
            .find(|i| i.slot == part.slot)
            .map(|item| (item, object))
            .ok_or(CircleError::Content)
    }

    /// A file with its NFT, and the proof that the NFT was born in its
    /// volume. Only a file in one volume has one whole.
    ///
    /// # Errors
    ///
    /// [`CircleError`].
    pub fn born(
        &mut self,
        kit: &mut Kit<'_>,
        version: &Id,
    ) -> Result<(Item, Hash, BirthProof), CircleError> {
        let files = self.files();
        let row = files.row(version).ok_or(CircleError::Unknown)?;
        let Place::Volumes(parts) = &row.version.at else {
            return Err(CircleError::Unknown);
        };
        let [part] = parts.as_slice() else {
            return Err(CircleError::Unknown);
        };
        let (item, object) = self.part(kit, part)?;
        let key = match &part.volume {
            Holder::Own(at) => key_of(self.epoch_at(at.epoch)?, at.number)?,
            Holder::Given { key, .. } => key.key(),
        };
        let frame = open(&kit.shelf.read(&object)?, &key)?;
        let raw = self.raw_of(kit, &object, &frame, 0)?;
        let proof = birth_proof(&frame, &decode_items(&raw)?, &item)?;
        Ok((item, object, proof))
    }

    // ------------------------------------------------------------- tidying

    /// Empties the bin of what is over, joins small volumes, moves out what
    /// shares a volume with a deleted file, takes in public contents that
    /// end soon, and forgets keys nothing needs.
    ///
    /// # Errors
    ///
    /// [`CircleError`]; what was not done is done the next time.
    pub fn tidy(&mut self, kit: &mut Kit<'_>) -> Result<(), CircleError> {
        self.sync(kit)?;
        let now = kit.now;
        let over: Vec<Id> = self
            .files()
            .bin_is_over(now)
            .into_iter()
            .filter(|v| self.mine(&[*v]).is_ok())
            .collect();
        if !over.is_empty() {
            self.delete(&over, now)?;
        }
        self.take_in_ending(kit)?;
        while let Some((epoch, volumes, most)) = self.to_rewrite(now) {
            self.rewrite(kit, epoch, &volumes, most)?;
        }
        if self
            .files()
            .rows()
            .any(|r| matches!(r.fate, Fate::Gone(when) if now.saturating_sub(when) < DAY))
            && !self.kept.unsaid.is_empty()
        {
            // The others learn of a deletion the same day.
            self.write_staged(kit, self.epoch(), ROOM)?;
        }
        self.forget(now);
        Ok(())
    }

    /// Whether this device looks after the volume `device` wrote.
    fn looks_after(&self, device: u32) -> bool {
        let here = self.devices();
        device == self.kept.device
            || (self.kept.personal
                && !here.contains(&device)
                && here.first() == Some(&self.kept.device))
    }

    /// The device that wrote a volume.
    fn writer(&self, files: &Files, volume: &Volume) -> Option<u32> {
        volume
            .writer
            .or_else(|| files.placed.get(&volume.at).map(|(d, _)| *d))
    }

    /// The next volumes to write again, and the epoch they go to.
    fn to_rewrite(&self, now: u64) -> Option<(u64, Vec<VolumeAt>, usize)> {
        let files = self.files();
        let mine: Vec<&Volume> = self
            .kept
            .volumes
            .iter()
            .filter(|v| {
                !files.forgetting.contains_key(&v.at)
                    && self
                        .writer(&files, v)
                        .is_some_and(|device| self.looks_after(device))
            })
            .collect();
        // A deletion has seven days; the others have until the last of them
        // to forget the key.
        let deadline = (FORGET_DAYS - 1) * DAY;
        let dirty: Vec<VolumeAt> = mine
            .iter()
            .filter(|v| {
                files.placed.get(&v.at).is_some_and(|(_, held)| {
                    held.iter().any(|id| match files.row(id).map(|r| r.fate) {
                        Some(Fate::Gone(when)) => now.saturating_sub(when) >= deadline,
                        _ => false,
                    })
                })
            })
            .map(|v| v.at)
            .collect();
        // What leans on a volume that is to be forgotten stands alone first.
        let needy: Vec<VolumeAt> = mine
            .iter()
            .filter(|v| {
                v.refs.iter().any(|(kind, object)| {
                    *kind == RefKind::Circle as u8
                        && self.kept.volumes.iter().any(|w| {
                            w.standing.object == *object
                                && (files.forgetting.contains_key(&w.at) || dirty.contains(&w.at))
                        })
                })
            })
            .map(|v| v.at)
            .collect();
        let first = dirty.first().or_else(|| needy.first());
        if let Some(first) = first {
            let same: Vec<VolumeAt> = dirty
                .iter()
                .chain(&needy)
                .filter(|v| self.home(v.epoch) == self.home(first.epoch))
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            return Some((self.home(first.epoch), same, 2 * Class::L.inner_len()));
        }
        // What eight volumes hold may be longer than they are, and has to go
        // into fewer than eight again.
        let joins = [
            (Class::S, 2 * Class::L.inner_len()),
            (Class::M, 9 * Class::L.inner_len()),
        ];
        for (class, most) in joins {
            let mut groups: BTreeMap<u64, Vec<VolumeAt>> = BTreeMap::new();
            for v in mine.iter().filter(|v| v.standing.class == class) {
                let alone = v.writer.is_none();
                if !alone {
                    groups.entry(self.home(v.at.epoch)).or_default().push(v.at);
                }
            }
            for (home, mut group) in groups {
                if group.len() >= JOIN {
                    group.truncate(JOIN);
                    return Some((home, group, most));
                }
            }
        }
        None
    }

    /// Where what stood in `epoch` is written again. In a person's own
    /// circle that is the newest epoch, which a lost device does not open.
    /// Among people it stays in its epoch, or somebody who joined later
    /// would see what was there before.
    fn home(&self, epoch: u64) -> u64 {
        if self.kept.personal {
            self.epoch()
        } else {
            epoch
        }
    }

    /// Writes what stands in `volumes` again and lets them go.
    fn rewrite(
        &mut self,
        kit: &mut Kit<'_>,
        epoch: u64,
        volumes: &[VolumeAt],
        most: usize,
    ) -> Result<(), CircleError> {
        // What waits leaves first, so that nothing new of an epoch goes into
        // an older one.
        self.write_staged(kit, self.epoch(), ROOM)?;
        let files = self.files();
        let mut again: BTreeSet<Id> = BTreeSet::new();
        for at in volumes {
            again.extend(files.held(*at).map(|r| r.version.version));
        }
        for version in again {
            let staged = self.restaged(kit, &files, &version)?;
            self.kept.staged.push(staged);
        }
        for at in volumes {
            let rows = self
                .kept
                .volumes
                .iter()
                .find(|v| v.at == *at)
                .map(|v| v.rows.clone())
                .unwrap_or_default();
            // A row about a deleted file goes nowhere; that it is deleted
            // does.
            for row in rows {
                let keep = match self.kept.book.get(&row.0).and_then(|log| log.get(&row.1)) {
                    Some(CatalogOp::Circle(CircleOp::File(v))) => files
                        .row(&v.version)
                        .is_some_and(|r| !matches!(r.fate, Fate::Gone(_))),
                    Some(CatalogOp::Circle(CircleOp::Moved { .. })) | None => false,
                    Some(_) => true,
                };
                if keep {
                    self.kept.unsaid.insert(row);
                }
            }
            self.say(CircleOp::Forget {
                volume: *at,
                when: kit.now,
            });
        }
        self.write_staged(kit, epoch, most)
    }

    /// A version as it was put in, with its NFT, to be written again.
    fn restaged(
        &mut self,
        kit: &mut Kit<'_>,
        files: &Files,
        version: &Id,
    ) -> Result<Staged, CircleError> {
        let row = files.row(version).ok_or(CircleError::Unknown)?;
        let body = self.read(kit, version)?;
        let Place::Volumes(parts) = &row.version.at else {
            return Err(CircleError::Unknown);
        };
        let first = parts.first().ok_or(CircleError::Unknown)?;
        let (item, _) = self.part(kit, first)?;
        Ok(Staged {
            version: row.version.clone(),
            moves: true,
            owner: item.owner,
            owner_blind: item.owner_blind,
            salt: item.salt,
            meta: item.meta,
            body,
        })
    }

    /// A public content that ends within 30 days comes into a volume of the
    /// circle's own: the network keeps nothing for a leaning it cannot see.
    fn take_in_ending(&mut self, kit: &mut Kit<'_>) -> Result<(), CircleError> {
        let files = self.files();
        let mut said: BTreeMap<Hash, bool> = BTreeMap::new();
        for row in files.living() {
            let Place::Public { object } = row.version.at else {
                continue;
            };
            if !self.looks_after(row.device) {
                continue;
            }
            let ends = match said.get(&object) {
                Some(ends) => *ends,
                None => {
                    let end = kit.shelf.public_end(&object)?;
                    let ends = end.is_none_or(|end| end.saturating_sub(kit.now) <= RENEW_SECS);
                    said.insert(object, ends);
                    ends
                }
            };
            if !ends {
                continue;
            }
            let body = self.read(kit, &row.version.version)?;
            let (traces, looks) = kit.machine.traces(&body);
            let version = Version {
                at: Place::Volumes(Vec::new()),
                traces,
                looks,
                ..row.version.clone()
            };
            let mut staged = staged_file(kit, version, body)?;
            staged.moves = true;
            self.stage(staged, kit.now);
        }
        Ok(())
    }

    /// Forgets the keys of the volumes that are let go and that nothing
    /// that stands leans on.
    fn forget(&mut self, now: u64) {
        let files = self.files();
        for (at, (since, _)) in &files.forgetting {
            let needed = files.held(*at).next().is_some()
                || self
                    .kept
                    .volumes
                    .iter()
                    .find(|v| v.at == *at)
                    .map(|v| v.standing.object)
                    .is_some_and(|object| {
                        self.kept.volumes.iter().any(|w| {
                            !files.forgetting.contains_key(&w.at)
                                && w.refs
                                    .iter()
                                    .any(|(k, o)| *k == RefKind::Circle as u8 && *o == object)
                        })
                    });
            // Seven days end every wait: what still leans on it then is
            // somebody's deleted content.
            if needed && now.saturating_sub(*since) < FORGET_DAYS * DAY {
                continue;
            }
            if let Some(epoch) = self.kept.epochs.iter_mut().find(|e| e.epoch == at.epoch) {
                epoch.keys.forget(at.number);
            }
            self.kept.volumes.retain(|v| v.at != *at);
            self.open.clear();
        }
    }

    /// Whether this device can still derive the key of a volume.
    ///
    /// Convenience: `crates/bud-circle/tests/circle.rs` asks whether a key is
    /// gone.
    #[must_use]
    pub fn has_key(&self, at: VolumeAt) -> bool {
        self.epoch_at(at.epoch)
            .is_ok_and(|e| e.keys.key(at.number).is_some())
    }

    /// The volumes this device renews now: those with something that stands,
    /// at a moment of their own within 30 days of their end, and the records of
    /// the members for a
    /// year, until every device has gone past them.
    #[must_use]
    pub fn to_renew(&self, now: u64) -> Vec<Hash> {
        let files = self.files();
        let near = |s: &Standing| renewal_is_due(&self.kept.dice, &s.object, s.end, now);
        let volumes = self.kept.volumes.iter().filter(|v| {
            near(&v.standing)
                && !files.forgetting.contains_key(&v.at)
                && self
                    .writer(&files, v)
                    .is_some_and(|device| self.looks_after(device))
                && (v.writer.is_some() || files.held(v.at).next().is_some())
        });
        let here = self.devices();
        let records = self.kept.records.iter().filter(|r| {
            let passed = |d: &u32| {
                *d == self.kept.device || self.kept.seen.get(d).is_some_and(|e| *e > r.epoch)
            };
            r.mine
                && near(&r.standing)
                && now.saturating_sub(r.written) < AWAY_SECS
                && !here.iter().all(passed)
        });
        volumes
            .map(|v| v.standing.object)
            .chain(records.map(|r| r.standing.object))
            .collect()
    }

    /// A volume was renewed until `end`.
    pub fn renewed(&mut self, object: &Hash, end: u64) {
        let volumes = self.kept.volumes.iter_mut().map(|v| &mut v.standing);
        let records = self.kept.records.iter_mut().map(|r| &mut r.standing);
        for standing in volumes.chain(records).filter(|s| s.object == *object) {
            standing.end = standing.end.max(end);
        }
    }

    // ------------------------------------------------------------- sharing

    /// The keys that open `version` and nothing else: every volume it lies
    /// in holds it alone and leans on no volume of the circle. `None` when
    /// it has to be written into the other circle instead.
    #[must_use]
    pub fn alone(&self, version: &Id) -> Option<Place> {
        let files = self.files();
        let row = files.row(version)?;
        let Place::Volumes(parts) = &row.version.at else {
            return None;
        };
        let mut given = Vec::with_capacity(parts.len());
        for part in parts {
            let Holder::Own(at) = &part.volume else {
                given.push(part.clone());
                continue;
            };
            let volume = self.kept.volumes.iter().find(|v| v.at == *at)?;
            let (_, held) = files.placed.get(at)?;
            let alone = volume.writer.is_none() && held.iter().all(|v| v == version);
            if !alone || volume.refs.iter().any(|(k, _)| *k == RefKind::Circle as u8) {
                return None;
            }
            let key = key_of(self.epoch_at(at.epoch).ok()?, at.number).ok()?;
            given.push(PartAt {
                volume: Holder::Given {
                    object: volume.standing.object,
                    key: (&key).into(),
                },
                slot: part.slot,
            });
        }
        (!given.is_empty()).then_some(Place::Volumes(given))
    }

    /// Writes a row for a file whose bytes lie in volumes of another circle.
    pub(crate) fn add_given(&mut self, version: &Version, at: Place, now: u64) -> Id {
        let id: Id = rand::random();
        self.say(CircleOp::File(Version {
            file: rand::random(),
            version: id,
            over: Vec::new(),
            said: now,
            at,
            ..version.clone()
        }));
        id
    }

    /// The bytes of a version lie elsewhere now.
    pub(crate) fn moved(&mut self, version: Id, at: Place, now: u64) {
        self.say(CircleOp::Moved {
            version,
            at,
            when: now,
        });
    }

    /// Takes the bytes of a version in again, into volumes nobody else has
    /// the key of.
    pub(crate) fn take_in(
        &mut self,
        kit: &mut Kit<'_>,
        version: &Id,
        body: Vec<u8>,
    ) -> Result<(), CircleError> {
        let files = self.files();
        let row = files.row(version).ok_or(CircleError::Unknown)?;
        if ContentId::public(&body).digest != row.version.digest {
            return Err(CircleError::Content);
        }
        let old: Vec<VolumeAt> = row.version.at.volumes().collect();
        let version = Version {
            at: Place::Volumes(Vec::new()),
            ..row.version.clone()
        };
        let mut staged = staged_file(kit, version, body)?;
        staged.moves = true;
        self.stage(staged, kit.now);
        for volume in old {
            let alone = files
                .placed
                .get(&volume)
                .is_some_and(|(_, held)| held.len() == 1);
            if alone {
                self.say(CircleOp::Forget {
                    volume,
                    when: kit.now,
                });
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------- keeping

    /// Everything the device keeps, sealed under the device's own key.
    ///
    /// # Errors
    ///
    /// [`CircleError::State`].
    pub fn save(&self, device_key: &Hash) -> Result<Vec<u8>, CircleError> {
        let tree = self
            .tree
            .as_ref()
            .map(Tree::save)
            .transpose()?
            .map(|t| t.to_vec());
        let plain = serde_json::to_vec(&(tree, &self.kept))
            .map(Zeroizing::new)
            .map_err(|e| CircleError::State(e.to_string()))?;
        crate::keep::lock(device_key, STATE_TAG, &plain)
            .ok_or_else(|| CircleError::State("it does not seal".into()))
    }

    /// The circle [`Self::save`] kept.
    ///
    /// # Errors
    ///
    /// [`CircleError::State`] for another key or changed bytes.
    pub fn load(device_key: &Hash, bytes: &[u8]) -> Result<Self, CircleError> {
        let plain = crate::keep::unlock(device_key, STATE_TAG, bytes)
            .ok_or_else(|| CircleError::State("it does not open with this key".into()))?;
        let (tree, kept): (Option<Vec<u8>>, Kept) =
            serde_json::from_slice(&plain).map_err(|e| CircleError::State(e.to_string()))?;
        let tree = tree.map(|t| Tree::load(&Zeroizing::new(t))).transpose()?;
        Ok(Self {
            tree,
            kept,
            open: Vec::new(),
        })
    }
}

/// The volumes a body leans on, with what they hold.
#[derive(Default)]
struct Leans(Vec<(Hash, Vec<u8>)>);

impl Leans {
    fn names(&self) -> Vec<(RefKind, Hash)> {
        self.0.iter().map(|(o, _)| (RefKind::Circle, *o)).collect()
    }

    fn join(&mut self, other: Self) {
        for (object, raw) in other.0 {
            if self.0.len() < MAX_LEANS && !self.0.iter().any(|(o, _)| *o == object) {
                self.0.push((object, raw));
            }
        }
    }
}

/// Slots nobody can read a count from.
#[derive(Default)]
struct Slots(BTreeSet<u16>);

impl Slots {
    fn draw(&mut self) -> u16 {
        loop {
            let slot = rand::random::<u16>() % 4_096;
            if self.0.insert(slot) {
                return slot;
            }
        }
    }
}

/// Items and, when it is shorter, the QR video of them.
struct Body {
    items: Vec<Item>,
    raw_len: usize,
    film: Option<Vec<u8>>,
}

impl Body {
    fn write(kit: &Kit<'_>, items: &[Item], refs: &Leans) -> Self {
        let raw = encode_items(items);
        let sources: Vec<Vec<u8>> = refs.0.iter().map(|(_, raw)| raw.clone()).collect();
        let film = kit
            .machine
            .write(&raw, &sources)
            .filter(|film| film.len() < raw.len());
        Self {
            items: items.to_vec(),
            raw_len: raw.len(),
            film,
        }
    }

    /// Whether at least half of it stands elsewhere: no machine shortens a
    /// film that much by itself.
    fn is_mostly_known(&self) -> bool {
        self.film
            .as_ref()
            .is_some_and(|film| film.len() <= self.raw_len / 2)
    }

    fn frame_len(&self, refs: &Leans) -> usize {
        self.film
            .as_ref()
            .map_or(self.raw_len, Vec::len)
            .saturating_add(80)
            .saturating_add(33usize.saturating_mul(refs.0.len()))
    }
}

/// The largest file that waits for others to fill an S volume with.
const fn small() -> usize {
    Class::S.inner_len() - 4_096
}

/// Whether a player reads it piece by piece: it has a volume of its own.
fn is_stream(kind: &str) -> bool {
    kind.starts_with("video/") || kind.starts_with("audio/")
}

fn key_of(epoch: &Epoch, number: u32) -> Result<ContentKey, CircleError> {
    epoch.keys.key(number).ok_or(CircleError::Deleted)
}

/// An item that is nobody's file: a record or a journal.
pub(crate) fn plain_item(kind: u8, body: Vec<u8>) -> Item {
    Item {
        slot: rand::random::<u16>() % 4_096,
        salt: rand::random(),
        kind,
        part: 0,
        parts: 1,
        digest: ContentId::public(&body).digest,
        content_len: body.len() as u64,
        owner: [0; 32],
        owner_blind: [0; 16],
        meta: Vec::new(),
        body,
    }
}

fn staged_file(kit: &mut Kit<'_>, version: Version, body: Vec<u8>) -> Result<Staged, CircleError> {
    let (_, owner) = kit.owners.fresh()?;
    let meta = ItemMeta {
        version: version.version,
        name: version.name.clone(),
        kind: version.kind.clone(),
        time: version.time,
    };
    Ok(Staged {
        meta: serde_json::to_vec(&meta).map_err(|e| CircleError::State(e.to_string()))?,
        version,
        moves: false,
        owner,
        owner_blind: rand::random(),
        salt: rand::random(),
        body,
    })
}

fn item_of(staged: &Staged, part: u32, parts: u32, body: Vec<u8>) -> Item {
    let kind = match staged.version.at {
        Place::Public { .. } => item_kind::PUBLIC,
        _ => item_kind::FILE,
    };
    Item {
        slot: rand::random::<u16>() % 4_096,
        salt: staged.salt,
        kind,
        part,
        parts,
        digest: staged.version.digest,
        content_len: staged.version.len,
        owner: staged.owner,
        owner_blind: staged.owner_blind,
        meta: staged.meta.clone(),
        body,
    }
}

fn journal_digest(circle: &Hash, epoch: u64, rows: &[u8]) -> Hash {
    hash_fields_bytes(&[JOURNAL_TAG, circle, &epoch.to_le_bytes(), rows])
}

/// The sealed object of a body in the smallest class it fits, from `least`
/// up, and what its NFT carries.
pub(crate) fn sealed(
    mut frame: Frame,
    items: &[Item],
    film: Option<&[u8]>,
    key: &ContentKey,
    least: Class,
) -> Result<(Vec<u8>, Hash), CircleError> {
    let raw = encode_items(items);
    frame.raw_len = raw.len() as u64;
    match film {
        Some(film) => {
            frame.codec = CODEC_FILM;
            frame.payload = film.to_vec();
        }
        None => frame.payload = raw,
    }
    let meta = frame.meta_commitment(items)?;
    let bytes = Zeroizing::new(frame.encode());
    let class = Class::holding(bytes.len())
        .ok_or(VolumeRefusal::Size)?
        .max(least);
    Ok((seal(class, &bytes, key, &rand::random())?, meta))
}

/// Whether the volume `object`, which ends at `end`, is renewed at `now`:
/// from a moment within the [`RENEW_SECS`] before its end that `secret`
/// draws. Volumes written on one day are renewed on different ones, so their
/// renewals do not show that they are one person's. Five days are left for a
/// ticket and for a device that was away.
#[must_use]
pub(crate) fn renewal_is_due(secret: &Hash, object: &Hash, end: u64, now: u64) -> bool {
    let drawn = hash_fields_bytes(&[RENEWAL_TAG, secret, object, &end.to_le_bytes()]);
    let drawn = drawn.first_chunk().map_or(0, |b| u64::from_le_bytes(*b));
    let from = end.saturating_sub(RENEW_SECS) + drawn % (RENEW_SECS - 5 * DAY);
    (from..end).contains(&now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewals_of_one_day_go_on_different_ones() {
        let end = 400 * DAY;
        let day = |secret: &Hash, n: u8| {
            (0..=400)
                .find(|d| renewal_is_due(secret, &[n; 32], end, d * DAY))
                .unwrap_or(0)
        };
        let days: BTreeSet<u64> = (0..50).map(|n| day(&[1; 32], n)).collect();
        assert!(days.len() > 12, "{days:?}");
        assert!(days.iter().all(|d| (370..=395).contains(d)), "{days:?}");
        // Another person's dice fall otherwise, and nothing is renewed twice
        // at once or after its end.
        assert!((0..50).any(|n| day(&[1; 32], n) != day(&[2; 32], n)));
        assert!(!renewal_is_due(&[1; 32], &[1; 32], end, end));
        assert!(!renewal_is_due(&[1; 32], &[1; 32], end + 90 * DAY, end));
    }
}
