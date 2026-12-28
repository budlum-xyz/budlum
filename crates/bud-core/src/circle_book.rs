//! What the devices of a circle tell each other: files, their versions, the
//! volumes that hold them, and what was let go.
//!
//! The rows ride in the wallet's catalog ([`crate::wallet_data::CatalogOp`]),
//! so they merge as it does: every device writes its own log and nobody
//! else's, and [`Files::of`] folds the same logs into the same files on
//! every device, in any order they arrived.
//!
//! A version names the versions it was written over. A version nobody wrote
//! over stands; when two stand, two devices edited without seeing each other
//! and both are kept.

use crate::content_id::ContentKey;
use crate::sealed_volume::Hash;
use crate::wallet_data::{Catalog, CatalogOp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A random name of a file or of one of its versions.
pub type Id = [u8; 16];

/// The days a file stays in the bin.
const BIN_DAYS: u64 = 30;
/// The days within which what shares a volume with a deleted file moves out
/// of it and the volume's key is forgotten.
pub const FORGET_DAYS: u64 = 7;
/// A day in seconds.
pub const DAY: u64 = 86_400;

/// A volume of a circle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VolumeAt {
    /// The epoch it was sealed in.
    pub epoch: u64,
    /// Its number there, from 1.
    pub number: u32,
}

impl VolumeAt {
    /// The volume the row itself rides in: its number is not known when the
    /// row is written. A reader puts the volume it read in this place.
    pub const HERE: Self = Self {
        epoch: u64::MAX,
        number: 0,
    };
}

impl Place {
    /// The volumes of this circle it names.
    pub fn volumes(&self) -> impl Iterator<Item = VolumeAt> + '_ {
        let parts = match self {
            Self::Volumes(parts) => parts.as_slice(),
            _ => &[],
        };
        parts.iter().filter_map(|p| match p.volume {
            Holder::Own(at) => Some(at),
            Holder::Given { .. } => None,
        })
    }

    /// Puts `here` where [`VolumeAt::HERE`] stands.
    fn settle(&mut self, here: VolumeAt) {
        if let Self::Volumes(parts) = self {
            for part in parts {
                if part.volume == Holder::Own(VolumeAt::HERE) {
                    part.volume = Holder::Own(here);
                }
            }
        }
    }
}

impl CircleOp {
    /// The row as it reads in the volume `here`.
    #[must_use]
    pub fn settled(mut self, here: VolumeAt) -> Self {
        match &mut self {
            Self::File(version) => version.at.settle(here),
            Self::Moved { at, .. } => at.settle(here),
            _ => {}
        }
        self
    }
}

/// Who may move, bin and delete a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hands {
    /// Every device: they are one person's.
    Any,
    /// The device that added it and no other.
    Own,
}

/// The volume that holds a part of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Holder {
    /// A volume of this circle.
    Own(VolumeAt),
    /// A volume of another circle that holds this file alone: its object and
    /// its key, which opens nothing else.
    Given {
        /// The object.
        object: Hash,
        /// Its key.
        key: GivenKey,
    },
}

/// The key of one volume, handed to another circle.
///
/// Convenience: a key inside a `CatalogOp`, which
/// `crates/bud-circle/src/circle.rs` writes and reads.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GivenKey(Hash);

impl core::fmt::Debug for GivenKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GivenKey(..)")
    }
}

impl From<&ContentKey> for GivenKey {
    fn from(key: &ContentKey) -> Self {
        Self(key.0)
    }
}

impl GivenKey {
    /// The key that opens the volume.
    #[must_use]
    pub const fn key(&self) -> ContentKey {
        ContentKey(self.0)
    }
}

/// One part of a file and where it lies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartAt {
    /// The volume.
    pub volume: Holder,
    /// The item's slot in it.
    pub slot: u16,
}

/// Where the bytes of a version are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Place {
    /// In volumes, part by part.
    Volumes(Vec<PartAt>),
    /// The network keeps the same content in the open, and this circle keeps
    /// no byte of it.
    Public {
        /// The public object.
        object: Hash,
    },
    /// In a circle this person shares with others: one copy is enough.
    Shared {
        /// That circle.
        circle: Hash,
        /// The version there.
        version: Id,
    },
}

/// One version of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    /// The file.
    pub file: Id,
    /// This version.
    pub version: Id,
    /// The versions it was written over.
    pub over: Vec<Id>,
    /// Its path in the archive, `/` between folders.
    pub name: String,
    /// Its media type.
    pub kind: String,
    /// The digest of the whole content.
    pub digest: Hash,
    /// Its length.
    pub len: u64,
    /// When the content was changed, in seconds.
    pub time: u64,
    /// When this row was written, in seconds.
    pub said: u64,
    /// Where it is.
    pub at: Place,
    /// What a later content is compared by. It is asked of nobody.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traces: Vec<String>,
    /// The looks of its photographs, likewise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub looks: Vec<String>,
}

/// A row of a circle's journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CircleOp {
    /// A file, or a new version of one.
    File(Version),
    /// The bytes of a version lie elsewhere now.
    Moved {
        /// The version.
        version: Id,
        /// Where.
        at: Place,
        /// When, in seconds.
        when: u64,
    },
    /// Versions went to the bin.
    Bin {
        /// The versions.
        versions: Vec<Id>,
        /// When, in seconds.
        when: u64,
    },
    /// Versions came back from the bin.
    Back {
        /// The versions.
        versions: Vec<Id>,
        /// When, in seconds.
        when: u64,
    },
    /// Versions are deleted for good: every device destroys what it opened.
    Gone {
        /// The versions.
        versions: Vec<Id>,
        /// When, in seconds.
        when: u64,
    },
    /// The volume is not renewed, and its key is forgotten once nothing
    /// that stands needs it.
    Forget {
        /// The volume.
        volume: VolumeAt,
        /// When, in seconds.
        when: u64,
    },
    /// What this device is called.
    Called(String),
    /// This device leaves; another one takes it out of the circle.
    Leaving {
        /// When, in seconds.
        when: u64,
    },
}

/// What became of a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// It stands.
    Kept,
    /// It is in the bin since then.
    Binned(u64),
    /// It is deleted for good since then.
    Gone(u64),
}

/// A version as the whole circle sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The device that wrote it.
    pub device: u32,
    /// The version, with the newest place of its bytes.
    pub version: Version,
    /// What became of it.
    pub fate: Fate,
}

/// The files of a circle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Files {
    rows: BTreeMap<Id, Row>,
    over: BTreeSet<Id>,
    /// The volumes to be forgotten, since when, and the device that says so.
    pub forgetting: BTreeMap<VolumeAt, (u64, u32)>,
    /// Every version a volume was ever said to hold, and the device that
    /// put it there.
    pub placed: BTreeMap<VolumeAt, (u32, BTreeSet<Id>)>,
    /// What the devices call themselves.
    pub called: BTreeMap<u32, String>,
    /// The devices that asked to leave.
    pub leaving: BTreeSet<u32>,
}

impl Files {
    /// Folds the logs of `catalog`.
    #[must_use]
    pub fn of(catalog: &Catalog, hands: Hands) -> Self {
        let mut files = Self::default();
        let ops = || {
            catalog.logs.iter().flat_map(|(device, log)| {
                log.iter().filter_map(move |op| match op {
                    CatalogOp::Circle(op) => Some((*device, op)),
                    _ => None,
                })
            })
        };
        for (device, op) in ops() {
            if let CircleOp::File(version) = op {
                // The first row of a version stands: nobody rewrites another
                // device's version under its name.
                files.over.extend(version.over.iter().copied());
                files.place(device, version.version, &version.at);
                files.rows.entry(version.version).or_insert_with(|| Row {
                    device,
                    version: version.clone(),
                    fate: Fate::Kept,
                });
            }
        }
        // What was said last holds; at the same second a deletion wins over
        // a return and a return over the bin.
        let may = |files: &Self, device: u32, version: &Id| {
            hands == Hands::Any || files.rows.get(version).is_some_and(|r| r.device == device)
        };
        let mut fates: BTreeMap<Id, (u64, u8)> = BTreeMap::new();
        let mut moves: BTreeMap<Id, (u64, u32)> = BTreeMap::new();
        for (device, op) in ops() {
            let (versions, when, rank) = match op {
                CircleOp::Bin { versions, when } => (versions, *when, 0),
                CircleOp::Back { versions, when } => (versions, *when, 1),
                CircleOp::Gone { versions, .. } => (versions, u64::MAX, 2),
                CircleOp::Moved { version, at, when } => {
                    if !may(&files, device, version) {
                        continue;
                    }
                    files.place(device, *version, at);
                    let last = moves.entry(*version).or_insert((0, 0));
                    if (*when, device) >= *last {
                        *last = (*when, device);
                        if let Some(row) = files.rows.get_mut(version) {
                            row.version.at = at.clone();
                        }
                    }
                    continue;
                }
                CircleOp::Forget { volume, when } => {
                    let owner = files.placed.get(volume).map(|(d, _)| *d);
                    if hands == Hands::Any || owner.is_none_or(|d| d == device) {
                        let since = files.forgetting.entry(*volume).or_insert((*when, device));
                        *since = (*since).min((*when, device));
                    }
                    continue;
                }
                CircleOp::Leaving { .. } => {
                    files.leaving.insert(device);
                    continue;
                }
                CircleOp::Called(name) => {
                    files.called.insert(device, name.clone());
                    continue;
                }
                CircleOp::File(_) => continue,
            };
            for version in versions.iter().filter(|v| may(&files, device, v)) {
                let last = fates.entry(*version).or_insert((0, 0));
                *last = (*last).max((when, rank));
            }
        }
        // A deletion keeps the second it was said at.
        let mut gone: BTreeMap<Id, u64> = BTreeMap::new();
        for (device, op) in ops() {
            if let CircleOp::Gone { versions, when } = op {
                for version in versions.iter().filter(|v| may(&files, device, v)) {
                    let first = gone.entry(*version).or_insert(*when);
                    *first = (*first).min(*when);
                }
            }
        }
        for (version, (when, rank)) in fates {
            if let Some(row) = files.rows.get_mut(&version) {
                row.fate = match rank {
                    0 => Fate::Binned(when),
                    1 => Fate::Kept,
                    _ => Fate::Gone(gone.get(&version).copied().unwrap_or(when)),
                };
            }
        }
        files
    }

    fn place(&mut self, device: u32, version: Id, at: &Place) {
        for volume in at.volumes() {
            let (_, held) = self
                .placed
                .entry(volume)
                .or_insert_with(|| (device, BTreeSet::new()));
            held.insert(version);
        }
    }

    /// The versions whose bytes lie in `volume` now and must stay.
    pub fn held(&self, volume: VolumeAt) -> impl Iterator<Item = &Row> {
        self.placed
            .get(&volume)
            .into_iter()
            .flat_map(|(_, held)| held)
            .filter_map(|v| self.rows.get(v))
            .filter(move |r| {
                !matches!(r.fate, Fate::Gone(_)) && r.version.at.volumes().any(|at| at == volume)
            })
    }

    /// Every version the logs know, whatever became of it.
    pub fn rows(&self) -> impl Iterator<Item = &Row> {
        self.rows.values()
    }

    /// One version.
    #[must_use]
    pub fn row(&self, version: &Id) -> Option<&Row> {
        self.rows.get(version)
    }

    /// The versions that stand: written over by none, neither in the bin nor
    /// deleted.
    pub fn standing(&self) -> impl Iterator<Item = &Row> {
        self.rows
            .values()
            .filter(|r| r.fate == Fate::Kept && !self.over.contains(&r.version.version))
    }

    /// The versions of `file` that stand; more than one when two devices
    /// edited it without seeing each other.
    pub fn heads<'a>(&'a self, file: &'a Id) -> impl Iterator<Item = &'a Row> {
        self.standing().filter(move |r| r.version.file == *file)
    }

    /// The files under their names. A version that would hide another takes
    /// a name of its own, the same one on every device. A name stays with
    /// the line of versions that had it first, whichever was edited last.
    #[must_use]
    pub fn named(&self) -> BTreeMap<String, &Row> {
        let mut out = BTreeMap::new();
        for row in self.by_first_name() {
            let mut name = row.version.name.clone();
            let mut turn = 1u32;
            while out.contains_key(&name) {
                name = other_name(&row.version.name, row.device, turn);
                turn = turn.saturating_add(1);
            }
            out.insert(name, row);
        }
        out
    }

    /// The standing versions, those first whose line had its name first: each
    /// version follows the one it was written over under the same name, and
    /// two lines out of one version go by their first own versions.
    fn by_first_name(&self) -> Vec<&Row> {
        let age = |r: &Row| (r.version.said, r.version.version);
        let mut after: BTreeMap<Option<Id>, Vec<&Row>> = BTreeMap::new();
        for row in self.rows.values() {
            let before = row
                .version
                .over
                .iter()
                .filter_map(|v| self.rows.get(v))
                .filter(|b| b.version.name == row.version.name)
                .min_by_key(|b| age(b))
                .map(|b| b.version.version);
            after.entry(before).or_default().push(row);
        }
        let mut next = after.remove(&None).unwrap_or_default();
        next.sort_by_key(|r| std::cmp::Reverse(age(r)));
        let mut out = Vec::new();
        while let Some(row) = next.pop() {
            out.push(row);
            let mut own = after.remove(&Some(row.version.version)).unwrap_or_default();
            own.sort_by_key(|r| std::cmp::Reverse(age(r)));
            next.extend(own);
        }
        // Versions written over each other in a ring, which honest writing
        // never makes, begin nowhere; what follows them is listed last.
        let mut rest: Vec<&Row> = after.into_values().flatten().collect();
        rest.sort_by_key(|r| age(r));
        out.extend(rest);
        out.retain(|r| r.fate == Fate::Kept && !self.over.contains(&r.version.version));
        out
    }

    /// The versions of `file` in the order they were written.
    #[must_use]
    pub fn history(&self, file: &Id) -> Vec<&Row> {
        let mut rows: Vec<&Row> = self
            .rows
            .values()
            .filter(|r| r.version.file == *file)
            .collect();
        rows.sort_by_key(|r| (r.version.said, r.version.version));
        rows
    }

    /// The versions whose bytes must stay: all but the deleted ones.
    pub fn living(&self) -> impl Iterator<Item = &Row> {
        self.rows
            .values()
            .filter(|r| !matches!(r.fate, Fate::Gone(_)))
    }

    /// The versions whose time in the bin is over at `now`.
    #[must_use]
    pub fn bin_is_over(&self, now: u64) -> Vec<Id> {
        self.rows
            .values()
            .filter(|r| match r.fate {
                Fate::Binned(when) => now.saturating_sub(when) >= BIN_DAYS * DAY,
                _ => false,
            })
            .map(|r| r.version.version)
            .collect()
    }
}

/// `name` for the second file that has it: `a/b (device 1a2b).txt`.
fn other_name(name: &str, device: u32, turn: u32) -> String {
    let start = name.rfind('/').map_or(0, |i| i.saturating_add(1));
    let dot = name
        .get(start..)
        .and_then(|leaf| leaf.rfind('.'))
        .filter(|i| *i > 0)
        .map_or(name.len(), |i| start.saturating_add(i));
    let (stem, end) = name.split_at(dot);
    let which = if turn > 1 {
        format!(" {turn}")
    } else {
        String::new()
    };
    format!("{stem} (device {device:08x}{which}){end}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(n: u8, version: u8, over: &[u8], name: &str, said: u64) -> CircleOp {
        CircleOp::File(Version {
            file: [n; 16],
            version: [version; 16],
            over: over.iter().map(|v| [*v; 16]).collect(),
            name: name.into(),
            kind: "text/plain".into(),
            digest: [version; 32],
            len: 3,
            time: said,
            said,
            at: Place::Volumes(Vec::new()),
            traces: Vec::new(),
            looks: Vec::new(),
        })
    }

    fn catalog(logs: &[(u32, Vec<CircleOp>)]) -> Catalog {
        let mut c = Catalog::new();
        for (device, ops) in logs {
            for op in ops {
                c.append(*device, CatalogOp::Circle(op.clone())).unwrap();
            }
        }
        c
    }

    #[test]
    fn two_edits_that_did_not_see_each_other_both_stand() {
        let c = catalog(&[
            (
                1,
                vec![file(1, 1, &[], "a.txt", 1), file(1, 2, &[1], "a.txt", 5)],
            ),
            (2, vec![file(1, 3, &[1], "a.txt", 6)]),
        ]);
        let files = Files::of(&c, Hands::Any);
        assert_eq!(files.heads(&[1; 16]).count(), 2);
        let names: Vec<String> = files.named().into_keys().collect();
        assert_eq!(names, ["a (device 00000002).txt", "a.txt"]);
        // A version written over both ends it.
        let mut c = c;
        c.append(1, CatalogOp::Circle(file(1, 4, &[2, 3], "a.txt", 9)))
            .unwrap();
        assert_eq!(Files::of(&c, Hands::Any).heads(&[1; 16]).count(), 1);
    }

    #[test]
    fn an_edit_takes_no_name_from_the_other_file() {
        let at = |files: &Files, name: &str| files.named()[name].version.version;
        let mut c = catalog(&[
            (
                1,
                vec![file(1, 1, &[], "a.txt", 1), file(1, 2, &[1], "a.txt", 5)],
            ),
            (2, vec![file(1, 3, &[1], "a.txt", 6)]),
        ]);
        assert_eq!(at(&Files::of(&c, Hands::Any), "a.txt"), [2; 16]);
        // The first one is edited last, and keeps its name.
        c.append(1, CatalogOp::Circle(file(1, 4, &[2], "a.txt", 9)))
            .unwrap();
        let files = Files::of(&c, Hands::Any);
        assert_eq!(at(&files, "a.txt"), [4; 16]);
        assert_eq!(at(&files, "a (device 00000002).txt"), [3; 16]);
        // A file moved onto the name came later, however old it is.
        c.append(1, CatalogOp::Circle(file(2, 5, &[], "b.txt", 2)))
            .unwrap();
        c.append(1, CatalogOp::Circle(file(2, 6, &[5], "a.txt", 10)))
            .unwrap();
        let files = Files::of(&c, Hands::Any);
        assert_eq!(at(&files, "a.txt"), [4; 16]);
        assert_eq!(at(&files, "a (device 00000001).txt"), [6; 16]);
        // Two versions over each other hide nothing that follows them.
        let ring = catalog(&[(
            1,
            vec![
                file(3, 7, &[8], "c", 1),
                file(3, 8, &[7], "c", 1),
                file(3, 9, &[8], "c", 2),
            ],
        )]);
        assert_eq!(at(&Files::of(&ring, Hands::Any), "c"), [9; 16]);
    }

    #[test]
    fn an_edit_the_deletion_did_not_see_survives_it() {
        let c = catalog(&[
            (
                1,
                vec![
                    file(1, 1, &[], "a", 1),
                    CircleOp::Bin {
                        versions: vec![[1; 16]],
                        when: 10,
                    },
                ],
            ),
            (2, vec![file(1, 2, &[1], "a", 9)]),
        ]);
        let files = Files::of(&c, Hands::Any);
        assert_eq!(files.standing().count(), 1);
        assert_eq!(files.row(&[1; 16]).unwrap().fate, Fate::Binned(10));
        assert!(files.bin_is_over(10 + 29 * DAY).is_empty());
        assert_eq!(files.bin_is_over(10 + 30 * DAY), [[1; 16]]);
    }

    #[test]
    fn what_is_gone_does_not_come_back() {
        let versions = vec![[1; 16]];
        let c = catalog(&[
            (
                1,
                vec![
                    file(1, 1, &[], "a", 1),
                    CircleOp::Gone {
                        versions: versions.clone(),
                        when: 10,
                    },
                ],
            ),
            (2, vec![CircleOp::Back { versions, when: 99 }]),
        ]);
        assert_eq!(
            Files::of(&c, Hands::Any).row(&[1; 16]).unwrap().fate,
            Fate::Gone(10)
        );
    }

    #[test]
    fn a_stranger_in_a_shared_circle_deletes_nothing_of_mine() {
        let c = catalog(&[
            (1, vec![file(1, 1, &[], "a", 1)]),
            (
                2,
                vec![CircleOp::Gone {
                    versions: vec![[1; 16]],
                    when: 5,
                }],
            ),
        ]);
        assert_eq!(Files::of(&c, Hands::Own).standing().count(), 1);
        assert_eq!(Files::of(&c, Hands::Any).standing().count(), 0);
    }
}
