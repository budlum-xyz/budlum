//! What the device keeps: one file, sealed under the device's own key, and
//! a file for each circle beside it. Volumes on their way out lie there as
//! they are, for they are sealed already.

use crate::coded::Coded;
use crate::ways::Route;
use crate::{no, Did, HomeError};
use bud_app::space::Space;
use bud_circle::keep::{lock, unlock};
use bud_circle::recovery::RecoveryBox;
use bud_circle::tree::Joiner;
use bud_circle::Circle;
use bud_core::circle_book::Id;
use bud_core::lane::Message;
use bud_core::sealed_volume::{Class, Hash};
use bud_core::ticket::Ticket;
use bud_lane::deck::Deck;
use bud_lane::hours::{Hours, NetworkWay};
use bud_lane::net::Speaker;
use bud_lane::owners::Owners;
use bud_lane::shared::Asking;
use bud_sync::folder::Memory;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const STATE_TAG: &[u8] = b"BDLM_HOME_STATE_V1";
const JOINER_TAG: &[u8] = b"BDLM_HOME_JOINER_V1";

/// A volume on its way to its holders.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Out {
    /// Its class.
    pub class: Class,
    /// The owner that records it.
    pub owner: u64,
    /// What the network is told of it.
    pub record: Vec<u8>,
    /// The tag in there.
    pub tag: Hash,
    /// Its roots.
    pub coded: Coded,
    /// Its name on the network, once it is recorded.
    pub object: Option<Hash>,
    /// The next segment to hand out.
    pub next: u64,
}

/// A volume this device recorded.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mine {
    /// Its owner in the wallet.
    pub owner: u64,
    /// Its class.
    pub class: Class,
    /// What the network was told of it: the piece its receipt shows.
    pub record: Vec<u8>,
    /// Its receipt, once the hour is over.
    pub receipt: Option<Vec<u8>>,
}

/// A meter this device opened.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Meter {
    /// Its owner in the wallet.
    pub owner: u64,
    /// The relay it pays.
    pub relay: Hash,
    /// The steps the relay has the keys of.
    pub steps: u16,
    /// The bytes counted on it.
    pub carried: u64,
    /// Whether the relay knows it to be bound.
    pub bound: bool,
}

/// An hour whose word a relay was asked for.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Waiting {
    /// The hour whose pieces it holds; `asking` names the one it is given
    /// under, which is later for a device that was off.
    pub hour: u32,
    /// Whose turn it is.
    pub asking: Asking,
}

/// A link that was given out.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Given {
    /// The file's name.
    pub name: String,
    /// Its volume.
    pub object: Hash,
    /// Its last second; zero for none.
    pub until: u64,
}

/// Who the person's guardians are.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Guardians {
    /// How many of them restore.
    pub threshold: u8,
    /// Their names, each with the second it was last tested and the digest
    /// of the share it holds.
    pub names: BTreeMap<String, (u64, Hash)>,
}

/// The circle that inherits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Heirs {
    /// The circle.
    pub circle: Hash,
    /// The days of silence.
    pub silence_days: u64,
    /// When the will in force was written, in seconds.
    pub written: u64,
    /// The grant in force: its tag and the secret that takes it back.
    pub grant: Option<(Hash, Hash)>,
    /// The grant the wallet was asked to sign.
    pub next: Option<(Hash, Hash)>,
}

/// A file that was given to another circle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Shared {
    /// Its name.
    pub name: String,
    /// The circle it is from, and the version there.
    pub from: (Hash, Id),
    /// The circle it is in, and the version there.
    pub to: (Hash, Id),
}

/// A folder that is held in a circle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Folder {
    /// Where it is.
    pub path: PathBuf,
    /// What was there the last time.
    pub memory: Memory,
}

/// Everything but the circles.
#[derive(Serialize, Deserialize)]
pub struct Kept {
    /// The network's number.
    pub chain_id: u64,
    /// The ways out.
    pub route: Route,
    /// Owners of one use.
    pub owners: Owners,
    /// Tickets.
    pub deck: Deck,
    /// What left, by hour.
    pub hours: Hours,
    /// The device's own lane, for an hour no relay says.
    pub speaker: Speaker,
    /// Hours that wait for a word.
    pub waiting: Vec<Waiting>,
    /// The height the word over an hour stands at.
    pub stood: BTreeMap<u32, u64>,
    /// The network's half of the receipts of an hour.
    pub halves: BTreeMap<u32, NetworkWay>,
    /// Owners that opened and recorded nothing.
    pub idle: Vec<(Ticket, u64)>,
    /// The message that opens an owner, until the network has it.
    pub opening: BTreeMap<u64, Message>,
    /// Volumes on their way, by object.
    pub outbox: BTreeMap<String, Out>,
    /// Volumes recorded here, by object.
    pub mine: BTreeMap<String, Mine>,
    /// Meters, the one in use last.
    pub meters: Vec<Meter>,
    /// The recovery box.
    pub recovery: RecoveryBox,
    /// Links given out.
    pub links: Vec<Given>,
    /// Guardians.
    pub guardians: Guardians,
    /// Heirs.
    pub heirs: Option<Heirs>,
    /// The folder each circle is held in, by circle.
    pub folders: BTreeMap<String, Folder>,
    /// Files given to other circles.
    pub shared: Vec<Shared>,
    /// The epochs whose keys are in the recovery box, and what was sealed.
    pub boxed: BTreeMap<String, Hash>,
    /// The apps that have a space, with the digest of each pass.
    pub apps: BTreeMap<String, Hash>,
    /// The secret in the drive's address.
    pub drive: String,
    /// Owners named to somebody who will hand an NFT over.
    #[serde(default)]
    pub taking: Vec<Taking>,
}

/// An owner of this device that waits for an NFT.
#[derive(Clone, Serialize, Deserialize)]
pub struct Taking {
    /// Its number in the wallet.
    pub owner: u64,
    /// The blind of the state it will have.
    pub blind: [u8; 16],
    /// The seed of the key the letter is sealed to.
    pub seed: Hash,
}

/// The directory of a home.
#[derive(Debug)]
pub struct Rooms {
    dir: PathBuf,
    key: Zeroizing<Hash>,
    /// Held as long as the program runs: two of them would give one key of
    /// an owner twice.
    _lock: std::fs::File,
}

fn disk(path: &Path) -> impl FnOnce(std::io::Error) -> HomeError + '_ {
    move |e| HomeError::Disk(path.display().to_string(), e)
}

/// Writes `bytes` beside `path` and moves them there, for the owner alone.
///
/// # Errors
///
/// [`HomeError::Disk`].
pub fn write_private(path: &Path, bytes: &[u8]) -> Did<()> {
    let new = path.with_extension("new");
    let write = || -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&new)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&new, path)
    };
    write().map_err(disk(path))
}

impl Rooms {
    /// Opens the directory, and makes it when `new`.
    ///
    /// # Errors
    ///
    /// Another program is in it, or it is not there.
    pub fn open(dir: &Path, new: bool) -> Did<Self> {
        let key_file = dir.join("device.key");
        if new {
            if key_file.exists() {
                return no(format!("{} is a home already", dir.display()));
            }
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder
                .create(dir.join("circles"))
                .and_then(|()| builder.create(dir.join("out")))
                .and_then(|()| builder.create(dir.join("apps")))
                .map_err(disk(dir))?;
            let key: Zeroizing<Hash> = Zeroizing::new(rand::random());
            write_private(&key_file, &*key)?;
        }
        let lock = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("lock"))
            .map_err(|_| {
                HomeError::Asked(format!(
                    "{} is no home: start with `bud circle start`",
                    dir.display()
                ))
            })?;
        if lock.try_lock().is_err() {
            return no("another `bud` works in this home");
        }
        let bytes = Zeroizing::new(std::fs::read(&key_file).map_err(disk(&key_file))?);
        let key: Hash = bytes
            .as_slice()
            .try_into()
            .map_err(|_| HomeError::Asked(format!("{} is cut", key_file.display())))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            key: Zeroizing::new(key),
            _lock: lock,
        })
    }

    /// The device's key.
    #[must_use]
    pub fn key(&self) -> &Hash {
        &self.key
    }

    /// A file of the home.
    #[must_use]
    pub fn at(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// The sealed bytes of a volume on its way.
    #[must_use]
    pub fn volume(&self, object: &str) -> PathBuf {
        self.dir.join("out").join(object)
    }

    /// Writes the state.
    ///
    /// # Errors
    ///
    /// [`HomeError::Disk`].
    pub fn save(&self, kept: &Kept) -> Did<()> {
        let plain =
            Zeroizing::new(serde_json::to_vec(kept).map_err(|e| HomeError::Asked(e.to_string()))?);
        let sealed = lock(&self.key, STATE_TAG, &plain)
            .ok_or_else(|| HomeError::Asked("the state does not seal".into()))?;
        write_private(&self.at("state"), &sealed)
    }

    /// Reads it.
    ///
    /// # Errors
    ///
    /// The file is not this device's.
    pub fn load(&self) -> Did<Kept> {
        let path = self.at("state");
        let bytes = std::fs::read(&path).map_err(disk(&path))?;
        unlock(&self.key, STATE_TAG, &bytes)
            .and_then(|plain| serde_json::from_slice(&plain).ok())
            .ok_or_else(|| HomeError::Asked(format!("{} does not open", path.display())))
    }

    /// Writes a circle.
    ///
    /// # Errors
    ///
    /// [`HomeError`].
    pub fn save_circle(&self, circle: &Circle) -> Did<()> {
        let path = self.dir.join("circles").join(hex::encode(circle.id()));
        write_private(&path, &circle.save(&self.key)?)
    }

    /// Every circle.
    ///
    /// # Errors
    ///
    /// [`HomeError`].
    pub fn circles(&self) -> Did<Vec<Circle>> {
        let dir = self.dir.join("circles");
        let mut all = Vec::new();
        for file in std::fs::read_dir(&dir).map_err(disk(&dir))? {
            let path = file.map_err(disk(&dir))?.path();
            if path.extension().is_some() {
                continue;
            }
            let bytes = std::fs::read(&path).map_err(disk(&path))?;
            all.push(Circle::load(&self.key, &bytes)?);
        }
        all.sort_by_key(|c| (!c.is_personal(), c.called().to_owned(), *c.id()));
        Ok(all)
    }

    /// Lets go of a circle's file.
    ///
    /// # Errors
    ///
    /// [`HomeError::Disk`].
    pub fn drop_circle(&self, id: &Hash) -> Did<()> {
        let path = self.dir.join("circles").join(hex::encode(id));
        std::fs::remove_file(&path).map_err(disk(&path))
    }

    /// Keeps the keys of a device that waits for its invitation.
    ///
    /// # Errors
    ///
    /// [`HomeError`].
    pub fn save_joiner(&self, joiner: &Joiner, receive: &Hash) -> Did<()> {
        let kept = joiner.save().map_err(bud_circle::CircleError::from)?;
        let plain = Zeroizing::new([&receive[..], &kept[..]].concat());
        let sealed = lock(&self.key, JOINER_TAG, &plain)
            .ok_or_else(|| HomeError::Asked("the keys do not seal".into()))?;
        write_private(&self.at("joiner"), &sealed)
    }

    /// Takes them out: they enter one circle.
    ///
    /// # Errors
    ///
    /// No device waits here.
    pub fn joiner(&self) -> Did<(Joiner, Zeroizing<Hash>)> {
        let path = self.at("joiner");
        let bytes = std::fs::read(&path)
            .map_err(|_| HomeError::Asked("ask first: `bud circle join`".into()))?;
        let plain = unlock(&self.key, JOINER_TAG, &bytes);
        let parts = plain
            .as_deref()
            .and_then(|p| p.split_first_chunk::<32>())
            .ok_or_else(|| HomeError::Asked(format!("{} does not open", path.display())))?;
        let joiner = Joiner::load(parts.1).map_err(bud_circle::CircleError::from)?;
        Ok((joiner, Zeroizing::new(*parts.0)))
    }

    /// The device is in: its waiting keys go.
    pub fn joined(&self) {
        let _ = std::fs::remove_file(self.at("joiner"));
    }

    /// Writes the space of an app down.
    ///
    /// # Errors
    ///
    /// The disk.
    pub fn save_space(&self, app: &str, space: &Space) -> Did<()> {
        let (circle, records) = space.save(&self.key)?;
        let at = |kind: &str| self.dir.join("apps").join(format!("{app}.{kind}"));
        write_private(&at("circle"), &circle)?;
        write_private(&at("records"), &records)
    }

    /// The space of an app.
    ///
    /// # Errors
    ///
    /// The disk, or a file of another device.
    pub fn space(&self, app: &str) -> Did<Space> {
        let read = |kind: &str| {
            let path = self.dir.join("apps").join(format!("{app}.{kind}"));
            std::fs::read(&path).map_err(disk(&path))
        };
        Ok(Space::load(&self.key, &read("circle")?, &read("records")?)?)
    }
}
