//! The work-lane key of a node: the LMS signer of a lane B member, its HCLE
//! chain, and the sign-once store that keeps the leaf counter on disk.
//!
//! The key file names the member and its seed, sealed with the node key
//! password on the testnet (`crypto::key_file`); the environment names the
//! file ([`WORK_LANE_KEY_FILE_ENV`]), never the config or a log. The one seed
//! gives the LMS tree of every era ([`era_seed`]), the BUDL-2 standby of every
//! era, the LMS identifiers and the HCLE chain, each under its own tag. An
//! operator keeps one file for the life of the membership, and one for each
//! network ([`tie_to_chain`]).
//!
//! There is no leaf counter: the leaf of a signature follows from its slot and
//! role. The key file keeps a crash-safe record of the highest leaf it signed
//! (its `next_leaf` line, counted along the whole lane as
//! [`LaneKey::lane_leaf`] does, so one number serves the trees of all eras),
//! written by a crash-safe replace of the whole file before every signature.
//! A restart never signs with a leaf it already spent and waits for the next
//! slot. The leaves of the trees are public and stored beside the file
//! ([`super::leaf_rows`]). One process signs with a key file at a time
//! ([`load_for_signing`]).

use std::path::{Path, PathBuf};

use budlum_budl::lms::LmsHeight;

use super::lanes::WorkHcleChain;
use super::leaf_rows::LeafRowCache;
use super::sig::{LaneKey, LaneSigner};
use crate::core::hash::hash_fields_bytes;

/// The environment variable that names the work-lane key file.
pub const WORK_LANE_KEY_FILE_ENV: &str = "BUDLUM_WORK_LANE_KEY_FILE";

/// The fewest HCLE links a key file's chain holds.
const MIN_HCLE_CHAIN_LENGTH: usize = 4_096;

/// The HCLE links the chain of a key of `height` holds: one for every leaf of
/// the key.
///
/// A block lock spends one link and one leaf, so the chain never runs out
/// before the key. Every chain used to hold 4,096 links: a testnet member
/// leads some 1,800 locks a day, so it stopped locking after two or three
/// days, with months of leaves left in its key. A key file made then keeps
/// working: the longer chain from its seed holds the head it registered.
#[must_use]
fn hcle_chain_length(height: LmsHeight) -> usize {
    usize::try_from(height.leaves())
        .unwrap_or(usize::MAX)
        .max(MIN_HCLE_CHAIN_LENGTH)
}

/// The lock that keeps a second process from signing with a key file. The
/// operating system releases it when the process ends, a crash included.
///
/// It is taken on a sibling `<file>.lock`: the key file itself is replaced by
/// a rename at every signature, and a lock on the inode that was renamed away
/// excludes nobody.
#[derive(Debug)]
pub struct SigningLock {
    _file: std::fs::File,
}

impl SigningLock {
    /// Lock the key file at `path` for this process.
    ///
    /// # Errors
    ///
    /// Another process holds the lock, or the lock file cannot be opened.
    pub(crate) fn take(path: &Path) -> Result<Self, String> {
        let mut name = path.as_os_str().to_owned();
        name.push(".lock");
        let lock_path = PathBuf::from(name);
        if std::fs::symlink_metadata(&lock_path).is_ok_and(|meta| !meta.file_type().is_file()) {
            return Err(format!("{} is not a regular file", lock_path.display()));
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options
            .open(&lock_path)
            .map_err(|e| format!("cannot open {}: {e}", lock_path.display()))?;
        file.try_lock().map_err(|e| {
            format!(
                "cannot lock {} ({e}): does another node sign with this key file?",
                lock_path.display()
            )
        })?;
        Ok(Self { _file: file })
    }
}

/// The secret of a work-lane key file, and what the signers of all its eras
/// come from.
#[derive(Clone)]
pub struct WorkKeySecret {
    member: [u8; 32],
    seed: zeroize::Zeroizing<[u8; 32]>,
    height: LmsHeight,
    rows: LeafRowCache,
}

impl std::fmt::Debug for WorkKeySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkKeySecret")
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

impl WorkKeySecret {
    /// The secret `seed` of a member whose LMS trees have `height`, with the
    /// leaves of its trees kept in `rows`.
    #[must_use]
    pub fn new(member: [u8; 32], seed: [u8; 32], height: LmsHeight, rows: LeafRowCache) -> Self {
        Self {
            member,
            seed: zeroize::Zeroizing::new(seed),
            height,
            rows,
        }
    }

    /// How many slots one era of the secret's keys covers.
    #[must_use]
    pub const fn era_slots(&self) -> u64 {
        self.height.leaves() as u64 / super::sig::LANE_ROLES
    }

    /// The secret for a node that already runs: a tree it has to derive takes
    /// one core.
    #[must_use]
    pub(crate) fn on_one_core(mut self) -> Self {
        self.rows = self.rows.on_one_core();
        self
    }

    /// The member's LMS signer for the era from slot `era_start`, above every
    /// leaf below `next_leaf` of the lane count.
    ///
    /// # Errors
    ///
    /// A derivation thread that stopped, as text.
    pub fn signer(&self, era_start: u64, next_leaf: u64) -> Result<LaneSigner, String> {
        let seed = zeroize::Zeroizing::new(era_seed(&self.seed, era_start));
        self.rows.lms(
            self.height,
            &seed,
            lms_identifier(&self.member, era_start, &seed),
            era_start,
            spent_in_tree(era_start, next_leaf),
        )
    }

    /// The member's standby signer for the era from slot `era_start`:
    /// `BUDL2_L5_W8` at one slot per block where the primary is the network
    /// height (H20), the test row elsewhere.
    ///
    /// # Errors
    ///
    /// The BUDL key generation error, as text.
    pub fn standby_signer(&self, era_start: u64, next_leaf: u64) -> Result<LaneSigner, String> {
        let row = if self.height == LmsHeight::H20 {
            super::sig::BudlRow::L5W8
        } else {
            super::sig::BudlRow::TestFast
        };
        let seed = zeroize::Zeroizing::new(standby_seed(&self.seed));
        self.rows.standby(
            row,
            &seed,
            standby_param(&self.member, &seed),
            era_start,
            spent_in_tree(era_start, next_leaf),
        )
    }

    /// The signer of `key`, one the chain holds for the member: its key of an
    /// era or its standby.
    ///
    /// # Errors
    ///
    /// A key the secret does not give. Another file's LMS key and another
    /// signer's BUDL key are told by their public identifiers, before a tree
    /// is derived for them.
    pub fn signer_of(&self, key: &LaneKey, next_leaf: u64) -> Result<LaneSigner, String> {
        let era_start = key.era_start();
        let signer = match key {
            LaneKey::Lms { public_key, .. } => {
                let seed = zeroize::Zeroizing::new(era_seed(&self.seed, era_start));
                let own = budlum_budl::lms::LmsPublicKey::from_bytes(public_key).is_ok_and(|pk| {
                    pk.identifier == lms_identifier(&self.member, era_start, &seed)
                });
                own.then(|| self.signer(era_start, next_leaf)).transpose()?
            }
            LaneKey::Budl { .. } => {
                let seed = zeroize::Zeroizing::new(standby_seed(&self.seed));
                let spent = spent_in_tree(era_start, next_leaf);
                let own = standby_param(&self.member, &seed);
                Some(self.rows.signer_under(key, &seed, own, spent)?)
            }
        };
        signer.filter(|signer| signer.key() == *key).ok_or_else(|| {
            format!(
                "the work-lane key file does not hold the key the chain has for the era from slot {era_start}"
            )
        })
    }

    /// HCLE chain `number` of `member` under this secret.
    fn hcle(&self, member: [u8; 32], number: u32) -> WorkHcleChain {
        let seed = match number {
            0 => hcle_seed(&self.seed),
            n => hash_fields_bytes(&[
                b"BDLM_WORK_HCLE_SEED_V1",
                self.seed.as_slice(),
                &n.to_le_bytes(),
            ]),
        };
        WorkHcleChain::new(member, seed, hcle_chain_length(self.height))
    }
}

/// How many HCLE chains one key file holds, one after another.
///
/// exposed for: `bud work refresh-hcle`, which names the number when a key is
/// on its last chain.
pub const MAX_HCLE_CHAINS: u32 = 8;

/// The HCLE chains of one work-lane member.
///
/// A chain opens one link for each lock its member leads and ends after a
/// million, less than a year on a small work lane. The member registers the
/// next one of the same key file before that (`LaneTx::RefreshWorkHcle`), and
/// its node finds the chain a head belongs to by itself.
pub struct WorkHcleChains {
    member: [u8; 32],
    /// What the chains come from; `None` for one chain given as it is.
    secret: Option<WorkKeySecret>,
    /// The chain in use and its number.
    held: Option<(u32, WorkHcleChain)>,
    /// The last head no chain held, so a member that asks again on every tick
    /// does not hash all chains each time.
    absent: Option<[u8; 32]>,
}

impl std::fmt::Debug for WorkHcleChains {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkHcleChains")
            .field("member", &self.member)
            .field("held", &self.held)
            .finish_non_exhaustive()
    }
}

impl From<WorkHcleChain> for WorkHcleChains {
    fn from(chain: WorkHcleChain) -> Self {
        Self {
            member: *chain.member(),
            secret: None,
            held: Some((0, chain)),
            absent: None,
        }
    }
}

impl WorkHcleChains {
    /// The chains of `member` under `secret`; the first is built when it is
    /// asked for.
    #[must_use]
    pub const fn new(member: [u8; 32], secret: WorkKeySecret) -> Self {
        Self {
            member,
            secret: Some(secret),
            held: None,
            absent: None,
        }
    }

    /// The member the chains belong to.
    #[must_use]
    pub const fn member(&self) -> &[u8; 32] {
        &self.member
    }

    /// Chain `number`, which stays in use from here on.
    fn hold(&mut self, number: u32) -> Option<&WorkHcleChain> {
        if self.held.as_ref().is_none_or(|(held, _)| *held != number) {
            let secret = self.secret.as_ref()?;
            if number >= MAX_HCLE_CHAINS {
                return None;
            }
            self.held = Some((number, secret.hcle(self.member, number)));
        }
        self.held.as_ref().map(|(_, chain)| chain)
    }

    /// The head chain `number` is registered with; `None` past the last one.
    pub fn commitment(&mut self, number: u32) -> Option<[u8; 32]> {
        self.hold(number).map(WorkHcleChain::commitment)
    }

    /// The number of the chain `head` is a link of, and how many locks that
    /// chain still opens from it.
    pub fn find(&mut self, head: &[u8; 32]) -> Option<(u32, usize)> {
        if self.absent == Some(*head) {
            return None;
        }
        // Heads go through the chains in order, so the one in use comes first
        // and the one after it next.
        let first = self.held.as_ref().map_or(0, |(number, _)| *number);
        for step in 0..MAX_HCLE_CHAINS {
            let number = first.saturating_add(step) % MAX_HCLE_CHAINS;
            let left = self.hold(number).and_then(|chain| chain.links_left(head));
            if let Some(left) = left {
                return Some((number, left));
            }
        }
        self.absent = Some(*head);
        None
    }

    /// The reveal that opens `head` for a lock its member leads.
    pub fn reveal_for(&mut self, head: &[u8; 32]) -> Option<[u8; 32]> {
        let (number, _) = self.find(head)?;
        self.hold(number)?.reveal_for(head)
    }
}

/// The highest spent leaf of the tree of the era from `era_start` when every
/// leaf below `next_leaf` of the lane count is spent; `None` when the tree has
/// not signed.
fn spent_in_tree(era_start: u64, next_leaf: u64) -> Option<u32> {
    let spent = next_leaf
        .checked_sub(era_start.checked_mul(super::sig::LANE_ROLES)?)?
        .checked_sub(1)?;
    Some(u32::try_from(spent).unwrap_or(u32::MAX))
}

/// A loaded work-lane key.
#[derive(Debug)]
pub struct WorkLaneKey {
    /// The member id: the work-lane account's address bytes.
    pub member: [u8; 32],
    /// What the signers of every era are derived from.
    pub secret: WorkKeySecret,
    /// The stored counter: every leaf of the lane count below it is spent.
    pub next_leaf: u64,
    /// The member's HCLE chains.
    pub hcle: WorkHcleChains,
    /// The sign-once store: the key file, whose `next_leaf` line holds the
    /// counter.
    pub counter_path: PathBuf,
    /// Held by the process that signs with the file; `None` in a key that was
    /// only read ([`load`]).
    pub lock: Option<SigningLock>,
}

fn hex32(value: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(value.trim().trim_start_matches("0x"))
        .map_err(|_| format!("the work-lane key {what} is not hex"))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| format!("the work-lane key {what} does not hold 32 bytes"))
}

/// How much of a key's public identifier names its owner. The rest tells the
/// trees of two seeds of one owner apart.
const OWNER_BYTES: usize = 12;

/// An identifier that names `owner`, told apart from the owner's others by
/// `own`.
fn owned_id(owner: &[u8; 32], own: &[u8; 32]) -> [u8; 16] {
    let mut id = [0u8; 16];
    let bytes = owner.iter().take(OWNER_BYTES).chain(own);
    for (slot, byte) in id.iter_mut().zip(bytes) {
        *slot = *byte;
    }
    id
}

/// Whether `id` is an [`owned_id`] of `owner`.
fn id_names(id: &[u8; 16], owner: &[u8; 32]) -> bool {
    id.iter()
        .zip(owner)
        .take(OWNER_BYTES)
        .all(|(have, want)| have == want)
}

/// The part of an LMS identifier that names the owner and the era.
fn lms_owner(member: &[u8; 32], era_start: u64) -> [u8; 32] {
    hash_fields_bytes(&[b"BDLM_LMS_OWNER_V1", member, &era_start.to_le_bytes()])
}

/// The LMS identifier of the tree `seed` gives `member` for the era from slot
/// `era_start`. Every hash of an LMS tree covers its identifier, so a tree is
/// its owner's by construction: a public key copied from a pending transaction
/// is of no use to another account, and holds nobody's place.
#[must_use]
pub fn lms_identifier(member: &[u8; 32], era_start: u64, seed: &[u8; 32]) -> [u8; 16] {
    let owner = lms_owner(member, era_start);
    let digest = hash_fields_bytes(&[b"BDLM_WORK_LMS_ID_V1", seed]);
    owned_id(&owner, &digest)
}

/// The part of a work-lane standby's signer parameter that names the member.
fn standby_owner(member: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[b"BDLM_WORK_STANDBY_OWNER_V1", member])
}

/// The BUDL signer parameter of the standby keys `seed` gives `member`: the
/// same in every era, and the member's by construction as
/// [`lms_identifier`] is.
#[must_use]
pub(crate) fn standby_param(member: &[u8; 32], seed: &[u8; 32]) -> [u8; 16] {
    owned_id(
        &standby_owner(member),
        &hash_fields_bytes(&[b"BDLM_WORK_STANDBY_PARAM_V1", seed]),
    )
}

/// Whether `key` names `member`: an LMS key by its identifier and era
/// ([`lms_identifier`]), a BUDL key as the member's work-lane standby
/// ([`standby_param`]).
#[must_use]
pub(crate) fn key_names(key: &LaneKey, member: &[u8; 32]) -> bool {
    let (public_key, era_start) = match key {
        LaneKey::Budl { param, .. } => return id_names(param, &standby_owner(member)),
        LaneKey::Lms {
            public_key,
            era_start,
        } => (public_key, era_start),
    };
    budlum_budl::lms::LmsPublicKey::from_bytes(public_key)
        .is_ok_and(|public| id_names(&public.identifier, &lms_owner(member, *era_start)))
}

/// The seed of a signer's LMS tree for the era from slot `era_start`: `seed`
/// itself for the first era of the chain, a seed of its own for every other.
///
/// An LMS tree does not know its era. The same tree registered for two eras
/// signs a slot of each with one one-time key, and two messages under it give
/// the key away.
#[must_use]
pub fn era_seed(seed: &[u8; 32], era_start: u64) -> [u8; 32] {
    if era_start == 0 {
        return *seed;
    }
    hash_fields_bytes(&[b"BDLM_LMS_ERA_SEED_V1", seed, &era_start.to_le_bytes()])
}

/// The seed of the member's standby key: a BUDL-2 tree, the SHAKE-256
/// family apart from the primary's SHA-256 LMS tree, derived from the one
/// seed the key file keeps. BUDL-2 derives the tree of each era itself.
fn standby_seed(seed: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[b"BDLM_WORK_STANDBY_SEED_V1", seed])
}

/// The HCLE seed derived from `seed`.
#[must_use]
pub(crate) fn hcle_seed(seed: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[b"BDLM_WORK_HCLE_SEED_V1", seed])
}

fn field_name(line: &str) -> Option<&str> {
    line.split_once('=').map(|(k, _)| k.trim())
}

/// The value of the clear line `name` of a key file.
fn clear_line<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines()
        .filter_map(|line| line.trim().split_once('='))
        .filter(|(k, _)| k.trim() == name)
        .map(|(_, v)| v.trim())
        .next_back()
}

/// Set the clear line `name` of the key file at `path` durably: the file is
/// rewritten whole to an owner-only sibling, synced, and renamed over itself,
/// so it is always either the old or the new file.
fn set_clear_line(path: &Path, text: &str, name: &str, value: u64) -> std::io::Result<()> {
    let mut out = zeroize::Zeroizing::new(String::with_capacity(text.len() + 64));
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if field_name(line) != Some(name) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!("{name}={value}\n"));
    crate::crypto::key_file::write_durable_owner_only(path, out.as_bytes())
}

/// Write `next` into the key file at `path` durably. The counter never moves
/// back: a lower `next` than the file holds keeps the file's.
///
/// # Errors
///
/// Any I/O error: the caller must not sign then.
pub fn write_next_leaf(path: &Path, next: u64) -> std::io::Result<()> {
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path)?);
    let stored = clear_line(&text, "next_leaf")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    set_clear_line(path, &text, "next_leaf", next.max(stored))
}

/// The leaf counter a key file's clear lines hold, 0 when none.
fn stored_next_leaf(text: &str) -> Result<u64, String> {
    clear_line(text, "next_leaf").map_or(Ok(0), |v| {
        v.parse()
            .map_err(|_| String::from("the work-lane key next_leaf is not a number"))
    })
}

/// Tie the key file at `path` to the chain `chain_id`: the first chain it is
/// used on is written into its clear `chain` line, and no other takes it.
///
/// The leaf of a signature follows from its height, so one key on two networks
/// signs the same leaves over two chains' messages. That gives the one-time
/// keys away and costs the member its bond, and the counter in the file does
/// not see it once the file is copied to a second machine.
///
/// # Errors
///
/// The file belongs to another chain, a running node signs with an untied
/// file, or the file cannot be read or written.
pub fn tie_to_chain(path: &Path, chain_id: u64) -> Result<(), String> {
    if tied_to(path, chain_id)? {
        return Ok(());
    }
    // A signing node replaces the file at every signature: a write beside it
    // could take its counter back.
    let _lock = SigningLock::take(path)?;
    tie_locked(path, chain_id)
}

/// Whether the file names `chain_id`; `false` when it names no chain yet.
fn tied_to(path: &Path, chain_id: u64) -> Result<bool, String> {
    let text = read_key_text(path)?;
    let Some(tied) = clear_line(&text, "chain") else {
        return Ok(false);
    };
    if tied.parse() == Ok(chain_id) {
        return Ok(true);
    }
    Err(format!(
        "the work-lane key file {} belongs to chain {tied}, not {chain_id}: a key that signs on \
         two networks gives its one-time keys away. Make one for this network with `bud work init`",
        path.display()
    ))
}

/// [`tie_to_chain`] for the process that holds the file's lock.
fn tie_locked(path: &Path, chain_id: u64) -> Result<(), String> {
    if tied_to(path, chain_id)? {
        return Ok(());
    }
    set_clear_line(path, &read_key_text(path)?, "chain", chain_id)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn read_key_text(path: &Path) -> Result<zeroize::Zeroizing<String>, String> {
    std::fs::read_to_string(path)
        .map(zeroize::Zeroizing::new)
        .map_err(|e| format!("cannot read the work-lane key file {}: {e}", path.display()))
}

/// Write a new work-lane key file holding `body` (its `member`, `seed` and
/// `height` lines). With a password the body is sealed
/// (`crypto::key_file::seal`) and the file is the testnet key file; without
/// one it is written in the clear, which only a devnet node accepts. An
/// existing file is never overwritten.
///
/// # Errors
///
/// A sealing failure, an existing file, or a write failure.
pub fn write_new(path: &Path, body: &str, password: Option<&str>) -> Result<(), String> {
    use std::io::Write as _;
    let text = match password {
        Some(password) => crate::crypto::key_file::seal(
            body.as_bytes(),
            password,
            crate::crypto::key_file::SEALED_KEY_ITERATIONS,
        )?,
        None => body.to_string(),
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut handle = options.open(path).map_err(|e| {
        format!(
            "cannot create {} (a key file is never overwritten): {e}",
            path.display()
        )
    })?;
    handle
        .write_all(text.as_bytes())
        .and_then(|()| handle.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// [`load`] for the process that signs with the key: it holds the file's
/// [`SigningLock`] for as long as it holds the key.
///
/// Two nodes on one key file, such as an old service that did not stop, both
/// read leaf `n` and both sign with it: one leaf over two messages, which
/// costs the member its bond.
///
/// # Errors
///
/// Another process signs with the file, accounts other than its owner can
/// read it, it belongs to another chain than `chain_id`, or any error of
/// [`load`].
pub fn load_for_signing(path: &Path, chain_id: u64) -> Result<WorkLaneKey, String> {
    crate::crypto::key_file::require_owner_only(path)
        .map_err(|e| format!("the work-lane key file: {e}"))?;
    let lock = SigningLock::take(path)?;
    let mut key = load(path)?;
    tie_locked(path, chain_id)?;
    key.lock = Some(lock);
    // Hashed before the node runs, not when it leads its first lock.
    let _ = key.hcle.commitment(0);
    Ok(key)
}

/// Load the key file at `path`.
///
/// The secret part holds `member=<64 hex>`, `seed=<64 hex>` and, optionally,
/// `height=<5|20>` (20 by default), one per line. On the testnet it is sealed
/// (`crypto::key_file`) and opened with the node key password; the
/// `next_leaf=<n>` counter (0 by default) and the `chain=<id>` line of
/// [`tie_to_chain`] are clear lines of the same file either way, so they are
/// written without the password.
///
/// # Errors
///
/// An unreadable or malformed file, or a sealed file the password does not
/// open.
pub fn load(path: &Path) -> Result<WorkLaneKey, String> {
    let text = read_key_text(path)?;
    let password = if crate::crypto::key_file::is_sealed(text.as_bytes()) {
        Some(crate::crypto::key_file::node_key_password()?)
    } else {
        None
    };
    load_text(&text, password.as_ref().map(|p| p.as_str()), path)
}

fn load_text(text: &str, password: Option<&str>, path: &Path) -> Result<WorkLaneKey, String> {
    let next_leaf = stored_next_leaf(text)?;
    let opened = match password {
        Some(password) if crate::crypto::key_file::is_sealed(text.as_bytes()) => Some(
            crate::crypto::key_file::open(text, password)
                .map_err(|e| format!("the work-lane key file {}: {e}", path.display()))?,
        ),
        _ => None,
    };
    let secret = match &opened {
        Some(bytes) => std::str::from_utf8(bytes)
            .map_err(|_| String::from("the sealed work-lane key is not text"))?,
        None if crate::crypto::key_file::is_sealed(text.as_bytes()) => {
            return Err(String::from("the work-lane key file is sealed"))
        }
        None => text,
    };
    let (mut member, mut seed, mut height) = (None, None, LmsHeight::H20);
    for line in secret.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("the work-lane key line `{k}` has no `=`", k = line))?;
        match k.trim() {
            "member" => member = Some(hex32(v, "member")?),
            "seed" => seed = Some(hex32(v, "seed")?),
            "height" => {
                height = match v.trim() {
                    "5" => LmsHeight::H5,
                    "20" => LmsHeight::H20,
                    other => return Err(format!("unknown LMS height {other}")),
                }
            }
            "next_leaf" | "chain" => {}
            other => return Err(format!("unknown work-lane key field {other}")),
        }
    }
    let member = member.ok_or("the work-lane key file names no member")?;
    let seed = seed.ok_or("the work-lane key file holds no seed")?;
    let secret = WorkKeySecret::new(member, seed, height, LeafRowCache::beside(path));
    Ok(WorkLaneKey {
        member,
        hcle: WorkHcleChains::new(member, secret.clone()),
        secret,
        next_leaf,
        counter_path: path.to_path_buf(),
        lock: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_file_loads_and_resumes_at_the_stored_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.key");
        std::fs::write(
            &path,
            format!(
                "member={}\nseed={}\nheight=5\n",
                "11".repeat(32),
                "22".repeat(32)
            ),
        )
        .unwrap();
        let mut key = load(&path).unwrap();
        assert_eq!(key.member, [0x11; 32]);
        let signer = |key: &WorkLaneKey| key.secret.signer(0, key.next_leaf).unwrap();
        assert_eq!(signer(&key).next_leaf(), Some(0));
        write_next_leaf(&key.counter_path, 7).unwrap();
        let mut again = load(&path).unwrap();
        assert_eq!(signer(&again).next_leaf(), Some(7));
        // The counter lives in the key file and never moves back.
        assert_eq!(key.counter_path, path);
        write_next_leaf(&path, 3).unwrap();
        assert_eq!(load(&path).unwrap().next_leaf, 7);
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("next_leaf=7"));
        assert!(!dir.path().join("work.key.tmp").exists());
        assert_eq!(signer(&again).key(), signer(&key).key());
        assert!(key.hcle.commitment(0).is_some());
        assert_eq!(again.hcle.commitment(0), key.hcle.commitment(0));
    }

    /// The member's node opens a head on whichever of its chains it is: after
    /// a refresh the next one, and the first one again when a reorganization
    /// took the refresh back.
    #[test]
    fn a_refreshed_hcle_head_is_opened_from_the_next_chain() {
        let secret = WorkKeySecret::new(
            [0x11; 32],
            [0x22; 32],
            LmsHeight::H5,
            LeafRowCache::default(),
        );
        let member = [0x11; 32];
        let mut chains = WorkHcleChains::new(member, secret);
        let heads: Vec<[u8; 32]> = (0..2).filter_map(|n| chains.commitment(n)).collect();
        assert_ne!(heads[0], heads[1]);
        assert!(chains.commitment(MAX_HCLE_CHAINS).is_none());
        for (number, head) in [(0, heads[0]), (1, heads[1]), (0, heads[0])] {
            assert_eq!(chains.find(&head), Some((number, MIN_HCLE_CHAIN_LENGTH)));
            let reveal = chains.reveal_for(&head).unwrap();
            assert!(super::super::lanes::work_hcle_opens(
                &member, &head, &reveal
            ));
            assert_eq!(
                chains.find(&reveal),
                Some((number, MIN_HCLE_CHAIN_LENGTH - 1))
            );
        }
        assert_eq!(chains.find(&[9; 32]), None);
        assert_eq!(chains.find(&heads[0]), Some((0, MIN_HCLE_CHAIN_LENGTH)));

        // The last link of a chain is its seed: it is on the chain and opens
        // nothing.
        let short = WorkHcleChain::new(member, [7; 32], 1);
        let mut short = WorkHcleChains::from(short);
        let head = short.commitment(0).unwrap();
        let last = short.reveal_for(&head).unwrap();
        assert_eq!(last, [7; 32]);
        assert_eq!(short.find(&last), Some((0, 0)));
        assert!(short.reveal_for(&last).is_none());
    }

    #[test]
    fn a_sealed_key_file_keeps_its_counter_in_the_clear() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.key");
        let body = format!(
            "member={}\nseed={}\nheight=5\n",
            "11".repeat(32),
            "22".repeat(32)
        );
        let text = crate::crypto::key_file::seal(body.as_bytes(), "work password", 2).unwrap();
        std::fs::write(&path, &text).unwrap();
        assert!(!text.contains(&"22".repeat(32)));
        let key = load_text(&text, Some("work password"), &path).unwrap();
        assert_eq!(key.member, [0x11; 32]);
        assert_eq!(key.next_leaf, 0);
        // The counter is written without the password and survives a reopen.
        write_next_leaf(&path, 5).unwrap();
        let again = std::fs::read_to_string(&path).unwrap();
        assert!(again.contains("next_leaf=5"));
        let reopened = load_text(&again, Some("work password"), &path).unwrap();
        assert_eq!(reopened.next_leaf, 5);
        let first_key = |key: &WorkLaneKey| key.secret.signer(0, 0).unwrap().key();
        assert_eq!(first_key(&reopened), first_key(&key));
        assert!(load_text(&again, Some("wrong password"), &path).is_err());
        assert!(load_text(&again, None, &path).is_err());
        let fresh = dir.path().join("fresh.key");
        write_new(&fresh, &body, None).unwrap();
        assert!(write_new(&fresh, &body, None).is_err(), "never overwritten");
    }

    /// A chain of 4,096 links lasted a testnet member two or three days while
    /// its key had months of leaves left. It now holds a link for every leaf,
    /// and still opens the head a key file made before registered.
    #[test]
    fn the_hcle_chain_lasts_as_long_as_the_key() {
        assert_eq!(hcle_chain_length(LmsHeight::H20), 1 << 20);
        assert_eq!(hcle_chain_length(LmsHeight::H5), MIN_HCLE_CHAIN_LENGTH);
        let (member, seed) = ([0x11; 32], hcle_seed(&[0x22; 32]));
        let old = WorkHcleChain::new(member, seed, 4_096).commitment();
        let longer = WorkHcleChain::new(member, seed, 3 * 4_096);
        let reveal = longer.reveal_for(&old).expect("the old head opens");
        assert!(super::super::lanes::work_hcle_opens(&member, &old, &reveal));
    }

    /// Two processes that sign with one key file sign two messages with one
    /// leaf. The second one is refused until the first lets go; reading the
    /// file, as the wallet commands do, needs no lock.
    #[test]
    fn one_process_signs_with_a_key_file_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.key");
        std::fs::write(
            &path,
            format!(
                "member={}\nseed={}\nheight=5\n",
                "11".repeat(32),
                "22".repeat(32)
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |bits| std::fs::Permissions::from_mode(bits);
            std::fs::set_permissions(&path, mode(0o644)).unwrap();
            assert!(load_for_signing(&path, 7)
                .unwrap_err()
                .contains("chmod 600"));
            std::fs::set_permissions(&path, mode(0o600)).unwrap();
        }
        let first = load_for_signing(&path, 7).unwrap();
        assert!(first.lock.is_some());
        // A signature replaces the key file; the lock outlives that.
        write_next_leaf(&path, 1).unwrap();
        assert!(load_for_signing(&path, 7)
            .unwrap_err()
            .contains("cannot lock"));
        assert!(load(&path).unwrap().lock.is_none());
        drop(first);
        assert_eq!(load_for_signing(&path, 7).unwrap().next_leaf, 1);
    }

    /// The leaf follows from the height alone, so a copy of one key file on a
    /// second network would sign every leaf twice.
    #[test]
    fn a_key_file_signs_on_the_network_it_first_signed_on() {
        let dir = tempfile::tempdir().unwrap();
        let body = format!(
            "member={}\nseed={}\nheight=5\n",
            "11".repeat(32),
            "22".repeat(32)
        );
        for password in [None, Some("a key password")] {
            let path = dir.path().join(format!("work-{}.key", password.is_some()));
            write_new(&path, &body, password).unwrap();
            write_next_leaf(&path, 5).unwrap();
            tie_to_chain(&path, 45_261).unwrap();
            // Tied once, a signature and a second tie leave the line alone.
            write_next_leaf(&path, 6).unwrap();
            tie_to_chain(&path, 45_261).unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            assert_eq!(text.matches("chain=45261\n").count(), 1);
            assert_eq!(text.matches("next_leaf=6\n").count(), 1);
            let loaded = load_text(&text, password, &path).unwrap();
            assert_eq!((loaded.member, loaded.next_leaf), ([0x11; 32], 6));
            // The copy is refused elsewhere, and nothing is written into it.
            let copy = dir.path().join("copy.key");
            std::fs::copy(&path, &copy).unwrap();
            let refused = tie_to_chain(&copy, 45_260).unwrap_err();
            assert!(refused.contains("belongs to chain 45261"), "{refused}");
            assert_eq!(std::fs::read_to_string(&copy).unwrap(), text);
        }
        // A file with a line that is no number belongs to no chain it can say.
        let odd = dir.path().join("odd.key");
        write_new(&odd, &format!("{body}chain=main\n"), None).unwrap();
        assert!(load_for_signing(&odd, 1).is_err());
    }

    /// Whoever ties an untied file writes it, which a signing node does too.
    #[test]
    fn an_untied_file_is_not_written_beside_a_signing_node() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.key");
        write_new(&path, "member=\n", None).unwrap();
        let lock = SigningLock::take(&path).unwrap();
        assert!(tie_to_chain(&path, 1).unwrap_err().contains("cannot lock"));
        drop(lock);
        tie_to_chain(&path, 1).unwrap();
    }

    /// One key file serves every era. Each LMS era is a tree of its own: the
    /// first tree registered again for a later era would sign other slots with
    /// leaves it had spent. The counter runs along the lane, so it says for
    /// every tree which of its leaves are behind.
    #[test]
    fn one_key_file_holds_the_keys_of_every_era() {
        use super::super::sig::{BudlRow, LaneRole};
        let secret = WorkKeySecret::new(
            [0x11; 32],
            [0x22; 32],
            LmsHeight::H5,
            LeafRowCache::default(),
        );
        let first = secret.signer(0, 0).unwrap().key();
        let end = first.era_end();
        let next = secret.signer(end, 0).unwrap().key();
        assert_eq!(next.era_start(), end);
        assert!(!first.same_signer(&next));
        assert_ne!(first.tree_digest(), next.tree_digest());

        // The counter stands behind the block leaf of the era's third slot.
        let counter = next.lane_leaf(end + 2, LaneRole::Block).unwrap() + 1;
        let mut resumed = secret.signer_of(&next, counter).unwrap();
        assert!(resumed.sign(end + 1, b"spent").is_err());
        assert!(resumed
            .sign_role(end + 2, LaneRole::Block, b"spent")
            .is_err());
        assert!(resumed.sign(end + 2, b"open").is_ok());
        // Nothing of the next tree is spent by the slots before it.
        let before = secret.signer_of(&next, 2 * end).unwrap();
        assert_eq!(before.next_leaf(), Some(0));

        let standby = secret.standby_signer(end, 0).unwrap().key();
        assert!(matches!(
            standby,
            LaneKey::Budl {
                row: BudlRow::TestFast,
                window: 1,
                ..
            }
        ));
        assert_eq!(standby.era_start(), end);
        assert_eq!(secret.signer_of(&standby, 0).unwrap().key(), standby);

        let other = WorkKeySecret::new(
            [0x11; 32],
            [0x23; 32],
            LmsHeight::H5,
            LeafRowCache::default(),
        );
        for key in [&first, &next, &standby] {
            assert!(other.signer_of(key, 0).is_err());
        }
    }

    #[test]
    fn a_malformed_key_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.key");
        std::fs::write(&path, "member=zz\n").unwrap();
        assert!(load(&path).is_err());
        std::fs::write(&path, format!("seed={}\n", "22".repeat(32))).unwrap();
        assert!(load(&path).is_err());
    }
}
