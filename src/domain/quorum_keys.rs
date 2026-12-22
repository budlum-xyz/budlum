//! The signing keys of a quorum domain (`PoA` or BFT) and their public
//! records.
//!
//! The hub finalizes a quorum domain only under the set its registration
//! committed, and the commitment covers the keys, not the addresses alone: a
//! `PoA` domain commits each authority's Ed25519 and ML-DSA-87 key, a BFT
//! domain each validator's BLS key, proof of possession and lane A key. A
//! ceremony or a registration therefore takes the public records of this
//! module, and the producer signs with the seeds of the same key file.
//!
//! A lane A key signs once per leaf. A domain commits every height, so its
//! lane keys have an epoch window of one block ([`DOMAIN_LANE_WINDOW`]) and
//! the producer keeps the leaves it spent in a journal beside the key file
//! ([`LaneJournal`]): one process per block would otherwise sign two blocks
//! with one one-time key after a restart.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::chain::finality::{ValidatorEntry, ValidatorSetSnapshot};
use crate::consensus::ldf::sig::{BudlRow, LaneKey, LaneRole, LaneSigner};
use crate::consensus::ldf::work_key::SigningLock;
use crate::core::address::Address;
use crate::crypto::authority::{AuthorityKeypair, AuthorityPublicKey};
use crate::crypto::primitives::BlsKeypair;
use crate::domain::finality_adapter::PoAAuthorityKey;
use crate::domain::producer::BftMember;
use crate::domain::types::{DomainId, Hash32};

/// The epoch window of a domain validator's lane key, in domain blocks. The
/// hub takes one commitment per domain height, so a wider window would sign
/// several blocks with one one-time leaf.
pub const DOMAIN_LANE_WINDOW: u64 = 1;

/// The fewest and the most authorities a set names. Every `PoA` commitment
/// carries each authority's key and two thirds of the signatures, and a set
/// change carries both sets; a larger set does not fit one transaction
/// (`consensus::budget::MAX_TX_BYTES`), so its domain could not commit or
/// could never change its set.
pub const AUTHORITY_SET_SIZES: std::ops::RangeInclusive<usize> = 3..=16;

/// The fewest and the most validators a BFT set names: `3f + 1` for one
/// fault, and what a set change fits into one transaction.
pub const VALIDATOR_SET_SIZES: std::ops::RangeInclusive<usize> = 4..=48;

/// A lane key has two leaves for each domain height. The finality leaf signs
/// the block of the height.
const BLOCK_ROLE: LaneRole = LaneRole::Finality;

/// The block leaf signs changes of the domain's set
/// ([`crate::settlement::set_rotation`]) and never a block, so a domain whose
/// keys signed their last block can still name its next set.
pub const SET_CHANGE_ROLE: LaneRole = LaneRole::Block;

/// The set changes one lane key signs. A signer that signed a proposal nobody
/// finished has the other ones left.
const SET_CHANGE_SLOTS: u32 = 16;

/// The lane A row the domain keys of a public network use: the row of the
/// network's own lane A keys.
#[must_use]
pub fn production_row() -> BudlRow {
    crate::consensus::ldf::params::LdfParams::lane_a_row(
        crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value(),
    )
}

/// Whether the lane A key behind `map` may sign the domain block at `height`:
/// the height has a leaf of its own.
#[must_use]
pub fn signs_block_at(map: &budlum_budl::LeafMap, height: u64) -> bool {
    map.window.0 == DOMAIN_LANE_WINDOW && map.leaf_for(height, BLOCK_ROLE.index()).is_ok()
}

/// The domain height whose [`SET_CHANGE_ROLE`] leaf signs a set change in
/// `slot`: slot 0 is the last height of the key. `None` for a slot the key
/// does not have.
#[must_use]
pub fn rotation_height(map: &budlum_budl::LeafMap, slot: u32) -> Option<u64> {
    (map.window.0 == DOMAIN_LANE_WINDOW
        && slot < SET_CHANGE_SLOTS
        && u64::from(slot) < map.era_epochs())
    .then(|| map.era_end().checked_sub(1 + u64::from(slot)))
    .flatten()
}

/// The largest key file or record file this module reads.
const MAX_KEYS_BYTES: u64 = 1_048_576;

fn decode_hex(text: &str, what: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    hex::decode(text.strip_prefix("0x").unwrap_or(text)).map_err(|_| format!("{what} is not hex"))
}

fn decode_seed<const N: usize>(text: &str, what: &str) -> Result<[u8; N], String> {
    decode_hex(text, what)?
        .try_into()
        .map_err(|_| format!("{what} is not {N} bytes of hex"))
}

/// The public record of one validator of a BFT domain, in hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainValidatorRecord {
    /// The validator's address: its identity in the set.
    pub address: Address,
    /// The BLS public key (96 bytes).
    pub bls_public_key: String,
    /// The proof of possession of that key, bound to the domain's chain id
    /// and the address (48 bytes).
    pub pop_signature: String,
    /// The lane A key in its canonical encoding.
    pub lane_key: String,
}

impl DomainValidatorRecord {
    /// The snapshot entry of this record: one validator, one vote.
    ///
    /// # Errors
    ///
    /// A field that is not hex.
    pub fn entry(&self) -> Result<ValidatorEntry, String> {
        let field = |text: &str, what: &str| {
            decode_hex(text, what).map_err(|e| format!("BFT validator {}: {e}", self.address))
        };
        Ok(ValidatorEntry {
            address: self.address,
            stake: 1,
            bls_public_key: field(&self.bls_public_key, "the BLS key")?,
            pop_signature: field(&self.pop_signature, "the proof of possession")?,
            lane_key: field(&self.lane_key, "the lane key")?,
        })
    }

    /// [`Self::entry`] after the record proves itself for the domain with
    /// `chain_id`: the BLS key carries its proof of possession and the lane
    /// key is a lane A key that signs one block per leaf. With
    /// `production` the lane key must be on the production row.
    ///
    /// # Errors
    ///
    /// The first check the record fails.
    pub fn verified_entry(
        &self,
        chain_id: u64,
        production: bool,
    ) -> Result<ValidatorEntry, String> {
        let entry = self.entry()?;
        check_validator_entry(&entry, chain_id, production)?;
        Ok(entry)
    }
}

/// The checks a validator's keys pass before a set names them for the domain
/// with `chain_id`: the BLS key carries its proof of possession and the lane
/// key is a lane A key that signs one block per leaf. With `production` the
/// lane key must be on the production row.
///
/// # Errors
///
/// The first check the entry fails.
pub fn check_validator_entry(
    entry: &ValidatorEntry,
    chain_id: u64,
    production: bool,
) -> Result<LaneKey, String> {
    let address = entry.address;
    if !crate::chain::finality::verify_pop(entry, chain_id) {
        return Err(format!(
            "BFT validator {address}: the BLS key or its proof of possession is not valid for chain {chain_id}"
        ));
    }
    let key = LaneKey::from_bytes(&entry.lane_key)
        .map_err(|_| format!("BFT validator {address} names no lane key"))?;
    let LaneKey::Budl { row, window, .. } = &key else {
        return Err(format!(
            "BFT validator {address} names a lane B key; a domain signs with lane A keys"
        ));
    };
    if *window != DOMAIN_LANE_WINDOW {
        return Err(format!(
            "BFT validator {address} names a lane key with an epoch window of {window} blocks; a domain signs every block, so the window is {DOMAIN_LANE_WINDOW}"
        ));
    }
    if production && *row != production_row() {
        return Err(format!(
            "BFT validator {address} names a lane key on another row; this network takes the production row"
        ));
    }
    Ok(key)
}

/// The set hash a BFT domain registers: the snapshot hash of `entries`, which
/// the BFT adapter compares with the snapshot a proof carries.
///
/// # Errors
///
/// An empty set, or a repeated address.
pub fn bft_validator_set_hash(entries: &[ValidatorEntry]) -> Result<Hash32, String> {
    let unique: BTreeSet<Address> = entries.iter().map(|entry| entry.address).collect();
    if entries.is_empty() || unique.len() != entries.len() {
        return Err("a BFT validator set is empty or repeats a validator".into());
    }
    hex::decode(ValidatorSetSnapshot::compute_hash(entries))
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "the validator set hash is not 32 bytes".to_string())
}

/// The address of the authority whose encoded key is `bytes`: the Ed25519
/// half of the key.
///
/// # Errors
///
/// Bytes that are not one authority key, or a weak Ed25519 half: a weak key
/// signs for everybody.
pub fn check_authority_key(bytes: &[u8]) -> Result<Address, String> {
    let public = AuthorityPublicKey::decode(bytes)
        .map_err(|e| format!("a PoA authority key does not decode: {e}"))?;
    let authority = Address::from(public.ed);
    if ed25519_dalek::VerifyingKey::from_bytes(&public.ed).map_or(true, |key| key.is_weak()) {
        return Err(format!(
            "PoA authority {authority} names an invalid or weak Ed25519 key"
        ));
    }
    Ok(authority)
}

/// The authority keys of a `PoA` domain from their public records (hex of
/// [`AuthorityPublicKey::encode`]). An authority's address is the Ed25519
/// half of its key.
///
/// # Errors
///
/// A key that is not hex or not one authority key, or an authority that
/// appears twice.
pub fn poa_authority_keys(records: &[String]) -> Result<Vec<PoAAuthorityKey>, String> {
    let mut keys = BTreeMap::new();
    for record in records {
        let bytes = decode_hex(record, "a PoA authority key")?;
        let authority = check_authority_key(&bytes)?;
        if keys.insert(authority, bytes).is_some() {
            return Err(format!("PoA authority {authority} appears twice"));
        }
    }
    Ok(keys
        .into_iter()
        .map(|(authority, public_key)| PoAAuthorityKey {
            authority,
            public_key,
        })
        .collect())
}

/// The public record of a domain's signing set: what a ceremony and a domain
/// registration read. It holds no secret.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainQuorumRecord {
    /// The chain id the proofs of possession are bound to: the domain's own.
    #[serde(default)]
    pub chain_id: u64,
    /// The authority keys of a `PoA` domain, hex.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub poa_authority_keys: Vec<String>,
    /// The validators of a BFT domain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bft_validators: Vec<DomainValidatorRecord>,
}

impl DomainQuorumRecord {
    /// Read a record file.
    ///
    /// # Errors
    ///
    /// An unreadable or oversized file, or one that is not a record.
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = read_bounded(path)?;
        serde_json::from_slice(&bytes)
            .map_err(|e| format!("{} is not a domain quorum record: {e}", path.display()))
    }

    /// Append the members of `other`, a record another operator published for
    /// the same domain.
    ///
    /// # Errors
    ///
    /// Records of two chains.
    pub fn merge(&mut self, other: Self) -> Result<(), String> {
        let empty = self.poa_authority_keys.is_empty() && self.bft_validators.is_empty();
        if empty {
            self.chain_id = other.chain_id;
        } else if self.chain_id != other.chain_id {
            return Err(format!(
                "one domain quorum record is for chain {}, another for chain {}",
                self.chain_id, other.chain_id
            ));
        }
        self.poa_authority_keys.extend(other.poa_authority_keys);
        self.bft_validators.extend(other.bft_validators);
        Ok(())
    }
}

fn read_bounded(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use std::io::Read as _;
    let file =
        std::fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut raw = zeroize::Zeroizing::new(Vec::new());
    file.take(MAX_KEYS_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_KEYS_BYTES {
        return Err(format!(
            "{} exceeds the {MAX_KEYS_BYTES}-byte limit",
            path.display()
        ));
    }
    Ok(raw)
}

/// The signing seeds, hex. For BFT, `bls_seeds` (64 bytes) and optional
/// `lane_seeds` (32 bytes, the BUDL lane key seed) align with the job's
/// members. For `PoA`, `authorities` holds one `[ml_dsa_87_seed,
/// ed25519_seed]` pair (32 bytes each) per signing authority. The seeds are
/// wiped on drop.
#[derive(Default, Serialize, Deserialize)]
pub struct QuorumKeys {
    #[serde(default)]
    pub bls_seeds: Vec<String>,
    #[serde(default)]
    pub lane_seeds: Vec<String>,
    #[serde(default)]
    pub authorities: Vec<[String; 2]>,
}

impl std::fmt::Debug for QuorumKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuorumKeys")
            .field("bls_seeds", &self.bls_seeds.len())
            .field("lane_seeds", &self.lane_seeds.len())
            .field("authorities", &self.authorities.len())
            .finish()
    }
}

impl Drop for QuorumKeys {
    fn drop(&mut self) {
        self.bls_seeds.zeroize();
        self.lane_seeds.zeroize();
        for pair in &mut self.authorities {
            pair.zeroize();
        }
    }
}

impl QuorumKeys {
    /// Read a key file: owner-only, and opened with the node key password
    /// when it is sealed.
    ///
    /// # Errors
    ///
    /// A file others can read, an oversized or malformed file, or a sealed
    /// file the password does not open.
    pub fn load(path: &Path) -> Result<Self, String> {
        crate::crypto::key_file::require_owner_only(path).map_err(|e| e.to_string())?;
        let raw = read_bounded(path)?;
        let parse = |bytes: &[u8]| {
            serde_json::from_slice(bytes)
                .map_err(|_| format!("{} is not a QuorumKeys file", path.display()))
        };
        if !crate::crypto::key_file::is_sealed(&raw) {
            return parse(&raw);
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| format!("the sealed file {} is not text", path.display()))?;
        let password = crate::crypto::key_file::node_key_password()?;
        parse(&crate::crypto::key_file::open(text, &password)?)
    }

    /// Write the keys to a new owner-only file, sealed under `password` when
    /// one is given. An existing file is never overwritten.
    ///
    /// # Errors
    ///
    /// A sealing or a write failure, or an existing file.
    pub fn write_new(&self, path: &Path, password: Option<&str>) -> Result<(), String> {
        let body =
            zeroize::Zeroizing::new(serde_json::to_string_pretty(self).map_err(|e| e.to_string())?);
        crate::consensus::ldf::work_key::write_new(path, &body, password)
    }

    /// The authority key pairs, in file order.
    ///
    /// # Errors
    ///
    /// A malformed seed.
    pub fn authority_keypairs(&self) -> Result<Vec<AuthorityKeypair>, String> {
        self.authorities
            .iter()
            .map(|[pq_seed, ed_seed]| {
                AuthorityKeypair::from_seeds(
                    &zeroize::Zeroizing::new(decode_seed::<32>(pq_seed, "an ML-DSA-87 seed")?),
                    &zeroize::Zeroizing::new(decode_seed::<32>(ed_seed, "an Ed25519 seed")?),
                )
                .map_err(|e| e.to_string())
            })
            .collect()
    }

    /// The BLS key pair of member `index`.
    ///
    /// # Errors
    ///
    /// A missing or malformed seed.
    fn bls_keypair(&self, index: usize) -> Result<BlsKeypair, String> {
        let text = self
            .bls_seeds
            .get(index)
            .ok_or_else(|| format!("no BLS seed for member {index}"))?;
        let seed = zeroize::Zeroizing::new(decode_seed::<64>(text, "a BLS seed")?);
        BlsKeypair::from_seed(&seed).map_err(|e| format!("BLS seed {index}: {e}"))
    }

    /// The lane key seed of member `index`; `None` when the file holds none.
    ///
    /// # Errors
    ///
    /// A malformed seed.
    fn lane_seed(&self, index: usize) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, String> {
        self.lane_seeds
            .get(index)
            .map(|text| decode_seed::<32>(text, "a lane key seed").map(zeroize::Zeroizing::new))
            .transpose()
    }
}

fn random_hex<const N: usize>() -> String {
    use rand::Rng as _;
    let mut seed = zeroize::Zeroizing::new([0u8; N]);
    rand::rng().fill_bytes(seed.as_mut_slice());
    hex::encode(seed.as_slice())
}

/// Fresh keys and the public record of `count` authorities of a `PoA` domain
/// with `chain_id`.
///
/// # Errors
///
/// A key generation failure.
pub fn generate_poa(
    count: usize,
    chain_id: u64,
) -> Result<(QuorumKeys, DomainQuorumRecord), String> {
    let mut keys = QuorumKeys::default();
    for _ in 0..count {
        keys.authorities
            .push([random_hex::<32>(), random_hex::<32>()]);
    }
    let record = DomainQuorumRecord {
        chain_id,
        poa_authority_keys: keys
            .authority_keypairs()?
            .iter()
            .map(|pair| hex::encode(pair.public_key().encode()))
            .collect(),
        bft_validators: Vec::new(),
    };
    Ok((keys, record))
}

/// A fresh BFT signing set: its keys, its public record and the leaf rows of
/// its lane keys (public data a producer caches, see [`LeafRowCache`]).
///
/// exposed for: `bud domain quorum-init`, which takes it from
/// [`generate_bft`] by value.
pub struct GeneratedBftSet {
    pub keys: QuorumKeys,
    pub record: DomainQuorumRecord,
    pub signers: Vec<LaneSigner>,
}

/// Fresh keys and the public record of `count` validators of a BFT domain
/// with `chain_id`, on lane A row `row`. The lane keys sign from domain block
/// `from_height` on: 0 for a new domain, a later height for the next set of
/// a running one.
///
/// Deriving a production lane key hashes its whole tree; the keys are derived
/// in parallel.
///
/// # Errors
///
/// A key generation failure.
pub fn generate_bft(
    count: usize,
    chain_id: u64,
    row: BudlRow,
    from_height: u64,
) -> Result<GeneratedBftSet, String> {
    let mut keys = QuorumKeys::default();
    for _ in 0..count {
        keys.bls_seeds.push(random_hex::<64>());
        keys.lane_seeds.push(random_hex::<32>());
    }
    let seeds = &keys;
    let derived: Vec<Result<LaneSigner, String>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..count)
            .map(|index| {
                scope.spawn(move || {
                    let seed = seeds
                        .lane_seed(index)?
                        .ok_or_else(|| format!("no lane seed for member {index}"))?;
                    LaneSigner::lane_a_from_chain(row, *seed, DOMAIN_LANE_WINDOW, from_height, None)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err("a lane key derivation stopped".into()))
            })
            .collect()
    });
    let signers = derived.into_iter().collect::<Result<Vec<_>, String>>()?;
    let mut bft_validators = Vec::with_capacity(count);
    for (index, signer) in signers.iter().enumerate() {
        let bls = keys.bls_keypair(index)?;
        // The address names the validator inside the domain's set only; the
        // digest of its keys is one nobody else can claim.
        let lane_key = signer.key().to_bytes();
        let address = Address::from(crate::core::hash::hash_fields_bytes(&[
            b"BDLM_DOMAIN_VALIDATOR_V1",
            &chain_id.to_le_bytes(),
            &bls.public_key,
            &lane_key,
        ]));
        bft_validators.push(DomainValidatorRecord {
            address,
            pop_signature: hex::encode(bls.generate_pop(chain_id, &address)),
            bls_public_key: hex::encode(&bls.public_key),
            lane_key: hex::encode(lane_key),
        });
    }
    Ok(GeneratedBftSet {
        keys,
        record: DomainQuorumRecord {
            chain_id,
            poa_authority_keys: Vec::new(),
            bft_validators,
        },
        signers,
    })
}

/// The leaf a lane key spent last, and what it signed there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SpentLeaf {
    leaf: u32,
    /// The digest of the signed message, hex.
    message: String,
}

/// The leaves the lane keys of a key file spent and the heights its `PoA`
/// authorities signed, kept in `<file>.spent`.
///
/// A leaf is written before the signature exists, so a crash loses a leaf,
/// never its one-time property. The same block may be signed again: the
/// signature is deterministic, and the second one is the first. One process
/// signs with a key file at a time.
///
/// exposed for: `budlum-domain-producer`, which holds the one
/// [`bft_members`] or [`poa_signers`] returns until its block is signed.
#[derive(Debug)]
pub struct LaneJournal {
    path: PathBuf,
    spent: BTreeMap<String, SpentLeaf>,
    _lock: SigningLock,
}

impl LaneJournal {
    /// Open the journal of `key_file` and lock the file for this process.
    ///
    /// # Errors
    ///
    /// Another process signs with the file, or the journal does not read.
    pub fn open(key_file: &Path) -> Result<Self, String> {
        let lock = SigningLock::take(key_file)?;
        let path = sibling(key_file, ".spent");
        let spent = match std::fs::symlink_metadata(&path) {
            Ok(_) => serde_json::from_slice(&read_bounded(&path)?)
                .map_err(|e| format!("{} is not a lane journal: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        };
        Ok(Self {
            path,
            spent,
            _lock: lock,
        })
    }

    /// Reserve the leaf of `key` at domain height `height` for `message` and
    /// return the leaf the signer must treat as spent.
    ///
    /// # Errors
    ///
    /// The height has no leaf, the leaf is below the last one
    /// spent, it signed another message, or the journal cannot be written.
    pub fn reserve(
        &mut self,
        key: &LaneKey,
        height: u64,
        message: &[u8],
    ) -> Result<Option<u32>, String> {
        let map = key.leaf_map().ok_or("not a lane A key")?;
        if !signs_block_at(&map, height) {
            return Err(format!(
                "the lane key has no leaf for height {height}; the domain needs new keys"
            ));
        }
        let leaf = map
            .leaf_for(height, BLOCK_ROLE.index())
            .map_err(|e| format!("lane key at height {height}: {e:?}"))?;
        let name = tree_name(key)?;
        let digest = journal_digest(message);
        match self.spent.get(&name) {
            Some(last) if last.leaf > leaf => {
                return Err(format!(
                    "lane key {name} already signed leaf {}; leaf {leaf} is spent",
                    last.leaf
                ));
            }
            Some(last) if last.leaf == leaf && last.message != digest => {
                return Err(format!(
                    "lane key {name} already signed another block at height {height}"
                ));
            }
            Some(last) if last.leaf == leaf => {}
            _ => self.record(name, leaf, digest)?,
        }
        Ok(leaf.checked_sub(1))
    }

    /// Reserve `height` of the domain `domain` for the block whose commitment
    /// digest is `digest`. An authority key signs as often as it is asked, and
    /// two finalized blocks at one height freeze the domain: whoever collects
    /// the signatures must not get both from an honest authority.
    fn reserve_authority(
        &mut self,
        domain: DomainId,
        authority: &Address,
        height: u64,
        digest: &Hash32,
    ) -> Result<(), String> {
        let name = format!("authority/{domain}/{authority}");
        let at = u32::try_from(height).map_err(|_| "the domain height is out of range")?;
        let message = journal_digest(digest);
        match self.spent.get(&name) {
            Some(last) if last.leaf > at => Err(format!(
                "authority {authority} already signed block {} of domain {domain}",
                last.leaf
            )),
            Some(last) if last.leaf == at && last.message != message => Err(format!(
                "authority {authority} already signed another block at height {height} of domain {domain}"
            )),
            Some(last) if last.leaf == at => Ok(()),
            _ => self.record(name, at, message),
        }
    }

    /// Reserve one of the [`SET_CHANGE_SLOTS`] of `key` for `message`, a change
    /// of the domain's set, and return its slot. The same change gets the
    /// slot it had before.
    ///
    /// # Errors
    ///
    /// Every slot signed another change, or the journal cannot be written.
    fn reserve_rotation(&mut self, key: &LaneKey, message: &[u8]) -> Result<u32, String> {
        let map = key.leaf_map().ok_or("not a lane A key")?;
        let tree = tree_name(key)?;
        let digest = journal_digest(message);
        let mut slot = 0;
        while let Some(height) = rotation_height(&map, slot) {
            let name = format!("{tree}/set-change/{slot}");
            match self.spent.get(&name) {
                Some(last) if last.message == digest => return Ok(slot),
                Some(_) => slot += 1,
                None => {
                    let leaf = map
                        .leaf_for(height, SET_CHANGE_ROLE.index())
                        .map_err(|e| format!("lane key at height {height}: {e:?}"))?;
                    self.record(name, leaf, digest)?;
                    return Ok(slot);
                }
            }
        }
        Err(format!(
            "lane key {tree} signed {slot} set changes, and it has no leaf for another"
        ))
    }

    fn record(&mut self, name: String, leaf: u32, message: String) -> Result<(), String> {
        self.spent.insert(name, SpentLeaf { leaf, message });
        let bytes = serde_json::to_vec_pretty(&self.spent).map_err(|e| e.to_string())?;
        crate::crypto::key_file::write_atomic_owner_only(&self.path, &bytes)
            .map_err(|e| format!("cannot write {}: {e}", self.path.display()))
    }
}

/// What the journal calls a lane key: its tree. Another window or era claimed
/// for the same tree spends the same one-time leaves.
fn tree_name(key: &LaneKey) -> Result<String, String> {
    match key {
        LaneKey::Budl { root, .. } => Ok(hex::encode(root)),
        LaneKey::Lms { .. } => Err("not a lane A key".into()),
    }
}

fn journal_digest(message: &[u8]) -> String {
    hex::encode(crate::core::hash::hash_fields_bytes(&[
        b"BDLM_LANE_JOURNAL_V1",
        message,
    ]))
}

/// The leaf rows of a key file's lane keys, each in `<file>.<key>.leaves`:
/// public data, so a producer signs a block without deriving a whole tree
/// again. A row is used only after it folds to the registered root
/// ([`LaneSigner::lane_a_from_row`]); a missing or damaged row is derived
/// from the seed and written again.
pub struct LeafRowCache {
    key_file: PathBuf,
}

impl LeafRowCache {
    /// The cache beside `key_file`.
    #[must_use]
    pub fn beside(key_file: &Path) -> Self {
        Self {
            key_file: key_file.to_path_buf(),
        }
    }

    fn path(&self, key: &LaneKey) -> PathBuf {
        sibling(
            &self.key_file,
            &format!(".{}.leaves", hex::encode(key.digest())),
        )
    }

    /// Store the leaf row of `signer`.
    ///
    /// # Errors
    ///
    /// A file that cannot be written.
    pub fn store(&self, signer: &LaneSigner) -> Result<(), String> {
        let path = self.path(&signer.key());
        let bytes: Vec<u8> = signer.leaf_row().iter().flatten().copied().collect();
        crate::crypto::key_file::write_atomic_owner_only(&path, &bytes)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    fn load(&self, key: &LaneKey) -> Option<Vec<[u8; 32]>> {
        let leaves = usize::try_from(key.leaf_map()?.leaves).ok()?;
        let bytes = std::fs::read(self.path(key)).ok()?;
        if bytes.len() != leaves.checked_mul(32)? {
            return None;
        }
        let (rows, _) = bytes.as_chunks::<32>();
        Some(rows.to_vec())
    }

    /// The signer of the registered `key` from `seed`, resuming above
    /// `spent_through`.
    ///
    /// # Errors
    ///
    /// A key that is not lane A, or a seed that does not derive it.
    pub fn signer(
        &self,
        key: &LaneKey,
        seed: &[u8; 32],
        spent_through: Option<u32>,
    ) -> Result<LaneSigner, String> {
        if let Some(row) = self.load(key) {
            if let Ok(signer) = LaneSigner::lane_a_from_row(key, *seed, row, spent_through) {
                return Ok(signer);
            }
        }
        let LaneKey::Budl {
            row,
            window,
            era_start,
            ..
        } = key
        else {
            return Err("not a lane A key".into());
        };
        let signer =
            LaneSigner::lane_a_from_chain(*row, *seed, *window, *era_start, spent_through)?;
        if signer.key() != *key {
            return Err("the lane seed does not derive the registered lane key".into());
        }
        self.store(&signer)?;
        Ok(signer)
    }
}

/// The position in `entries` of every validator whose BLS key `keys` holds,
/// with that key and the index of its seeds.
fn held_members(
    keys: &QuorumKeys,
    entries: &[ValidatorEntry],
) -> Result<Vec<(usize, usize, BlsKeypair)>, String> {
    let mut held = Vec::new();
    for seed in 0..keys.bls_seeds.len() {
        let bls = keys.bls_keypair(seed)?;
        if let Some(index) = entries
            .iter()
            .position(|entry| entry.bls_public_key == bls.public_key)
        {
            held.push((index, seed, bls));
        }
    }
    if held.is_empty() {
        return Err("the key file holds no key of this validator set".into());
    }
    Ok(held)
}

/// The addresses of the validators of `entries` whose keys the file at
/// `key_file` holds.
///
/// # Errors
///
/// A key file that does not load, or one that holds no key of the set.
pub fn held_validators(
    key_file: &Path,
    entries: &[ValidatorEntry],
) -> Result<Vec<Address>, String> {
    let held = held_members(&QuorumKeys::load(key_file)?, entries)?;
    Ok(held
        .iter()
        .filter_map(|(index, _, _)| entries.get(*index).map(|entry| entry.address))
        .collect())
}

/// The members of a BFT set whose keys the file at `key_file` holds, ready to
/// sign the checkpoint at domain height `height`. A file may hold one
/// member's keys or several; a member outside `signers` is left out. The leaf
/// of each lane key is reserved for `lane_message` in the journal before its
/// signer exists. The caller holds the journal, and so the lock on the file,
/// until it has signed.
///
/// # Errors
///
/// A key file that does not load or holds no key of a named signer, a seed
/// that does not derive its member's lane key, or a leaf that is spent.
pub fn bft_members(
    key_file: &Path,
    entries: &[ValidatorEntry],
    signers: &[usize],
    height: u64,
    lane_message: &[u8],
) -> Result<(Vec<BftMember>, LaneJournal), String> {
    let mut journal = LaneJournal::open(key_file)?;
    let keys = QuorumKeys::load(key_file)?;
    let rows = LeafRowCache::beside(key_file);
    let mut members = Vec::new();
    for (index, seed, bls) in held_members(&keys, entries)? {
        let Some(entry) = entries.get(index).filter(|_| signers.contains(&index)) else {
            continue;
        };
        let lane = match keys.lane_seed(seed)? {
            None => None,
            Some(seed) => {
                let key = LaneKey::from_bytes(&entry.lane_key)
                    .map_err(|e| format!("member {index} lane key: {e:?}"))?;
                let spent_through = journal.reserve(&key, height, lane_message)?;
                Some(
                    rows.signer(&key, &seed, spent_through)
                        .map_err(|e| format!("member {index}: {e}"))?,
                )
            }
        };
        members.push(BftMember {
            entry: entry.clone(),
            bls,
            lane,
        });
    }
    if members.is_empty() {
        return Err("the key file holds the keys of no signer the job names".into());
    }
    Ok((members, journal))
}

/// The `PoA` authorities whose keys the file at `key_file` holds, ready to
/// sign the block of `spec`. The block's height is reserved for it in the
/// journal first; the caller holds the journal until it has signed.
///
/// # Errors
///
/// A key file that does not load, or an authority that signed another block
/// at the height or a later one.
pub fn poa_signers(
    key_file: &Path,
    spec: &crate::domain::producer::QuorumBlockSpec,
) -> Result<(Vec<AuthorityKeypair>, LaneJournal), String> {
    let mut journal = LaneJournal::open(key_file)?;
    let signers = QuorumKeys::load(key_file)?.authority_keypairs()?;
    let digest = crate::domain::producer::poa_block_digest(spec);
    for signer in &signers {
        let authority = Address::from(signer.public_key().ed);
        journal.reserve_authority(spec.domain.id, &authority, spec.height, &digest)?;
    }
    Ok((signers, journal))
}

/// The blocks the lane key of `entry` signs after the domain height `height`,
/// before the domain needs a set with new keys. `None` for a key that signs no
/// domain block.
#[must_use]
pub fn lane_blocks_left(entry: &ValidatorEntry, height: u64) -> Option<u64> {
    let map = LaneKey::from_bytes(&entry.lane_key).ok()?.leaf_map()?;
    signs_block_at(&map, height).then(|| map.era_end().saturating_sub(height.saturating_add(1)))
}

/// The signature of every validator of `entries` whose keys the file at
/// `key_file` holds, over `message`: a change of the domain's set
/// ([`crate::settlement::set_rotation::lane_message`]). Each one spends a
/// leaf no block uses.
///
/// # Errors
///
/// A key file that does not load or holds no key of the set, a member without
/// a lane key, or a key that signed all the set changes it can.
pub fn sign_set_change(
    key_file: &Path,
    entries: &[ValidatorEntry],
    message: &[u8],
) -> Result<Vec<crate::settlement::set_rotation::SetChangeSignature>, String> {
    let mut journal = LaneJournal::open(key_file)?;
    let keys = QuorumKeys::load(key_file)?;
    let rows = LeafRowCache::beside(key_file);
    let mut signatures = Vec::new();
    for (index, seed, _) in held_members(&keys, entries)? {
        let entry = entries.get(index).ok_or("a member index is out of range")?;
        let seed = keys
            .lane_seed(seed)?
            .ok_or_else(|| format!("validator {} has no lane key seed", entry.address))?;
        let key = LaneKey::from_bytes(&entry.lane_key)
            .map_err(|e| format!("validator {} lane key: {e:?}", entry.address))?;
        let slot = journal.reserve_rotation(&key, message)?;
        let map = key.leaf_map().ok_or("not a lane A key")?;
        let height = rotation_height(&map, slot).ok_or("the slot has no leaf")?;
        let spent = map
            .leaf_for(height, SET_CHANGE_ROLE.index())
            .map_err(|e| format!("lane key at height {height}: {e:?}"))?
            .checked_sub(1);
        let signature = rows
            .signer(&key, &seed, spent)
            .and_then(|mut signer| signer.sign_role(height, SET_CHANGE_ROLE, message))
            .map_err(|e| format!("validator {}: {e}", entry.address))?;
        signatures.push(crate::settlement::set_rotation::SetChangeSignature {
            member: entry.address,
            slot,
            signature,
        });
    }
    Ok(signatures)
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: u64 = 45_261;

    #[test]
    fn a_generated_bft_record_proves_itself_for_its_own_chain_only() {
        let set = generate_bft(4, CHAIN, BudlRow::TestFast, 0).expect("generates");
        assert_eq!(set.record.bft_validators.len(), 4);
        for record in &set.record.bft_validators {
            record.verified_entry(CHAIN, false).expect("verifies");
            assert!(record
                .verified_entry(CHAIN + 1, false)
                .expect_err("the proof of possession names the chain")
                .contains("proof of possession"));
            assert!(record
                .verified_entry(CHAIN, true)
                .expect_err("a public network takes the production row")
                .contains("another row"));
        }
        let mut wide = set.record.bft_validators[0].clone();
        wide.lane_key = hex::encode(
            LaneSigner::budl_test([9; 32], 5)
                .expect("a test key")
                .key()
                .to_bytes(),
        );
        assert!(wide
            .verified_entry(CHAIN, false)
            .expect_err("a window of five blocks reuses a leaf")
            .contains("epoch window"));
    }

    #[test]
    fn a_lane_leaf_signs_one_block_across_processes() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("keys.json");
        std::fs::write(&file, b"{}").expect("writes");
        let key = LaneSigner::budl_test([3; 32], DOMAIN_LANE_WINDOW)
            .expect("a test key")
            .key();
        {
            let mut journal = LaneJournal::open(&file).expect("opens");
            assert!(
                LaneJournal::open(&file).is_err(),
                "one process signs at a time"
            );
            // Height 4 has the leaves 8 and 9; its block takes the second.
            assert_eq!(journal.reserve(&key, 4, b"block 4"), Ok(Some(8)));
        }
        let mut journal = LaneJournal::open(&file).expect("opens again");
        // The same block signs again, another one at the height does not.
        assert_eq!(journal.reserve(&key, 4, b"block 4"), Ok(Some(8)));
        assert!(journal.reserve(&key, 4, b"other block 4").is_err());
        assert!(journal.reserve(&key, 3, b"block 3").is_err());
        assert_eq!(journal.reserve(&key, 5, b"block 5"), Ok(Some(10)));
    }

    /// A one-time leaf that signs a block and a set change gives a third
    /// signature away, so no block height and no change slot share one.
    #[test]
    fn a_set_change_never_spends_the_leaf_of_a_block() {
        for row in [BudlRow::TestFast, BudlRow::TestFastW8] {
            for from in [0, 12] {
                let map =
                    LaneSigner::lane_a_from_chain(row, [3; 32], DOMAIN_LANE_WINDOW, from, None)
                        .expect("a test key")
                        .key()
                        .leaf_map()
                        .expect("a lane A key");
                let blocks: BTreeSet<u32> = (0..64)
                    .filter(|height| signs_block_at(&map, *height))
                    .map(|height| map.leaf_for(height, BLOCK_ROLE.index()).expect("a leaf"))
                    .collect();
                let changes: BTreeSet<u32> = (0..64)
                    .filter_map(|slot| rotation_height(&map, slot))
                    .map(|height| {
                        map.leaf_for(height, SET_CHANGE_ROLE.index())
                            .expect("a leaf")
                    })
                    .collect();
                assert_eq!((blocks.len(), changes.len()), (8, 8));
                assert!(blocks.is_disjoint(&changes));
            }
        }
    }

    #[test]
    fn an_authority_signs_one_block_per_height() {
        use crate::domain::follow::{quorum_block, FinalCheckpoint};
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("poa.keys");
        let (keys, _) = generate_poa(3, CHAIN).expect("generates");
        keys.write_new(&file, None).expect("writes");
        let mut domain = crate::domain::plugin::default_domain(
            4,
            crate::domain::types::ConsensusKind::PoA,
            CHAIN,
            "poa-authority-quorum",
            1,
        );
        let checkpoint = FinalCheckpoint {
            hub_chain_id: CHAIN,
            height: 5,
            block_hash: [1; 32],
            certificate_digest: [2; 32],
        };
        let sign = |domain: &crate::domain::types::ConsensusDomain, at: u128| {
            let block = quorum_block(domain, &checkpoint, &[], at).expect("builds");
            poa_signers(&file, &block).map(|(signers, _journal)| signers.len())
        };
        domain.last_committed_height = 6;
        assert_eq!(sign(&domain, 1), Ok(3));
        assert_eq!(sign(&domain, 1), Ok(3), "the same block signs again");
        assert!(sign(&domain, 2)
            .expect_err("another block at the height")
            .contains("already signed another block"));
        domain.last_committed_height = 5;
        assert!(sign(&domain, 1).is_err(), "a height below the last one");
        domain.last_committed_height = 7;
        assert_eq!(sign(&domain, 2), Ok(3));
        // Another domain has heights of its own.
        domain.id = 9;
        domain.last_committed_height = 0;
        assert_eq!(sign(&domain, 2), Ok(3));
    }

    #[test]
    fn a_cached_leaf_row_gives_the_registered_signer() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("keys.json");
        let cache = LeafRowCache::beside(&file);
        let seed = [4u8; 32];
        let mut derived = LaneSigner::budl_test(seed, DOMAIN_LANE_WINDOW).expect("a test key");
        let key = derived.key();
        // The first call derives and stores the row, the second reads it.
        assert!(!cache.path(&key).exists());
        let mut first = cache.signer(&key, &seed, None).expect("derives");
        assert!(cache.path(&key).exists());
        let mut second = cache.signer(&key, &seed, None).expect("reads the row");
        let expected = derived.sign(2, b"m").expect("signs");
        assert_eq!(first.sign(2, b"m").expect("signs"), expected);
        assert_eq!(second.sign(2, b"m").expect("signs"), expected);
        // A damaged row is replaced, a foreign seed is refused.
        std::fs::write(cache.path(&key), vec![0u8; 16 * 32]).expect("writes");
        assert!(cache.signer(&key, &seed, None).is_ok());
        assert!(cache.signer(&key, &[5u8; 32], None).is_err());
    }

    #[test]
    fn a_key_file_is_owner_only_and_never_replaced() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("keys.json");
        let (keys, record) = generate_poa(3, CHAIN).expect("generates");
        keys.write_new(&file, None).expect("writes");
        assert!(keys.write_new(&file, None).is_err());
        let read = QuorumKeys::load(&file).expect("reads");
        let authorities = poa_authority_keys(&record.poa_authority_keys).expect("decode");
        let mut held: Vec<Address> = read
            .authority_keypairs()
            .expect("derive")
            .iter()
            .map(|pair| Address::from(pair.public_key().ed))
            .collect();
        held.sort();
        assert_eq!(
            held,
            authorities
                .iter()
                .map(|key| key.authority)
                .collect::<Vec<_>>()
        );
        let mut twice = record.poa_authority_keys.clone();
        twice.push(twice[0].clone());
        assert!(poa_authority_keys(&twice).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("chmod");
            assert!(QuorumKeys::load(&file).is_err());
        }
    }
}
