//! Era keys and the sign-once discipline.
//!
//! Node-side rules for one signature, in order, none of them negotiable:
//!
//! 1. The caller computes the leaf from the leaf map.
//! 2. The store is consulted. A record for this `(era, leaf)` over the same
//!    message returns the stored signature; a record over another message
//!    refuses ([`Error::LeafAlreadyUsed`]).
//! 3. The signature is produced, verified against the public key (a fault
//!    that flips a chain value is caught here), written to the store and
//!    synced to disk, and only then handed out.
//!
//! The store is opened against the chain: if the chain has seen a leaf used
//! that the store does not know, the store is a restored backup or a second
//! signer, and starting is refused ([`Error::StoreBehindChain`]).
//!
//! WIRING: the signing lane of the node (`src/ldf`) drives this crate; items
//! only a test vector or an independent verifier reaches are public for them.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroize;

use crate::error::Error;
use crate::leaf_map::{HANDOVER_LEAF, OWNERSHIP_LEAF};
use crate::params::{Profile, N};
use crate::seed::{era_pk_seed, SeedChain};
use crate::shake::shake256_32;
use crate::signature::{message_digest, randomizer, tree_base, verify, PublicKey, Signature};
use crate::wots::{digits, leaf_adrs, Ctx};
use crate::xmss::Tree;

/// Context string of the ownership proof and of the era handover message.
pub const KEY_ERA_CONTEXT: &[u8] = b"BDLM/KEY_ERA/V1";
const TAG_OWNERSHIP: &[u8] = b"BDLM_BPQS2_OWNERSHIP_V1";
const TAG_HANDOVER: &[u8] = b"BDLM_BPQS2_HANDOVER_V1";
const TAG_BINDING: &[u8] = b"BDLM_BPQS2_BINDING_V1";

/// The secret and public state of one era of one key.
pub struct EraKey {
    profile: Profile,
    era: u32,
    public: PublicKey,
    tree: Tree,
    chain: SeedChain,
}

impl core::fmt::Debug for EraKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EraKey")
            .field("profile", &self.profile)
            .field("era", &self.era)
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl EraKey {
    /// Generate the key of `era` from its era master seed. The caller
    /// erases the master once the key is stored; the era chain
    /// ([`crate::next_era_master`]) gives the next one.
    pub fn generate(profile: Profile, era_master: &[u8; N], era: u32) -> Self {
        let pk_seed = era_pk_seed(era_master, era);
        let chain = SeedChain::start(era_master, era);
        let base = tree_base(profile, era);
        let mut ctx = Ctx::new(&pk_seed);
        let mut walker = chain.clone();
        let tree = Tree::build(&mut ctx, &base, profile.tree_height(), |leaf| {
            let s = walker.seed_at(leaf).unwrap_or([0u8; N]);
            // Keep the walk linear: drop everything below the next leaf.
            walker.advance_to(leaf + 1);
            s
        });
        let public = PublicKey {
            pk_seed,
            pk_root: tree.root(),
        };
        Self {
            profile,
            era,
            public,
            tree,
            chain,
        }
    }

    /// Rebuild an era key from stored parts: the tree bytes and the chain
    /// state. The public seed is part of the stored public key.
    ///
    /// # Errors
    ///
    /// When the tree does not match the profile or the public key.
    pub fn from_parts(
        profile: Profile,
        era: u32,
        public: PublicKey,
        tree_bytes: &[u8],
        chain: SeedChain,
    ) -> Result<Self, Error> {
        let tree = Tree::from_bytes(tree_bytes)?;
        if tree.height() != profile.tree_height() || tree.root() != public.pk_root {
            return Err(Error::BadSignature);
        }
        Ok(Self {
            profile,
            era,
            public,
            tree,
            chain,
        })
    }

    /// The profile.
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// The era.
    pub fn era(&self) -> u32 {
        self.era
    }

    /// The public key.
    pub fn public_key(&self) -> PublicKey {
        self.public
    }

    /// The tree nodes as written to disk.
    pub fn tree_bytes(&self) -> Vec<u8> {
        self.tree.to_bytes()
    }

    /// The forward-secure chain.
    pub fn chain(&self) -> &SeedChain {
        &self.chain
    }

    /// Move the ratchet: every leaf below `leaf` becomes unsignable.
    pub fn advance_ratchet(&mut self, leaf: u32) {
        self.chain.advance_to(leaf);
    }

    fn sign_unchecked(&self, leaf: u32, context: &[u8], msg: &[u8; N]) -> Result<Signature, Error> {
        if u64::from(leaf) >= self.profile.leaves() {
            return Err(Error::LeafOutOfRange(u64::from(leaf)));
        }
        let mut seed = self.chain.seed_at(leaf)?;
        let r = randomizer(&seed, self.era, leaf, context, msg)?;
        let mut ctx = Ctx::new(&self.public.pk_seed);
        let d = message_digest(&mut ctx, &r, &self.public, self.era, leaf, context, msg)?;
        let base = tree_base(self.profile, self.era);
        let chains = ctx.sign(&digits(&d), &seed, &leaf_adrs(&base, leaf));
        seed.zeroize();
        Ok(Signature {
            era: self.era,
            leaf,
            randomizer: r,
            chains,
            auth_path: self.tree.auth_path(leaf)?,
        })
    }
}

/// What the sign-once store keeps for one used leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignRecord {
    /// Era of the leaf.
    pub era: u32,
    /// The leaf.
    pub leaf: u32,
    /// Digest of the context and the message the leaf signed.
    pub binding: [u8; N],
    /// The signature, wire encoded.
    pub signature: Vec<u8>,
}

/// The binding stored for a `(context, message)` pair.
fn binding(context: &[u8], msg: &[u8; N]) -> Result<[u8; N], Error> {
    let cl = u8::try_from(context.len()).map_err(|_| Error::ContextTooLong(context.len()))?;
    let mut perms = 0;
    Ok(shake256_32(
        &[&[TAG_BINDING.len() as u8], TAG_BINDING, &[cl], context, msg],
        &mut perms,
    ))
}

/// The durable record of used leaves.
pub trait SignOnceStore {
    /// The record of `(era, leaf)`, if any.
    ///
    /// # Errors
    ///
    /// When the store cannot be read.
    fn get(&self, era: u32, leaf: u32) -> Result<Option<SignRecord>, Error>;
    /// Write a record. Returns only once the record is durable.
    ///
    /// # Errors
    ///
    /// When the record cannot be made durable; the signature is then not
    /// released.
    fn put(&mut self, record: SignRecord) -> Result<(), Error>;
    /// The highest used leaf of `era`.
    ///
    /// # Errors
    ///
    /// When the store cannot be read.
    fn high_water(&self, era: u32) -> Result<Option<u32>, Error>;
}

/// An in-memory store, for tests and for keys that never leave a process.
#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    records: BTreeMap<(u32, u32), SignRecord>,
}

impl SignOnceStore for MemoryStore {
    fn get(&self, era: u32, leaf: u32) -> Result<Option<SignRecord>, Error> {
        Ok(self.records.get(&(era, leaf)).cloned())
    }

    fn put(&mut self, record: SignRecord) -> Result<(), Error> {
        self.records.insert((record.era, record.leaf), record);
        Ok(())
    }

    fn high_water(&self, era: u32) -> Result<Option<u32>, Error> {
        Ok(self
            .records
            .range((era, 0)..=(era, u32::MAX))
            .next_back()
            .map(|(k, _)| k.1))
    }
}

/// A file store: an append-only journal, synced after every record.
///
/// Record layout: era (4) | leaf (4) | binding (32) | signature length (4) |
/// signature. A torn last record (the process died inside the write) is
/// dropped on open; the signature it carried was never released, because
/// release follows the sync.
#[derive(Debug)]
pub struct FileStore {
    path: PathBuf,
    records: BTreeMap<(u32, u32), SignRecord>,
}

impl FileStore {
    /// Open or create the journal at `path`.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] when the file cannot be read.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let mut records = BTreeMap::new();
        if path.exists() {
            let mut bytes = Vec::new();
            File::open(path)
                .and_then(|mut f| f.read_to_end(&mut bytes))
                .map_err(|e| Error::Store(e.to_string()))?;
            let mut at = 0usize;
            while bytes.len() - at >= 44 {
                let word = |o: usize| {
                    let mut w = [0u8; 4];
                    w.copy_from_slice(&bytes[o..o + 4]);
                    u32::from_be_bytes(w)
                };
                let era = word(at);
                let leaf = word(at + 4);
                let mut b = [0u8; N];
                b.copy_from_slice(&bytes[at + 8..at + 40]);
                let len = word(at + 40) as usize;
                if bytes.len() - at - 44 < len {
                    break;
                }
                let signature = bytes[at + 44..at + 44 + len].to_vec();
                records.insert(
                    (era, leaf),
                    SignRecord {
                        era,
                        leaf,
                        binding: b,
                        signature,
                    },
                );
                at += 44 + len;
            }
        }
        Ok(Self {
            path: path.to_path_buf(),
            records,
        })
    }
}

impl SignOnceStore for FileStore {
    fn get(&self, era: u32, leaf: u32) -> Result<Option<SignRecord>, Error> {
        Ok(self.records.get(&(era, leaf)).cloned())
    }

    fn put(&mut self, record: SignRecord) -> Result<(), Error> {
        let len = u32::try_from(record.signature.len())
            .map_err(|_| Error::Store("signature too long".into()))?;
        let mut line = Vec::with_capacity(44 + record.signature.len());
        line.extend_from_slice(&record.era.to_be_bytes());
        line.extend_from_slice(&record.leaf.to_be_bytes());
        line.extend_from_slice(&record.binding);
        line.extend_from_slice(&len.to_be_bytes());
        line.extend_from_slice(&record.signature);
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| Error::Store(e.to_string()))?;
        f.write_all(&line)
            .and_then(|()| f.sync_all())
            .map_err(|e| Error::Store(e.to_string()))?;
        self.records.insert((record.era, record.leaf), record);
        Ok(())
    }

    fn high_water(&self, era: u32) -> Result<Option<u32>, Error> {
        Ok(self
            .records
            .range((era, 0)..=(era, u32::MAX))
            .next_back()
            .map(|(k, _)| k.1))
    }
}

/// An era key bound to its sign-once store.
#[derive(Debug)]
pub struct Signer<S: SignOnceStore> {
    key: EraKey,
    store: S,
}

impl<S: SignOnceStore> Signer<S> {
    /// Bind `key` to `store`, checked against the highest leaf of this era
    /// the chain has seen used.
    ///
    /// # Errors
    ///
    /// [`Error::StoreBehindChain`] when the store does not know a leaf the
    /// chain has seen used.
    pub fn open(key: EraKey, store: S, chain_last_used: Option<u32>) -> Result<Self, Error> {
        if let Some(chain) = chain_last_used {
            let local = store.high_water(key.era)?;
            if local.is_none_or(|l| l < chain) {
                return Err(Error::StoreBehindChain { local, chain });
            }
        }
        Ok(Self { key, store })
    }

    /// The key.
    pub fn key(&self) -> &EraKey {
        &self.key
    }

    /// Move the ratchet of the key.
    pub fn advance_ratchet(&mut self, leaf: u32) {
        self.key.advance_ratchet(leaf);
    }

    /// Sign `msg` in `context` with `leaf`, under the sign-once rules.
    ///
    /// # Errors
    ///
    /// [`Error::LeafAlreadyUsed`] when the leaf signed another message,
    /// [`Error::SeedErased`] below the ratchet, [`Error::SelfCheckFailed`]
    /// when the fresh signature does not verify, and store errors.
    pub fn sign(&mut self, leaf: u32, context: &[u8], msg: &[u8; N]) -> Result<Signature, Error> {
        let bind = binding(context, msg)?;
        if let Some(rec) = self.store.get(self.key.era, leaf)? {
            if rec.binding != bind {
                return Err(Error::LeafAlreadyUsed {
                    era: self.key.era,
                    leaf,
                });
            }
            return Signature::from_bytes(self.key.profile, &rec.signature);
        }
        let sig = self.key.sign_unchecked(leaf, context, msg)?;
        self.release(sig, bind, context, msg)
    }

    fn release(
        &mut self,
        sig: Signature,
        bind: [u8; N],
        context: &[u8],
        msg: &[u8; N],
    ) -> Result<Signature, Error> {
        verify(
            self.key.profile,
            &self.key.public,
            self.key.era,
            sig.leaf,
            context,
            msg,
            &sig,
        )
        .map_err(|_| Error::SelfCheckFailed)?;
        self.store.put(SignRecord {
            era: self.key.era,
            leaf: sig.leaf,
            binding: bind,
            signature: sig.to_bytes(),
        })?;
        Ok(sig)
    }

    /// The ownership proof of the key: leaf 0 over the ownership message.
    ///
    /// # Errors
    ///
    /// As [`Signer::sign`].
    pub fn ownership_proof(&mut self) -> Result<Signature, Error> {
        let msg = ownership_message(self.key.profile, self.key.era, &self.key.public);
        self.sign(OWNERSHIP_LEAF, KEY_ERA_CONTEXT, &msg)
    }

    /// Authorise the handover to `next`: leaf 1 over the handover message.
    ///
    /// # Errors
    ///
    /// As [`Signer::sign`].
    pub fn authorise_handover(
        &mut self,
        next_profile: Profile,
        next_era: u32,
        next: &PublicKey,
        effective_epoch: u64,
    ) -> Result<Signature, Error> {
        let msg = handover_message(
            &self.key.public,
            next_profile,
            next_era,
            next,
            effective_epoch,
        );
        self.sign(HANDOVER_LEAF, KEY_ERA_CONTEXT, &msg)
    }

    #[cfg(test)]
    pub(crate) fn release_for_test(
        &mut self,
        sig: Signature,
        context: &[u8],
        msg: &[u8; N],
    ) -> Result<Signature, Error> {
        let bind = binding(context, msg)?;
        self.release(sig, bind, context, msg)
    }
}

/// The message an ownership proof signs.
pub fn ownership_message(profile: Profile, era: u32, pk: &PublicKey) -> [u8; N] {
    let mut perms = 0;
    shake256_32(
        &[
            &[TAG_OWNERSHIP.len() as u8],
            TAG_OWNERSHIP,
            &profile.scheme_id().to_be_bytes(),
            &era.to_be_bytes(),
            &pk.to_bytes(),
        ],
        &mut perms,
    )
}

/// The message a handover authorisation signs.
pub fn handover_message(
    old: &PublicKey,
    next_profile: Profile,
    next_era: u32,
    next: &PublicKey,
    effective_epoch: u64,
) -> [u8; N] {
    let mut perms = 0;
    shake256_32(
        &[
            &[TAG_HANDOVER.len() as u8],
            TAG_HANDOVER,
            &old.to_bytes(),
            &next_profile.scheme_id().to_be_bytes(),
            &next_era.to_be_bytes(),
            &next.to_bytes(),
            &effective_epoch.to_be_bytes(),
        ],
        &mut perms,
    )
}

/// Verify an ownership proof: leaf 0, the key's own era.
///
/// # Errors
///
/// As [`verify`].
pub fn verify_ownership(
    profile: Profile,
    era: u32,
    pk: &PublicKey,
    proof: &Signature,
) -> Result<(), Error> {
    let msg = ownership_message(profile, era, pk);
    verify(
        profile,
        pk,
        era,
        OWNERSHIP_LEAF,
        KEY_ERA_CONTEXT,
        &msg,
        proof,
    )
}

/// Verify a handover authorisation signed by the old key with leaf 1.
///
/// # Errors
///
/// As [`verify`].
#[allow(clippy::too_many_arguments)] // every argument is part of the signed message
pub fn verify_handover(
    old_profile: Profile,
    old_era: u32,
    old: &PublicKey,
    next_profile: Profile,
    next_era: u32,
    next: &PublicKey,
    effective_epoch: u64,
    authorisation: &Signature,
) -> Result<(), Error> {
    let msg = handover_message(old, next_profile, next_era, next, effective_epoch);
    verify(
        old_profile,
        old,
        old_era,
        HANDOVER_LEAF,
        KEY_ERA_CONTEXT,
        &msg,
        authorisation,
    )
}
