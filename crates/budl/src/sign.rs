//! Public signing surface: the ceremony types and the three entry points
//!
//! Lane A of the LDF certificate signs through this surface
//! (`keygen_root`, `sign_at_height`, `verify_at_height`). Every call path
//! returns [`BudlError`] and never panics, under the production deny-lints.
//!
//! ## Ceremony cost, written down for the reviewer
//!
//! Minting the committee key means deriving one Winternitz epoch key per
//! tree leaf - `2^T_LOG2 * LEN * w` hash calls. The canonical rows (T_LOG2 =
//! 16) are ceremony-scale (offline, once per member), not unit tests; the
//! battery exercises the identical code path over the `ParamsTestFast` row
//! (T_LOG2 = 4) and a real-size run is kept as an ignored test for machine
//! lanes.

use alloc::vec::Vec;

use crate::domains;
use crate::epoch::{EpochWindow, LeafMap};
use crate::error::BudlError;
use crate::hash::BudlHash;
use crate::merkle;
use crate::params::BudlParams;
use crate::seed_chain::SeedChain;
use crate::wots;

/// The member's public anchor: the tree root, the epoch window the
/// signatures are read against and the chain epoch of leaf 0. All three
/// travel with the keybook entry; the verifier needs no other setup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudlPublicKey<P: BudlParams> {
    /// Merkle root over this member's per-epoch verification digests
    /// (meaningful prefix: `P::N` bytes).
    pub root: [u8; 32],
    /// Blocks per epoch; verifier-side tempo contract.
    pub window: EpochWindow,
    /// Parameter row marker, so a keybook entry cannot be misread across
    /// security levels (L5 signatures never verify under L3 parameters).
    pub params_name: &'static str,
    /// The chain epoch leaf 0 signs: the start of the key's era. Zero for a
    /// key that starts with the chain.
    pub era_start: u64,
    _private: core::marker::PhantomData<P>,
}

impl<P: BudlParams> BudlPublicKey<P> {
    /// Construct from parts, in the era that starts with the chain.
    pub fn from_parts(root: [u8; 32], window: EpochWindow, params_name: &'static str) -> Self {
        Self::from_parts_in_era(root, window, params_name, 0)
    }

    /// Construct from parts, for the era that starts at chain epoch
    /// `era_start`.
    pub fn from_parts_in_era(
        root: [u8; 32],
        window: EpochWindow,
        params_name: &'static str,
        era_start: u64,
    ) -> Self {
        BudlPublicKey {
            root,
            window,
            params_name,
            era_start,
            _private: core::marker::PhantomData,
        }
    }

    /// The key's leaf map: which leaf signs at which height.
    #[must_use]
    pub const fn leaf_map(&self) -> LeafMap {
        LeafMap {
            window: self.window,
            era_start: self.era_start,
            leaves: 1u64 << P::T_LOG2,
        }
    }
}

/// A BUDL signature. The epoch is carried explicitly (the verifier refuses
/// any discrepancy with its own derivation - see
/// [`BudlError::EpochMismatch`]), the Winternitz segments prove knowledge of
/// the epoch secret chains, and the auth path binds the epoch to the
/// committee member's long-term root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudlSignature<P: BudlParams> {
    /// The leaf the signature was minted with: the chain epoch of its height
    /// less the key's era start ([`LeafMap::leaf_at`]).
    pub epoch: u32,
    /// Per-call randomizer (2026-09-22, bar-1 record): 16 bytes derived as
    /// `H(RANDOMIZER, epoch_seed || position_le || count_le || msg)`, bound into
    /// the signed digest (`MESSAGE_BIND_V1`). It is PRF-derived, not
    /// entropy-fresh: deterministic per (signer, epoch, count, message),
    /// so an adaptive attacker steering payloads cannot evaluate the
    /// randomization in advance, while replay/KAT determinism survives.
    pub randomizer: [u8; 16],
    /// Winternitz chain segments: the first `P::LEN` entries carry the
    /// signature, the tail is zero. Each lane holds its meaningful prefix of
    /// `P::N` bytes; the rest is zero padding (module contract, `wots`).
    pub chains: [[u8; 32]; 256],
    /// Auth path, LSB-first; the first `P::T_LOG2` entries are used.
    pub path: [[u8; 32]; 16],
    _private: core::marker::PhantomData<P>,
}

impl<P: BudlParams> BudlSignature<P> {
    /// Encoded length: `u32 epoch || randomizer(16) || LEN * N || T_LOG2 * N`.
    #[must_use]
    pub const fn encoded_len() -> usize {
        4 + 16 + P::LEN * P::N + P::T_LOG2 * P::N
    }

    /// The compact encoding: only the used prefix of every used lane.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::encoded_len());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.randomizer);
        for lane in self.chains.iter().take(P::LEN) {
            out.extend_from_slice(&lane[..P::N]);
        }
        for lane in self.path.iter().take(P::T_LOG2) {
            out.extend_from_slice(&lane[..P::N]);
        }
        out
    }

    /// Decode [`BudlSignature::to_bytes`].
    ///
    /// # Errors
    ///
    /// [`BudlError::Malformed`] for a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BudlError> {
        if bytes.len() != Self::encoded_len() {
            return Err(BudlError::Malformed("signature length"));
        }
        let mut epoch = [0u8; 4];
        epoch.copy_from_slice(&bytes[0..4]);
        let mut randomizer = [0u8; 16];
        randomizer.copy_from_slice(&bytes[4..20]);
        let mut chains = [[0u8; 32]; 256];
        let mut path = [[0u8; 32]; 16];
        let mut at = 20;
        for lane in chains.iter_mut().take(P::LEN) {
            lane[..P::N].copy_from_slice(&bytes[at..at + P::N]);
            at += P::N;
        }
        for lane in path.iter_mut().take(P::T_LOG2) {
            lane[..P::N].copy_from_slice(&bytes[at..at + P::N]);
            at += P::N;
        }
        Ok(Self {
            epoch: u32::from_le_bytes(epoch),
            randomizer,
            chains,
            path,
            _private: core::marker::PhantomData,
        })
    }
}

/// The member's working key: its place on the seed chain plus the
/// materialized tree of its era.
pub struct BudlSigner<P: BudlParams, H: BudlHash> {
    levels: merkle::Levels,
    /// The forward-secure seed chain, at the next position this device may
    /// sign. The root seed is not kept: every link below this position is
    /// gone, so a device taken now cannot sign an earlier leaf.
    chain: SeedChain,
    public: BudlPublicKey<P>,
    /// Signatures minted per leaf. The WOTS one-time property per leaf is
    /// only safe if a leaf is never reused, and a caller-held count nothing
    /// persists could not promise that. The device keeps its own counters,
    /// and `sign_at_height` takes `&mut self`.
    ///
    /// THE DUPLICATE HAZARD THIS MAP CANNOT SOLVE BY ITSELF: the map lives in
    /// process memory, so a device that restarts and is rebuilt from the root
    /// seed would start every leaf at zero and draw a one-time Winternitz key
    /// it has already published. The requirement is therefore *durable* quota
    /// state: the device log ([`BudlSigner::resume`]) or the chain's own leaf
    /// map ([`BudlSigner::from_chain_log`]) hands it back before the device
    /// mints again.
    ///
    /// `quota_known` is how the signer fails closed when that obligation is
    /// forgotten: a signer that came straight from the seed does not know
    /// whether it has minted, so it refuses to sign at all.
    per_epoch_counts: alloc::collections::BTreeMap<u32, u32>,
    /// Whether the durable quota state above has been supplied.
    /// `ceremonial_keygen` leaves it false: minting from a seed alone is the
    /// exact restart pattern that reuses a leaf.
    quota_known: bool,
    /// The highest leaf this signer has minted with. Kept so a resumed signer
    /// cannot walk backwards into a leaf whose quota state was lost.
    highest_epoch_minted: Option<u32>,
    _hash: core::marker::PhantomData<H>,
}

impl<P: BudlParams, H: BudlHash> BudlSigner<P, H> {
    /// Build the tree of the era starting at chain epoch `era_start` from a
    /// chain at or below that position. The chain the signer keeps sits at
    /// `era_start`; the walk that derives the leaves uses its own copy and
    /// wipes every seed it derived.
    fn build_from_chain(
        mut walker: SeedChain,
        window: EpochWindow,
        era_start: u64,
    ) -> Result<Self, BudlError> {
        crate::params::ensure_valid_params::<P>()?;
        let era_end = era_start
            .checked_add(1u64 << P::T_LOG2)
            .ok_or(BudlError::Malformed(
                "the era is past the chain epoch range",
            ))?;
        walker.advance_to::<H>(era_start)?;
        let chain = walker.fork();
        let mut vks = Vec::with_capacity(1usize << P::T_LOG2);
        for position in era_start..era_end {
            walker.advance_to::<H>(position)?;
            let mut seed = walker.epoch_seed::<H>();
            let mut chains = wots::epoch_secret_chains::<H, P>(&seed);
            vks.push(wots::vk_of_chains::<H, P>(&chains));
            seed.fill(0);
            core::hint::black_box(&mut seed);
            for lane in &mut chains {
                lane.fill(0);
            }
            core::hint::black_box(&mut chains);
        }
        let (root, levels) = merkle::build_tree::<H, P>(&vks)?;
        let public = BudlPublicKey::from_parts_in_era(root, window, P::NAME, era_start);
        Ok(BudlSigner {
            levels,
            chain,
            public,
            per_epoch_counts: alloc::collections::BTreeMap::new(),
            quota_known: false,
            highest_epoch_minted: None,
            _hash: core::marker::PhantomData,
        })
    }

    /// The tree of the era starting at `era_start`, from the root seed. The
    /// local copy of the seed is wiped once the chain's first link exists.
    fn build_from_seed(
        mut root_seed: [u8; 32],
        window: EpochWindow,
        era_start: u64,
    ) -> Result<Self, BudlError> {
        let walker = SeedChain::start::<H>(&root_seed);
        root_seed.fill(0);
        core::hint::black_box(&mut root_seed);
        Self::build_from_chain(walker, window, era_start)
    }

    /// Mint the member key of the first era. Offline ceremony cost:
    /// `2^T_LOG2` epoch-key derivations plus the tree fold. The caller is a
    /// ceremony harness that must also log the chosen [`EpochWindow`] into
    /// the keybook.
    ///
    /// The returned signer cannot mint yet. Deriving the tree from the seed
    /// says nothing about how many signatures this device has already spent -
    /// that is exactly what a restart loses - so the quota starts out
    /// *unknown* and `sign_at_height` refuses until the caller supplies it
    /// through [`BudlSigner::resume`] (or declares a never-minted device with
    /// [`BudlSigner::fresh_device`]).
    fn ceremonial_keygen(root_seed: [u8; 32], window: EpochWindow) -> Result<Self, BudlError> {
        Self::build_from_seed(root_seed, window, 0)
    }

    /// The explicit never-minted declaration: the ceremony harness has read
    /// the device log it keeps beside the key and found no signature for this
    /// member under any leaf.
    ///
    /// This is the only honest way to start `per_epoch_counts` at zero. It is
    /// separate from [`BudlSigner::ceremonial_keygen`] on purpose, so the
    /// assumption is written in the code that makes it and cannot be reached
    /// by accident from the seed alone.
    pub fn fresh_device(root_seed: [u8; 32], window: EpochWindow) -> Result<Self, BudlError> {
        let mut signer = Self::ceremonial_keygen(root_seed, window)?;
        signer.quota_known = true;
        Ok(signer)
    }

    /// The signer of the era starting at chain epoch `era_start`, with the
    /// chain's leaf map as its durable quota log: `spent_through` is the
    /// highest leaf of this key the chain has accepted, `None` when it has
    /// accepted none. Every leaf up to it is spent, and the links that derive
    /// them are wiped before the signer is returned.
    ///
    /// A validator restarts through here. The chain is the log every node
    /// shares, so a restarted device never draws a leaf the chain already
    /// holds a signature for.
    ///
    /// # Errors
    ///
    /// The key generation error, or [`BudlError::Malformed`] for a leaf
    /// beyond the tree.
    pub fn from_chain_log(
        root_seed: [u8; 32],
        window: EpochWindow,
        era_start: u64,
        spent_through: Option<u32>,
    ) -> Result<Self, BudlError> {
        let mut signer = Self::build_from_seed(root_seed, window, era_start)?;
        signer.mark_spent_through(spent_through)?;
        Ok(signer)
    }

    /// Rebuild a signer from its persisted state, without the root seed: the
    /// chain link and its position, and the leaf row of the tree (public
    /// data). The leaves from the link's position on are derived again and
    /// must match the row, so a link and a row of two different keys are
    /// refused rather than mixed. `spent_through` is as in
    /// [`BudlSigner::from_chain_log`].
    ///
    /// exposed for: a device that keeps the link instead of the root seed
    /// (the forward-secure key file), and for the era handover test battery.
    ///
    /// # Errors
    ///
    /// [`BudlError::Malformed`] for a row of the wrong length, a link outside
    /// the era or a link that does not derive the row.
    pub fn resume_from_link(
        link: [u8; 32],
        position: u64,
        leaf_row: Vec<[u8; 32]>,
        window: EpochWindow,
        era_start: u64,
        spent_through: Option<u32>,
    ) -> Result<Self, BudlError> {
        crate::params::ensure_valid_params::<P>()?;
        let era_end = era_start
            .checked_add(1u64 << P::T_LOG2)
            .ok_or(BudlError::Malformed(
                "the era is past the chain epoch range",
            ))?;
        if position < era_start || position > era_end {
            return Err(BudlError::Malformed("the link is outside the key's era"));
        }
        if leaf_row.len() != 1usize << P::T_LOG2 {
            return Err(BudlError::Malformed(
                "the stored leaf row does not match the parameter row",
            ));
        }
        let mut walker = SeedChain::from_link(link, position);
        let chain = walker.fork();
        for (at, stored) in (era_start..era_end).zip(leaf_row.iter()) {
            if at < position {
                continue;
            }
            if Self::derive_leaf(&mut walker, at)? != *stored {
                return Err(BudlError::Malformed(
                    "the stored link does not derive the stored leaf row",
                ));
            }
        }
        let (root, levels) = merkle::fold_leaves::<H, P>(leaf_row)?;
        let mut signer = BudlSigner {
            levels,
            chain,
            public: BudlPublicKey::from_parts_in_era(root, window, P::NAME, era_start),
            per_epoch_counts: alloc::collections::BTreeMap::new(),
            quota_known: false,
            highest_epoch_minted: None,
            _hash: core::marker::PhantomData,
        };
        signer.mark_spent_through(spent_through)?;
        if let Some(leaf) = signer.chain.position().checked_sub(era_start) {
            // Leaves below the link are spent whatever the log says: their
            // seeds are gone.
            if let Some(below) = leaf.checked_sub(1) {
                let below = u32::try_from(below)
                    .map_err(|_| BudlError::Malformed("leaf does not fit u32"))?;
                if signer.highest_epoch_minted.is_none_or(|h| h < below) {
                    signer.highest_epoch_minted = Some(below);
                }
            }
        }
        Ok(signer)
    }

    /// The leaf of the tree at chain epoch `position`, derived from `walker`,
    /// which moves there. Every secret on the way is wiped.
    fn derive_leaf(walker: &mut SeedChain, position: u64) -> Result<[u8; 32], BudlError> {
        walker.advance_to::<H>(position)?;
        let mut seed = walker.epoch_seed::<H>();
        let mut chains = wots::epoch_secret_chains::<H, P>(&seed);
        let leaf = merkle::leaf::<H, P>(&wots::vk_of_chains::<H, P>(&chains));
        seed.fill(0);
        core::hint::black_box(&mut seed);
        for lane in &mut chains {
            lane.fill(0);
        }
        core::hint::black_box(&mut chains);
        Ok(leaf)
    }

    /// The signer of `public` from the root seed and a stored leaf row,
    /// without deriving the tree again.
    ///
    /// Deriving a production tree walks every one of its leaves, which takes
    /// about a minute on one core. The leaf row is public data, so a device
    /// that signs from a new process each time stores it once and folds it
    /// here. The row is not trusted: it must fold to the registered root, and
    /// the seed must derive the first leaf the device may still sign, so a
    /// row or a seed of another key is refused before anything is signed.
    /// `spent_through` is as in [`BudlSigner::from_chain_log`].
    ///
    /// exposed for: the domain producer, which signs each block from a
    /// process of its own.
    ///
    /// # Errors
    ///
    /// [`BudlError::Malformed`] for a row that does not fold to the root of
    /// `public`, a seed that does not derive the row, or a spent era.
    pub fn from_leaf_row(
        mut root_seed: [u8; 32],
        public: &BudlPublicKey<P>,
        leaf_row: Vec<[u8; 32]>,
        spent_through: Option<u32>,
    ) -> Result<Self, BudlError> {
        crate::params::ensure_valid_params::<P>()?;
        let mut chain = SeedChain::start::<H>(&root_seed);
        root_seed.fill(0);
        core::hint::black_box(&mut root_seed);
        if leaf_row.len() != 1usize << P::T_LOG2 {
            return Err(BudlError::Malformed(
                "the stored leaf row does not match the parameter row",
            ));
        }
        let (root, levels) = merkle::fold_leaves::<H, P>(leaf_row)?;
        if root != public.root {
            return Err(BudlError::Malformed(
                "the stored leaf row does not fold to the registered root",
            ));
        }
        chain.advance_to::<H>(public.era_start)?;
        let mut signer = BudlSigner {
            levels,
            chain,
            public: public.clone(),
            per_epoch_counts: alloc::collections::BTreeMap::new(),
            quota_known: false,
            highest_epoch_minted: None,
            _hash: core::marker::PhantomData,
        };
        signer.mark_spent_through(spent_through)?;
        let position = signer.chain.position();
        let stored = position
            .checked_sub(public.era_start)
            .and_then(|leaf| usize::try_from(leaf).ok())
            .and_then(|leaf| signer.leaf_row().get(leaf).copied())
            .ok_or(BudlError::Malformed("every leaf of the era is spent"))?;
        if Self::derive_leaf(&mut signer.chain.fork(), position)? != stored {
            return Err(BudlError::Malformed(
                "the seed does not derive the stored leaf row",
            ));
        }
        Ok(signer)
    }

    /// The signer of the next era: the tree whose leaf 0 signs the first
    /// chain epoch past this one. It is derived from this signer's chain, not
    /// from the root seed, so a device that wiped its root seed can still
    /// hand over; its public key is what the era handover registers.
    ///
    /// exposed for: a device that keeps only its link and so cannot rebuild
    /// the next era from the root seed (the node holds the root seed and
    /// derives the next era directly).
    ///
    /// # Errors
    ///
    /// The key generation error.
    pub fn next_era(&self) -> Result<Self, BudlError> {
        let next_start = self.public.leaf_map().era_end();
        let mut signer = Self::build_from_chain(self.chain.fork(), self.public.window, next_start)?;
        signer.quota_known = true;
        Ok(signer)
    }

    /// The leaf row of the tree: public data a device persists beside its
    /// link (see [`BudlSigner::resume_from_link`]).
    ///
    /// exposed for: the forward-secure key file.
    #[must_use]
    pub fn leaf_row(&self) -> &[[u8; 32]] {
        self.levels.first().map_or(&[], Vec::as_slice)
    }

    /// The device's place on the seed chain: the position and its link. The
    /// link is secret (see [`SeedChain::link`]).
    ///
    /// exposed for: the forward-secure key file.
    #[must_use]
    pub fn link_state(&self) -> (u64, [u8; 32]) {
        (self.chain.position(), self.chain.link())
    }

    /// Mark every leaf up to `spent_through` spent and wipe their links.
    fn mark_spent_through(&mut self, spent_through: Option<u32>) -> Result<(), BudlError> {
        if let Some(leaf) = spent_through {
            if u64::from(leaf) >= (1u64 << P::T_LOG2) {
                return Err(BudlError::Malformed(
                    "the chain's leaf map names a leaf beyond the tree",
                ));
            }
            self.per_epoch_counts.insert(leaf, P::Q_MAX);
            self.highest_epoch_minted = Some(leaf);
            let next = self
                .public
                .era_start
                .saturating_add(u64::from(leaf))
                .saturating_add(1);
            if next > self.chain.position() {
                self.chain.advance_to::<H>(next)?;
            }
        }
        self.quota_known = true;
        Ok(())
    }

    /// Rebuild the signer for an existing key of the first era, restoring
    /// the per-leaf counts the device already spent.
    ///
    /// This is the restart entry point of a device that keeps its own log.
    /// `ceremonial_keygen` derives the tree again from the root seed and
    /// starts its quota at zero, which is only correct for a device that has
    /// never minted. A device that has signed, restarts and signs again must
    /// come through here with the counters it persisted, or it draws the same
    /// one-time Winternitz key twice - the one outcome the quota exists to
    /// prevent.
    ///
    /// `counts` is `(leaf, used)`; an entry for a leaf beyond the tree, or a
    /// count above `Q_MAX`, is refused rather than clamped. An empty list is
    /// refused too: see the check at the end of the function.
    pub fn resume(
        root_seed: [u8; 32],
        window: EpochWindow,
        counts: impl IntoIterator<Item = (u32, u32)>,
    ) -> Result<Self, BudlError> {
        let mut signer = Self::ceremonial_keygen(root_seed, window)?;
        let mut seen_epochs = alloc::collections::BTreeSet::new();
        for (epoch, used) in counts {
            if !seen_epochs.insert(epoch) {
                return Err(BudlError::Malformed(
                    "duplicate epoch entry in resumed quota state",
                ));
            }
            if epoch >= (1u32 << P::T_LOG2) {
                return Err(BudlError::Malformed(
                    "resumed quota names an epoch beyond the tree's headroom",
                ));
            }
            if used > P::Q_MAX {
                return Err(BudlError::Malformed(
                    "resumed quota count is above the few-time ceiling",
                ));
            }
            if used > 0 {
                signer.per_epoch_counts.insert(epoch, used);
                signer.highest_epoch_minted = Some(
                    signer
                        .highest_epoch_minted
                        .map_or(epoch, |highest| highest.max(epoch)),
                );
            }
        }
        // An empty list is not a resume, it is the absence of one. Accepting it
        // would let a restarted device that forgot to read its log re-open the
        // one-time property it just lost, which is the whole defect this API
        // exists to prevent: a never-minted device has to say so through
        // `fresh_device`, which is a different statement from "I read the log
        // and it is empty".
        if signer.per_epoch_counts.is_empty() {
            return Err(BudlError::Malformed(
                "resume needs the spent epochs; a device that has never minted uses `fresh_device`",
            ));
        }
        signer.quota_known = true;
        Ok(signer)
    }

    /// The per-epoch counters, sorted by leaf. Tests read them; a validator
    /// does not persist them, it restarts from the chain log
    /// ([`Self::from_chain_log`]), which every node shares.
    #[cfg(test)]
    fn epoch_counts(&self) -> Vec<(u32, u32)> {
        self.per_epoch_counts
            .iter()
            .map(|(epoch, used)| (*epoch, *used))
            .collect()
    }

    /// Sign `msg` with the leaf of `height`, consuming it.
    ///
    /// The device counts its own signatures per leaf and refuses the next
    /// mint once `Q_MAX` is reached, so two messages can never draw the same
    /// Winternitz key twice. Before signing, the seed chain moves to the
    /// leaf's position; once the leaf is spent it moves one further, so the
    /// link that derives a spent leaf does not outlive the signature.
    pub fn sign_at_height(
        &mut self,
        height: u64,
        msg: &[u8],
    ) -> Result<BudlSignature<P>, BudlError> {
        // Fail closed: a signer that was not told what the device has already
        // spent cannot promise the one-time property for this leaf, and a
        // zero count is exactly the wrong guess after a restart.
        if !self.quota_known {
            return Err(BudlError::QuotaStateUnknown);
        }
        let epoch = self.public.leaf_map().leaf_at(height)?;
        // Monotonic guard (durable-quota regression): a resumed device that
        // lost a leaf's counters must not walk back into it. Refusing a
        // lower leaf outright is cheaper than trusting a counter that may
        // have been forgotten.
        if self
            .highest_epoch_minted
            .is_some_and(|highest| epoch < highest)
        {
            return Err(BudlError::Malformed(
                "epoch is below the highest epoch already minted; the resumed quota state is stale",
            ));
        }
        let used = self.per_epoch_counts.get(&epoch).copied().unwrap_or(0);
        if used >= P::Q_MAX {
            return Err(BudlError::QuotaExceeded {
                epoch,
                // Saturating: `used + 1` overflowed at u32::MAX and
                // aborted a build that promised never to panic.
                attempted: used.saturating_add(1),
            });
        }
        let position = self.public.era_start.saturating_add(u64::from(epoch));
        self.chain.advance_to::<H>(position)?;
        let mut epoch_seed = self.chain.epoch_seed::<H>();
        let mut chains = wots::epoch_secret_chains::<H, P>(&epoch_seed);
        // Keyed by the absolute position, not the leaf: two keys whose eras
        // overlap share the seed of a position, and one message at one
        // position then signs one Winternitz digest under either key.
        let mut r_wide = H::digest32(
            domains::RANDOMIZER,
            &[
                &epoch_seed,
                &position.to_le_bytes(),
                &used.to_le_bytes(),
                msg,
            ],
        );
        let mut randomizer = [0u8; 16];
        randomizer.copy_from_slice(&r_wide[..16]);
        let bound = H::digest32(domains::MESSAGE_BIND_V1, &[&randomizer, msg]);
        let path_res = merkle::auth_path::<P>(&self.levels, epoch as usize);
        let signed_chains = wots::sign_chains::<H, P>(&chains, &bound);
        epoch_seed.fill(0);
        core::hint::black_box(&mut epoch_seed);
        for lane in &mut chains {
            lane.fill(0);
        }
        core::hint::black_box(&mut chains);
        r_wide.fill(0);
        core::hint::black_box(&mut r_wide);
        let mut signature = BudlSignature {
            epoch,
            randomizer,
            chains: signed_chains,
            path: path_res?,
            _private: core::marker::PhantomData,
        };
        for lane in signature.chains.iter_mut().skip(P::LEN) {
            *lane = [0u8; 32];
        }
        let spent = used.saturating_add(1);
        self.per_epoch_counts.insert(epoch, spent);
        self.highest_epoch_minted = Some(
            self.highest_epoch_minted
                .map_or(epoch, |highest| highest.max(epoch)),
        );
        if spent >= P::Q_MAX {
            // Forward security: the leaf is spent, so its link goes too.
            self.chain.advance_to::<H>(position.saturating_add(1))?;
        }
        Ok(signature)
    }

    /// Borrow the public half for the keybook entry.
    pub fn public(&self) -> &BudlPublicKey<P> {
        &self.public
    }
}

/// This function is exposed for the crate's tests and the `bench_differential` example, through the root re-export.
///
/// The root-key-only ceremony entry point: builds the signer, returns its
/// public anchor, drops the tree. Callers that only need a keybook entry use
/// this.
pub fn keygen_root<H: BudlHash, P: BudlParams>(
    root_seed: [u8; 32],
    window: EpochWindow,
) -> Result<BudlPublicKey<P>, BudlError> {
    let signer = BudlSigner::<P, H>::ceremonial_keygen(root_seed, window)?;
    Ok(signer.public().clone())
}

/// Refuse a signature whose unused bytes are not zero. The verifier reads only
/// the first `P::N` bytes of each used lane, the first `P::LEN` chains and the
/// first `P::T_LOG2` path entries. Without this check, the other bytes could be
/// changed with no effect on verification (malleability), and a non-zero lane
/// tail would trip the debug assertion in `wots` instead of returning an error.
fn check_canonical<P: BudlParams>(sig: &BudlSignature<P>) -> Result<(), BudlError> {
    let used_chains = sig.chains.iter().take(P::LEN);
    let used_path = sig.path.iter().take(P::T_LOG2);
    for lane in used_chains.chain(used_path) {
        if lane.iter().skip(P::N).any(|b| *b != 0) {
            return Err(BudlError::Malformed("non-zero padding in a signature lane"));
        }
    }
    let unused_chains = sig.chains.iter().skip(P::LEN);
    let unused_path = sig.path.iter().skip(P::T_LOG2);
    for lane in unused_chains.chain(unused_path) {
        if lane.iter().any(|b| *b != 0) {
            return Err(BudlError::Malformed(
                "non-zero bytes in an unused signature lane",
            ));
        }
    }
    Ok(())
}

/// Verify `sig` over `msg` at chain `height` against `public`. The verifier
/// re-derives the leaf from the key's leaf map (self-timestamping), continues every Winternitz
/// segment to its head, and walks the auth path back to the member's root.
/// Parameter-row misreads (`params_name` mismatch) are refused before any
/// bytes are trusted.
pub fn verify_at_height<H: BudlHash, P: BudlParams>(
    public: &BudlPublicKey<P>,
    height: u64,
    msg: &[u8],
    sig: &BudlSignature<P>,
) -> Result<(), BudlError> {
    crate::params::ensure_valid_params::<P>()?;
    if public.params_name != P::NAME {
        return Err(BudlError::Malformed(
            "keybook entry and signature are from different parameter rows",
        ));
    }
    if public.root.iter().skip(P::N).any(|b| *b != 0) {
        return Err(BudlError::Malformed("non-zero padding in public key root"));
    }
    if public.root.iter().take(P::N).all(|b| *b == 0) {
        return Err(BudlError::Malformed("all-zero public key root"));
    }
    let expected_epoch = public.leaf_map().leaf_at(height)?;
    if sig.epoch != expected_epoch {
        return Err(BudlError::EpochMismatch {
            expected: expected_epoch,
            in_signature: sig.epoch,
        });
    }
    if sig.epoch >= (1u32 << P::T_LOG2) {
        return Err(BudlError::Malformed("epoch beyond tree headroom"));
    }
    check_canonical::<P>(sig)?;
    let bound = H::digest32(domains::MESSAGE_BIND_V1, &[&sig.randomizer, msg]);
    let rebuilt = wots::verify_chains::<H, P>(&sig.chains, &bound);
    merkle::verify_path::<H, P>(&rebuilt, sig.epoch as usize, &sig.path, &public.root)
}

/// Stateful verifier-side ceremony log enforcing one-time epoch consumption
/// (`Q_MAX = 1`) and refusing non-production parameter rows unless
/// explicitly constructed for tests.
///
/// WIRING: anchor family verifier log for research line F2.
#[derive(Clone, Debug, Default)]
pub struct BudlVerifierLog {
    seen_epochs: alloc::collections::BTreeSet<([u8; 32], &'static str, u64, u32)>,
    allow_test_params: bool,
}

impl BudlVerifierLog {
    /// Create a production verifier log that refuses non-production parameter
    /// rows (`ParamsTestFast`, benchmark rows) and records spent epochs.
    ///
    /// WIRING: cold-committee anchor verification state.
    #[must_use]
    pub const fn new_production() -> Self {
        Self {
            seen_epochs: alloc::collections::BTreeSet::new(),
            allow_test_params: false,
        }
    }

    /// Create a test-capable verifier log that still enforces one-time epoch
    /// consumption while permitting small-tree test parameter rows.
    ///
    /// WIRING: exposed for small-tree unit and integration batteries.
    #[must_use]
    pub const fn new_allow_test_params() -> Self {
        Self {
            seen_epochs: alloc::collections::BTreeSet::new(),
            allow_test_params: true,
        }
    }

    /// Verify `sig` at `height` and atomically record `(public.root, sig.epoch)`
    /// as spent so any second signature under the same key and epoch is refused.
    ///
    /// WIRING: stateful verifier entry point pairing `verify_at_height` with
    /// one-time epoch tracking.
    pub fn accept_at_height<H: BudlHash, P: BudlParams>(
        &mut self,
        public: &BudlPublicKey<P>,
        height: u64,
        msg: &[u8],
        sig: &BudlSignature<P>,
    ) -> Result<(), BudlError> {
        if !self.allow_test_params && !P::IS_PRODUCTION {
            return Err(BudlError::Malformed(
                "non-production BUDL parameter row refused by production verifier",
            ));
        }
        verify_at_height::<H, P>(public, height, msg, sig)?;
        if !self
            .seen_epochs
            .insert((public.root, P::NAME, public.window.0, sig.epoch))
        {
            return Err(BudlError::QuotaExceeded {
                epoch: sig.epoch,
                attempted: 2,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod sign_tests {
    use super::*;
    use crate::hash::Sha3_256Hash;
    use crate::params::ParamsTestFast;

    type P = ParamsTestFast;
    type H = Sha3_256Hash;

    fn committee() -> BudlSigner<P, H> {
        BudlSigner::<P, H>::fresh_device([42u8; 32], EpochWindow(8))
            .unwrap_or_else(|e| panic!("keygen: {e}"))
    }

    #[test]
    fn roundtrip_across_epochs() {
        let mut signer = committee();
        // One mint per epoch: Q_MAX is 1, and the device now
        // enforces the quota itself.
        for height in [0u64, 8, 16, 24, 32, 40] {
            let sig = signer
                .sign_at_height(height, b"anchor-digest")
                .unwrap_or_else(|e| panic!("sign h={height}: {e}"));
            verify_at_height::<H, P>(signer.public(), height, b"anchor-digest", &sig)
                .unwrap_or_else(|e| panic!("verify h={height}: {e}"));
        }
    }

    #[test]
    fn signature_moved_to_another_epoch_refuses() {
        let mut signer = committee();
        let sig = signer
            .sign_at_height(0, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        let out = verify_at_height::<H, P>(signer.public(), 8, b"m", &sig);
        assert_eq!(
            out,
            Err(BudlError::EpochMismatch {
                expected: 1,
                in_signature: 0
            })
        );
    }

    #[test]
    fn second_signature_in_one_epoch_refuses() {
        let mut signer = committee();
        signer
            .sign_at_height(3, b"m")
            .unwrap_or_else(|e| panic!("first mint of the epoch must sign: {e}"));
        assert_eq!(
            signer.sign_at_height(3, b"m"),
            Err(BudlError::QuotaExceeded {
                epoch: 0,
                attempted: 2
            })
        );
    }

    /// A signer rebuilt from the seed alone must not mint at all: it cannot
    /// tell a never-minted device from a restarted one, and assuming zero is
    /// the assumption that reuses a one-time key.
    #[test]
    fn a_signer_built_from_the_seed_alone_refuses_to_mint() {
        let mut from_seed = BudlSigner::<P, H>::ceremonial_keygen([42u8; 32], EpochWindow(8))
            .unwrap_or_else(|e| panic!("keygen: {e}"));
        assert_eq!(
            from_seed.sign_at_height(3, b"m"),
            Err(BudlError::QuotaStateUnknown)
        );

        // The explicit never-minted declaration is what opens the door.
        let mut declared = BudlSigner::<P, H>::fresh_device([42u8; 32], EpochWindow(8))
            .unwrap_or_else(|e| panic!("keygen: {e}"));
        assert!(declared.sign_at_height(3, b"m").is_ok());
    }

    /// The restart path: a second signer built from the same root seed can
    /// only be safe if it is told what the first one already spent.
    #[test]
    fn a_resumed_signer_refuses_the_epoch_it_already_signed() {
        let mut first = committee();
        first
            .sign_at_height(3, b"m")
            .unwrap_or_else(|e| panic!("first mint must sign: {e}"));
        first
            .sign_at_height(11, b"m")
            .unwrap_or_else(|e| panic!("second epoch must sign: {e}"));
        let spent = first.epoch_counts();
        assert_eq!(spent, alloc::vec![(0u32, 1u32), (1u32, 1u32)]);

        // A fresh process rebuilt from the seed alone would draw epoch 0's
        // key a second time. Resumed with the counters for epoch 0 only, the
        // quota refuses the second mint in that epoch.
        let mut partial = BudlSigner::<P, H>::resume([42u8; 32], EpochWindow(8), [(0u32, 1u32)])
            .unwrap_or_else(|e| panic!("resume: {e}"));
        assert_eq!(
            partial.sign_at_height(3, b"m"),
            Err(BudlError::QuotaExceeded {
                epoch: 0,
                attempted: 2
            })
        );

        // With every spent epoch restored, the monotonic guard refuses a walk
        // back below the highest epoch this device has minted for, and the
        // quota still refuses that epoch itself.
        let mut resumed = BudlSigner::<P, H>::resume([42u8; 32], EpochWindow(8), spent)
            .unwrap_or_else(|e| panic!("resume: {e}"));
        assert!(matches!(
            resumed.sign_at_height(3, b"m"),
            Err(BudlError::Malformed(_))
        ));
        assert_eq!(
            resumed.sign_at_height(11, b"m"),
            Err(BudlError::QuotaExceeded {
                epoch: 1,
                attempted: 2
            })
        );
        // An epoch that was never minted for still signs.
        assert!(resumed.sign_at_height(19, b"m").is_ok());
    }

    /// An empty restore list is not a resume. Treating it as "never minted"
    /// would let a device that lost its log re-open every epoch it spent,
    /// which is exactly the key reuse the durable quota exists to stop.
    #[test]
    fn resume_with_an_empty_list_is_refused() {
        assert!(matches!(
            BudlSigner::<P, H>::resume([42u8; 32], EpochWindow(8), []),
            Err(BudlError::Malformed(_))
        ));
    }

    #[test]
    fn wrong_message_refuses() {
        let mut signer = committee();
        let sig = signer
            .sign_at_height(0, b"good")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(verify_at_height::<H, P>(signer.public(), 0, b"evil", &sig).is_err());
    }

    #[test]
    fn wrong_public_key_refuses() {
        let mut signer = committee();
        let other = BudlSigner::<P, H>::fresh_device([43u8; 32], EpochWindow(8))
            .unwrap_or_else(|e| panic!("keygen: {e}"));
        let sig = signer
            .sign_at_height(0, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(verify_at_height::<H, P>(other.public(), 0, b"m", &sig).is_err());
    }

    #[test]
    fn params_name_mismatch_refuses() {
        let mut signer = committee();
        let sig = signer
            .sign_at_height(0, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        let mut public = signer.public().clone();
        public.params_name = "another-row";
        assert_eq!(
            verify_at_height::<H, P>(&public, 0, b"m", &sig),
            Err(BudlError::Malformed(
                "keybook entry and signature are from different parameter rows"
            ))
        );
    }

    #[test]
    fn epoch_beyond_headroom_refuses_at_sign_and_verify() {
        let mut signer = committee();
        let past = (1u64 << P::T_LOG2) * 8;
        let era_over =
            BudlError::Malformed("height is past the key's era; the next era's key signs it");
        assert_eq!(signer.sign_at_height(past, b"m"), Err(era_over.clone()));
        let sig = signer
            .sign_at_height(0, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            verify_at_height::<H, P>(signer.public(), past, b"m", &sig),
            Err(era_over)
        );
    }

    #[test]
    fn a_spent_leaf_takes_its_link_with_it() {
        let mut signer = committee();
        assert_eq!(signer.link_state().0, 0);
        signer
            .sign_at_height(16, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        // Leaf 2 is spent: the chain moved past it, and nothing the device
        // holds now derives the seed of leaves 0..=2.
        assert_eq!(signer.link_state().0, 3);
        assert!(signer.sign_at_height(8, b"m").is_err());
    }

    #[test]
    fn the_chain_log_resumes_above_the_last_accepted_leaf() {
        let mut first = committee();
        let sig = first
            .sign_at_height(24, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        let mut restarted =
            BudlSigner::<P, H>::from_chain_log([42u8; 32], EpochWindow(8), 0, Some(sig.epoch))
                .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(restarted.public(), first.public());
        assert!(
            restarted.sign_at_height(24, b"other").is_err(),
            "the leaf the chain holds is spent"
        );
        let next = restarted
            .sign_at_height(32, b"next")
            .unwrap_or_else(|e| panic!("{e}"));
        verify_at_height::<H, P>(restarted.public(), 32, b"next", &next)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            BudlSigner::<P, H>::from_chain_log([42u8; 32], EpochWindow(8), 0, Some(16)).is_err()
        );
    }

    #[test]
    fn the_next_era_starts_where_this_one_ends() {
        let mut era0 = committee();
        let mut era1 = era0.next_era().unwrap_or_else(|e| panic!("{e}"));
        let leaves = 1u64 << P::T_LOG2;
        assert_eq!(era1.public().era_start, leaves);
        assert_ne!(era1.public().root, era0.public().root);
        // The same era from the root seed gives the same key: the handover is
        // a function of the chain, not of the device.
        let again = BudlSigner::<P, H>::from_chain_log([42u8; 32], EpochWindow(8), leaves, None)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(again.public(), era1.public());
        let last_of_era0 = (leaves - 1) * 8;
        let first_of_era1 = leaves * 8;
        let a = era0
            .sign_at_height(last_of_era0, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        verify_at_height::<H, P>(era0.public(), last_of_era0, b"m", &a)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(era1.sign_at_height(last_of_era0, b"m").is_err());
        let b = era1
            .sign_at_height(first_of_era1, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(b.epoch, 0, "leaf 0 of the next era");
        verify_at_height::<H, P>(era1.public(), first_of_era1, b"m", &b)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(verify_at_height::<H, P>(era0.public(), first_of_era1, b"m", &b).is_err());
    }

    #[test]
    fn a_device_resumes_from_its_link_without_the_root_seed() {
        let mut device = committee();
        device
            .sign_at_height(8, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        let (position, link) = device.link_state();
        let row = device.leaf_row().to_vec();
        let mut resumed = BudlSigner::<P, H>::resume_from_link(
            link,
            position,
            row.clone(),
            EpochWindow(8),
            0,
            None,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(resumed.public(), device.public());
        assert!(
            resumed.sign_at_height(8, b"other").is_err(),
            "below the link"
        );
        let sig = resumed
            .sign_at_height(16, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        verify_at_height::<H, P>(device.public(), 16, b"m", &sig).unwrap_or_else(|e| panic!("{e}"));
        let stranger = BudlSigner::<P, H>::fresh_device([7u8; 32], EpochWindow(8))
            .unwrap_or_else(|e| panic!("{e}"));
        let (_, other_link) = stranger.link_state();
        assert!(BudlSigner::<P, H>::resume_from_link(
            other_link,
            position,
            row,
            EpochWindow(8),
            0,
            None
        )
        .is_err());
    }

    #[test]
    fn a_stored_leaf_row_signs_like_the_derived_tree() {
        let window = EpochWindow(8);
        let mut derived = BudlSigner::<P, H>::from_chain_log([5u8; 32], window, 16, Some(1))
            .unwrap_or_else(|e| panic!("{e}"));
        let row = derived.leaf_row().to_vec();
        let public = derived.public().clone();
        let mut stored =
            BudlSigner::<P, H>::from_leaf_row([5u8; 32], &public, row.clone(), Some(1))
                .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(stored.public(), &public);
        // Leaf 1 of the era is spent for both; leaf 2 signs the same bytes.
        assert!(stored.sign_at_height(17 * 8, b"m").is_err());
        let a = derived
            .sign_at_height(18 * 8, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        let b = stored
            .sign_at_height(18 * 8, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(a.to_bytes(), b.to_bytes());
        verify_at_height::<H, P>(&public, 18 * 8, b"m", &b).unwrap_or_else(|e| panic!("{e}"));

        // A changed row, another key's seed and a spent era are refused.
        let mut bent = row.clone();
        bent[3][0] ^= 1;
        assert!(BudlSigner::<P, H>::from_leaf_row([5u8; 32], &public, bent, None).is_err());
        assert!(
            BudlSigner::<P, H>::from_leaf_row([6u8; 32], &public, row.clone(), None).is_err()
        );
        let last = u32::try_from(row.len() - 1).unwrap_or_else(|e| panic!("{e}"));
        assert!(BudlSigner::<P, H>::from_leaf_row([5u8; 32], &public, row, Some(last)).is_err());
    }

    #[test]
    fn height_beyond_u32_epochs_refuses() {
        let mut signer = committee();
        assert!(signer.sign_at_height(u64::MAX, b"m").is_err());
    }

    #[test]
    fn tampered_path_refuses() {
        let mut signer = committee();
        let mut sig = signer
            .sign_at_height(0, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        sig.path[0][0] ^= 0x01;
        assert_eq!(
            verify_at_height::<H, P>(signer.public(), 0, b"m", &sig),
            Err(BudlError::BadAuthPath)
        );
    }

    #[test]
    fn tampered_chain_refuses() {
        let mut signer = committee();
        let mut sig = signer
            .sign_at_height(0, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        sig.chains[9][1] ^= 0x01;
        assert!(verify_at_height::<H, P>(signer.public(), 0, b"m", &sig).is_err());
    }

    #[test]
    fn non_zero_unused_chain_refuses() {
        let mut signer = committee();
        let mut sig = signer
            .sign_at_height(0, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        sig.chains[P::LEN][0] = 1;
        assert!(matches!(
            verify_at_height::<H, P>(signer.public(), 0, b"m", &sig),
            Err(BudlError::Malformed(_))
        ));
    }

    #[test]
    fn non_zero_unused_path_entry_refuses() {
        let mut signer = committee();
        let mut sig = signer
            .sign_at_height(0, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        sig.path[P::T_LOG2][5] = 1;
        assert!(matches!(
            verify_at_height::<H, P>(signer.public(), 0, b"m", &sig),
            Err(BudlError::Malformed(_))
        ));
    }

    #[test]
    fn non_zero_lane_tail_refuses_without_panic() {
        use crate::params::ParamsL3;
        let mut sig = BudlSignature::<ParamsL3> {
            epoch: 0,
            randomizer: [0u8; 16],
            chains: [[0u8; 32]; 256],
            path: [[0u8; 32]; 16],
            _private: core::marker::PhantomData,
        };
        assert_eq!(check_canonical::<ParamsL3>(&sig), Ok(()));
        sig.chains[0][ParamsL3::N] = 1;
        assert!(check_canonical::<ParamsL3>(&sig).is_err());
        sig.chains[0][ParamsL3::N] = 0;
        sig.path[0][31] = 1;
        assert!(check_canonical::<ParamsL3>(&sig).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha3_256Hash;
    use crate::params::{BudlParams, ParamsL3, ParamsTestFast};

    // L3 lanes carry padding (N = 24 of 32); the test-fast row has short
    // auth paths (T_LOG2 = 4 of 16) but full lanes, so each refusal arm is
    // exercised on the row that has the bytes to spare.
    type T = ParamsL3;
    type H = Sha3_256Hash;

    // `check_canonical` is a shape predicate: it reads lane padding and
    // unused entries, never cryptographic validity. Minting the fixture
    // through a real L3 `ceremonial_keygen` costs 2^T_LOG2 epoch keys per
    // test and pushed the debug suite past the CI job timeout (the rest of
    // the suite finishes in well under a minute), so the canonical fixture
    // is built by hand on the same L3 row whose padding is under test. The
    // real signing path stays covered by `sign_tests` on the fast row and
    // by the ignored full-size ceremony test.
    fn canonical_sig() -> BudlSignature<T> {
        BudlSignature::<T> {
            epoch: 0,
            randomizer: [0u8; 16],
            chains: [[0u8; 32]; 256],
            path: [[0u8; 32]; 16],
            _private: core::marker::PhantomData,
        }
    }

    fn signed_fast() -> BudlSignature<ParamsTestFast> {
        let window = EpochWindow(4);
        let mut signer = BudlSigner::<ParamsTestFast, H>::fresh_device([7u8; 32], window).unwrap();
        signer.sign_at_height(0, b"canonical-check").unwrap()
    }

    // Check_canonical is the malleability gate; every refusal arm
    // and the pass case get a test.
    #[test]
    fn check_canonical_accepts_the_unmodified_signature() {
        assert!(check_canonical(&canonical_sig()).is_ok());
    }

    #[test]
    fn check_canonical_refuses_nonzero_used_lane_padding() {
        let mut sig = canonical_sig();
        sig.chains[0][T::N] = 1;
        assert!(matches!(
            check_canonical(&sig),
            Err(BudlError::Malformed(_))
        ));
    }

    #[test]
    fn check_canonical_refuses_nonzero_unused_lane() {
        let mut sig = canonical_sig();
        sig.chains[T::LEN][0] = 1;
        assert!(matches!(
            check_canonical(&sig),
            Err(BudlError::Malformed(_))
        ));
    }

    #[test]
    fn check_canonical_refuses_nonzero_unused_path_entry() {
        let mut sig = signed_fast();
        sig.path[ParamsTestFast::T_LOG2][0] = 1;
        assert!(matches!(
            check_canonical(&sig),
            Err(BudlError::Malformed(_))
        ));
    }

    #[test]
    fn resume_refuses_duplicate_epoch_entries_and_verifier_refuses_zero_root() {
        let window = EpochWindow(4);
        assert!(matches!(
            BudlSigner::<ParamsTestFast, H>::resume([7u8; 32], window, [(2, 1), (2, 1)]),
            Err(BudlError::Malformed(_))
        ));
        assert!(matches!(
            BudlSigner::<ParamsTestFast, H>::resume([7u8; 32], window, [(2, 1), (2, 0)]),
            Err(BudlError::Malformed(_))
        ));
        let zero_pk =
            BudlPublicKey::<ParamsTestFast>::from_parts([0u8; 32], window, ParamsTestFast::NAME);
        assert!(matches!(
            verify_at_height::<H, ParamsTestFast>(&zero_pk, 0, b"m", &signed_fast()),
            Err(BudlError::Malformed(_))
        ));
    }
}
