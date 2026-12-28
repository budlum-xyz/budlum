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
use crate::merkle::{self, AuthPath, TreePlace};
use crate::params::BudlParams;
use crate::seed_chain::SeedChain;
use crate::wots::{self, Tweak};

/// The signer parameter `P` of a root seed:
/// `H(SIGNER_PARAM, root_seed)[0..16]`. Public; the same for every era of
/// the signer.
#[must_use]
pub fn signer_param<H: BudlHash>(root_seed: &[u8; 32]) -> [u8; 16] {
    let wide = H::digest32(domains::SIGNER_PARAM, &[root_seed]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&wide[..16]);
    out
}

/// The member's public anchor: the signer parameter, the tree root, the
/// epoch window the signatures are read against, the chain epoch of leaf 0
/// and the number of roles per chain epoch. All of them travel with the
/// keybook entry; the verifier needs no other setup. The wire form of the
/// key is `P || root` ([`BudlPublicKey::to_bytes`]); window, era and roles
/// are fixed by the registration that carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudlPublicKey<P: BudlParams> {
    /// The 16-byte public signer parameter.
    pub param: [u8; 16],
    /// Merkle root over this member's per-position verification digests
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
    /// Leaves per chain epoch: 1 for a device key, 2 for a lane key.
    pub roles: u64,
    _private: core::marker::PhantomData<P>,
}

impl<P: BudlParams> BudlPublicKey<P> {
    /// Construct from parts, a one-role key in the era that starts with the
    /// chain.
    pub fn from_parts(
        param: [u8; 16],
        root: [u8; 32],
        window: EpochWindow,
        params_name: &'static str,
    ) -> Self {
        Self::from_parts_in_era(param, root, window, params_name, 0)
    }

    /// Construct from parts, a one-role key for the era that starts at
    /// chain epoch `era_start`.
    pub fn from_parts_in_era(
        param: [u8; 16],
        root: [u8; 32],
        window: EpochWindow,
        params_name: &'static str,
        era_start: u64,
    ) -> Self {
        BudlPublicKey {
            param,
            root,
            window,
            params_name,
            era_start,
            roles: 1,
            _private: core::marker::PhantomData,
        }
    }

    /// The same key read as a two-role slot key (a lane key): one chain
    /// epoch per slot, role 0 for block messages, role 1 for finality
    /// messages.
    #[must_use]
    pub fn with_roles(mut self, roles: u64) -> Self {
        self.roles = roles;
        self
    }

    /// The key's leaf map: which leaf signs at which height and role.
    #[must_use]
    pub const fn leaf_map(&self) -> LeafMap {
        LeafMap {
            window: self.window,
            era_start: self.era_start,
            leaves: 1u64 << P::T_LOG2,
            roles: self.roles,
        }
    }

    /// The public place of the key's tree: its signer parameter and the
    /// seed-chain position of leaf 0.
    #[must_use]
    pub const fn place(&self) -> TreePlace {
        TreePlace {
            param: self.param,
            era_start: self.leaf_map().position_base(),
        }
    }

    /// The wire form `P (16) || root (N)`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + P::N);
        out.extend_from_slice(&self.param);
        out.extend_from_slice(&self.root[..P::N]);
        out
    }

    /// Split the wire form `P || root` into its parts.
    ///
    /// exposed for: `fuzz/fuzz_targets/fuzz_budl_verify.rs`.
    ///
    /// # Errors
    ///
    /// [`BudlError::Malformed`] for a wrong length.
    pub fn split_bytes(bytes: &[u8]) -> Result<([u8; 16], [u8; 32]), BudlError> {
        if bytes.len() != 16 + P::N {
            return Err(BudlError::Malformed("public key length"));
        }
        let mut param = [0u8; 16];
        param.copy_from_slice(&bytes[..16]);
        let mut root = [0u8; 32];
        root[..P::N].copy_from_slice(&bytes[16..]);
        Ok((param, root))
    }
}

/// A BUDL signature. The leaf is carried explicitly (the verifier refuses
/// any discrepancy with its own derivation - see
/// [`BudlError::EpochMismatch`]), the Winternitz segments prove knowledge of
/// the leaf's secret chains, and the auth path binds the leaf to the
/// member's long-term root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudlSignature<P: BudlParams> {
    /// The leaf the signature was minted with ([`LeafMap::leaf_for`]).
    pub epoch: u32,
    /// Per-call randomizer: 16 bytes derived as
    /// `H(RANDOMIZER, seed || position_le || count_le || msg)`, bound into
    /// the signed digest (`MESSAGE_BIND_V2`). It is PRF-derived, not
    /// entropy-fresh: deterministic per (signer, position, count, message),
    /// so an adaptive attacker steering payloads cannot evaluate the
    /// randomization in advance, while replay/KAT determinism survives.
    pub randomizer: [u8; 16],
    /// Winternitz chain segments: the first `P::LEN` entries carry the
    /// signature, the tail is zero. Each lane holds its meaningful prefix of
    /// `P::N` bytes; the rest is zero padding (module contract, `wots`).
    pub chains: [[u8; 32]; 256],
    /// Auth path, LSB-first; the first `P::T_LOG2` entries are used.
    pub path: AuthPath,
    _private: core::marker::PhantomData<P>,
}

impl<P: BudlParams> BudlSignature<P> {
    /// Encoded length: `u32 leaf || randomizer(16) || LEN * N || T_LOG2 * N`.
    #[must_use]
    pub const fn encoded_len() -> usize {
        crate::params::signature_len::<P>()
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
        let mut path = [[0u8; 32]; crate::params::MAX_T_LOG2];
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
    /// The forward-secure seed chain, at the lowest position this device may
    /// still sign. The root seed is not kept: every link below this position
    /// is gone, so a device taken now cannot sign an earlier leaf.
    chain: SeedChain,
    public: BudlPublicKey<P>,
    /// Signatures minted per leaf. The WOTS one-time property per leaf is
    /// only safe if a leaf is never reused, and a caller-held count nothing
    /// persists could not promise that. The device keeps its own counters,
    /// and the sign calls take `&mut self`.
    ///
    /// THE DUPLICATE HAZARD THIS MAP CANNOT SOLVE BY ITSELF: the map lives in
    /// process memory, so a device that restarts and is rebuilt from the root
    /// seed would start every leaf at zero and draw a one-time Winternitz key
    /// it has already published. The requirement is therefore *durable* quota
    /// state: the device log ([`BudlSigner::resume`]), the chain's own leaf
    /// map ([`BudlSigner::from_chain_log`]) or, for a lane key, the slot
    /// clock (a restarted lane signer waits for the next slot).
    ///
    /// `quota_known` is how the signer fails closed when that obligation is
    /// forgotten: a signer that came straight from the seed does not know
    /// whether it has minted, so it refuses to sign at all.
    per_epoch_counts: alloc::collections::BTreeMap<u32, u32>,
    /// Whether the durable quota state above has been supplied.
    quota_known: bool,
    /// The highest leaf this signer has minted with. Kept so a resumed signer
    /// cannot walk back into an earlier chain epoch whose quota state was
    /// lost.
    highest_epoch_minted: Option<u32>,
    _hash: core::marker::PhantomData<H>,
}

impl<P: BudlParams, H: BudlHash> BudlSigner<P, H> {
    /// Build the tree of the era starting at chain epoch `era_start` from a
    /// chain at or below that era's first position. The chain the signer
    /// keeps sits at that position; the walk that derives the leaves uses its
    /// own copy and wipes every seed it derived.
    fn build_from_chain(
        mut walker: SeedChain,
        param: [u8; 16],
        window: EpochWindow,
        era_start: u64,
        roles: u64,
    ) -> Result<Self, BudlError> {
        crate::params::ensure_valid_params::<P>()?;
        let public = BudlPublicKey::from_parts_in_era(param, [0u8; 32], window, P::NAME, era_start)
            .with_roles(roles);
        let map = public.leaf_map();
        let base = map.position_base();
        let era_end = base
            .checked_add(1u64 << P::T_LOG2)
            .ok_or(BudlError::Malformed(
                "the era is past the chain epoch range",
            ))?;
        walker.advance_to::<H>(base)?;
        let chain = walker.fork();
        let mut vks = Vec::with_capacity(1usize << P::T_LOG2);
        for position in base..era_end {
            walker.advance_to::<H>(position)?;
            let tweak = Tweak { param, position };
            let mut seed = walker.epoch_seed::<H>();
            let mut chains = wots::epoch_secret_chains::<H, P>(&seed);
            vks.push(wots::vk_of_chains::<H, P>(&tweak, &chains));
            seed.fill(0);
            core::hint::black_box(&mut seed);
            for lane in &mut chains {
                lane.fill(0);
            }
            core::hint::black_box(&mut chains);
        }
        let (root, levels) = merkle::build_tree::<H, P>(&public.place(), &vks)?;
        let public = BudlPublicKey { root, ..public };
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
    /// local copy of the seed is wiped once the chain's first link and the
    /// signer parameter exist.
    fn build_from_seed(
        mut root_seed: [u8; 32],
        window: EpochWindow,
        era_start: u64,
        roles: u64,
    ) -> Result<Self, BudlError> {
        let walker = SeedChain::start::<H>(&root_seed);
        let param = signer_param::<H>(&root_seed);
        root_seed.fill(0);
        core::hint::black_box(&mut root_seed);
        Self::build_from_chain(walker, param, window, era_start, roles)
    }

    /// Mint the member key of the first era. Offline ceremony cost:
    /// `2^T_LOG2` one-time key derivations plus the tree fold.
    ///
    /// The returned signer cannot mint yet: deriving the tree from the seed
    /// says nothing about how many signatures this device has already spent,
    /// so the quota starts out *unknown* and the sign calls refuse until the
    /// caller supplies it through [`BudlSigner::resume`] (or declares a
    /// never-minted device with [`BudlSigner::fresh_device`]).
    fn ceremonial_keygen(root_seed: [u8; 32], window: EpochWindow) -> Result<Self, BudlError> {
        Self::build_from_seed(root_seed, window, 0, 1)
    }

    /// The explicit never-minted declaration for a one-role key: the
    /// harness has read the device log it keeps beside the key and found no
    /// signature for this member under any leaf.
    ///
    /// exposed for: the one-role test battery and
    /// `crates/budl/examples/bench_differential.rs`; a lane signer opens
    /// through the slot clock instead.
    pub fn fresh_device(root_seed: [u8; 32], window: EpochWindow) -> Result<Self, BudlError> {
        let mut signer = Self::ceremonial_keygen(root_seed, window)?;
        signer.quota_known = true;
        Ok(signer)
    }

    /// A lane key: a two-role slot key of the era starting at slot
    /// `era_start` (`leaf = 2 * (slot - era_start) + role`). The leaf comes
    /// from the slot clock, never from a counter file; `spent_through`
    /// names the highest leaf the signer's crash-safe record holds (`None`
    /// when it holds none), and the signer refuses every leaf at or below
    /// it and every slot before it.
    ///
    /// # Errors
    ///
    /// The key generation error.
    pub fn lane_key(
        root_seed: [u8; 32],
        era_start: u64,
        spent_through: Option<u32>,
    ) -> Result<Self, BudlError> {
        Self::lane_key_in_window(root_seed, EpochWindow(1), era_start, spent_through)
    }

    /// A two-role lane key whose slot is `window` blocks long. Production
    /// slots are one block ([`BudlSigner::lane_key`]); the test battery runs
    /// longer slots.
    ///
    /// # Errors
    ///
    /// The key generation error.
    pub fn lane_key_in_window(
        root_seed: [u8; 32],
        window: EpochWindow,
        era_start: u64,
        spent_through: Option<u32>,
    ) -> Result<Self, BudlError> {
        let mut signer = Self::build_from_seed(root_seed, window, era_start, 2)?;
        signer.mark_spent_through(spent_through)?;
        Ok(signer)
    }

    /// The one-role signer of the era starting at chain epoch `era_start`,
    /// with the chain's leaf map as its durable quota log: `spent_through` is
    /// the highest leaf of this key the chain has accepted, `None` when it has
    /// accepted none. Every leaf up to it is spent, and the links that derive
    /// them are wiped before the signer is returned.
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
        let mut signer = Self::build_from_seed(root_seed, window, era_start, 1)?;
        signer.mark_spent_through(spent_through)?;
        Ok(signer)
    }

    /// Rebuild a one-role signer from its persisted state, without the root
    /// seed: the signer parameter, the chain link and its position, and the
    /// leaf row of the tree (public data). The leaves from the link's
    /// position on are derived again and must match the row, so a link and a
    /// row of two different keys are refused rather than mixed.
    ///
    /// exposed for: a device that keeps the link instead of the root seed
    /// (the forward-secure key file), and for the era handover test battery.
    ///
    /// # Errors
    ///
    /// [`BudlError::Malformed`] for a row of the wrong length, a link outside
    /// the era or a link that does not derive the row.
    pub fn resume_from_link(
        param: [u8; 16],
        link: [u8; 32],
        position: u64,
        leaf_row: Vec<[u8; 32]>,
        window: EpochWindow,
        era_start: u64,
        spent_through: Option<u32>,
    ) -> Result<Self, BudlError> {
        crate::params::ensure_valid_params::<P>()?;
        let skeleton =
            BudlPublicKey::<P>::from_parts_in_era(param, [0u8; 32], window, P::NAME, era_start);
        let base = skeleton.leaf_map().position_base();
        let era_end = base
            .checked_add(1u64 << P::T_LOG2)
            .ok_or(BudlError::Malformed(
                "the era is past the chain epoch range",
            ))?;
        if position < base || position > era_end {
            return Err(BudlError::Malformed("the link is outside the key's era"));
        }
        if leaf_row.len() != 1usize << P::T_LOG2 {
            return Err(BudlError::Malformed(
                "the stored leaf row does not match the parameter row",
            ));
        }
        let mut walker = SeedChain::from_link(link, position);
        let chain = walker.fork();
        for (at, stored) in (base..era_end).zip(leaf_row.iter()) {
            if at < position {
                continue;
            }
            if Self::derive_leaf(&param, &mut walker, at)? != *stored {
                return Err(BudlError::Malformed(
                    "the stored link does not derive the stored leaf row",
                ));
            }
        }
        let (root, levels) = merkle::fold_leaves::<H, P>(&skeleton.place(), leaf_row)?;
        let mut signer = BudlSigner {
            levels,
            chain,
            public: BudlPublicKey { root, ..skeleton },
            per_epoch_counts: alloc::collections::BTreeMap::new(),
            quota_known: false,
            highest_epoch_minted: None,
            _hash: core::marker::PhantomData,
        };
        signer.mark_spent_through(spent_through)?;
        if let Some(leaf) = signer.chain.position().checked_sub(base) {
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

    /// The leaf of the tree at seed-chain `position`, derived from `walker`,
    /// which moves there. Every secret on the way is wiped.
    fn derive_leaf(
        param: &[u8; 16],
        walker: &mut SeedChain,
        position: u64,
    ) -> Result<[u8; 32], BudlError> {
        walker.advance_to::<H>(position)?;
        let tweak = Tweak {
            param: *param,
            position,
        };
        let mut seed = walker.epoch_seed::<H>();
        let mut chains = wots::epoch_secret_chains::<H, P>(&seed);
        let leaf = merkle::leaf::<H, P>(
            param,
            position,
            &wots::vk_of_chains::<H, P>(&tweak, &chains),
        );
        seed.fill(0);
        core::hint::black_box(&mut seed);
        for lane in &mut chains {
            lane.fill(0);
        }
        core::hint::black_box(&mut chains);
        Ok(leaf)
    }

    /// The leaves `range` of the tree a root seed gives for the era starting
    /// at `era_start`, with `roles` leaves a chain epoch.
    ///
    /// Every leaf is independent once its seed-chain link is known, and a walk
    /// along the chain costs one hash a link, so a caller with threads splits
    /// the row of a production tree over its cores and hands the parts to
    /// [`BudlSigner::from_derived_leaves`]. The local copy of the seed and
    /// every secret on the way are wiped.
    ///
    /// `param` is the signer parameter the tree is built under:
    /// [`signer_param`] of the seed, or one a protocol fixes for the signer.
    /// It is public and enters every hash of the tree. The one-time secrets
    /// come from the seed alone, so a seed serves one parameter only: under
    /// two of them one leaf would sign twice.
    ///
    /// exposed for: the lane signer of the node crate, which has threads; this
    /// crate has none.
    ///
    /// # Errors
    ///
    /// [`BudlError::Malformed`] for a range past the tree or an era past the
    /// chain epoch range.
    pub fn derive_leaves(
        mut root_seed: [u8; 32],
        param: [u8; 16],
        window: EpochWindow,
        era_start: u64,
        roles: u64,
        range: core::ops::Range<u32>,
    ) -> Result<Vec<[u8; 32]>, BudlError> {
        crate::params::ensure_valid_params::<P>()?;
        let mut walker = SeedChain::start::<H>(&root_seed);
        root_seed.fill(0);
        core::hint::black_box(&mut root_seed);
        if u64::from(range.end) > 1u64 << P::T_LOG2 {
            return Err(BudlError::Malformed("a leaf past the tree"));
        }
        let base =
            BudlPublicKey::<P>::from_parts_in_era(param, [0u8; 32], window, P::NAME, era_start)
                .with_roles(roles)
                .leaf_map()
                .position_base();
        base.checked_add(1u64 << P::T_LOG2)
            .ok_or(BudlError::Malformed(
                "the era is past the chain epoch range",
            ))?;
        range
            .map(|leaf| Self::derive_leaf(&param, &mut walker, base + u64::from(leaf)))
            .collect()
    }

    /// The signer whose whole leaf row the caller derived with
    /// [`BudlSigner::derive_leaves`] from the same arguments. Its key is what
    /// the row folds to: a row from anywhere else goes through
    /// [`BudlSigner::from_leaf_row`], which holds it against a known key.
    ///
    /// exposed for: the lane signer of the node crate, as above.
    ///
    /// # Errors
    ///
    /// [`BudlError::Malformed`] for a row of the wrong length, and the errors
    /// of [`BudlSigner::from_leaf_row`].
    pub fn from_derived_leaves(
        root_seed: [u8; 32],
        param: [u8; 16],
        window: EpochWindow,
        era_start: u64,
        roles: u64,
        leaf_row: Vec<[u8; 32]>,
        spent_through: Option<u32>,
    ) -> Result<Self, BudlError> {
        let public = BudlPublicKey::from_parts_in_era(param, [0u8; 32], window, P::NAME, era_start)
            .with_roles(roles);
        Self::from_row(root_seed, public, None, leaf_row, spent_through)
    }

    /// The signer of `public` from the root seed and a stored leaf row,
    /// without deriving the tree again.
    ///
    /// Deriving a production tree walks every one of its leaves. The leaf
    /// row is public data, so a device that signs from a new process each
    /// time stores it once and folds it here. The row is not trusted: it must
    /// fold to the registered root, and the seed must derive, under the
    /// registered signer parameter, the first leaf the device may still sign,
    /// so a row or a seed of another key is refused before anything is signed. `spent_through` is as in [`BudlSigner::from_chain_log`].
    ///
    /// exposed for: the domain producer and the lane signer, which sign from
    /// a process of their own.
    ///
    /// # Errors
    ///
    /// [`BudlError::Malformed`] for a row that does not fold to the root of
    /// `public`, a seed that does not derive the row, or a spent era.
    pub fn from_leaf_row(
        root_seed: [u8; 32],
        public: &BudlPublicKey<P>,
        leaf_row: Vec<[u8; 32]>,
        spent_through: Option<u32>,
    ) -> Result<Self, BudlError> {
        Self::from_row(
            root_seed,
            public.clone(),
            Some(public.root),
            leaf_row,
            spent_through,
        )
    }

    /// The signer of `public` over `leaf_row`. The row must fold to
    /// `registered_root` when there is one; else its root becomes the key's.
    fn from_row(
        mut root_seed: [u8; 32],
        public: BudlPublicKey<P>,
        registered_root: Option<[u8; 32]>,
        leaf_row: Vec<[u8; 32]>,
        spent_through: Option<u32>,
    ) -> Result<Self, BudlError> {
        crate::params::ensure_valid_params::<P>()?;
        let mut chain = SeedChain::start::<H>(&root_seed);
        let param = public.param;
        root_seed.fill(0);
        core::hint::black_box(&mut root_seed);
        if leaf_row.len() != 1usize << P::T_LOG2 {
            return Err(BudlError::Malformed(
                "the stored leaf row does not match the parameter row",
            ));
        }
        let (root, levels) = merkle::fold_leaves::<H, P>(&public.place(), leaf_row)?;
        if registered_root.is_some_and(|registered| registered != root) {
            return Err(BudlError::Malformed(
                "the stored leaf row does not fold to the registered root",
            ));
        }
        let base = public.leaf_map().position_base();
        chain.advance_to::<H>(base)?;
        let mut signer = BudlSigner {
            levels,
            chain,
            public: BudlPublicKey { root, ..public },
            per_epoch_counts: alloc::collections::BTreeMap::new(),
            quota_known: false,
            highest_epoch_minted: None,
            _hash: core::marker::PhantomData,
        };
        signer.mark_spent_through(spent_through)?;
        let position = signer.chain.position();
        let stored = position
            .checked_sub(base)
            .and_then(|leaf| usize::try_from(leaf).ok())
            .and_then(|leaf| signer.leaf_row().get(leaf).copied())
            .ok_or(BudlError::Malformed("every leaf of the era is spent"))?;
        if Self::derive_leaf(&param, &mut signer.chain.fork(), position)? != stored {
            return Err(BudlError::Malformed(
                "the seed does not derive the stored leaf row",
            ));
        }
        Ok(signer)
    }

    /// The signer of the next era: the tree whose leaf 0 signs the first
    /// chain epoch past this one. It is derived from this signer's chain, not
    /// from the root seed, so a device that wiped its root seed can still
    /// hand over; its public key is what the era handover registers. The
    /// signer parameter is unchanged.
    ///
    /// # Errors
    ///
    /// The key generation error.
    pub fn next_era(&self) -> Result<Self, BudlError> {
        let next_start = self.public.leaf_map().era_end();
        let mut signer = Self::build_from_chain(
            self.chain.fork(),
            self.public.param,
            self.public.window,
            next_start,
            self.public.roles,
        )?;
        signer.quota_known = true;
        Ok(signer)
    }

    /// The signer of an overlapping era: the tree whose leaf 0 signs chain
    /// epoch `era_start`, which may lie inside this era. The seed chain is
    /// absolute, so a position covered by both trees has one seed and one
    /// Winternitz digest under both keys: signing one message there under
    /// either key spends one one-time key, never two.
    ///
    /// exposed for: the overlap test below; the node derives an era's signer
    /// from its seed.
    ///
    /// # Errors
    ///
    /// The key generation error, and [`BudlError::Malformed`] for an era that
    /// starts before this signer's chain position.
    pub fn era_at(&self, era_start: u64) -> Result<Self, BudlError> {
        let mut signer = Self::build_from_chain(
            self.chain.fork(),
            self.public.param,
            self.public.window,
            era_start,
            self.public.roles,
        )?;
        signer.quota_known = true;
        Ok(signer)
    }

    /// The leaf row of the tree: public data a device persists beside its
    /// link (see [`BudlSigner::resume_from_link`]).
    #[must_use]
    pub fn leaf_row(&self) -> &[[u8; 32]] {
        self.levels.first().map_or(&[], Vec::as_slice)
    }

    /// The device's place on the seed chain: the position and its link. The
    /// link is secret (see [`SeedChain::link`]).
    ///
    /// Convenience: for a device that keeps the link instead of its seed and
    /// opens again with [`BudlSigner::resume_from_link`].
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
            // Leaves below `leaf` need no entry: the chain moves past them
            // and their links are gone, so nothing can sign them again.
            self.per_epoch_counts.insert(leaf, P::Q_MAX);
            self.highest_epoch_minted = Some(leaf);
            let next = self.public.leaf_map().position_of(leaf).saturating_add(1);
            if next > self.chain.position() {
                self.chain.advance_to::<H>(next)?;
            }
        }
        self.quota_known = true;
        Ok(())
    }

    /// Rebuild the signer for an existing one-role key of the first era,
    /// restoring the per-leaf counts the device already spent.
    ///
    /// `counts` is `(leaf, used)`; an entry for a leaf beyond the tree, or a
    /// count above `Q_MAX`, is refused rather than clamped. An empty list is
    /// refused too: a never-minted device has to say so through
    /// [`BudlSigner::fresh_device`].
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
            if u64::from(epoch) >= (1u64 << P::T_LOG2) {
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
        if signer.per_epoch_counts.is_empty() {
            return Err(BudlError::Malformed(
                "resume needs the spent epochs; a device that has never minted uses `fresh_device`",
            ));
        }
        signer.quota_known = true;
        Ok(signer)
    }

    /// The per-leaf counters, sorted by leaf. Tests read them.
    #[cfg(test)]
    fn epoch_counts(&self) -> Vec<(u32, u32)> {
        self.per_epoch_counts
            .iter()
            .map(|(epoch, used)| (*epoch, *used))
            .collect()
    }

    /// Sign `msg` with the role-0 leaf of `height`, consuming it.
    ///
    /// # Errors
    ///
    /// As [`BudlSigner::sign_role`].
    pub fn sign_at_height(
        &mut self,
        height: u64,
        msg: &[u8],
    ) -> Result<BudlSignature<P>, BudlError> {
        self.sign_role(height, 0, msg)
    }

    /// Sign `msg` with the leaf of `role` at `height`, consuming it.
    ///
    /// The device counts its own signatures per leaf and refuses the next
    /// mint once `Q_MAX` is reached, so two messages can never draw the same
    /// Winternitz key twice. It also refuses a leaf of an earlier chain epoch
    /// than the latest one it signed, so a device whose counters were lost
    /// cannot walk back. Before signing, the seed chain moves to the lowest
    /// position of the leaf's chain epoch that is still unspent; once every
    /// leaf of that epoch is spent it moves past the epoch, so the link that
    /// derives a spent leaf does not outlive the chain epoch.
    ///
    /// # Errors
    ///
    /// [`BudlError::QuotaStateUnknown`] before the quota is known,
    /// [`BudlError::QuotaExceeded`] for a spent leaf and
    /// [`BudlError::Malformed`] for a leaf the key cannot sign.
    pub fn sign_role(
        &mut self,
        height: u64,
        role: u64,
        msg: &[u8],
    ) -> Result<BudlSignature<P>, BudlError> {
        if !self.quota_known {
            return Err(BudlError::QuotaStateUnknown);
        }
        let map = self.public.leaf_map();
        let epoch = map.leaf_for(height, role)?;
        let roles = map.roles;
        if self
            .highest_epoch_minted
            .is_some_and(|highest| u64::from(epoch) / roles < u64::from(highest) / roles)
        {
            return Err(BudlError::Malformed(
                "epoch is below the highest epoch already minted; the resumed quota state is stale",
            ));
        }
        let used = self.per_epoch_counts.get(&epoch).copied().unwrap_or(0);
        if used >= P::Q_MAX {
            return Err(BudlError::QuotaExceeded {
                epoch,
                attempted: used.saturating_add(1),
            });
        }
        let position = map.position_of(epoch);
        // The first position of the leaf's chain epoch: the chain may move
        // there, never past an unspent leaf of the same epoch.
        let epoch_first = map.position_of(epoch - (u64::from(epoch) % roles) as u32);
        if epoch_first > self.chain.position() {
            self.chain.advance_to::<H>(epoch_first)?;
        }
        if position < self.chain.position() {
            return Err(BudlError::Malformed(
                "the seed chain is past this leaf; its link is gone",
            ));
        }
        let mut walker = self.chain.fork();
        walker.advance_to::<H>(position)?;
        let tweak = Tweak {
            param: self.public.param,
            position,
        };
        let mut epoch_seed = walker.epoch_seed::<H>();
        drop(walker);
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
        let bound = message_digest::<H>(&tweak, &randomizer, msg);
        let path_res = merkle::auth_path::<P>(&self.levels, epoch as usize);
        let signed_chains = wots::sign_chains::<H, P>(&tweak, &chains, &bound);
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
        // Forward security: move the chain to the lowest position of this
        // chain epoch that is still unspent, or past the epoch.
        let epoch_end = epoch_first.saturating_add(roles);
        let mut next = self.chain.position();
        while next < epoch_end {
            let leaf = next.saturating_sub(map.position_base());
            let leaf = u32::try_from(leaf).unwrap_or(u32::MAX);
            if self.per_epoch_counts.get(&leaf).copied().unwrap_or(0) < P::Q_MAX {
                break;
            }
            next = next.saturating_add(1);
        }
        if next > self.chain.position() {
            self.chain.advance_to::<H>(next)?;
        }
        Ok(signature)
    }

    /// Borrow the public half for the keybook entry.
    pub fn public(&self) -> &BudlPublicKey<P> {
        &self.public
    }
}

/// The digest the Winternitz chains sign:
/// `H(MESSAGE_BIND_V2, P, position, randomizer, msg)`.
#[must_use]
pub fn message_digest<H: BudlHash>(tweak: &Tweak, randomizer: &[u8; 16], msg: &[u8]) -> [u8; 32] {
    H::digest32(
        domains::MESSAGE_BIND_V2,
        &[&tweak.param, &tweak.position.to_le_bytes(), randomizer, msg],
    )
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

/// Check the key and the shape of a signature before any chain is walked.
fn check_key_and_shape<P: BudlParams>(
    public: &BudlPublicKey<P>,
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
    if u64::from(sig.epoch) >= (1u64 << P::T_LOG2) {
        return Err(BudlError::Malformed("epoch beyond tree headroom"));
    }
    check_canonical::<P>(sig)
}

/// Walk the signature of the leaf it carries back to the key's root.
fn verify_leaf_walk<H: BudlHash, P: BudlParams>(
    public: &BudlPublicKey<P>,
    msg: &[u8],
    sig: &BudlSignature<P>,
) -> Result<(), BudlError> {
    let position = public.leaf_map().position_of(sig.epoch);
    let tweak = Tweak {
        param: public.param,
        position,
    };
    let bound = message_digest::<H>(&tweak, &sig.randomizer, msg);
    let rebuilt = wots::verify_chains::<H, P>(&tweak, &sig.chains, &bound);
    merkle::verify_path::<H, P>(
        &public.place(),
        &rebuilt,
        sig.epoch as usize,
        &sig.path,
        &public.root,
    )
}

/// Verify `sig` over `msg` at chain `height` (role 0) against `public`.
///
/// # Errors
///
/// As [`verify_role`].
pub fn verify_at_height<H: BudlHash, P: BudlParams>(
    public: &BudlPublicKey<P>,
    height: u64,
    msg: &[u8],
    sig: &BudlSignature<P>,
) -> Result<(), BudlError> {
    verify_role::<H, P>(public, height, 0, msg, sig)
}

/// Verify `sig` over `msg` for `role` at chain `height` against `public`.
/// The verifier re-derives the leaf from the key's leaf map
/// (self-timestamping), continues every Winternitz segment to its head, and
/// walks the auth path back to the member's root. Parameter-row misreads
/// (`params_name` mismatch) are refused before any bytes are trusted.
///
/// # Errors
///
/// [`BudlError::EpochMismatch`] for a leaf other than the one the height
/// and role give, [`BudlError::BadAuthPath`] for a signature that does not
/// verify and [`BudlError::Malformed`] for a malformed key or signature.
pub fn verify_role<H: BudlHash, P: BudlParams>(
    public: &BudlPublicKey<P>,
    height: u64,
    role: u64,
    msg: &[u8],
    sig: &BudlSignature<P>,
) -> Result<(), BudlError> {
    crate::params::ensure_valid_params::<P>()?;
    let expected_epoch = public.leaf_map().leaf_for(height, role)?;
    if sig.epoch != expected_epoch {
        return Err(BudlError::EpochMismatch {
            expected: expected_epoch,
            in_signature: sig.epoch,
        });
    }
    check_key_and_shape::<P>(public, sig)?;
    verify_leaf_walk::<H, P>(public, msg, sig)
}

/// Verify a slot signature of `role` whose slot lies in
/// `[min_slot, max_slot]`, and return that slot.
///
/// This is the lane verifier of the leaf rule: from the leaf `q` the
/// signature carries it computes `slot(q) = era_start + (q - role) / 2` and
/// requires the subject's slot `<= slot(q) <=` the carrying block's slot.
///
/// # Errors
///
/// [`BudlError::Malformed`] for a leaf of another role or a slot outside
/// the range, and the errors of [`verify_role`].
pub fn verify_in_slot_range<H: BudlHash, P: BudlParams>(
    public: &BudlPublicKey<P>,
    role: u64,
    min_slot: u64,
    max_slot: u64,
    msg: &[u8],
    sig: &BudlSignature<P>,
) -> Result<u64, BudlError> {
    let (slot, leaf_role) = public.leaf_map().epoch_and_role_of(sig.epoch)?;
    if leaf_role != role {
        return Err(BudlError::Malformed("the leaf belongs to another role"));
    }
    if slot < min_slot || slot > max_slot {
        return Err(BudlError::Malformed(
            "the leaf's slot is outside the subject and the carrying block",
        ));
    }
    check_key_and_shape::<P>(public, sig)?;
    verify_leaf_walk::<H, P>(public, msg, sig)?;
    Ok(slot)
}

/// A consumed leaf: signer parameter, root, row, epoch and leaf.
#[cfg(test)]
type SeenLeaf = ([u8; 16], [u8; 32], &'static str, u64, u32);

/// Stateful verifier-side ceremony log enforcing one-time leaf consumption
/// (`Q_MAX = 1`) and refusing non-production parameter rows unless
/// explicitly constructed for tests. The chain keeps its own leaf record.
#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub(crate) struct BudlVerifierLog {
    seen_epochs: alloc::collections::BTreeSet<SeenLeaf>,
    allow_test_params: bool,
}

#[cfg(test)]
impl BudlVerifierLog {
    /// Create a production verifier log that refuses non-production parameter
    /// rows (`ParamsTestFast`, benchmark rows) and records spent leaves.
    #[must_use]
    pub const fn new_production() -> Self {
        Self {
            seen_epochs: alloc::collections::BTreeSet::new(),
            allow_test_params: false,
        }
    }

    /// Create a test-capable verifier log that still enforces one-time leaf
    /// consumption while permitting small-tree test parameter rows.
    #[must_use]
    pub const fn new_allow_test_params() -> Self {
        Self {
            seen_epochs: alloc::collections::BTreeSet::new(),
            allow_test_params: true,
        }
    }

    /// Verify `sig` at `height` and atomically record the spent leaf so any
    /// second signature under the same key and leaf is refused.
    ///
    /// # Errors
    ///
    /// The verification error, or [`BudlError::QuotaExceeded`] for a leaf
    /// already recorded.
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
        if !self.seen_epochs.insert((
            public.param,
            public.root,
            P::NAME,
            public.window.0,
            sig.epoch,
        )) {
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
            device.public().param,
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
            device.public().param,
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
        assert!(BudlSigner::<P, H>::from_leaf_row([6u8; 32], &public, row.clone(), None).is_err());
        let last = u32::try_from(row.len() - 1).unwrap_or_else(|e| panic!("{e}"));
        assert!(BudlSigner::<P, H>::from_leaf_row([5u8; 32], &public, row, Some(last)).is_err());
    }

    #[test]
    fn a_row_derived_in_parts_is_the_row_of_the_whole_tree() {
        type S = BudlSigner<P, H>;
        let window = EpochWindow(1);
        let mut whole =
            S::lane_key_in_window([5u8; 32], window, 3, Some(4)).unwrap_or_else(|e| panic!("{e}"));
        let leaves = u32::try_from(whole.leaf_row().len()).unwrap_or_else(|e| panic!("{e}"));
        let param = signer_param::<H>(&[5u8; 32]);
        let mut row = Vec::new();
        for range in [0..1, 1..7, 7..leaves] {
            row.extend(
                S::derive_leaves([5u8; 32], param, window, 3, 2, range)
                    .unwrap_or_else(|e| panic!("{e}")),
            );
        }
        assert_eq!(row, whole.leaf_row());
        let mut parts =
            S::from_derived_leaves([5u8; 32], param, window, 3, 2, row.clone(), Some(4))
                .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(parts.public(), whole.public());
        assert!(parts.sign_role(5, 0, b"m").is_err(), "leaf 4 is spent");
        let sign = |signer: &mut S| {
            signer
                .sign_role(5, 1, b"m")
                .unwrap_or_else(|e| panic!("{e}"))
                .to_bytes()
        };
        assert_eq!(sign(&mut parts), sign(&mut whole));
        // A leaf past the tree, a short row and a row of another seed.
        assert!(S::derive_leaves([5u8; 32], param, window, 3, 2, 0..leaves + 1).is_err());
        let short = row[1..].to_vec();
        assert!(S::from_derived_leaves([5u8; 32], param, window, 3, 2, short, None).is_err());
        assert!(S::from_derived_leaves([6u8; 32], param, window, 3, 2, row, None).is_err());
    }

    /// The parameter a protocol fixes for a signer is part of the tree: its
    /// signatures verify under it, and the stored row opens under no other.
    #[test]
    fn a_tree_under_a_given_parameter_signs_under_it_alone() {
        type S = BudlSigner<P, H>;
        let (seed, window) = ([5u8; 32], EpochWindow(1));
        let leaves = 1u32 << P::T_LOG2;
        let row = |param| {
            S::derive_leaves(seed, param, window, 0, 2, 0..leaves).unwrap_or_else(|e| panic!("{e}"))
        };
        let own = row([0xAB; 16]);
        assert_ne!(own, row(signer_param::<H>(&seed)));
        let mut signer = S::from_derived_leaves(seed, [0xAB; 16], window, 0, 2, own.clone(), None)
            .unwrap_or_else(|e| panic!("{e}"));
        let public = signer.public().clone();
        assert_eq!(public.param, [0xAB; 16]);
        let signature = signer
            .sign_role(1, 0, b"m")
            .unwrap_or_else(|e| panic!("{e}"));
        verify_role::<H, P>(&public, 1, 0, b"m", &signature).unwrap_or_else(|e| panic!("{e}"));
        assert!(S::from_leaf_row(seed, &public, own.clone(), None).is_ok());
        let other = BudlPublicKey {
            param: signer_param::<H>(&seed),
            ..public
        };
        assert!(verify_role::<H, P>(&other, 1, 0, b"m", &signature).is_err());
        assert!(S::from_leaf_row(seed, &other, own, None).is_err());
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
            path: [[0u8; 32]; crate::params::MAX_T_LOG2],
            _private: core::marker::PhantomData,
        };
        assert_eq!(check_canonical::<ParamsL3>(&sig), Ok(()));
        sig.chains[0][ParamsL3::N] = 1;
        assert!(check_canonical::<ParamsL3>(&sig).is_err());
        sig.chains[0][ParamsL3::N] = 0;
        sig.path[0][31] = 1;
        assert!(check_canonical::<ParamsL3>(&sig).is_err());
    }

    #[test]
    fn message_digest_binds_signer_and_position() {
        let a = Tweak {
            param: [1u8; 16],
            position: 7,
        };
        let b = Tweak {
            param: [2u8; 16],
            ..a
        };
        let c = Tweak { position: 8, ..a };
        let r = [9u8; 16];
        let base = message_digest::<H>(&a, &r, b"m");
        assert_ne!(base, message_digest::<H>(&b, &r, b"m"));
        assert_ne!(base, message_digest::<H>(&c, &r, b"m"));
        assert_ne!(base, message_digest::<H>(&a, &[8u8; 16], b"m"));
        assert_ne!(base, message_digest::<H>(&a, &r, b"n"));
    }

    #[test]
    fn the_signer_parameter_is_public_and_era_independent() {
        let era0 = committee();
        let era1 = era0.next_era().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(era0.public().param, signer_param::<H>(&[42u8; 32]));
        assert_eq!(era0.public().param, era1.public().param);
        let other = BudlSigner::<P, H>::fresh_device([43u8; 32], EpochWindow(8))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_ne!(era0.public().param, other.public().param);
        let bytes = era0.public().to_bytes();
        assert_eq!(bytes.len(), 16 + P::N);
        assert_eq!(
            BudlPublicKey::<P>::split_bytes(&bytes),
            Ok((era0.public().param, era0.public().root))
        );
    }

    /// Two keys whose eras overlap sign one message at one position with one
    /// Winternitz digest: the seed chain and the signer parameter are shared,
    /// so one position is one one-time key whichever tree carries it.
    #[test]
    fn overlapping_eras_sign_one_digest() {
        let mut era0 = committee();
        let half = (1u64 << P::T_LOG2) / 2;
        let mut overlap = era0.era_at(half).unwrap_or_else(|e| panic!("{e}"));
        assert_ne!(overlap.public().root, era0.public().root);
        let height = (half + 2) * 8;
        let a = era0
            .sign_at_height(height, b"one message")
            .unwrap_or_else(|e| panic!("{e}"));
        let b = overlap
            .sign_at_height(height, b"one message")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_ne!(a.epoch, b.epoch, "different leaves of different trees");
        assert_eq!(a.randomizer, b.randomizer);
        assert_eq!(
            a.chains, b.chains,
            "one position signs one Winternitz digest under both keys"
        );
        verify_at_height::<H, P>(era0.public(), height, b"one message", &a)
            .unwrap_or_else(|e| panic!("{e}"));
        verify_at_height::<H, P>(overlap.public(), height, b"one message", &b)
            .unwrap_or_else(|e| panic!("{e}"));
    }

    fn lane() -> BudlSigner<P, H> {
        BudlSigner::<P, H>::lane_key([77u8; 32], 100, None).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn lane_leaf_is_twice_slot_offset_plus_role() {
        let mut signer = lane();
        let public = signer.public().clone();
        assert_eq!(public.roles, 2);
        let seal = signer
            .sign_role(103, 0, b"block")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(seal.epoch, 6);
        let attest = signer
            .sign_role(103, 1, b"checkpoint")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(attest.epoch, 7);
        verify_role::<H, P>(&public, 103, 0, b"block", &seal).unwrap_or_else(|e| panic!("{e}"));
        verify_role::<H, P>(&public, 103, 1, b"checkpoint", &attest)
            .unwrap_or_else(|e| panic!("{e}"));
        // The wrong role and the wrong slot are refused.
        assert!(verify_role::<H, P>(&public, 103, 1, b"block", &seal).is_err());
        assert!(verify_role::<H, P>(&public, 102, 0, b"block", &seal).is_err());
        // The range verifier returns the slot of the leaf.
        assert_eq!(
            verify_in_slot_range::<H, P>(&public, 1, 101, 105, b"checkpoint", &attest),
            Ok(103)
        );
        assert!(
            verify_in_slot_range::<H, P>(&public, 1, 104, 105, b"checkpoint", &attest).is_err()
        );
        assert!(
            verify_in_slot_range::<H, P>(&public, 0, 101, 105, b"checkpoint", &attest).is_err()
        );
        // A second message on a spent leaf is refused by the signer.
        assert!(matches!(
            signer.sign_role(103, 0, b"other block"),
            Err(BudlError::QuotaExceeded { .. })
        ));
        // An earlier slot is gone.
        assert!(signer.sign_role(102, 1, b"late").is_err());
    }

    #[test]
    fn a_lane_signer_may_sign_the_finality_role_before_the_block_role() {
        let mut signer = lane();
        let public = signer.public().clone();
        let attest = signer
            .sign_role(101, 1, b"checkpoint")
            .unwrap_or_else(|e| panic!("{e}"));
        let seal = signer
            .sign_role(101, 0, b"block")
            .unwrap_or_else(|e| panic!("{e}"));
        verify_role::<H, P>(&public, 101, 0, b"block", &seal).unwrap_or_else(|e| panic!("{e}"));
        verify_role::<H, P>(&public, 101, 1, b"checkpoint", &attest)
            .unwrap_or_else(|e| panic!("{e}"));
        // Both leaves of slot 101 are spent: the chain moved past the slot.
        assert_eq!(signer.link_state().0, public.leaf_map().position_of(4));
    }

    /// A restarted lane signer resumes from its crash-safe record: every
    /// leaf at or below the recorded one is refused, so the restart waits for
    /// the next free leaf of the slot clock.
    #[test]
    fn restart_waits_for_next_slot() {
        let mut first = lane();
        let seal = first
            .sign_role(104, 0, b"block")
            .unwrap_or_else(|e| panic!("{e}"));
        let mut restarted = BudlSigner::<P, H>::lane_key([77u8; 32], 100, Some(seal.epoch))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(restarted.public(), first.public());
        assert!(restarted.sign_role(104, 0, b"another block").is_err());
        assert!(restarted.sign_role(103, 1, b"late").is_err());
        assert!(restarted.sign_role(104, 1, b"checkpoint").is_ok());
        assert!(restarted.sign_role(105, 0, b"next block").is_ok());
    }

    #[test]
    fn win16_rows_still_verify() {
        // The reserved W=16 shape signs and verifies under the hardened
        // hashing on its small-tree row.
        let mut signer = committee();
        let sig = signer
            .sign_at_height(8, b"w16")
            .unwrap_or_else(|e| panic!("{e}"));
        verify_at_height::<H, P>(signer.public(), 8, b"w16", &sig)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(sig.to_bytes().len(), 4 + 16 + 67 * 32 + 4 * 32);
    }

    #[test]
    fn win256_rows_sign_and_verify() {
        use crate::params::{ParamsTestFastL3W8, ParamsTestFastW8};
        let mut w8 = BudlSigner::<ParamsTestFastW8, H>::fresh_device([3u8; 32], EpochWindow(1))
            .unwrap_or_else(|e| panic!("{e}"));
        let sig = w8
            .sign_at_height(5, b"w8")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(sig.to_bytes().len(), 4 + 16 + 34 * 32 + 4 * 32);
        verify_at_height::<H, ParamsTestFastW8>(w8.public(), 5, b"w8", &sig)
            .unwrap_or_else(|e| panic!("{e}"));
        let mut l3 = BudlSigner::<ParamsTestFastL3W8, H>::fresh_device([4u8; 32], EpochWindow(1))
            .unwrap_or_else(|e| panic!("{e}"));
        let sig3 = l3
            .sign_at_height(2, b"d3")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(sig3.to_bytes().len(), 4 + 16 + 26 * 24 + 4 * 24);
        verify_at_height::<H, ParamsTestFastL3W8>(l3.public(), 2, b"d3", &sig3)
            .unwrap_or_else(|e| panic!("{e}"));
        let decoded = BudlSignature::<ParamsTestFastL3W8>::from_bytes(&sig3.to_bytes())
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(decoded, sig3);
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
            path: [[0u8; 32]; crate::params::MAX_T_LOG2],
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
        let zero_pk = BudlPublicKey::<ParamsTestFast>::from_parts(
            [0u8; 16],
            [0u8; 32],
            window,
            ParamsTestFast::NAME,
        );
        assert!(matches!(
            verify_at_height::<H, ParamsTestFast>(&zero_pk, 0, b"m", &signed_fast()),
            Err(BudlError::Malformed(_))
        ));
    }
}
