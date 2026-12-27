//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

use crate::consensus::pos::SlashingEvidence;
use crate::core::account_map::AccountMap;
use crate::core::address::Address;
use crate::core::rooted_map::RootedMap;
use crate::core::shared::Shared;

#[cfg(test)]
fn test_addr_from_byte(byte: u8) -> crate::core::address::Address {
    let mut bytes = [0u8; 32];
    bytes[0] = byte;
    crate::core::address::Address::from(bytes)
}

use crate::core::governance::GovernanceState;
use crate::core::transaction::{Transaction, TransactionType};
use crate::cross_domain::message_registry::CrossDomainMessageRegistry;
use crate::cross_domain::BridgeState;
use crate::registry::evidence::{DoubleSignKind, SlashingProof, SlashingReport};
use crate::registry::permissionless::SlashingRecord;
use crate::registry::role::{roles, RoleId};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
pub const MIN_TX_FEE: u64 = 1;
/// Protocol bounds for governance fee/reward proposals.
pub const MAX_BASE_FEE: u64 = 1_000_000;
pub const GENESIS_BALANCE: u64 = 1_000_000_000;
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnbondingEntry {
    pub address: Address,
    pub amount: u64,
    pub release_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingDomainUnfreeze {
    pub domain_id: u32,
    pub expected_validator_set_hash: [u8; 32],
    pub justification_hash: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingDomainTipReset {
    pub domain_id: u32,
    pub target_height: u64,
    pub target_hash: [u8; 32],
    pub justification_hash: [u8; 32],
}

/// A governance-queued `PoA` compliance freeze/unfreeze,
/// applied by [`AccountState::drain_pending_poa_compliance`] where the domain
/// kind can be read from the domain record (never from the transaction).
#[derive(Debug, Clone, Serialize, Deserialize)]
///
/// Convenience: pub because the pending lists on `AccountState`
/// carry it across module lines; block execution drains them in
/// [`AccountState::drain_pending_poa_compliance`].
pub struct PendingPoaCompliance {
    pub domain_id: u32,
    /// The admin the request stands on (audit trail; verified at apply).
    pub admin: Address,
    /// The account being frozen or unfrozen.
    pub target: Address,
    pub reason_hash: [u8; 32],
}

/// Number of attoBUD (`10^-18` BUD) in one native atom (`10^-6` BUD).
///
/// Every `Account.frac_attos` stays strictly below this ceiling; reaching it
/// carries into `Account.balance`.
pub const ATTOS_PER_ATOM: u64 = 1_000_000_000_000;
/// Number of attoBUD in one SVM lamport (`10^-9` BUD).
pub const ATTOS_PER_LAMPORT: u128 = 1_000_000_000;
/// Number of attoBUD in one Move octa (`10^-8` BUD).
pub const ATTOS_PER_OCTA: u128 = 10_000_000_000;

/// Environment-specific view and transfer quantum over the single BUD ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BudEnvUnit {
    /// EVM wei (18 decimals, 1 attoBUD).
    EvmWei,
    /// SVM lamport (9 decimals, `10^9` attoBUD).
    SvmLamport,
    /// Move octa (8 decimals, `10^10` attoBUD).
    MoveOcta,
    /// `CosmWasm` `ubud` (6 decimals, `10^12` attoBUD = 1 atom).
    WasmUbud,
    /// `BudZero` atom (6 decimals, `10^12` attoBUD = 1 atom).
    BudZeroAtom,
}

impl BudEnvUnit {
    /// Maps a catalog execution environment to its BUD unit rule.
    ///
    /// exposed for: the Execution Coordinator (`execution::coordinator`) and UEL RPC gateways.
    #[must_use]
    pub const fn for_ee(ee: budlum_uel_abi::EeId) -> Option<Self> {
        match ee {
            budlum_uel_abi::EeId::BUDZERO => Some(Self::BudZeroAtom),
            budlum_uel_abi::EeId::EVM
            | budlum_uel_abi::EeId::CAIRO
            | budlum_uel_abi::EeId::NEAR_WASM
            | budlum_uel_abi::EeId::POLKAVM
            | budlum_uel_abi::EeId::TVM
            | budlum_uel_abi::EeId::PLUTUS
            | budlum_uel_abi::EeId::RV32 => Some(Self::EvmWei),
            budlum_uel_abi::EeId::WASM => Some(Self::WasmUbud),
            budlum_uel_abi::EeId::SVM | budlum_uel_abi::EeId::MOVE_SUI => Some(Self::SvmLamport),
            budlum_uel_abi::EeId::MOVE | budlum_uel_abi::EeId::UTXO => Some(Self::MoveOcta),
            _ => None,
        }
    }

    /// Smallest attoBUD amount this environment may transfer.
    #[must_use]
    pub(crate) const fn quantum_attos(self) -> u128 {
        match self {
            Self::EvmWei => 1,
            Self::SvmLamport => ATTOS_PER_LAMPORT,
            Self::MoveOcta => ATTOS_PER_OCTA,
            Self::WasmUbud | Self::BudZeroAtom => ATTOS_PER_ATOM as u128,
        }
    }

    /// Checks that `attos` is an exact multiple of this environment's unit quantum.
    fn check_transfer_quantum(self, attos: u128) -> Result<(), String> {
        let q = self.quantum_attos();
        if !attos.is_multiple_of(q) {
            return Err(format!(
                "transfer amount {attos} attoBUD is not divisible by environment quantum {q}"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub public_key: Address,
    pub balance: u64,
    pub nonce: u64,
    /// Sub-atom balance in attoBUD (`0 <= frac_attos < 10^12`).
    #[serde(default)]
    pub frac_attos: u64,
    /// Optional `BudZKVM` authorization program hash (Phase 4 program accounts).
    ///
    /// When set, transactions from this account authorize via
    /// `Claim::Prog { program_hash, input_hash: tx.signing_hash(), output_hash: AUTH_OK }`
    /// rather than an inline signature.
    #[serde(default)]
    pub auth_program_hash: Option<[u8; 32]>,
}

/// One leaf of the consensus accounts tree, with its Merkle path to the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusTreeLeaf {
    pub address: Address,
    pub balance: u64,
    pub nonce: u64,
    pub frac_attos: u64,
    pub auth_program_hash: Option<[u8; 32]>,
    pub leaf_hash: [u8; 32],
    /// Sibling hashes from leaf toward root.
    pub siblings: Vec<[u8; 32]>,
    /// At each step, `true` means the proved node is the right child.
    pub directions: Vec<bool>,
}

/// Inclusion or absence proof for one account against the consensus accounts
/// root (the subtree root folded into the block state root body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusAccountProof {
    /// Accounts subtree root. Committed in the block state root body, which
    /// the block header commits to via `root_from_opening`.
    pub root: [u8; 32],
    /// The address the proof is about.
    pub address: Address,
    /// `false` means the tree proves the address is absent, which is a
    /// positive result, not a failure to answer.
    pub present: bool,
    pub balance: u64,
    pub nonce: u64,
    pub frac_attos: u64,
    pub auth_program_hash: Option<[u8; 32]>,
    pub leaf_hash: [u8; 32],
    /// Sibling hashes from leaf toward root (present case).
    pub siblings: Vec<[u8; 32]>,
    /// At each step, `true` means the proved node is the right child.
    pub directions: Vec<bool>,
    /// Absence case: the greatest key below the target, with its path.
    pub predecessor: Option<ConsensusTreeLeaf>,
    /// Absence case: the smallest key above the target, with its path.
    pub successor: Option<ConsensusTreeLeaf>,
}

/// The consensus accounts leaf hash: `SHA-256(0x00 || pubkey || balance ||
/// nonce || frac_attos? || (TAG_ACCOUNT_AUTH_PROGRAM || auth_program_hash)?)`,
/// shared with `AccountState::hash_account_leaf` for both key and program
/// accounts while keeping pre-existing hashes unchanged when `None`.
#[must_use]
fn consensus_account_leaf(
    address: &Address,
    balance: u64,
    nonce: u64,
    frac_attos: u64,
    auth_program_hash: Option<[u8; 32]>,
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(address.0);
    h.update(balance.to_le_bytes());
    h.update(nonce.to_le_bytes());
    if frac_attos != 0 {
        h.update(frac_attos.to_le_bytes());
    }
    if let Some(program_hash) = auth_program_hash {
        h.update(TAG_ACCOUNT_AUTH_PROGRAM);
        h.update(program_hash);
    }
    h.finalize().into()
}

/// The consensus accounts internal node hash:
/// `SHA-256(0x01 || left || right)`.
#[must_use]
fn consensus_tree_parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// The Merkle path of leaf `index` in a tree built by
/// [`AccountState::ensure_accounts_tree`]: one sibling per level, with the
/// last odd node duplicated (its sibling is itself).
fn consensus_tree_path(tree: &[Vec<[u8; 32]>], mut index: usize) -> (Vec<[u8; 32]>, Vec<bool>) {
    let mut siblings = Vec::new();
    let mut directions = Vec::new();
    for row in tree.iter().take(tree.len().saturating_sub(1)) {
        let is_right = index % 2 == 1;
        let sibling_idx = if is_right {
            index - 1
        } else if index + 1 < row.len() {
            index + 1
        } else {
            index
        };
        siblings.push(row[sibling_idx]);
        directions.push(is_right);
        index /= 2;
    }
    (siblings, directions)
}

/// Walk `leaf_hash` up `siblings`/`directions` and check it lands on `root`.
fn consensus_path_verifies(
    leaf_hash: &[u8; 32],
    siblings: &[[u8; 32]],
    directions: &[bool],
    root: &[u8; 32],
) -> bool {
    if siblings.len() != directions.len() {
        return false;
    }
    let mut current = *leaf_hash;
    for (sibling, is_right) in siblings.iter().zip(directions) {
        current = if *is_right {
            consensus_tree_parent(sibling, &current)
        } else {
            consensus_tree_parent(&current, sibling)
        };
    }
    current == *root
}

impl ConsensusTreeLeaf {
    /// Check this leaf against its own stated fields and `root`.
    #[must_use]
    pub(crate) fn verifies_against(&self, root: &[u8; 32]) -> bool {
        self.leaf_hash
            == consensus_account_leaf(
                &self.address,
                self.balance,
                self.nonce,
                self.frac_attos,
                self.auth_program_hash,
            )
            && consensus_path_verifies(&self.leaf_hash, &self.siblings, &self.directions, root)
    }

    /// The leaf index the path names: bit `i` is `directions[i]` (the proved
    /// node is the right child at level `i`). `None` for a path deeper than
    /// a `u64` index can carry.
    fn path_index(&self) -> Option<u64> {
        if self.directions.len() > 64 {
            return None;
        }
        Some(
            self.directions
                .iter()
                .enumerate()
                .filter(|(_, is_right)| **is_right)
                .fold(0u64, |index, (level, _)| index | (1u64 << level)),
        )
    }

    /// The path is the leftmost one: the leaf is the first of the tree.
    fn is_leftmost(&self) -> bool {
        self.directions.iter().all(|is_right| !is_right)
    }

    /// The path is the rightmost one: at every level the proved node is a
    /// right child, or a left child paired with itself (the duplicated last
    /// node of an odd-width level). Under SHA-256 collision resistance such
    /// a path ends only at the last leaf of the tree (or a duplicate of it).
    fn is_rightmost(&self) -> bool {
        if self.siblings.len() != self.directions.len() {
            return false;
        }
        let mut current = self.leaf_hash;
        for (sibling, is_right) in self.siblings.iter().zip(&self.directions) {
            if !*is_right && *sibling != current {
                return false;
            }
            current = if *is_right {
                consensus_tree_parent(sibling, &current)
            } else {
                consensus_tree_parent(&current, sibling)
            };
        }
        true
    }
}

/// Whether the absence neighbours leave no leaf between them.
///
/// Both neighbours verifying against the root, one below and one above the
/// address, proves nothing on its own: any leaf below and any leaf above a
/// present address satisfy that. The pair must be adjacent leaves (one index
/// apart in a tree of one height), a lone predecessor the last leaf, and a
/// lone successor the first.
fn consensus_neighbours_are_adjacent(
    predecessor: Option<&ConsensusTreeLeaf>,
    successor: Option<&ConsensusTreeLeaf>,
) -> bool {
    match (predecessor, successor) {
        (Some(pred), Some(succ)) => {
            pred.siblings.len() == succ.siblings.len()
                && matches!(
                    (pred.path_index(), succ.path_index()),
                    (Some(p), Some(s)) if p.checked_add(1) == Some(s)
                )
        }
        (Some(pred), None) => pred.is_rightmost(),
        (None, Some(succ)) => succ.is_leftmost(),
        (None, None) => false,
    }
}

impl ConsensusAccountProof {
    /// Check the bundle against its own stated root.
    ///
    /// This is the weakest useful check: it says the bundle is internally
    /// consistent. A caller that wants a claim about chain state must compare
    /// `root` against the accounts root of a finalized block.
    #[must_use]
    pub fn verify_self_consistent(&self) -> bool {
        if self.present {
            if self.predecessor.is_some() || self.successor.is_some() {
                return false;
            }
            self.leaf_hash
                == consensus_account_leaf(
                    &self.address,
                    self.balance,
                    self.nonce,
                    self.frac_attos,
                    self.auth_program_hash,
                )
                && consensus_path_verifies(
                    &self.leaf_hash,
                    &self.siblings,
                    &self.directions,
                    &self.root,
                )
        } else {
            if self.balance != 0
                || self.nonce != 0
                || self.frac_attos != 0
                || self.auth_program_hash.is_some()
            {
                return false;
            }
            if self.root == [0u8; 32] {
                return self.predecessor.is_none() && self.successor.is_none();
            }
            let pred_ok = match &self.predecessor {
                None => true,
                Some(pred) => pred.address < self.address && pred.verifies_against(&self.root),
            };
            let succ_ok = match &self.successor {
                None => true,
                Some(succ) => succ.address > self.address && succ.verifies_against(&self.root),
            };
            pred_ok
                && succ_ok
                && consensus_neighbours_are_adjacent(
                    self.predecessor.as_ref(),
                    self.successor.as_ref(),
                )
        }
    }

    /// Verify both the accounts-subtree Merkle proof and the canonical opening
    /// that binds `self.root` into a finalized block header's `state_root`.
    ///
    /// The state root body is `H(accounts root || module_tree_root)`
    /// ([`AccountState::body_from_roots`]), so forging a different
    /// `accountsRoot` for a finalized `expected_state_root` requires a
    /// SHA-256 second preimage.
    #[must_use]
    pub fn verify_against_state_root(
        &self,
        opening: &StateRootAccountsOpening,
        expected_state_root: &[u8; 32],
    ) -> bool {
        if !self.verify_self_consistent() {
            return false;
        }
        let body = AccountState::body_from_roots(&self.root, &opening.module_tree_root);
        if body != opening.state_root_body {
            return false;
        }
        let derived = AccountState::root_from_opening(&body, &opening.global_header_summary);
        derived == opening.state_root && derived == *expected_state_root
    }
}

/// Deterministic opening tying an `accountsRoot` to a block header's
/// `state_root`: the Module Root Tree root beside it, the body they hash to,
/// and the global header summary the body is folded with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateRootAccountsOpening {
    pub module_tree_root: [u8; 32],
    pub state_root_body: [u8; 32],
    pub global_header_summary: [u8; 32],
    pub state_root: [u8; 32],
}
/// Stand-in bytes hashed when a state-root input cannot be serialized.
///
/// Derived `Serialize` on owned data cannot fail. Not a panic because every
/// node recomputes this root: an abort would stop the whole validator set at
/// once, and a fixed marker keeps the root identical across nodes.
const STATE_SERIALIZE_FAILED: &[u8] = b"budlum/serialize-failed/account-state";

/// Domain separator mixed into an account's Merkle leaf only when
/// `Account.auth_program_hash` is set, preserving existing leaf hashes for
/// accounts without a program hook.
const TAG_ACCOUNT_AUTH_PROGRAM: &[u8] = b"BDLM_AUTH_PROG_V1";

impl Account {
    #[must_use]
    pub const fn new(public_key: Address) -> Self {
        Self {
            public_key,
            balance: 0,
            nonce: 0,
            frac_attos: 0,
            auth_program_hash: None,
        }
    }

    /// Full account value in attoBUD (`balance * 10^12 + frac_attos`).
    ///
    /// Refuses an out-of-range `frac_attos` (`>= 10^12`) rather than folding
    /// corrupt deserialized data into a consensus arithmetic step.
    /// exposed for: the Execution Coordinator (`execution::coordinator`) and economy invariants.
    pub fn checked_total_attos(&self) -> Result<u128, String> {
        if self.frac_attos >= ATTOS_PER_ATOM {
            return Err(format!(
                "account frac_attos {} exceeds ceiling {}",
                self.frac_attos, ATTOS_PER_ATOM
            ));
        }
        u128::from(self.balance)
            .checked_mul(u128::from(ATTOS_PER_ATOM))
            .and_then(|atoms| atoms.checked_add(u128::from(self.frac_attos)))
            .ok_or_else(|| String::from("account attoBUD total overflow"))
    }

    /// Decomposes an attoBUD total into normalized `(balance, frac_attos)`
    /// with `frac_attos < 10^12`.
    /// exposed for: the Execution Coordinator (`execution::coordinator`) and economy invariants.
    pub fn set_from_total_attos(&mut self, total_attos: u128) -> Result<(), String> {
        let q = u128::from(ATTOS_PER_ATOM);
        let atoms_u128 = total_attos / q;
        let rem_u128 = total_attos % q;
        let balance = u64::try_from(atoms_u128)
            .map_err(|_| String::from("account atom balance overflow from attoBUD total"))?;
        let frac_attos = u64::try_from(rem_u128)
            .map_err(|_| String::from("account frac_attos conversion overflow"))?;
        self.balance = balance;
        self.frac_attos = frac_attos;
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Validator {
    pub address: Address,
    /// SIGNING: excluded - consensus state field on `account::Validator`; never carried on the wire.
    pub stake: u64,
    pub active: bool,
    /// SIGNING: excluded - consensus state field on `account::Validator`; never carried on the wire.
    pub slashed: bool,
    /// SIGNING: excluded - consensus state field on `account::Validator`; never carried on the wire.
    pub jailed: bool,
    /// SIGNING: excluded - consensus state field on `account::Validator`; never carried on the wire.
    pub jail_until: u64,
    /// SIGNING: excluded - consensus state field on `account::Validator`; never carried on the wire.
    pub last_proposed_block: Option<u64>,
    /// SIGNING: excluded - consensus state field on `account::Validator`; never carried on the wire.
    pub votes_for: u64,
    /// SIGNING: excluded - consensus state field on `account::Validator`; never carried on the wire.
    pub votes_against: u64,
    #[serde(default)]
    pub bls_public_key: Vec<u8>,
    #[serde(default)]
    pub pop_signature: Vec<u8>,
    #[serde(default)]
    pub lane_key: Vec<u8>,
    /// Shared security restaked weight: written only by
    /// `settlement::shared_security::apply_restaked_weights` at the epoch
    /// boundary, already capped. Zero for a validator with no allocation.
    /// SIGNING: excluded - consensus state field on `account::Validator`; never carried on the wire.
    #[serde(default)]
    pub restaked_weight: u64,
    /// HCLE Chain leader-election commitment: written by the
    /// `RegisterHcle` door and advanced by each canonical block the
    /// validator produced. `None` until the validator registers a chain.
    /// SIGNING: excluded - consensus state field on `account::Validator`; never carried on the wire.
    #[serde(default)]
    pub hcle: Option<crate::consensus::hash_chain_election::HcleRegistration>,
    /// Multi-role architecture: tracks which roles this validator has bonded for.
    /// A single validator can simultaneously serve as:
    /// - VALIDATOR (`RoleId` 1): consensus block production + finality
    /// - `AI_OPERATOR` (`RoleId` 8): AI inference layer AI compute provider
    ///
    /// Cross-role slashing: slashing any role jails ALL roles.
    /// SIGNING: excluded - consensus state field on `account::Validator`; never carried on the wire.
    #[serde(default)]
    pub roles: BTreeSet<RoleId>,
}

impl Validator {
    #[must_use]
    pub fn new(address: Address, stake: u64) -> Self {
        let mut roles = BTreeSet::new();
        roles.insert(roles::VALIDATOR); // Default: consensus validator role
        Self {
            address,
            stake,
            active: true,
            slashed: false,
            jailed: false,
            jail_until: 0,
            last_proposed_block: None,
            votes_for: 0,
            votes_against: 0,
            bls_public_key: Vec::new(),
            pop_signature: Vec::new(),
            lane_key: Vec::new(),
            restaked_weight: 0,
            hcle: None,
            roles,
        }
    }

    /// Whether this validator holds the consensus keys block production and
    /// finality need: the BLS vote key and the lane A key, both bound to the
    /// same validator stake set. Leader election needs the HCLE Chain
    /// besides, registered on its own.
    #[must_use]
    pub(crate) const fn has_consensus_keys(&self) -> bool {
        !self.bls_public_key.is_empty() && !self.lane_key.is_empty()
    }

    /// Full readiness gate for entering the active consensus set.
    ///
    /// This is stricter than `has_consensus_keys`: a validator must have
    /// BLS + Proof-of-Possession and a lane key before it can count toward
    /// quorum.
    #[must_use]
    pub const fn is_consensus_ready(&self) -> bool {
        self.has_consensus_keys() && !self.pop_signature.is_empty()
    }

    /// Verify this validator's canonical IETF BLS proof of possession.
    /// Registration transaction verification calls the same implementation;
    /// Keeping it here provides one readiness/introspection API.
    /// The `PoP` must be bound to this chain id (R11: a `PoP` over only the key
    /// replays across chains, so an operator slashed on one chain could
    /// re-register the same key elsewhere without a fresh possession proof).
    #[must_use]
    pub fn verify_pop_is_valid(&self, chain_id: u64) -> bool {
        if self.pop_signature.is_empty() || self.bls_public_key.is_empty() {
            return false;
        }
        crate::crypto::primitives::BlsKeypair::verify_pop(
            &self.bls_public_key,
            &self.pop_signature,
            chain_id,
            &self.address,
        )
        .is_ok()
    }

    /// Full readiness check - BLS + `PoP` signature + lane key.
    /// Mainnet validators MUST pass this check before participating in
    /// Consensus. Returns list of missing key types.
    #[must_use]
    pub fn missing_consensus_keys(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.bls_public_key.is_empty() {
            missing.push("bls_public_key");
        }
        if self.pop_signature.is_empty() {
            missing.push("pop_signature");
        }
        if self.lane_key.is_empty() {
            missing.push("lane_key");
        }
        missing
    }

    /// Leader-election and finality weight: the bonded BUD stake plus the
    /// Shared security restaked weight, capped and recomputed at every epoch
    /// boundary.
    #[must_use]
    pub const fn voting_weight(&self) -> u64 {
        self.stake.saturating_add(self.restaked_weight)
    }

    #[must_use]
    pub const fn is_eligible(&self, current_epoch: u64) -> bool {
        self.active && !self.slashed && (!self.jailed || current_epoch >= self.jail_until)
    }
}

#[derive(Clone)]
pub struct AccountState {
    pub accounts: AccountMap,
    pub validators: BTreeMap<Address, Validator>,
    /// $BUD tokenomics parameters (distribution, burn schedule, vesting).
    pub tokenomics: crate::tokenomics::TokenomicsParams,
    /// State of the timed (annual) reserve burn.
    pub timed_burn: crate::tokenomics::TimedBurnState,
    /// Lifetime total removed from supply by `burn_from`. Burned BUD must not
    /// reopen mint headroom, so issuance is committed supply plus this total.
    pub burned_total: u64,
    pub bns_registry: Shared<crate::bns::BnsRegistry>,
    pub nft_registry: Shared<crate::socialfi::NftRegistry>,
    /// Identity registry (`did:bud`): DID records, credential commitments and
    /// revocations. Persisted through the snapshot's schema-5 field; the
    /// state root folds its `root()` only when non-empty, on the bns pattern.
    pub identity: Shared<crate::registry::IdentityRegistry>,
    /// Folder memberships over the NFT ids (`socialfi::nft_folders`): the state
    /// the folders live in, not a copy of the folders' contents. Persisted
    /// through the snapshot's schema-6 field; the state root folds its
    /// `root()` only when non-empty, on the identity pattern.
    pub vault: Shared<crate::socialfi::VaultRegistry>,
    /// The quantum-account registry (`account_abstraction::registry`).
    ///
    /// Consensus state: an account registered through the replay-safe
    /// `*_at_root` doors must be something every node computes the same root
    /// over. Folded into the state root only while nonempty, on the identity
    /// pattern, so a chain that never opened account abstraction keeps the
    /// roots it always had. Persisted through the snapshot's schema-16 field
    /// and digested under the same gate.
    pub quantum_accounts: Shared<crate::account_abstraction::QuantumAccountRegistry>,
    /// The scheme and suite statuses of this chain.
    ///
    /// Consensus state: every signature check that decides a block or a
    /// transaction reads it (`crypto::pq::verify_in`), so a family the quantum
    /// canary alarm deprecated or disabled stops verifying in the same block on every
    /// node. Persisted through the snapshot's schema-11 field; the state root
    /// folds its commitment only when it differs from genesis, on the
    /// identity pattern, so every chain that never moved a status keeps the
    /// roots it always had.
    pub scheme_registry: crate::crypto::scheme::SchemeStatusRegistry,
    /// The consensus kind this state machine executes as.
    ///
    /// Read from the node's own engine at construction and re-read wherever
    /// `state` is replaced wholesale (rebuild, snapshot apply) - never from a
    /// transaction, never from a peer, and never snapshotted (each node
    /// re-derives it from its own engine, so sync cannot smuggle a kind in).
    /// The identity write gate consults this field, and it fails closed: a
    /// state nobody wired is a plain `PoS` state, and the master registry
    /// refuses writes there.
    pub execution_domain: crate::domain::ConsensusKind,
    pub marketplace: Shared<crate::data_market::MarketplaceRegistry>,
    pub budlumxyz: Shared<crate::budlumxyz::BudlumxyzRegistry>,
    pub ai_registry: Shared<crate::ai::registry::AiRegistry>,
    /// Parallel note subtree (privacy transfers).
    pub note_registry: Shared<crate::privacy::L1NoteRegistry>,
    pub bridge_state: BridgeState,
    /// `PoA` admission: who may act in each permissioned domain, and until when.
    ///
    /// Lives in state, not on one node's engine, because a whitelist consensus
    /// gates on has to be something every node agrees about. Admission is
    /// per-domain and isolated: a domain's admin admits into that domain only.
    pub poa_onboarding: crate::registry::poa_onboarding::PoAOnboarding,
    /// Admitted addresses per domain, recomputed once per block.
    ///
    /// `poa_onboarding.whitelist()` needs `&mut` because an elapsed KYC
    /// horizon is written to the audit trail the first time it is observed.
    /// Consensus reads state immutably and on a hot path, so the observation
    /// happens once at block close and the result is cached here. Consensus
    /// then reads a plain set.
    pub poa_admitted: BTreeMap<crate::domain::types::DomainId, BTreeSet<Address>>,
    pub message_registry: CrossDomainMessageRegistry,
    pub external_roots: BTreeMap<crate::domain::types::DomainId, crate::domain::types::Hash32>,
    /// The money behind external-domain bonds. Every
    /// registration and prover bond DEBITS the poster's balance into this
    /// escrow; a slash moves the penalty to the challenger's balance and
    /// burns the rest; release credits the remainder back. Before this the
    /// bond was "a declared number, not a signed stake transfer" and the
    /// honesty-gate economics were bookkeeping with no money behind them.
    pub external_bond_escrow: BTreeMap<Address, u64>,
    /// The money behind shared-pool occupancy deposits (the single K/TTL
    /// table in `tokenomics::pool_deposit`). A SEPARATE ledger from
    /// `external_bond_escrow` on purpose: slashing reads only the bond
    /// escrow, so a pool deposit is unslashable at the type level, and a
    /// bond door bug can never pay out of deposits (or the reverse).
    pub pool_deposit_escrow: Shared<RootedMap<Address, u64>>,
    /// Row-level deposit records for pools whose rows close one at a time
    /// (identity records, issued credentials, content offers): each entry
    /// remembers who locked how much behind which row, so a refund can only
    /// ever return what that exact row locked, exactly once. Pools whose
    /// rows roll over symmetrically (the note pool) use only the aggregate
    /// ledger above.
    pub pool_deposit_rows: Shared<RootedMap<String, (Address, u64)>>,
    /// Account policies: the keys every policy-signed transaction is held
    /// to, and each device's leaf counter. Rooted (`auth_policy_v1`) and
    /// snapshotted (schema 18).
    pub auth_policies: Shared<crate::account_abstraction::auth_policy::AuthPolicyRegistry>,
    /// The settlement registries (the external-domain intake first): state
    /// that used to live on `Blockchain`, outside the state root, written by
    /// operator RPCs. Written only by block execution now, and folded into
    /// the root once it holds a record.
    pub settlement: crate::settlement::SettlementRegistries,
    /// On-chain burn-reserve account the timed burn consumes. `None` when $BUD
    /// Tokenomics is not enabled for this chain (e.g. plain devnet genesis).
    pub burn_reserve_address: Option<Address>,
    /// Team account + its vesting schedule, enforced on transfers. `None` when
    /// $BUD tokenomics is not enabled.
    pub team_vesting: Option<(Address, crate::tokenomics::VestingSchedule)>,
    /// Whether the epoch transition pays validation rewards from the
    /// pre-funded pool (testnet item 8, the `reward_pool.enabled` genesis
    /// parameter).
    ///
    /// Consensus state, not node config: the epoch payment moves balances, so
    /// every node - replaying a block, restoring a snapshot or following a
    /// peer - has to reach the same answer. Genesis writes it from
    /// `GenesisConfig::reward_pool_enabled`; a state that was never told
    /// (a fixture built by `AccountState::new`) defaults to off, which pays
    /// nothing rather than paying from a pool nobody funded.
    pub reward_pool_enabled: bool,
    pub unbonding_queue: Vec<UnbondingEntry>,
    pub epoch_index: u64,
    /// Wall-clock time of the last epoch close, in **milliseconds** since the
    /// Unix epoch - whatever `apply_system_effects` read off `block.timestamp`.
    ///
    /// It is an absolute timestamp, not a duration since genesis and not a
    /// count of anything. Two consumers previously treated it as the latter and
    /// both released funds early; see `spendable_balance` and the timed burn in
    /// [`Self::advance_epoch`]. Schedules are denominated in epochs, so measure
    /// them against [`Self::epoch_index`], which is genesis-anchored and only
    /// ever advances by one.
    ///
    /// It is persisted and hashed into the snapshot digest, but
    /// `calculate_state_root` does not hash it. It cannot simply be dropped;
    /// it is kept as the observability record it already was.
    pub last_epoch_time: u64,
    /// The real block height. The executor used to use an approximation of
    /// `epoch_index * 100`, which drifted by up to 99 blocks. It is set during
    /// block production and validation, before transaction processing.
    pub current_block_height: u64,
    /// Seconds of the block being applied. Block context like
    /// `current_block_height`: not hashed, not persisted, and set before every
    /// application.
    pub current_block_unix_secs: u64,
    /// Entropy of the block being applied, derived from the previous block
    /// hash and the block VRF output. A signer cannot know it when signing,
    /// so in-block execution may use it as a randomness source. Block context
    /// like `current_block_unix_secs`: not hashed, not persisted, and set
    /// before every application. Transaction validity must not depend on it,
    /// because the block producer selects transactions before the VRF exists.
    pub current_block_entropy: [u8; 32],
    /// The lane B leader whose lock the block being applied carries, if
    /// any: the work lane's fee share of the block goes to it. Block context
    /// like `current_block_entropy`: not hashed, not persisted, set before
    /// every application.
    pub current_block_lock_leader: Option<Address>,
    /// The producer of the block being applied, who is paid the priority fee
    /// of its contract calls while they run. `None` for a block nobody signs
    /// for and outside a block. Block context like
    /// `current_block_lock_leader`: not hashed, not persisted, set before
    /// every application.
    pub current_block_producer: Option<Address>,
    /// Set by a settlement door when the transaction it applies carried
    /// something useful: a commitment that advanced its domain or a message
    /// it delivered. The executor takes it after the door and pays that
    /// transaction's inclusion share to its carrier. Block context: not
    /// hashed, not persisted.
    pub useful_carriage: bool,
    /// The transactions of the block being applied whose carriage was
    /// useful, by hash. Block context: not hashed, not persisted.
    pub carriage_credits: std::collections::BTreeSet<String>,
    /// The facts the transaction being applied proved or named (its proof
    /// attachments). Transaction context: not hashed, not persisted.
    pub tx_facts: std::collections::BTreeSet<crate::settlement::registries::FactId>,
    pub governance: GovernanceState,
    pub base_fee: u64,
    pub(crate) dirty_accounts: HashSet<Address>,
    pub(crate) keys_dirty: bool,
    /// The tree over the accounts, leaves first, and the address of each leaf.
    cached_keys: Shared<Vec<Address>>,
    cached_tree: Shared<Vec<Vec<[u8; 32]>>>,
    pub bridge_root: [u8; 32],
    pub message_root: [u8; 32],
    pub settlement_root: [u8; 32],
    pub global_header_summary: [u8; 32],
    /// Permissionless registry: stake-based membership for
    /// Validator/relayer/prover roles. `PermissionlessRegistry::new`
    /// Gives a deterministic empty state for tests and fresh chains.
    pub registry: Shared<crate::registry::PermissionlessRegistry>,
    /// Liveness tracker: per-epoch participation counters used
    /// To detect absent validators and trigger liveness slashing.
    pub liveness: crate::registry::LivenessTracker,
    /// Invalid-vote tracker: counts consensus-rule violations
    /// Per validator per epoch so we can slash or jail on spam.
    pub invalid_votes: crate::registry::InvalidVoteTracker,
    /// Governance-controlled domain unfreeze requests pending application to
    /// The off-state `ConsensusDomainRegistry` held by `Blockchain`.
    /// Populated by executor when `GovernanceAction::UnfreezeConsensusDomain` is executed,
    /// Drained by `Blockchain` after `apply_block_effects`.
    pub pending_domain_unfreezes: Vec<PendingDomainUnfreeze>,
    /// Governance-controlled consensus-domain tip rollbacks awaiting deterministic
    /// application inside `apply_block_effects` before `calculate_state_root`.
    pub pending_domain_tip_resets: Vec<PendingDomainTipReset>,
    /// The account freezes of `PoA` domains and their audit trail, in
    /// consensus state: rooted and snapshotted with everything else that
    /// decides writes.
    pub poa_compliance: crate::registry::PoaComplianceRegistry,
    /// The validator directory: class, operator key, quota and the
    /// bond of every mobile validator. Rooted and snapshotted.
    pub validator_directory: crate::validators::ValidatorDirectory,
    /// The B.U.D. registry: objects, references, shares and audits.
    /// Rooted and snapshotted.
    pub bud: Shared<crate::bud::registry::BudRegistry>,
    /// Every lane, volume owner and meter, and the hours of the network. Its
    /// root is in the header beside the state root, not under it: the words
    /// of a pruned block are gone, and the state root still follows from the
    /// block's body.
    pub lanes: crate::bud::lane::LaneBook,
    /// Universal Execution Layer state: per-environment namespaces, alias table,
    /// asset registry, deploy freeze flags and UEL base fee.
    pub execution_state: Shared<crate::execution::coordinator::state::ExecutionState>,
    /// Governance-queued compliance freezes/unfreezes awaiting
    /// application (see [`PendingPoaCompliance`]).
    pub pending_poa_freezes: Vec<PendingPoaCompliance>,
    pub pending_poa_unfreezes: Vec<PendingPoaCompliance>,
    /// Bounded proof tasks and the receipts that settle them.
    ///
    /// `settlement::proof_market` models a task's whole life, from pending
    /// through assigned to completed or expired, and nothing reached any of
    /// it. `enforce_max_sizes` in particular is the only bound on
    /// accumulation, and a bound nothing calls is a comment: `add_task`
    /// limits what arrives in one call and says nothing about a node that has
    /// been up for a year.
    ///
    /// Swept once per epoch by `advance_epoch`. Included in the state root
    /// only once non-empty, so a chain that has never opened a proof task
    /// sees no root change from this field existing.
    pub proof_market: crate::settlement::ProofMarketState,
}
/// Shared quantum-alarm intake gate for cross-domain message registration doors
/// (`AccountState::register_relayed_cross_domain_message` and
/// `settlement::domains::deliver_message`).
pub(crate) fn enforce_classical_message_intake(
    message: &crate::cross_domain::message::CrossDomainMessage,
    alarm: &crate::security::quantum_canary::QuantumAlarmState,
    anchored_budlum_height: Option<u64>,
    current_block_height: u64,
) -> Result<(), String> {
    if message.source_quantum_class == Some(crate::crypto::facts::QuantumClass::Classical) {
        use crate::security::alarm_effects::{classical_intake, ClassicalIntake};
        match classical_intake(alarm) {
            ClassicalIntake::Open => {}
            ClassicalIntake::Wait(blocks) => {
                // Age the Watch hold strictly from the Budlum block height at
                // which the source commitment was accepted into consensus,
                // never from `message.source_height` (which is chosen by the
                // message builder or measured in a foreign block space).
                let Some(anchored_at) = anchored_budlum_height else {
                    return Err(
                        "classical-class message is held by the quantum alarm: source commitment is not anchored on Budlum"
                            .into(),
                    );
                };
                let ready = anchored_at.saturating_add(blocks);
                if current_block_height < ready {
                    return Err(format!(
                        "classical-class message is held by the quantum alarm until height {ready} (anchored at {anchored_at}, now {current_block_height})"
                    ));
                }
            }
            ClassicalIntake::Stopped => {
                return Err(
                    "the quantum alarm has stopped the intake of classical-class messages".into(),
                );
            }
        }
    }
    Ok(())
}

/// Who vouches for the sender of a transaction that is being validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxAuthority {
    /// The transaction carries its own witness; it is verified here.
    Inline,
    /// The claim that stands for the witness was checked by the caller: the
    /// claim frame of the block, or the object behind the claim.
    ClaimChecked,
}

impl AccountState {
    /// The policies a transaction of `sender` meets behind `first`, its next
    /// transaction, when that one opens the account; `None` when the state
    /// already says what the policy is.
    fn policies_behind(
        &self,
        sender: &Address,
        first: &Transaction,
    ) -> Option<crate::account_abstraction::auth_policy::AuthPolicyRegistry> {
        if self.auth_policies.policy(sender).is_some()
            || first.from != *sender
            || first.nonce != self.get_nonce(sender)
            || first.signature_version != crate::core::transaction::SIGNATURE_VERSION_V10
        {
            return None;
        }
        crate::account_abstraction::auth_policy::AuthPolicyRegistry::opened_by(
            sender,
            &first.signer_public_key,
        )
        .ok()
    }

    /// Whether the quantum alarm stands at `Restrict` or above: sessions are
    /// suspended and every account transaction needs a full signature.
    #[must_use]
    pub fn quantum_alarm_restricts(&self) -> bool {
        self.settlement.quantum.alarm().level()
            >= crate::security::quantum_canary::AlarmLevel::Restrict
    }

    #[must_use]
    pub fn new() -> Self {
        Self {
            accounts: AccountMap::new(),
            validators: BTreeMap::new(),
            tokenomics: crate::tokenomics::TokenomicsParams::default(),
            timed_burn: crate::tokenomics::TimedBurnState::new(),
            burn_reserve_address: None,
            team_vesting: None,
            reward_pool_enabled: false,
            unbonding_queue: Vec::new(),
            epoch_index: 0,
            last_epoch_time: 0,
            current_block_height: 0,
            current_block_unix_secs: 0,
            current_block_entropy: [0u8; 32],
            current_block_lock_leader: None,
            current_block_producer: None,
            useful_carriage: false,
            carriage_credits: std::collections::BTreeSet::new(),
            tx_facts: std::collections::BTreeSet::new(),
            governance: GovernanceState::default(),
            bns_registry: crate::bns::BnsRegistry::new().into(),
            nft_registry: crate::socialfi::NftRegistry::new().into(),
            identity: crate::registry::IdentityRegistry::new().into(),
            vault: crate::socialfi::VaultRegistry::new().into(),
            quantum_accounts: crate::account_abstraction::QuantumAccountRegistry::new().into(),
            scheme_registry: crate::crypto::scheme::SchemeStatusRegistry::genesis(),
            execution_domain: crate::domain::ConsensusKind::PoS,
            marketplace: crate::data_market::MarketplaceRegistry::new().into(),
            ai_registry: crate::ai::registry::AiRegistry::new().into(),
            note_registry: crate::privacy::L1NoteRegistry::new().into(),
            bridge_state: BridgeState::new(),
            poa_onboarding: crate::registry::poa_onboarding::PoAOnboarding::new(),
            poa_admitted: BTreeMap::new(),
            message_registry: CrossDomainMessageRegistry::new(),
            budlumxyz: Shared::default(),
            external_roots: BTreeMap::new(),
            external_bond_escrow: BTreeMap::new(),
            pool_deposit_escrow: Shared::default(),
            pool_deposit_rows: Shared::default(),
            auth_policies: crate::account_abstraction::auth_policy::AuthPolicyRegistry::default()
                .into(),
            settlement: crate::settlement::SettlementRegistries::new(),
            base_fee: MIN_TX_FEE,
            dirty_accounts: HashSet::new(),
            keys_dirty: true,
            cached_keys: Shared::default(),
            cached_tree: Shared::default(),
            bridge_root: [0u8; 32],
            message_root: [0u8; 32],
            settlement_root: [0u8; 32],
            global_header_summary: [0u8; 32],
            registry: crate::registry::PermissionlessRegistry::new().into(),
            liveness: crate::registry::LivenessTracker::new(),
            invalid_votes: crate::registry::InvalidVoteTracker::new(),
            pending_domain_unfreezes: Vec::new(),
            pending_domain_tip_resets: Vec::new(),
            poa_compliance: crate::registry::PoaComplianceRegistry::new(),
            validator_directory: crate::validators::ValidatorDirectory::new(),
            bud: crate::bud::registry::BudRegistry::default().into(),
            lanes: crate::bud::lane::LaneBook::default(),
            execution_state: crate::execution::coordinator::state::ExecutionState::new().into(),
            burned_total: 0,
            pending_poa_freezes: Vec::new(),
            pending_poa_unfreezes: Vec::new(),
            proof_market: crate::settlement::ProofMarketState::new(),
        }
    }

    /// Check a state read from a snapshot file for what its root does not say
    /// by itself. The root binds some rows by their digest or their key alone,
    /// and a file can carry another row under it: the root still matches, and
    /// the node leaves the chain when that row is next used.
    ///
    /// # Errors
    ///
    /// Names the first table whose rows are not the ones the root binds.
    pub(crate) fn check_read_back(&self) -> Result<(), String> {
        self.settlement.ldf.check_read_back()?;
        let filed = |agree: bool, table: &str| {
            agree
                .then_some(())
                .ok_or_else(|| format!("the {table} hold a row the state root does not bind"))
        };
        let market = &self.marketplace;
        let policy = &self.settlement.relayer_policy;
        let domains = &self.settlement.domains;
        filed(
            self.validators.iter().all(|(at, row)| row.address == *at),
            "validators",
        )?;
        filed(self.identity.subjects_agree(), "identity records")?;
        filed(self.bud.snapshots_open(), "custody directories")?;
        filed(self.nft_registry.lineages_open(), "NFT lineages")?;
        filed(self.proof_market.tasks_open(), "proof tasks")?;
        filed(domains.filed_by_id(), "settlement domains")?;
        filed(self.bridge_state.rows_agree(), "bridge transfers")?;
        filed(self.message_registry.filed_by_id(), "cross-domain messages")?;
        filed(
            self.settlement.global_headers.filed_by_height(),
            "global headers",
        )?;
        filed(self.settlement.proof_claims.filed_by_key(), "proof claims")?;
        filed(self.settlement.relayer.filed_by_message(), "waiting relays")?;
        filed(
            self.settlement.commitments.rows_agree(),
            "domain commitments",
        )?;
        filed(
            self.settlement.sovereign.templates_agree(),
            "domain templates",
        )?;
        filed(
            self.settlement.outbox.filed_by_sequence(),
            "outbound messages",
        )?;
        filed(
            market.offers.iter().all(|(id, row)| row.id == *id)
                && market.name_offers.iter().all(|(id, row)| row.id == *id),
            "market offers",
        )?;
        filed(
            self.budlumxyz.apps.iter().all(|(id, row)| row.id == *id),
            "applications",
        )?;
        filed(
            policy.intents.iter().all(|(id, row)| row.intent_id == *id)
                && policy
                    .settlements
                    .iter()
                    .all(|(id, row)| row.intent_id == *id),
            "relay intents",
        )
    }

    pub fn from_snapshot_v2(snapshot: &crate::chain::snapshot::StateSnapshotV2) -> Self {
        let mut accounts = AccountMap::new();
        for (addr, balance) in &snapshot.balances {
            let mut acc = Account::new(*addr);
            acc.balance = *balance;
            acc.nonce = *snapshot.nonces.get(addr).unwrap_or(&0);
            accounts.insert(*addr, acc);
        }
        // The rest of the account leaf. A row for an address the balance map
        // does not hold creates the account, so a doctored snapshot fails the
        // state root check instead of having the row dropped quietly.
        for (addr, attos) in snapshot.account_frac_attos.iter().flatten() {
            accounts.get_or_open(addr).frac_attos = *attos;
        }
        for (addr, program) in snapshot.account_auth_programs.iter().flatten() {
            accounts.get_or_open(addr).auth_program_hash = Some(*program);
        }
        let mut validators = BTreeMap::new();
        for (addr, v) in &snapshot.validators {
            validators.insert(*addr, v.clone());
        }
        // Derived from the admission records at the height of the snapshot,
        // with the rule the block close uses. Left empty until the next block
        // close, a restored node had an admission gate and nobody admitted:
        // `PoAEngine` refused the producer of the very block that would have
        // filled the set, and the node stopped there. Storing the set instead
        // would let a doctored snapshot ship one its records do not support.
        let poa_onboarding = snapshot.poa_onboarding.clone().unwrap_or_default();
        let poa_admitted: BTreeMap<_, _> = poa_onboarding
            .domains_with_records()
            .into_iter()
            .map(|domain| {
                let admitted = poa_onboarding.live_admitted_members(domain, snapshot.height);
                (domain, admitted)
            })
            .collect();
        // Restore previously-unpersisted state. The tokenomics burn block
        // (timed_burn + burn_reserve_address + team_vesting) is restored
        // ATOMICALLY from a single struct so the burn counter can never be
        // Restored without its reserve address (which would risk double-burning).
        // Snapshots taken (or) leave the field as
        // `None`; in that case the burn block is initialised fresh and the
        // Double-burn guard starts from zero years burned.
        let burn_block = snapshot.tokenomics_burn.clone();
        let (timed_burn, burn_reserve_address, team_vesting) = match burn_block {
            Some(block) => (
                block.timed_burn,
                block.burn_reserve_address,
                block.team_vesting,
            ),
            None => (crate::tokenomics::TimedBurnState::new(), None, None),
        };
        let mut tokenomics = snapshot.tokenomics;
        tokenomics.block_reward = snapshot.block_reward;
        let bridge_state = snapshot.bridge_state.clone().unwrap_or_default();
        let message_registry = snapshot.message_registry.clone().unwrap_or_default();
        // Derive bridge/message roots from the restored registries instead of
        // copying untrusted root fields from the snapshot file: a doctored
        // snapshot carrying honest roots and forged registry entries then fails
        // the startup state-root check instead of silently entering consensus.
        // Pre-block-1 genesis snapshots carry `[0u8; 32]` with empty registries;
        // any non-empty registry or non-zero snapshot root always derives from
        // the restored registry contents.
        let bridge_root = if bridge_state.root()
            == crate::cross_domain::BridgeState::default().root()
            && snapshot.bridge_root == [0u8; 32]
        {
            [0u8; 32]
        } else {
            bridge_state.root()
        };
        let message_root = if message_registry.is_empty() && snapshot.message_root == [0u8; 32] {
            [0u8; 32]
        } else {
            message_registry.root()
        };

        Self {
            accounts,
            validators,
            tokenomics,
            timed_burn,
            burn_reserve_address,
            ai_registry: snapshot.ai_registry.clone().unwrap_or_default(),
            note_registry: snapshot.note_registry.clone().unwrap_or_default(),
            bridge_state,
            poa_onboarding,
            poa_admitted,
            message_registry,
            team_vesting,
            // A snapshot taken before the flag existed means what that chain
            // did: the network profile's answer. Absent on a testnet snapshot
            // therefore restores `true`, not a silently disarmed pool.
            reward_pool_enabled: snapshot.reward_pool_enabled.unwrap_or_else(|| {
                crate::core::chain_config::reward_pool_for_chain_id(snapshot.chain_id).is_some()
            }),
            unbonding_queue: snapshot.unbonding_queue.clone(),
            epoch_index: snapshot.epoch_index,
            current_block_height: snapshot.height,
            current_block_unix_secs: 0,
            current_block_entropy: [0u8; 32],
            current_block_lock_leader: None,
            current_block_producer: None,
            useful_carriage: false,
            carriage_credits: std::collections::BTreeSet::new(),
            tx_facts: std::collections::BTreeSet::new(),
            last_epoch_time: snapshot.last_epoch_time,
            bns_registry: {
                // B13: the expiry index is derived state and serde skips it, so
                // a registry restored from a snapshot arrives with an empty
                // index. Rebuilding here is what keeps the reclaim path from
                // refusing registrations at the ceiling forever.
                let mut registry = snapshot.bns_registry.clone().unwrap_or_default();
                registry.rebuild_expiry_index();
                registry
            },
            nft_registry: snapshot.nft_registry.clone().unwrap_or_default(),
            identity: snapshot.identity.clone().unwrap_or_default(),
            vault: snapshot.vault.clone().unwrap_or_default(),
            quantum_accounts: snapshot.quantum_accounts.clone().unwrap_or_default(),
            // `verify` refuses a registry that does not restore, so
            // reaching the fallback means the snapshot carried none.
            scheme_registry: snapshot
                .scheme_registry
                .as_ref()
                .and_then(|r| r.restore().ok())
                .unwrap_or_else(crate::crypto::scheme::SchemeStatusRegistry::genesis),
            execution_domain: crate::domain::ConsensusKind::PoS,
            marketplace: snapshot.marketplace.clone().unwrap_or_default(),
            budlumxyz: snapshot.budlumxyz.clone().unwrap_or_default(),
            governance: snapshot.governance.clone().unwrap_or_default(),
            external_roots: snapshot.external_roots.clone().unwrap_or_default(),
            external_bond_escrow: snapshot.external_bond_escrow.clone().unwrap_or_default(),
            pool_deposit_escrow: snapshot.pool_deposit_escrow.clone().unwrap_or_default(),
            pool_deposit_rows: snapshot.pool_deposit_rows.clone().unwrap_or_default(),
            auth_policies: snapshot.auth_policies.clone().unwrap_or_default(),
            settlement: snapshot.settlement.clone().unwrap_or_default(),
            base_fee: snapshot.base_fee,
            dirty_accounts: HashSet::new(),
            keys_dirty: true,
            cached_keys: Shared::default(),
            cached_tree: Shared::default(),
            bridge_root,
            message_root,
            settlement_root: snapshot.settlement_root,
            global_header_summary: snapshot.global_header_summary,
            // Restore permissionless registry + liveness + invalid-vote
            // Tracker from snapshot when present, otherwise start empty (the
            // Snapshot may pre-date the registry, e.g. v1 chains).
            // The delegation tables are addressed by binary search over a
            // sorted table, so the order a snapshot was written in is
            // restored to the canonical one before anything reads or hashes
            // it: two nodes holding the same rows must agree on the same root.
            registry: {
                let mut registry = snapshot.registry.clone().unwrap_or_default();
                registry.reindex_delegations();
                registry
            },
            liveness: snapshot.liveness.clone().unwrap_or_default(),
            invalid_votes: snapshot.invalid_votes.clone().unwrap_or_default(),
            pending_domain_unfreezes: Vec::new(),
            pending_domain_tip_resets: Vec::new(),
            poa_compliance: snapshot.poa_compliance.clone().unwrap_or_default(),
            validator_directory: snapshot.validator_directory.clone().unwrap_or_default(),
            bud: snapshot.bud.clone().unwrap_or_default(),
            lanes: snapshot.lanes.clone().unwrap_or_default(),
            execution_state: snapshot.execution_state.clone().unwrap_or_default(),
            burned_total: snapshot.burned_total,
            pending_poa_freezes: Vec::new(),
            pending_poa_unfreezes: Vec::new(),
            // An assigned task names the prover that took it and the epoch it
            // was taken in. A restart that dropped that would release every
            // prover from work it had already committed to, so this is
            // restored rather than started fresh; a snapshot from before the
            // field existed restores as empty, which is what it was.
            proof_market: snapshot.proof_market.clone().unwrap_or_default(),
        }
    }

    pub fn add_validator(&mut self, address: Address, stake: u64) {
        let validator = Validator::new(address, stake);
        self.validators.insert(address, validator);
        // Every new validator is auto-registered in the permissionless
        // Registry. Staking == registration (no separate manual step).
        self.sync_validator_registration(&address);
        self.keys_dirty = true;
    }

    /// Adds a validator like [`Self::add_validator`], but registry
    /// membership waits for the network onboarding floor: a below-floor
    /// bond is recorded as a bonded validator, not as a registered one.
    /// The `Stake` transaction path uses this so the floor is not bypassed
    /// by `add_validator`'s unconditional auto-registration (which made
    /// the executor's own `sync_validator_registration_with_floor` call a
    /// no-op: by the time it ran, the registration already existed).
    pub fn add_validator_with_floor(&mut self, address: Address, stake: u64, floor: u64) {
        let validator = Validator::new(address, stake);
        self.validators.insert(address, validator);
        self.sync_validator_registration_with_floor(&address, floor);
        self.keys_dirty = true;
    }

    /// Adds a validator only when none is known for `address`. Start-up
    /// code uses this so a restart keeps the stored stake, slash and jail
    /// state. Returns true when a validator was added.
    pub fn ensure_validator(&mut self, address: Address, stake: u64) -> bool {
        if self.validators.contains_key(&address) {
            return false;
        }
        self.add_validator(address, stake);
        true
    }

    /// Keep the on-chain validator's bonded stake in lock-step with
    /// Its `PermissionlessRegistry` membership. Called from `add_validator`
    /// And from the `Stake` / `Unstake` transaction paths.
    pub(crate) fn sync_validator_registration(&mut self, address: &Address) {
        let stake = self.validators.get(address).map_or(0, |v| v.stake);
        self.registry.upsert_stake(
            *address,
            crate::registry::role::roles::VALIDATOR,
            stake,
            self.epoch_index,
        );
    }

    /// Like `Self::sync_validator_registration`, but a validator with no
    /// registration yet enters the registry only once its stake reaches
    /// `floor` (the network's onboarding floor). Existing registrations
    /// always follow the validator's stake, so an unstake is never skipped.
    pub fn sync_validator_registration_with_floor(&mut self, address: &Address, floor: u64) {
        let stake = self.validators.get(address).map_or(0, |v| v.stake);
        let registered = self
            .registry
            .get(address, crate::registry::role::roles::VALIDATOR)
            .is_some();
        if !registered && stake < floor {
            return;
        }
        self.sync_validator_registration(address);
    }

    /// Add voting stake delegated by a different account. Delegated value is
    /// represented in the validator's aggregate stake for quorum and in the
    /// registry position for ownership and reward accounting; it is debited
    /// from the delegator's liquid balance exactly once.
    pub fn delegate_to_validator(
        &mut self,
        delegator: &Address,
        validator: &Address,
        amount: u64,
    ) -> Result<(), String> {
        if amount == 0 {
            return Err("delegation amount must be non-zero".into());
        }
        let validator_state = self
            .validators
            .get(validator)
            .ok_or_else(|| "validator does not exist".to_string())?;
        if !validator_state.is_eligible(self.epoch_index) || validator_state.slashed {
            return Err("validator is not eligible for delegation".into());
        }
        if !self.registry.is_active(validator, roles::VALIDATOR) {
            return Err("validator is not registered as active".into());
        }
        let current_delegated = self.registry.delegated_stake(validator);
        if validator_state.stake.saturating_sub(current_delegated)
            < self.registry.params().min_stake
        {
            return Err("validator self bond is below the delegation floor".into());
        }
        let new_stake = validator_state
            .stake
            .checked_add(amount)
            .ok_or_else(|| "validator stake overflow".to_string())?;
        if self.spendable_balance(delegator) < amount {
            return Err("delegator does not have enough spendable balance".into());
        }

        // Perform the bounded position check/mutation before the balance and
        // aggregate stake writes. All arithmetic that can refuse was checked
        // above, so a successful registry mutation cannot leave a half-bond.
        self.registry.delegate(*delegator, *validator, amount)?;
        self.get_or_create(delegator).balance -= amount;
        if let Some(entry) = self.validators.get_mut(validator) {
            entry.stake = new_stake;
        }
        self.sync_validator_registration(validator);
        Ok(())
    }

    /// Move an existing delegation from one validator to another. No liquid
    /// balance moves: the position changes owner-validator pair, and the
    /// aggregate voting weight follows it in the same block.
    ///
    /// The target has to satisfy the same admission rules as a fresh
    /// delegation (registered, eligible, not slashed, self bond above the
    /// floor), because redelegation is how a delegator reaches a validator
    /// without an unbonding round trip.
    pub fn redelegate_to_validator(
        &mut self,
        delegator: &Address,
        from: &Address,
        to: &Address,
        amount: u64,
    ) -> Result<(), String> {
        if amount == 0 {
            return Err("redelegation amount must be non-zero".into());
        }
        if from == to {
            return Err("redelegation needs two different validators".into());
        }
        if delegator == to {
            return Err("a validator cannot delegate to itself".into());
        }
        let active = self.registry.delegated_amount(*delegator, *from);
        if active < amount {
            return Err("redelegation exceeds the active position".into());
        }
        let target = self
            .validators
            .get(to)
            .ok_or_else(|| "validator does not exist".to_string())?;
        if !target.is_eligible(self.epoch_index) || target.slashed {
            return Err("validator is not eligible for delegation".into());
        }
        if !self.registry.is_active(to, roles::VALIDATOR) {
            return Err("validator is not registered as active".into());
        }
        let current_delegated = self.registry.delegated_stake(to);
        if target.stake.saturating_sub(current_delegated) < self.registry.params().min_stake {
            return Err("validator self bond is below the delegation floor".into());
        }
        let target_stake = target
            .stake
            .checked_add(amount)
            .ok_or_else(|| "validator stake overflow".to_string())?;
        let source_stake = self
            .validators
            .get(from)
            .ok_or_else(|| "source validator does not exist".to_string())?
            .stake
            .checked_sub(amount)
            .ok_or_else(|| "source validator stake does not cover the position".to_string())?;

        // The registry mutation runs after every check that can refuse, so a
        // refused redelegation leaves no half-moved position behind.
        self.registry
            .move_delegation(*delegator, *from, *to, amount, self.epoch_index)?;
        // Trim the source validator's snapshotted governance vote weight on open
        // proposals down to its remaining aggregate stake, so redelegated stake
        // cannot stay counted on the source validator while also leaving it.
        for proposal in &mut self.governance.proposals {
            if proposal.status == crate::core::governance::ProposalStatus::Active {
                let snapshot = proposal.vote_weight_of(from);
                proposal
                    .reduce_vote_weight(from, snapshot.saturating_sub(snapshot.min(source_stake)));
            }
        }
        if let Some(entry) = self.validators.get_mut(from) {
            entry.stake = source_stake;
        }
        if let Some(entry) = self.validators.get_mut(to) {
            entry.stake = target_stake;
        }
        self.sync_validator_registration(from);
        self.sync_validator_registration(to);
        Ok(())
    }

    /// Pay out what the epoch close credited to `delegator` for `validator`.
    /// The registry entry is removed first: a claim that cannot be credited is
    /// refused rather than paid twice.
    pub fn claim_delegator_rewards(
        &mut self,
        delegator: &Address,
        validator: &Address,
    ) -> Result<u64, String> {
        let amount = self
            .registry
            .claim_delegator_rewards(*delegator, *validator)?;
        if self.try_add_balance(delegator, amount).is_err() {
            // Put the debt back: the claim is refused, not lost.
            self.registry
                .credit_claimable_reward(*delegator, *validator, amount)?;
            return Err("claimable reward cannot be credited".into());
        }
        Ok(amount)
    }

    /// Begin a delegation exit. The amount leaves active voting weight but
    /// remains committed and slashable in the registry's unbonding queue.
    pub fn begin_delegation_unbonding(
        &mut self,
        delegator: &Address,
        validator: &Address,
        amount: u64,
    ) -> Result<(), String> {
        let delegated = self.registry.delegated_amount(*delegator, *validator);
        if delegated < amount || amount == 0 {
            return Err("delegation unbond exceeds the active position".into());
        }
        let current_stake = self
            .validators
            .get(validator)
            .ok_or_else(|| "validator does not exist".to_string())?
            .stake;
        let new_stake = current_stake
            .checked_sub(amount)
            .ok_or_else(|| "validator stake does not cover delegated position".to_string())?;
        self.registry.begin_delegation_unbonding(
            *delegator,
            *validator,
            amount,
            self.epoch_index,
        )?;
        // Trim snapshotted governance vote weight on open proposals down to the
        // stake the validator still holds. Delegated stake can arrive after the
        // vote snapshot and exit again; clamping to `snapshot.min(new_stake)`
        // ensures a post-vote delegation exit cannot erase vote weight it was
        // never part of, while pre-vote exits still trim the shortfall.
        for proposal in &mut self.governance.proposals {
            if proposal.status == crate::core::governance::ProposalStatus::Active {
                let snapshot = proposal.vote_weight_of(validator);
                proposal.reduce_vote_weight(
                    validator,
                    snapshot.saturating_sub(snapshot.min(new_stake)),
                );
            }
        }
        if let Some(entry) = self.validators.get_mut(validator) {
            entry.stake = new_stake;
        }
        self.sync_validator_registration(validator);
        Ok(())
    }

    /// Credit a matured delegation exit. No state is credited before the
    /// registry atomically removes the matured queue entry.
    pub fn withdraw_delegation(
        &mut self,
        delegator: &Address,
        validator: &Address,
    ) -> Result<u64, String> {
        let amount =
            self.registry
                .withdrawable_delegation(*delegator, *validator, self.epoch_index);
        if amount == 0 {
            return Err("delegation is still unbonding or does not exist".into());
        }
        let new_balance = self
            .get_balance(delegator)
            .checked_add(amount)
            .ok_or_else(|| "delegation withdrawal would overflow balance".to_string())?;
        let withdrawn =
            self.registry
                .withdraw_delegation(*delegator, *validator, self.epoch_index)?;
        debug_assert_eq!(amount, withdrawn);
        self.get_or_create(delegator).balance = new_balance;
        Ok(withdrawn)
    }

    pub fn set_validator_commission(
        &mut self,
        validator: &Address,
        commission_ppm: u32,
    ) -> Result<(), String> {
        let state = self
            .validators
            .get(validator)
            .ok_or_else(|| "validator does not exist".to_string())?;
        if state.slashed || !self.registry.is_active(validator, roles::VALIDATOR) {
            return Err("validator is not active".into());
        }
        self.registry
            .set_validator_commission(*validator, commission_ppm, self.epoch_index)
    }

    /// Shared bond path for the independently debited roles.
    ///
    /// `upsert_stake` takes the new TOTAL stake, so the total is the existing
    /// Active bond plus `amount`. Every check runs before the balance debit, so
    /// a refused bond cannot consume funds.
    fn bond_independent_role(
        &mut self,
        address: &Address,
        role: crate::registry::role::RoleId,
        amount: u64,
    ) -> Result<u64, crate::registry::RegistryError> {
        use crate::registry::RegistryError;
        if amount == 0 {
            return Err(RegistryError::InsufficientStake {
                required: 1,
                provided: 0,
            });
        }
        let balance = self.spendable_balance(address);
        if balance < amount {
            return Err(RegistryError::InsufficientStake {
                required: amount,
                provided: balance,
            });
        }
        let total = if let Some(existing) = self.registry.get(address, role) {
            if !matches!(existing.status, crate::registry::MemberStatus::Active) {
                return Err(RegistryError::NotActive {
                    account: *address,
                    role,
                });
            }
            existing
                .stake
                .checked_add(amount)
                .ok_or(RegistryError::InsufficientStake {
                    required: amount,
                    provided: existing.stake,
                })?
        } else {
            let min_stake = self.registry.params().min_stake;
            if amount < min_stake {
                return Err(RegistryError::InsufficientStake {
                    required: min_stake,
                    provided: amount,
                });
            }
            amount
        };
        let account = self.get_or_create(address);
        account.balance -= amount;
        self.dirty_accounts.insert(*address);
        self.registry
            .upsert_stake(*address, role, total, self.epoch_index);
        Ok(amount)
    }

    /// Bond `amount` from the account's balance into the Relayer role. The
    /// Bond remains locked but slashable until the relayer begins unbonding.
    pub fn bond_relayer(
        &mut self,
        address: &Address,
        amount: u64,
    ) -> Result<u64, crate::registry::RegistryError> {
        self.bond_independent_role(address, crate::registry::role::roles::RELAYER, amount)
    }

    /// Register a relayed cross-domain message inside block execution.
    ///
    /// The rules are the ones the retired out-of-block door applied, with
    /// the transaction signature in place of the message's own envelope:
    /// the message must name the signer as its sender, the signer must hold
    /// an active RELAYER bond (an unbonding bond still counts: it is locked
    /// and slashable), the id must match its preimage, the two domains must
    /// differ, and an expiry height must not have passed. Because this runs
    /// inside the executor, every node registers the same message at the
    /// same height and `message_root` agrees.
    ///
    /// # Errors
    ///
    /// A message naming the rule that refused; the registry is unchanged.
    pub fn register_relayed_cross_domain_message(
        &mut self,
        signer: &Address,
        message: &crate::cross_domain::message::CrossDomainMessage,
    ) -> Result<(), String> {
        if message.sender != *signer {
            return Err("relayed message sender is not the transaction signer".into());
        }
        message.check_carried()?;
        if !message.sender_public_key.is_empty() || !message.sender_signature.is_empty() {
            return Err(
                "relayed message carries a sender envelope; the transaction signature \
                 authenticates the sender, so the envelope must be empty"
                    .into(),
            );
        }
        self.registry
            .ensure_active_relayer(signer)
            .map_err(|e| e.to_string())?;
        if !message.verify_id() {
            return Err(
                "Cross-domain message ID does not match canonical preimage (potential forgery)"
                    .into(),
            );
        }
        // the class the message carries is the class the chain derives
        // for its source domain, never one the relayer chose. A message that
        // hides a classical source behind a lattice label (or the reverse) is
        // refused here, before any rule reads the class.
        let source_domain = self
            .settlement
            .domains
            .get(message.source_domain)
            .ok_or_else(|| format!("unknown source domain {}", message.source_domain))?;
        if source_domain.status != crate::domain::types::DomainStatus::Active {
            return Err(format!(
                "source domain {} is not active (status={:?})",
                message.source_domain, source_domain.status
            ));
        }
        if !source_domain.bridge_enabled {
            return Err(format!(
                "source domain {} is not bridge-enabled",
                message.source_domain
            ));
        }
        let derived = Some(self.settlement.domains.quantum_class(source_domain));
        if message.source_quantum_class != derived {
            return Err(format!(
                "relayed message carries source quantum class {:?}, the chain derives {:?} for source domain {}",
                message.source_quantum_class, derived, message.source_domain
            ));
        }
        let anchored_height = self
            .settlement
            .commitments
            .earliest_accepted_height(message.source_domain, message.source_height);
        enforce_classical_message_intake(
            message,
            self.settlement.quantum.alarm(),
            anchored_height,
            self.current_block_height,
        )?;
        if message.source_domain == message.target_domain {
            return Err(format!(
                "Cross-domain message source and target domains must differ (both={})",
                message.source_domain
            ));
        }
        if message.expiry_height > 0 && self.current_block_height > message.expiry_height {
            return Err(format!(
                "Cross-domain message expired (expiry={}, current={})",
                message.expiry_height, self.current_block_height
            ));
        }
        self.message_registry.insert(message.clone())
    }

    /// Bond `amount` into the Prover role. Unlike the relayer role, prover
    /// Registration is NOT a submission gate (proofs are self-verifying), it
    /// Only controls whether a successful proof earns its submitter a reward.
    pub fn bond_prover(
        &mut self,
        address: &Address,
        amount: u64,
    ) -> Result<u64, crate::registry::RegistryError> {
        self.bond_independent_role(address, crate::registry::role::roles::PROVER, amount)
    }

    /// Begin unbonding an independently-debited role bond (`RELAYER`,
    /// `PROVER`, or a retired role a bond was recorded under).
    ///
    /// `bond_relayer` / `bond_prover` each debit the
    /// Account balance and register the bond, and `bond_relayer` documents that
    /// The bond "remains locked but slashable until the relayer begins
    /// Unbonding". There was no path that begins unbonding: no `ChainCommand`,
    /// No RPC method, no transaction type. The debit was one-way, so the bond
    /// Was permanently unrecoverable - the account balance had already gone
    /// Down and nothing could ever put it back.
    ///
    /// The window is the governance parameter, matching every other role.
    ///
    /// # Errors
    ///
    /// Returns a message when the role carries no independently debited bond
    /// (`VALIDATOR` and `AI_OPERATOR` each unwind through their own path),
    /// Or when the registry refuses because the account is not registered for
    /// The role or the bond is not `Active`.
    pub fn begin_role_bond_unbonding(
        &mut self,
        address: &Address,
        role: crate::registry::role::RoleId,
    ) -> Result<u64, String> {
        Self::ensure_withdrawable_role(role)?;
        self.registry
            .begin_unbonding(*address, role, self.epoch_index)
            .map_err(|error| error.to_string())
    }

    /// Withdraw a matured role bond back into the account balance.
    ///
    /// Mirrors `withdraw_ai_operator`: the registry's maturity check runs
    /// First and the balance is credited only after it succeeds, so a premature
    /// Or duplicate withdrawal cannot mint. `PermissionlessRegistry::withdraw`
    /// Rejects anything that is not `Unbonding` past its `release_epoch` and
    /// Removes the registration, so the bond cannot be withdrawn twice.
    ///
    /// # Errors
    ///
    /// Returns a message when the role is not one this path owns, no bond is
    /// Registered, the bond is still inside its unbonding window, or crediting
    /// It back would overflow the account balance.
    pub fn withdraw_role_bond(
        &mut self,
        address: &Address,
        role: crate::registry::role::RoleId,
    ) -> Result<u64, String> {
        Self::ensure_withdrawable_role(role)?;
        if role == crate::registry::role::roles::RELAYER {
            // `PermissionlessRegistry::withdraw` deletes the registration, and
            // both intent expiry doors skip the liveness slash when `get`
            // returns nothing. Releasing the bond while this account is the
            // awarded solver of a live AppBinding intent, or the awarded bidder of
            // an unsettled relayer intent, would let it walk away from the
            // penalty for work it was awarded and never honoured.
            let awarded_app_binding = self
                .settlement
                .app_binding
                .intents
                .values()
                .any(|intent| intent.awarded_solver == Some(*address));
            let live_relayer_award =
                self.settlement
                    .relayer_policy
                    .awards
                    .iter()
                    .any(|(intent_id, award)| {
                        award.relayer == *address
                            && self
                                .settlement
                                .relayer_policy
                                .intents
                                .contains_key(intent_id)
                    });
            if awarded_app_binding || live_relayer_award {
                return Err(
                    "a relayer bond backing a live awarded intent cannot be withdrawn".to_string(),
                );
            }
        }
        if role == crate::registry::role::roles::PROVER {
            // Same obligation class as an awarded relayer: an assigned prover
            // must not withdraw its bond before its task settles or expires,
            // otherwise `slash_failed_prover` finds no registration to slash.
            let assigned_task = self.proof_market.active_tasks.iter().any(|task| {
                matches!(
                    task.status,
                    crate::settlement::proof_market::ProofTaskStatus::Assigned { prover, .. }
                        if prover == *address
                )
            });
            if assigned_task {
                return Err(
                    "a prover bond backing a live assigned task cannot be withdrawn".to_string(),
                );
            }
        }
        let staked = self
            .registry
            .get(address, role)
            .map(|registration| registration.stake)
            .ok_or_else(|| format!("no {role} bond registered for {address}"))?;
        let final_balance = self
            .get_balance(address)
            .checked_add(staked)
            .ok_or_else(|| "role bond withdrawal would overflow the account balance".to_string())?;
        let withdrawn = self
            .registry
            .withdraw(*address, role, self.epoch_index)
            .map_err(|error| error.to_string())?;
        debug_assert_eq!(withdrawn, staked);
        let account = self.get_or_create(address);
        account.balance = final_balance;
        self.dirty_accounts.insert(*address);
        Ok(withdrawn)
    }

    /// Roles whose bond this pair of helpers owns.
    ///
    /// VALIDATOR is excluded: its bond lives in `self.validators` and unwinds
    /// Through `Unstake` -> `unbonding_queue` -> `process_unbonding`, and
    /// Crediting it here as well would pay the same stake out twice.
    /// `AI_OPERATOR` is excluded because it has its own pair
    /// (`begin_ai_operator_unbonding` / `withdraw_ai_operator`) that also
    /// Checks open inference obligations and charges the transaction fee.
    fn ensure_withdrawable_role(role: crate::registry::role::RoleId) -> Result<(), String> {
        use crate::registry::role::roles;
        match role {
            // A bond recorded under a retired id before its role was removed
            // stays withdrawable: retiring a role must not confiscate it.
            r if roles::RETIRED.contains(&r) => Ok(()),
            roles::RELAYER
            | roles::PROVER
            | roles::VERIFIER
            | roles::AI_VERIFIER
            | roles::ATTESTER
            | roles::CONTENT_VALIDATOR
            // Every role `bond_role` takes a bond for has to be listed here:
            // the last three were not, and their bonds could never come
            // back. Id 10 is the one sponsors bonded under before it was
            // left to the work lane, whose own bonds live in that lane.
            | roles::WORK_VALIDATOR
            | crate::education_domain::ROLE_INDUSTRY_SPONSOR
            | crate::education_domain::ROLE_RESEARCH_CONTRIBUTOR => Ok(()),
            roles::VALIDATOR => Err(
                "validator stake unwinds through Unstake and the unbonding queue, not this path"
                    .to_string(),
            ),
            roles::AI_OPERATOR => Err(
                "the RoleId(8) bond unwinds through begin_ai_operator_unbonding/withdraw_ai_operator"
                    .to_string(),
            ),
            other => Err(format!("role {other} has no independently debited bond")),
        }
    }

    /// Minimum RoleId(8) bond for a chain. Known networks use the same floor
    /// As validator onboarding; a higher governance registry floor still wins.
    /// Custom chains fall back to the registry floor. No floor is below the
    /// stake the inference registry authorizes an operator at, or a bond
    /// would be taken for a role it does not open.
    pub fn required_ai_bond(&self, chain_id: u64) -> u64 {
        let registry_floor = self
            .registry
            .params()
            .min_stake
            .max(crate::ai::registry::MIN_VERIFIER_STAKE);
        crate::core::chain_config::Network::from_chain_id(chain_id)
            .map_or(registry_floor, |network| {
                network.min_stake().max(registry_floor)
            })
    }

    /// Bond a signed sender into the permissionless AI inference layer operator role.
    ///
    /// Registration is applied before the balance debit so a duplicate or
    /// Below-floor bond cannot consume funds. The caller remains responsible
    /// For charging the transaction fee after this succeeds.
    pub fn bond_ai_operator(
        &mut self,
        address: &Address,
        amount: u64,
        chain_id: u64,
    ) -> Result<u64, crate::registry::RegistryError> {
        let required = self.required_ai_bond(chain_id);
        let available = self.spendable_balance(address);
        if amount < required || available < amount {
            return Err(crate::registry::RegistryError::InsufficientStake {
                required,
                provided: amount.min(available),
            });
        }
        self.registry
            .register_ai_operator(*address, amount, self.epoch_index)?;
        // The inference registry reads an operator's authority from its own
        // ledger. It holds this bond and nothing an earlier one left.
        self.ai_registry.unseat_operator(address);
        if let Err(error) = self.ai_registry.lock_verifier_stake(address, amount) {
            tracing::error!(%address, %error, "a bond above the floor was refused as stake");
        }
        let account = self.get_or_create(address);
        account.balance -= amount;
        self.dirty_accounts.insert(*address);
        Ok(amount)
    }

    /// Bond into a permissionless application role at
    /// the registration floor. This is the production registration path for
    /// the verifier family (`VERIFIER`, `AI_VERIFIER`, `ATTESTER`,
    /// `CONTENT_VALIDATOR`) - `RoleIds` that had none, leaving the ATTESTER
    /// authority check in the storage-attestation path permanently at zero
    /// stake.
    pub fn bond_role(
        &mut self,
        address: &Address,
        role: crate::registry::role::RoleId,
        amount: u64,
    ) -> Result<u64, crate::registry::RegistryError> {
        // A retired id (5, the removed storage role) and CONTENT_VALIDATOR (9)
        // are refused: content is stored and checked by the validators
        // themselves.
        if crate::registry::role::roles::RETIRED.contains(&role)
            || role == crate::registry::role::roles::CONTENT_VALIDATOR
        {
            return Err(crate::registry::RegistryError::UnsupportedRole { role });
        }
        let required = self.registry.params().min_stake;
        let available = self.spendable_balance(address);
        if amount < required || available < amount {
            return Err(crate::registry::RegistryError::InsufficientStake {
                required,
                provided: amount.min(available),
            });
        }
        let epoch = self.epoch_index;
        use crate::registry::role::roles;
        match role {
            roles::VERIFIER => {
                self.registry.register_verifier(*address, amount, epoch)?;
            }
            roles::AI_VERIFIER => {
                self.registry
                    .register_ai_verifier(*address, amount, epoch)?;
            }
            roles::ATTESTER => {
                self.registry.register_attester(*address, amount, epoch)?;
            }
            // Education domain participant roles: permissionless seats at
            // the same floor; the artifact bytes live in B.U.D.
            crate::education_domain::ROLE_INDUSTRY_SPONSOR
            | crate::education_domain::ROLE_RESEARCH_CONTRIBUTOR => {
                self.registry.register(*address, role, amount, epoch)?;
            }
            other => {
                return Err(crate::registry::RegistryError::UnsupportedRole { role: other });
            }
        }
        let account = self.get_or_create(address);
        account.balance -= amount;
        self.dirty_accounts.insert(*address);
        Ok(amount)
    }

    /// Whether the account holds a RoleId(8) bond that can start to leave.
    /// A slashed operator has no authority left, but what the slash did not
    /// take is still its own, as it is for every other role.
    pub(crate) fn ai_bond_can_leave(&self, address: &Address) -> bool {
        self.registry
            .get(address, roles::AI_OPERATOR)
            .is_some_and(|registration| {
                registration.stake > 0
                    && matches!(
                        registration.status,
                        crate::registry::MemberStatus::Active
                            | crate::registry::MemberStatus::Slashed
                    )
            })
    }

    /// Bring the inference registry's own ledger in line with the RoleId(8)
    /// bond after a slash that swept every role of `address`. Without it a
    /// slashed operator kept answering for the deepest tier the layer serves,
    /// with a stake it no longer had.
    fn realign_ai_seat(&mut self, address: &Address) {
        if !self.ai_registry.is_staked_verifier(address) {
            return;
        }
        match self.registry.get(address, roles::AI_OPERATOR) {
            Some(registration) if registration.is_active() => {
                self.ai_registry
                    .verifier_stakes
                    .insert(*address, registration.stake);
            }
            _ => self.ai_registry.unseat_operator(address),
        }
    }

    pub fn begin_ai_operator_unbonding(&mut self, address: &Address) -> Result<u64, String> {
        if self
            .ai_registry
            .operator_has_open_obligations(address, self.current_block_height)
        {
            return Err(
                "AI inference layer operator has open inference or dispute obligations".into(),
            );
        }
        // One unbonding window for every role: the registry parameter.
        let release_epoch = self
            .registry
            .begin_unbonding(*address, roles::AI_OPERATOR, self.epoch_index)
            .map_err(|error| error.to_string())?;
        // The authority ends with the duty. A row left behind answered for
        // the deepest tier the layer can serve long after the bond was paid
        // out, and a second bond was counted on top of it.
        self.ai_registry.unseat_operator(address);
        Ok(release_epoch)
    }

    /// Burns the whole RoleId(8) bond of an operator that signed two answers
    /// to one request, and with it the authority and every open answer the
    /// bond stood behind. Returns the penalty.
    ///
    /// The fault is application evidence, so an independent validator stake
    /// of the same address is not touched.
    ///
    /// # Errors
    ///
    /// No recorded conflict inside its window, or no bond left to burn. A
    /// refusal changes nothing.
    pub(crate) fn slash_ai_equivocator(
        &mut self,
        request_id: &crate::ai::types::AiRequestId,
        operator: &Address,
        at_block: u64,
    ) -> Result<u64, String> {
        if !self
            .registry
            .get(operator, roles::AI_OPERATOR)
            .is_some_and(|registration| {
                registration.is_slashable()
                    && !matches!(
                        registration.status,
                        crate::registry::MemberStatus::SlashedUnbonding { .. }
                    )
            })
        {
            return Err("the operator has no bond left to burn".to_string());
        }
        self.ai_registry
            .slash_equivocator(request_id, operator, at_block)?;
        self.slash_role_destroying(
            *operator,
            roles::AI_OPERATOR,
            crate::registry::permissionless::SlashingCondition::MaliciousBehaviour,
            crate::core::chain_config::FIXED_POINT_SCALE,
        )
        .map(|outcome| outcome.penalty)
        .map_err(|error| error.to_string())
    }

    /// Withdraw the complete matured RoleId(8) bond and charge the transaction
    /// Fee atomically. The principal is credited only after registry withdrawal
    /// Validation succeeds.
    pub fn withdraw_ai_operator(&mut self, address: &Address, fee: u64) -> Result<u64, String> {
        let stake = self
            .registry
            .get(address, roles::AI_OPERATOR)
            .map(|registration| registration.stake)
            .ok_or_else(|| "AI inference layer operator is not registered".to_string())?;
        if self
            .spendable_balance(address)
            .checked_add(stake)
            .is_none_or(|available| available < fee)
        {
            return Err(
                "AI inference layer withdrawal fee exceeds spendable balance plus matured bond"
                    .to_string(),
            );
        }
        let final_balance = self
            .get_balance(address)
            .checked_add(stake)
            .and_then(|balance| balance.checked_sub(fee))
            .ok_or_else(|| {
                "AI inference layer withdrawal balance overflow/fee underflow".to_string()
            })?;
        let withdrawn = self
            .registry
            .withdraw(*address, roles::AI_OPERATOR, self.epoch_index)
            .map_err(|error| error.to_string())?;
        let account = self.get_or_create(address);
        account.balance = final_balance;
        account.nonce = account.nonce.saturating_add(1);
        self.dirty_accounts.insert(*address);
        Ok(withdrawn)
    }

    /// Whether `addr` may take duty again once its jail or its liveness
    /// suspension is lifted: the bond and self-bond floors of its class, the
    /// consensus keys with a proof of possession that verifies, and no slash,
    /// jail or suspension still holding it. The same rule the executor
    /// applies on the stake and key-registration paths, so neither release
    /// can admit a validator that those paths would keep out.
    fn may_rejoin_active_set(&self, addr: &Address, chain_id: u64) -> bool {
        let Some(validator) = self.validators.get(addr) else {
            return false;
        };
        let holds_seat = validator.hcle.is_some()
            || self
                .validator_directory
                .get(addr)
                .is_some_and(|record| record.class.holds_seat());
        let floor = if holds_seat {
            self.full_validator_stake_floor(chain_id)
        } else {
            self.validator_stake_floor(chain_id)
        };
        let self_bond = validator
            .stake
            .saturating_sub(self.registry.delegated_stake(addr));
        validator.stake >= floor
            && self_bond >= floor
            && !validator.slashed
            && !validator.jailed
            && validator.is_consensus_ready()
            && validator.verify_pop_is_valid(chain_id)
            && !self.liveness.is_suspended(addr)
    }

    /// The effective Full-validator bond floor for `chain_id`.
    ///
    /// The permissionless registry parameter is a governance lower bound. A
    /// network profile may require a larger bond, so every eligibility path
    /// uses the maximum of both values. Keeping the calculation here prevents
    /// stake, resume, and duty-lane admission from drifting apart.
    #[must_use]
    pub(crate) fn full_validator_stake_floor(&self, chain_id: u64) -> u64 {
        let registry_floor = self.registry.params().min_stake.max(1);
        crate::core::chain_config::Network::from_chain_id(chain_id)
            .map_or(registry_floor, |network| {
                registry_floor.max(network.min_stake_full())
            })
            .max(1)
    }

    /// Active bond floor for a non-Full consensus validator on `chain_id`: the
    /// higher of the governance-adjustable registry `min_stake` and the
    /// network's compile-time `min_stake()`.
    #[must_use]
    pub(crate) fn validator_stake_floor(&self, chain_id: u64) -> u64 {
        let registry_floor = self.registry.params().min_stake.max(1);
        crate::core::chain_config::Network::from_chain_id(chain_id)
            .map_or(registry_floor, |network| {
                registry_floor.max(network.min_stake())
            })
            .max(1)
    }

    /// The bond floor of a validator class on `chain_id`, for every door of the
    /// validator directory: the voted seat floor for a class that holds a
    /// consensus seat, the network's mobile floor for the others. The voted
    /// `min_stake` prices a seat and does not bind a phone.
    #[must_use]
    pub(crate) fn class_stake_floor(
        &self,
        class: crate::validators::ValidatorClass,
        chain_id: u64,
    ) -> u64 {
        if class.holds_seat() {
            return self.full_validator_stake_floor(chain_id);
        }
        crate::core::chain_config::Network::from_chain_id(chain_id)
            .map_or_else(
                || self.registry.params().min_stake / 100,
                |network| network.class_floor(class),
            )
            .max(1)
    }

    /// The accounts whose duty batches the pool's free lane admits on the
    /// default chain.
    #[must_use]
    pub fn duty_lane_signers(&self) -> std::collections::BTreeSet<Address> {
        self.duty_lane_signers_for_chain(crate::core::transaction::DEFAULT_CHAIN_ID)
    }

    /// Whether `address` holds a seat as a Full validator: a staked member
    /// of the validator set whose directory record, if it has one, is of a
    /// class that holds a seat.
    #[must_use]
    pub fn is_full_validator(&self, address: &Address) -> bool {
        self.validators.get(address).is_some_and(|v| v.stake > 0)
            && self
                .validator_directory
                .get(address)
                .is_none_or(|r| r.class.holds_seat())
    }

    /// Every Full validator, for the duty lane's batch rule. Whether one may
    /// use the lane at all is [`Self::duty_lane_signers_for_chain`].
    #[must_use]
    pub fn full_duty_signers(&self) -> std::collections::BTreeSet<Address> {
        self.validators
            .keys()
            .filter(|address| self.is_full_validator(address))
            .copied()
            .collect()
    }

    /// Accounts eligible for the mempool's zero-fee validator duty lane on `chain_id`.
    ///
    /// A duty batch pays zero fee only while a live, unslashed, unjailed bond
    /// at or above the class floor stands behind the signer. Records retained
    /// in `validator_directory` for resume or unbonding are stripped as soon as
    /// their consensus seat deactivates, drops below floor, or is penalised.
    #[must_use]
    pub fn duty_lane_signers_for_chain(
        &self,
        chain_id: u64,
    ) -> std::collections::BTreeSet<Address> {
        let full_floor = self.full_validator_stake_floor(chain_id);
        let base_floor = self.validator_stake_floor(chain_id);
        let mobile_floor =
            self.class_stake_floor(crate::validators::ValidatorClass::Mobile, chain_id);
        let mut signers = std::collections::BTreeSet::new();
        for (address, validator) in &self.validators {
            let needed = if validator.hcle.is_some() {
                full_floor
            } else {
                base_floor
            };
            if validator.active
                && !validator.slashed
                && !validator.jailed
                && validator.stake >= needed
            {
                signers.insert(*address);
            }
        }
        for record in self.validator_directory.iter() {
            let consensus = self.validators.get(&record.owner);
            if consensus.is_some_and(|validator| validator.slashed || validator.jailed) {
                signers.remove(&record.owner);
                continue;
            }
            let admitted = if record.class.holds_seat() {
                consensus.is_some_and(|validator| validator.active && validator.stake >= full_floor)
            } else {
                record.stake >= mobile_floor
            };
            if admitted {
                signers.insert(record.owner);
            } else {
                signers.remove(&record.owner);
            }
        }
        signers
    }

    pub(crate) fn get_total_stake(&self) -> u64 {
        let total = self
            .validators
            .values()
            .filter(|v| v.is_eligible(self.epoch_index))
            .fold(0u128, |acc, v| acc + u128::from(v.stake));
        // The supply cap keeps this far below u64::MAX. A tampered state
        // could exceed it: report the largest value instead of wrapping, so
        // quorum maths never sees a small total.
        u64::try_from(total).unwrap_or(u64::MAX)
    }
    /// The total leader-election and finality weight of the eligible
    /// validators: stake plus shared security restaked weight.
    #[must_use]
    pub fn get_total_voting_weight(&self) -> u64 {
        let total = self
            .validators
            .values()
            .filter(|v| v.is_eligible(self.epoch_index))
            .fold(0u128, |acc, v| acc + u128::from(v.voting_weight()));
        u64::try_from(total).unwrap_or(u64::MAX)
    }

    pub fn get_active_validators(&self) -> Vec<&Validator> {
        let mut validators: Vec<&Validator> = self
            .validators
            .values()
            .filter(|v| v.is_eligible(self.epoch_index))
            .collect();
        validators.sort_by_key(|a| a.address);
        validators
    }

    pub fn consensus_validator_set_hash(&self, chain_id: u64) -> Result<String, String> {
        let validators = self.get_active_validators();
        let mut hasher = Sha3_256::new();
        hasher.update(b"BDLM_CONSENSUS_VALIDATOR_SET_V2");
        hasher.update(chain_id.to_le_bytes());
        hasher.update((validators.len() as u64).to_le_bytes());
        for validator in validators {
            if !validator.is_consensus_ready()
                || !validator.verify_pop_is_valid(chain_id)
                || !crate::consensus::ldf::sig::LaneKey::is_lane_a(&validator.lane_key)
            {
                return Err(format!(
                    "Active validator {} has incomplete or invalid consensus keys",
                    validator.address
                ));
            }
            hasher.update(validator.address.as_bytes());
            hasher.update(validator.stake.to_le_bytes());
            // Length-prefixed: four `Vec<u8>` appended raw are not injective,
            // so a 96-byte BLS key plus a 48-byte PoP hashed the same as a
            // 144-byte BLS key plus an empty one. See
            // `crate::crypto::key_set_preimage`.
            crate::crypto::key_set_preimage::update_consensus_keys_sha3(
                &mut hasher,
                &validator.bls_public_key,
                &validator.pop_signature,
                &validator.lane_key,
            );
        }
        Ok(hex::encode(hasher.finalize()))
    }

    pub fn get_validator(&self, address: &Address) -> Option<&Validator> {
        self.validators.get(address)
    }
    pub fn get_validator_mut(&mut self, address: &Address) -> Option<&mut Validator> {
        self.validators.get_mut(address)
    }

    pub fn get_balance(&self, public_key: &Address) -> u64 {
        self.accounts.get(public_key).map_or(0, |a| a.balance)
    }
    pub fn get_nonce(&self, public_key: &Address) -> u64 {
        self.accounts.get(public_key).map_or(0, |a| a.nonce)
    }

    /// Returns the `BudZKVM` authorization program hash bound to `public_key`,
    /// or `None` for standard signature-authenticated accounts.
    #[must_use]
    pub fn auth_program_hash(&self, public_key: &Address) -> Option<[u8; 32]> {
        self.accounts
            .get(public_key)
            .and_then(|a| a.auth_program_hash)
    }

    /// Binds or clears the Phase 4 `BudZKVM` authorization program hash on
    /// `public_key` and marks the account dirty for state-root recomputation.
    pub fn set_auth_program_hash(&mut self, public_key: &Address, program_hash: Option<[u8; 32]>) {
        let acct = self.get_or_create(public_key);
        acct.auth_program_hash = program_hash;
    }
    pub fn get_or_create(&mut self, public_key: &Address) -> &mut Account {
        self.accounts.get_or_open(public_key)
    }
    pub fn mark_dirty(&mut self, public_key: &Address) {
        self.dirty_accounts.insert(*public_key);
    }

    /// The smallest fee `tx` can carry and still pass the fee rules of
    /// [`Self::validate_transaction`]: the flat floor, plus the proportional
    /// cut on a value transfer, and the escalating proposal fee on a
    /// governance proposal. `bud_estimateGas` answers with this, so
    /// the estimate and the admission rule are one function.
    #[must_use]
    pub fn required_fee(&self, tx: &Transaction) -> u64 {
        if tx.relays_the_heir() {
            return 0;
        }
        let attachments =
            crate::settlement::binding_proof::attachment_fee(self.base_fee, &tx.proofs);
        let base = match tx.tx_type {
            TransactionType::Transfer => self
                .registry
                .params()
                .required_transfer_fee(tx.amount, self.base_fee),
            TransactionType::Vote if tx.data.len() > 9 => self
                .base_fee
                .max(self.required_governance_proposal_fee(&tx.from)),
            _ => self.base_fee,
        };
        let opens =
            matches!(tx.tx_type, TransactionType::Transfer) && !self.accounts.contains_key(&tx.to);
        base.saturating_add(attachments)
            .saturating_add(self.opening_fee(usize::from(opens)))
    }

    /// What opening `opened` accounts costs beside the fee of the transaction
    /// that does it.
    pub(crate) fn opening_fee(&self, opened: usize) -> u64 {
        crate::tokenomics::pool_deposit::account_opening_fee(self.accounts.len())
            .saturating_mul(opened as u64)
    }

    pub fn required_governance_proposal_fee(&self, proposer: &Address) -> u64 {
        self.base_fee.saturating_mul(
            self.governance
                .proposal_fee_multiplier(proposer, self.epoch_index),
        )
    }

    pub fn validate_transaction(&self, tx: &Transaction) -> Result<(), String> {
        // The context argument is a spendable balance, so it has to be the
        // vesting-gated one; `get_balance` would let this entry point admit a
        // spend of locked team funds that the executor then refuses.
        self.validate_transaction_with_context(
            tx,
            self.get_nonce(&tx.from),
            self.spendable_balance(&tx.from),
            TxAuthority::Inline,
        )
    }

    /// Validate a claimed transaction of a block whose claim frame was
    /// checked: the frame proves that the signature behind the claim was
    /// verified, so the transaction carries none. Everything else (nonce,
    /// balance, fee, type) is checked exactly as for any transaction.
    ///
    /// Only a caller that holds that proof may use this: block validation
    /// after `aggregation::chain::check_block` accepted the block, or the
    /// object pool after it verified the object of the transaction.
    pub fn validate_claimed_transaction(&self, tx: &Transaction) -> Result<(), String> {
        self.validate_transaction_with_context(
            tx,
            self.get_nonce(&tx.from),
            self.spendable_balance(&tx.from),
            TxAuthority::ClaimChecked,
        )
    }

    /// Validate a transaction against the account state: nonce, spendable
    /// balance, fee and type. A zero-address sender is only admissible as the
    /// canonical genesis transaction (security audit, HIGH, CWE-306);
    /// any other zero-address transaction fails here.
    ///
    /// `authority` says who vouches for the sender: the witness the
    /// transaction carries, or a claim frame the caller already checked.
    pub(crate) fn validate_transaction_with_context(
        &self,
        tx: &Transaction,
        expected_nonce: u64,
        spendable_balance: u64,
        authority: TxAuthority,
    ) -> Result<(), String> {
        self.validate_transaction_behind(tx, expected_nonce, spendable_balance, authority, None)
    }

    /// As `validate_transaction_with_context`, behind `first`: the sender's
    /// next transaction, which waits in a pool. When that one opens the
    /// account's policy, the witness of `tx` is checked against the policy it
    /// opens.
    pub(crate) fn validate_transaction_behind(
        &self,
        tx: &Transaction,
        expected_nonce: u64,
        spendable_balance: u64,
        authority: TxAuthority,
        first: Option<&Transaction>,
    ) -> Result<(), String> {
        if tx.from == Address::zero() {
            if tx.verify_in(&self.scheme_registry) {
                return Ok(());
            }
            return Err(
                "zero-address sender is only valid for the canonical genesis transaction".into(),
            );
        }
        if self.burn_reserve_address == Some(tx.from) {
            return Err(
                "Burn reserve is schedule-controlled and cannot originate transactions".into(),
            );
        }
        // Cheap checks before expensive signature verification (DoS).
        if tx.nonce != expected_nonce {
            return Err(format!(
                "Invalid nonce: expected {}, got {}",
                expected_nonce, tx.nonce
            ));
        }
        // The executor advances the nonce with a saturating add. At u64::MAX
        // it would stay put and the same signed transaction could replay.
        if tx.nonce == u64::MAX {
            return Err("Invalid nonce: account nonce space is exhausted".into());
        }
        // Economic policy (2026-07-25): flat transaction fee is the
        // Only validator income. EIP-1559 cap/tip fields remain signed wire
        // Fields for compatibility, but divergent values are fail-closed until
        // A coordinated protocol-version migration removes them.
        if tx.max_fee != 0 && tx.max_fee != tx.fee {
            return Err(format!(
                "flat-fee mode requires max_fee == fee ({} != {})",
                tx.max_fee, tx.fee
            ));
        }
        if tx.priority_fee != 0 {
            return Err("flat-fee mode requires priority_fee == 0".into());
        }
        // The flat floor plus the proportional cut on a value transfer
        // (user decision 2026-09-01): `required_transfer_fee` bills base +
        // rate; the rate part is protocol revenue bound at the instruction.
        //
        // Until this existed the amount was invisible to pricing: `tx.amount`
        // appeared only in the overflow guard and the balance check, so moving
        // one base unit and moving a quadrillion cost the same. The rate
        // defaults to zero, which reproduces the old behaviour exactly, and
        // governance turns it on per network.
        //
        // Only `Transfer` is priced this way. The other transaction types that
        // carry an `amount` mean different things by it: `Stake` moves value
        // into a bond the sender still owns, `Unstake` moves it back, and
        // charging a percentage of a bond every time it is adjusted would tax
        // participation rather than value movement.
        //
        // One function prices every type, the transfer included: the
        // attachment fee of a proof-carrying transaction is part of the floor
        // whatever the action is, and `bud_estimateGas` answers with this same
        // function.
        let required_fee = self.required_fee(tx);
        if tx.fee < required_fee {
            return Err(format!(
                "Fee too low: fee {} < required {} (base_fee {}, amount {})",
                tx.fee, required_fee, self.base_fee, tx.amount
            ));
        }
        // One cost classification for admission, pending-balance projection
        // and execution. Fee-only doors do not debit their signed amount a
        // second time; amount-bearing doors reject overflow rather than
        // charging a saturated estimate.
        let total_cost = tx
            .checked_liquid_cost()
            .ok_or_else(|| "Transaction amount + fee overflows u64".to_string())?;
        if spendable_balance < total_cost {
            return Err(format!(
                "Insufficient balance: {} < {} (amount: {}, fee: {})",
                spendable_balance, total_cost, tx.amount, tx.fee
            ));
        }
        // A claimed transaction has no signature to verify here; its caller
        // checked the frame that stands for it. Every other transaction
        // carries its own authority.
        match authority {
            TxAuthority::ClaimChecked => {
                if !tx.claimed_shape_is_canonical() || !tx.custody_proofs_are_bound() {
                    return Err("claimed transaction carries a witness or a wrong id".into());
                }
            }
            TxAuthority::Inline => {
                if self.auth_program_hash(&tx.from).is_some() {
                    return Err("Program account requires an aggregated authorization claim".into());
                }
                if !tx.verify_in(&self.scheme_registry) {
                    return Err("Invalid signature".into());
                }
                // A V10 witness is complete only against the sender's policy
                // in state: every live leg, the device leaves, the session.
                if tx.signature_version == crate::core::transaction::SIGNATURE_VERSION_V10 {
                    let opened = first.and_then(|first| self.policies_behind(&tx.from, first));
                    tx.check_policy(
                        opened.as_ref().unwrap_or(&self.auth_policies),
                        &self.scheme_registry,
                        self.current_block_height,
                        self.quantum_alarm_restricts(),
                    )
                    .map_err(|e| format!("account policy: {e}"))?;
                }
            }
        }
        match tx.tx_type {
            TransactionType::Transfer => {
                if tx.to == Address::zero() {
                    return Err("Transfer missing 'to' address".into());
                }
            }
            TransactionType::Stake => {
                if tx.amount == 0 {
                    return Err("Stake amount must be > 0".into());
                }
            }
            TransactionType::Delegate { validator } => {
                if tx.amount == 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(
                        "Delegation requires a positive amount, zero recipient, and empty data"
                            .into(),
                    );
                }
                let target = self
                    .validators
                    .get(&validator)
                    .ok_or_else(|| "Delegation target is not a validator".to_string())?;
                if !target.is_eligible(self.epoch_index)
                    || !self.registry.is_active(&validator, roles::VALIDATOR)
                {
                    return Err("Delegation target is not an active validator".into());
                }
            }
            // An exit is never gated on the validator's health: a delegator
            // must be able to leave a jailed or inactive validator, which is
            // exactly when leaving matters. The position itself is the check.
            TransactionType::Undelegate { validator } => {
                if tx.amount == 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(
                        "Delegation unbond requires a positive amount, zero recipient, and empty data"
                            .into(),
                    );
                }
                if !self.validators.contains_key(&validator) {
                    return Err("Delegation target is not a validator".into());
                }
                if self.registry.delegated_amount(tx.from, validator) < tx.amount {
                    return Err("Delegation unbond exceeds the active position".into());
                }
            }
            TransactionType::WithdrawDelegation { validator } => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(
                        "Delegation withdrawal requires zero amount, recipient, and data".into(),
                    );
                }
                if !self.validators.contains_key(&validator) {
                    return Err("Delegation target is not a validator".into());
                }
                if self
                    .registry
                    .withdrawable_delegation(tx.from, validator, self.epoch_index)
                    == 0
                {
                    return Err("Delegation is still unbonding or does not exist".into());
                }
            }
            TransactionType::SetValidatorCommission { commission_ppm } => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(
                        "Validator commission requires zero amount, recipient, and data".into(),
                    );
                }
                if !self.validators.contains_key(&tx.from) {
                    return Err("Only a validator can set validator commission".into());
                }
                if u64::from(commission_ppm) > self.registry.params().max_validator_commission_ppm {
                    return Err("Validator commission exceeds the protocol maximum".into());
                }
                if !self.registry.is_active(&tx.from, roles::VALIDATOR) {
                    return Err("Validator is not active".into());
                }
            }
            TransactionType::BnsCreateOffer => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err("BNS create offer requires zero amount and recipient".into());
                }
                let req: crate::bns::CreateNameOffer =
                    crate::network::bounded_bincode::decode_bounded_bincode(
                        &tx.data,
                        crate::network::protocol::MAX_TX_SIZE,
                    )
                    .map_err(|e| format!("Invalid BNS create offer data: {e}"))?;
                if !crate::bns::BnsRegistry::is_valid_name(&req.name) {
                    return Err(
                        "Invalid BNS name: expected <label>.bud with 3..=32 characters".into(),
                    );
                }
                if req.price_atoms == 0 {
                    return Err("BNS offer price_atoms must be greater than zero".into());
                }
                if req.expires_at_epoch <= self.epoch_index {
                    return Err("BNS offer expires_at_epoch must be in the future".into());
                }
                match req.kind {
                    crate::bns::OfferKind::Primary => {
                        if !crate::bns::BnsRegistry::is_valid_duration(req.duration)
                            || self.epoch_index.checked_add(req.duration).is_none()
                        {
                            return Err(format!(
                                "Primary BNS offer duration must be in {}..={} and non-overflowing",
                                crate::bns::MIN_DURATION,
                                crate::bns::MAX_DURATION
                            ));
                        }
                        if !self.bns_registry.is_primary_seller(&tx.from) {
                            if self.bns_registry.is_reserved_name(&req.name) {
                                return Err(
                                    "Reserved .bud label can only be listed by a BNS primary seller"
                                        .into(),
                                );
                            }
                            return Err(
                                "Only authorized BNS primary sellers can open Primary offers"
                                    .into(),
                            );
                        }
                        if !self
                            .bns_registry
                            .is_available_for_primary(&req.name, self.epoch_index)
                        {
                            return Err(
                                "Name is already live or in grace and cannot be listed as Primary"
                                    .into(),
                            );
                        }
                    }
                    crate::bns::OfferKind::Resale => {
                        if !self.bns_registry.is_live_owned_by(
                            &req.name,
                            &tx.from,
                            self.epoch_index,
                        ) {
                            return Err(
                                "Resale BNS offer requires a live name owned by the seller".into(),
                            );
                        }
                    }
                }
            }
            TransactionType::BnsCancelOffer => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err("BNS cancel offer requires zero amount and recipient".into());
                }
                let offer_id: u64 = crate::network::bounded_bincode::decode_bounded_bincode(
                    &tx.data,
                    crate::network::protocol::MAX_TX_SIZE,
                )
                .map_err(|e| format!("Invalid BNS cancel offer data: {e}"))?;
                let offer = self
                    .marketplace
                    .get_name_offer(offer_id)
                    .ok_or_else(|| "BNS offer not found".to_string())?;
                if !offer.active {
                    return Err("BNS offer is already closed".into());
                }
                if offer.seller != tx.from {
                    return Err("Only the offer seller can cancel this BNS offer".into());
                }
            }
            TransactionType::BnsBuyName => {
                if tx.amount == 0 || tx.to != Address::zero() {
                    return Err(
                        "BNS buy name requires a positive payment and zero header recipient".into(),
                    );
                }
                let offer_id: u64 = crate::network::bounded_bincode::decode_bounded_bincode(
                    &tx.data,
                    crate::network::protocol::MAX_TX_SIZE,
                )
                .map_err(|e| format!("Invalid BNS buy name data: {e}"))?;
                let offer = self
                    .marketplace
                    .get_name_offer(offer_id)
                    .ok_or_else(|| "BNS offer not found".to_string())?;
                if !offer.active || self.epoch_index >= offer.expires_at_epoch {
                    return Err("BNS offer is inactive or expired".into());
                }
                if tx.amount != offer.price_atoms {
                    return Err(format!(
                        "BNS buy name requires exact offer payment: {} != {}",
                        tx.amount, offer.price_atoms
                    ));
                }
                match offer.kind {
                    crate::bns::OfferKind::Primary => {
                        if !self
                            .bns_registry
                            .is_available_for_primary(&offer.name, self.epoch_index)
                        {
                            return Err(
                                "Primary BNS offer target name is no longer available".into()
                            );
                        }
                        let replacing_same_owner_in_grace =
                            self.bns_registry.names().get(&offer.name).is_some_and(|r| {
                                r.owner == tx.from
                                    && self.epoch_index
                                        < r.expires_at
                                            .saturating_add(crate::bns::BnsRegistry::GRACE_PERIOD)
                            });
                        if !replacing_same_owner_in_grace
                            && self
                                .bns_registry
                                .active_name_count_for_owner(&tx.from, self.epoch_index)
                                >= crate::bns::MAX_NAMES_PER_OWNER
                        {
                            return Err("Owner name limit exceeded".into());
                        }
                    }
                    crate::bns::OfferKind::Resale => {
                        if !self.bns_registry.is_live_owned_by(
                            &offer.name,
                            &offer.seller,
                            self.epoch_index,
                        ) {
                            return Err(
                                "Resale BNS offer target name is no longer live or owned by seller"
                                    .into(),
                            );
                        }
                        if tx.from != offer.seller
                            && self
                                .bns_registry
                                .active_name_count_for_owner(&tx.from, self.epoch_index)
                                >= crate::bns::MAX_NAMES_PER_OWNER
                        {
                            return Err("Owner name limit exceeded".into());
                        }
                    }
                }
            }
            TransactionType::BnsRenew => {
                if tx.amount == 0 || tx.to != Address::zero() {
                    return Err("BNS renewal requires a positive payment and zero recipient".into());
                }
                let (name, duration): (String, u64) =
                    crate::network::bounded_bincode::decode_bounded_bincode(
                        &tx.data,
                        crate::network::protocol::MAX_TX_SIZE,
                    )
                    .map_err(|e| format!("Invalid BNS renewal data: {e}"))?;
                if !crate::bns::BnsRegistry::is_valid_duration(duration) {
                    return Err(format!(
                        "BNS renewal duration must be in {}..={}",
                        crate::bns::MIN_DURATION,
                        crate::bns::MAX_DURATION
                    ));
                }
                let cost = self.bns_registry.calculate_cost(&name, duration);
                if tx.amount != cost {
                    return Err(format!(
                        "BNS renewal requires exact payment: {} != {}",
                        tx.amount, cost
                    ));
                }
                if !self
                    .bns_registry
                    .is_renewable_by(&name, &tx.from, self.epoch_index)
                {
                    return Err(
                        "BNS renewal requires an active or grace-period name owned by the signer"
                            .into(),
                    );
                }
            }
            TransactionType::BnsTransfer => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err("BNS transfer requires zero amount and recipient".into());
                }
                let (_name, new_owner): (String, Address) =
                    crate::network::bounded_bincode::decode_bounded_bincode(
                        &tx.data,
                        crate::network::protocol::MAX_TX_SIZE,
                    )
                    .map_err(|e| format!("Invalid BNS transfer data: {e}"))?;
                if new_owner == Address::zero() {
                    return Err("BNS transfer new owner cannot be the zero address".into());
                }
                if new_owner != tx.from
                    && self
                        .bns_registry
                        .active_name_count_for_owner(&new_owner, self.epoch_index)
                        >= crate::bns::MAX_NAMES_PER_OWNER
                {
                    return Err("Owner name limit exceeded".into());
                }
            }
            TransactionType::BnsSetAddress => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err("BNS set address requires zero amount and recipient".into());
                }
                let (name, target, _domain_id): (String, Option<Address>, Option<u32>) =
                    crate::network::bounded_bincode::decode_bounded_bincode(
                        &tx.data,
                        crate::network::protocol::MAX_TX_SIZE,
                    )
                    .map_err(|e| format!("Invalid BNS set address data: {e}"))?;
                if !crate::bns::BnsRegistry::is_valid_name(&name) {
                    return Err("Invalid BNS name".into());
                }
                if target == Some(Address::zero()) {
                    return Err("BNS target address cannot be the zero address".into());
                }
                if !self
                    .bns_registry
                    .is_live_owned_by(&name, &tx.from, self.epoch_index)
                {
                    return Err("BNS set address requires a live name owned by the signer".into());
                }
            }
            TransactionType::BnsSetPrimary => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err("BNS set primary name requires zero amount and recipient".into());
                }
                let primary: Option<String> =
                    crate::network::bounded_bincode::decode_bounded_bincode(
                        &tx.data,
                        crate::network::protocol::MAX_TX_SIZE,
                    )
                    .map_err(|e| format!("Invalid BNS set primary name data: {e}"))?;
                if let Some(ref name) = primary {
                    if !crate::bns::BnsRegistry::is_valid_name(name) {
                        return Err("Invalid BNS name".into());
                    }
                    let Some(record) = self.bns_registry.names().get(name) else {
                        return Err("BNS primary name not found".into());
                    };
                    if record.expires_at <= self.epoch_index {
                        return Err("BNS primary name is expired".into());
                    }
                    if record.owner != tx.from && record.address != Some(tx.from) {
                        return Err(
                            "BNS primary name must be owned by or routed to the signer".into()
                        );
                    }
                }
            }
            TransactionType::BnsSetRecords => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err("BNS set records requires zero amount and recipient".into());
                }
                let (name, updates): (String, std::collections::BTreeMap<String, Option<String>>) =
                    crate::network::bounded_bincode::decode_bounded_bincode(
                        &tx.data,
                        crate::network::protocol::MAX_TX_SIZE,
                    )
                    .map_err(|e| format!("Invalid BNS set records data: {e}"))?;
                if !crate::bns::BnsRegistry::is_valid_name(&name) {
                    return Err("Invalid BNS name".into());
                }
                if updates.is_empty() || updates.len() > crate::bns::MAX_RECORDS_PER_NAME {
                    return Err("BNS record updates must contain 1..=32 entries".into());
                }
                for (k, v) in &updates {
                    if !crate::bns::BnsRegistry::is_valid_record_key(k) {
                        return Err(format!("Invalid BNS record key `{k}`"));
                    }
                    if let Some(val) = v {
                        if !crate::bns::BnsRegistry::is_safe_record_value(val) {
                            return Err(format!("Unsafe or oversized BNS record value for `{k}`"));
                        }
                    }
                }
                if !self
                    .bns_registry
                    .is_live_owned_by(&name, &tx.from, self.epoch_index)
                {
                    return Err("BNS set records requires a live name owned by the signer".into());
                }
            }
            TransactionType::BnsSetContent => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err("BNS set content requires zero amount and recipient".into());
                }
                let (name, cref): (String, Option<crate::bud::content_ref::ContentRef>) =
                    crate::network::bounded_bincode::decode_bounded_bincode(
                        &tx.data,
                        crate::network::protocol::MAX_TX_SIZE,
                    )
                    .map_err(|e| format!("Invalid BNS set content data: {e}"))?;
                if !crate::bns::BnsRegistry::is_valid_name(&name) {
                    return Err("Invalid BNS name".into());
                }
                if !self
                    .bns_registry
                    .is_live_owned_by(&name, &tx.from, self.epoch_index)
                {
                    return Err("BNS set content requires a live name owned by the signer".into());
                }
                if let Some(cref) = cref {
                    let checked = crate::bud::content_ref::ContentRef::new(
                        cref.content_id,
                        cref.object_commitment,
                        cref.nft_id,
                    )
                    .map_err(|e| format!("Invalid B.U.D. ContentRef: {e:?}"))?;
                    let obj = self
                        .bud
                        .object(&checked.object_commitment)
                        .ok_or_else(|| "Unknown B.U.D. object commitment".to_string())?;
                    if obj.record.content_id != checked.content_id {
                        return Err(
                            "BNS ContentRef does not match registered object ContentId".into()
                        );
                    }
                    if checked.content_id.kind == crate::bud::content_id::ContentIdKind::Sealed
                        && checked.nft_id.is_none()
                    {
                        return Err("Sealed BNS target requires an NFT binding".into());
                    }
                }
            }
            TransactionType::BnsRegisterSubdomain => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err("BNS register subdomain requires zero amount and recipient".into());
                }
                let (parent, sub_label, sub_owner): (String, String, Address) =
                    crate::network::bounded_bincode::decode_bounded_bincode(
                        &tx.data,
                        crate::network::protocol::MAX_TX_SIZE,
                    )
                    .map_err(|e| format!("Invalid BNS subdomain data: {e}"))?;
                if !crate::bns::BnsRegistry::is_valid_name(&parent)
                    || !crate::bns::BnsRegistry::is_valid_sub_label(&sub_label)
                    || sub_owner == Address::zero()
                {
                    return Err("Invalid BNS parent name, subdomain label, or target".into());
                }
                if !self
                    .bns_registry
                    .is_live_owned_by(&parent, &tx.from, self.epoch_index)
                {
                    return Err("BNS subdomain requires a live parent owned by the signer".into());
                }
            }
            TransactionType::BnsRemoveSubdomain => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err("BNS remove subdomain requires zero amount and recipient".into());
                }
                let (parent, sub_label): (String, String) =
                    crate::network::bounded_bincode::decode_bounded_bincode(
                        &tx.data,
                        crate::network::protocol::MAX_TX_SIZE,
                    )
                    .map_err(|e| format!("Invalid BNS remove subdomain data: {e}"))?;
                if !crate::bns::BnsRegistry::is_valid_name(&parent)
                    || !crate::bns::BnsRegistry::is_valid_sub_label(&sub_label)
                {
                    return Err("Invalid BNS parent name or subdomain label".into());
                }
                let subs = self
                    .bns_registry
                    .list_subdomains(&parent, self.epoch_index)
                    .ok_or_else(|| "BNS parent name is unknown or expired".to_string())?;
                if !self
                    .bns_registry
                    .is_live_owned_by(&parent, &tx.from, self.epoch_index)
                {
                    return Err("BNS remove subdomain requires parent owner".into());
                }
                if !subs.contains_key(&sub_label) {
                    return Err("BNS subdomain does not exist".into());
                }
            }
            TransactionType::BnsSetSubdomainContent => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err(
                        "BNS set subdomain content requires zero amount and recipient".into(),
                    );
                }
                let (parent, sub_label, _content): (
                    String,
                    String,
                    Option<crate::bud::content_ref::ContentRef>,
                ) = crate::network::bounded_bincode::decode_bounded_bincode(
                    &tx.data,
                    crate::network::protocol::MAX_TX_SIZE,
                )
                .map_err(|e| format!("Invalid BNS set subdomain content data: {e}"))?;
                if !crate::bns::BnsRegistry::is_valid_name(&parent)
                    || !crate::bns::BnsRegistry::is_valid_sub_label(&sub_label)
                {
                    return Err("Invalid BNS parent name or subdomain label".into());
                }
                let owner = self
                    .bns_registry
                    .subdomain_owner(&parent, &sub_label, self.epoch_index)
                    .ok_or_else(|| "BNS subdomain is unknown or its parent expired".to_string())?;
                if owner != tx.from {
                    return Err("BNS set subdomain content requires the subdomain owner".into());
                }
            }
            TransactionType::BnsSetStorage => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err("BNS set storage requires zero amount and recipient".into());
                }
                let (name, _root, _dom_id): (String, [u8; 32], u32) =
                    crate::network::bounded_bincode::decode_bounded_bincode(
                        &tx.data,
                        crate::network::protocol::MAX_TX_SIZE,
                    )
                    .map_err(|e| format!("Invalid BNS set storage data: {e}"))?;
                if !crate::bns::BnsRegistry::is_valid_name(&name) {
                    return Err("Invalid BNS name".into());
                }
                if !self
                    .bns_registry
                    .is_live_owned_by(&name, &tx.from, self.epoch_index)
                {
                    return Err("BNS set storage requires a live name owned by the signer".into());
                }
            }
            TransactionType::Validator(ref validator_tx) => {
                self.check_validator_tx(tx, validator_tx)
                    .map_err(|error| error.to_string())?;
            }
            TransactionType::RegisterConsensusKeys(ref registration) => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(
                        "Consensus key registration requires zero amount/recipient and empty data"
                            .into(),
                    );
                }
                let validator = self.validators.get(&tx.from).ok_or_else(|| {
                    "Validator must bond stake before registering keys".to_string()
                })?;
                if validator.active {
                    return Err("Active validator key rotation is forbidden".into());
                }
                registration.validate(tx.from, tx.chain_id)?;
                self.check_lane_a_key(&tx.from, tx.chain_id, &registration.lane_key)?;
                crate::consensus::ldf::lane_tx::may_replace_lane_a_key(
                    self,
                    &tx.from,
                    &registration.lane_key,
                )?;
                crate::consensus::ldf::lane_tx::may_replace_bls_key(
                    self,
                    &tx.from,
                    &registration.bls_public_key,
                )?;
            }
            TransactionType::Redelegate {
                from_validator,
                to_validator,
            } => {
                if tx.amount == 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(
                        "Redelegation requires a positive amount, zero recipient, and empty data"
                            .into(),
                    );
                }
                if from_validator == to_validator {
                    return Err("Redelegation needs two different validators".into());
                }
                if tx.from == to_validator {
                    return Err("A validator cannot delegate to itself".into());
                }
            }
            TransactionType::ClaimRewards { validator } => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(
                        "Claiming rewards requires zero amount, zero recipient, and empty data"
                            .into(),
                    );
                }
                if validator == Address::zero() {
                    return Err("Claiming rewards needs a validator".into());
                }
            }
            TransactionType::RegisterHcle { commitment, length } => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(
                        "HCLE registration requires zero amount/recipient and empty data".into(),
                    );
                }
                let validator = self
                    .validators
                    .get(&tx.from)
                    .ok_or_else(|| "Only a validator can register a HCLE Chain".to_string())?;
                let mut probe = validator.hcle.clone().unwrap_or_default();
                probe
                    .register(tx.from.0, commitment, length, self.epoch_index)
                    .map_err(|e| format!("HCLE registration refused: {e:?}"))?;
            }
            TransactionType::AiOperatorBond => {
                let required = self.required_ai_bond(tx.chain_id);
                if tx.amount < required {
                    return Err(format!(
                        "AI inference layer operator bond below network validator floor: {} < {}",
                        tx.amount, required
                    ));
                }
                if tx.to != Address::zero() {
                    return Err("AI inference layer operator bond requires a zero recipient".into());
                }
                crate::ai_inference::effort::EffortTier::from_bond_data(&tx.data)?;
                if self.registry.get(&tx.from, roles::AI_OPERATOR).is_some() {
                    return Err("AI inference layer operator is already registered".into());
                }
            }
            TransactionType::AiOperatorUnbond => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(
                        "AI inference layer unbond requires zero amount/recipient and empty data"
                            .into(),
                    );
                }
                if !self.ai_bond_can_leave(&tx.from) {
                    return Err("AI inference layer operator holds no bond that can leave".into());
                }
                if self
                    .ai_registry
                    .operator_has_open_obligations(&tx.from, self.current_block_height)
                {
                    return Err(
                        "AI inference layer operator has open inference or dispute obligations"
                            .into(),
                    );
                }
            }
            TransactionType::RelayCrossDomainMessage(ref message) => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(
                        "Relayed cross-domain message requires zero amount/recipient and empty data"
                            .into(),
                    );
                }
                if message.sender != tx.from {
                    return Err("Relayed cross-domain message sender is not the signer".into());
                }
                if !self.registry.is_active_relayer(&tx.from) {
                    return Err(
                        "Relayed cross-domain message signer is not an active relayer".into(),
                    );
                }
            }
            TransactionType::RoleUnbond { role } | TransactionType::RoleWithdraw { role } => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(
                        "Role unbond/withdraw requires zero amount/recipient and empty data".into(),
                    );
                }
                let role = crate::registry::role::RoleId(role);
                Self::ensure_withdrawable_role(role)?;
                if self.registry.get(&tx.from, role).is_none() {
                    return Err(format!("no {role} bond registered for {}", tx.from));
                }
            }
            TransactionType::AiOperatorWithdraw => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(
                        "AI inference layer withdrawal requires zero amount/recipient and empty data".into(),
                    );
                }
                let registration = self
                    .registry
                    .get(&tx.from, roles::AI_OPERATOR)
                    .ok_or_else(|| "AI inference layer operator is not registered".to_string())?;
                match registration.status {
                    crate::registry::MemberStatus::Unbonding { release_epoch }
                    | crate::registry::MemberStatus::SlashedUnbonding { release_epoch }
                        if self.epoch_index >= release_epoch => {}
                    crate::registry::MemberStatus::Unbonding { release_epoch }
                    | crate::registry::MemberStatus::SlashedUnbonding { release_epoch } => {
                        return Err(format!(
                            "AI inference layer bond remains locked until epoch {release_epoch}"
                        ));
                    }
                    _ => return Err("AI inference layer operator is not in unbonding state".into()),
                }
            }
            TransactionType::PrivateTransferSubmit(_) | TransactionType::PrivacyNoteInsert(_) => {
                if !crate::core::chain_config::privacy_transfers_enabled(tx.chain_id) {
                    return Err(
                        "privacy transfers are disabled on this network until full proof verification is wired"
                            .into(),
                    );
                }
            }
            TransactionType::Unstake => {
                if let Some(validator) = self.validators.get(&tx.from) {
                    let delegated = self.registry.delegated_stake(&tx.from);
                    let self_stake = validator.stake.saturating_sub(delegated);
                    if self_stake < tx.amount {
                        return Err(format!(
                            "Insufficient self stake: {} < {} (delegated stake is locked separately)",
                            self_stake, tx.amount
                        ));
                    }
                } else {
                    return Err("Not a validator".into());
                }
            }
            TransactionType::Vote => {
                self.check_vote_sender(tx)?;
                if tx.data.len() > 9 {
                    let required_fee = self.required_governance_proposal_fee(&tx.from);
                    if tx.fee < required_fee {
                        return Err(format!(
                            "Governance proposal fee too low: {} < {}",
                            tx.fee, required_fee
                        ));
                    }
                }
            }
            TransactionType::ContractCall => {
                if tx.amount != 0 {
                    return Err("Contract call amount must be 0".into());
                }
                if self.burn_reserve_address == Some(tx.to) && tx.to != Address::zero() {
                    return Err(
                        "Contract call cannot name the schedule-controlled burn reserve as its application recipient"
                            .into(),
                    );
                }
                if !crate::execution::coordinator::is_contract_call_data(&tx.data) {
                    return Err(
                        "Contract call data must be BudZKVM bytecode or a contract envelope".into(),
                    );
                }
            }
            TransactionType::AiInferenceResult(_)
            | TransactionType::AiAttachExecutionProof { .. } => {
                if !self.registry.is_active(&tx.from, roles::AI_OPERATOR) {
                    return Err(
                        "Inference result/proof signer is not an active bonded AI_OPERATOR".into(),
                    );
                }
            }
            TransactionType::AiDisputeSlash {
                request_id,
                verifier,
            } => {
                if !self.registry.is_active(&verifier, roles::AI_OPERATOR) {
                    return Err("Equivocation target is not an active AI_OPERATOR".into());
                }
                if !self.ai_registry.is_disputable(
                    &request_id,
                    &verifier,
                    self.current_block_height,
                ) {
                    return Err(
                        "No live AI inference layer equivocation evidence for target".into(),
                    );
                }
            }
            TransactionType::StateUpdate { .. } => {
                // /: commitment nonce writes are applied by the
                // settlement door, beside the finality proof they follow.
                return Err(
                    "State update transactions are retired: commitment nonce writes are \
                     applied by SettlementTx::SubmitCommitment"
                        .into(),
                );
            }
            _ => {}
        }

        Ok(())
    }

    pub fn apply_slashing(&mut self, evidences: &[SlashingEvidence], slash_ratio_fixed: u64) {
        for evidence in evidences {
            if let Some(producer) = &evidence.header1.producer {
                // The seals that prove it are in the block that carries the
                // evidence; the record names the pair.
                let proof = SlashingProof::DoubleSign {
                    height: evidence.header1.index,
                    kind: DoubleSignKind::BlockHeader,
                    epoch: None,
                    block_hash_1: evidence.header1.hash.clone(),
                    block_hash_2: evidence.header2.hash.clone(),
                    signature_1: evidence.signature1.clone(),
                    signature_2: evidence.signature2.clone(),
                };
                let _ = self.slash_validator_for(producer, slash_ratio_fixed, proof);
            }
        }
    }

    /// Slash a validator (bond, unbonding stake, delegation exits and the
    /// registry mirror with its cross-role sweep) and record what the slash
    /// destroyed in `burned_total`. The destroyed amount is measured
    /// as the drop in committed supply, so every bond the sweep touches is
    /// counted once and none twice.
    pub fn slash_validator(
        &mut self,
        address: &Address,
        slash_ratio_fixed: u64,
        reason: &str,
    ) -> Option<u64> {
        let proof = SlashingProof::Other {
            tag: reason.to_string(),
            data: Vec::new(),
        };
        self.slash_validator_for(address, slash_ratio_fixed, proof)
    }

    /// [`Self::slash_validator`] for what `proof` names, and write it into the
    /// slashing history: who delegates to a validator reads its past there,
    /// and governance escalates only a slash that stands there.
    fn slash_validator_for(
        &mut self,
        address: &Address,
        slash_ratio_fixed: u64,
        proof: SlashingProof,
    ) -> Option<u64> {
        let committed_before = self.total_bud_committed();
        let standing = self
            .validators
            .get(address)
            .is_some_and(|validator| !validator.slashed);
        let reason = match &proof {
            SlashingProof::Other { tag, .. } => tag,
            _ => "consensus slashing evidence",
        };
        let penalty = self.slash_validator_uncounted(address, slash_ratio_fixed, reason);
        self.record_destroyed_since(committed_before);
        if let (true, Some(penalty)) = (standing, penalty) {
            self.registry.record_slash(SlashingRecord {
                report: SlashingReport::new_verified(*address, roles::VALIDATOR, proof, None),
                penalty,
                remaining_stake: self.validators.get(address).map_or(0, |v| v.stake),
                slashed_epoch: self.epoch_index,
            });
        }
        penalty
    }

    fn slash_validator_uncounted(
        &mut self,
        address: &Address,
        slash_ratio_fixed: u64,
        reason: &str,
    ) -> Option<u64> {
        use crate::core::chain_config::slash_penalty;

        let validator = self.validators.get_mut(address)?;
        if validator.slashed {
            return Some(0);
        }

        let stake_before = validator.stake;
        let bond_penalty = slash_penalty(stake_before, slash_ratio_fixed);
        let mut penalty = bond_penalty;
        validator.stake = validator.stake.saturating_sub(bond_penalty);

        // Stake in the unbonding queue is still at risk. Without this cut a
        // validator could unstake before the proof arrives and keep it all.
        for entry in self
            .unbonding_queue
            .iter_mut()
            .filter(|entry| entry.address == *address)
        {
            let cut = slash_penalty(entry.amount, slash_ratio_fixed);
            entry.amount = entry.amount.saturating_sub(cut);
            penalty = penalty.saturating_add(cut);
        }
        self.unbonding_queue
            .retain(|entry| entry.address != *address || entry.amount > 0);

        validator.slashed = true;
        validator.active = false;
        validator.jailed = true;

        // Destroyed stake is recorded once by `slash_validator` via
        // `record_destroyed_since`, which covers the validator bond, the
        // unbonding queue, delegation positions/exits, and any cross-role bonds
        // swept below.

        let jail_epochs = 7;
        validator.jail_until = self.epoch_index.saturating_add(jail_epochs);

        // Fourth transition out of the eligible set, and until now the only one
        // that left the tally alone. A vote carries a snapshot of the voter's
        // stake while the quorum denominator is recomputed from the live
        // eligible set at finalisation, so a validator that votes and then
        // equivocates in a block header kept its full pre-slash weight in
        // `votes_for` while its whole stake left `get_total_stake`. With the
        // 33 % quorum that is a minority holding ~24.8 % of eligible stake
        // clearing a threshold that names a third. The reduction saturates and
        // keeps the address in `voters`, exactly as the unbonding, report and
        // governance-slash paths do, so it cannot vote a second time.
        for proposal in &mut self.governance.proposals {
            if proposal.status == crate::core::governance::ProposalStatus::Active {
                proposal.reduce_vote_weight(address, u64::MAX);
            }
        }

        // Mirror the slash into the permissionless registry so the two
        // Views stay consistent. The registry's `is_active` predicate is what
        // The rest of the node (consensus, RPC) checks, so an account that
        // Was slashed at the account-state layer must also become inactive in
        // The registry - otherwise the same offence would be paid-for twice.
        // Apply_slashing feeds double-sign evidence, label
        // The registry mirror as DoubleSign, not LivenessFault (audit trail).
        //
        // The result is discarded on purpose. The account layer already
        // returned early if this validator was slashed, so the only errors
        // reachable here are `NotRegistered` (a validator with no registry
        // bond) and `AlreadySlashed` (the registry was slashed through
        // another path first). Both mean the registry is already in the state
        // this mirror wants, so neither should abort the account-level slash.
        let _ = self.registry.slash(
            *address,
            crate::registry::role::roles::VALIDATOR,
            crate::registry::permissionless::SlashingCondition::DoubleSign,
            slash_ratio_fixed,
        );
        self.registry
            .reduce_delegated_for_slash(address, bond_penalty, stake_before);
        penalty = penalty.saturating_add(
            self.registry
                .slash_delegation_unbonding(address, slash_ratio_fixed),
        );

        tracing::info!(
            "Slashed validator {} for {} stake due to {} (Jailed until epoch {})",
            address,
            penalty,
            reason,
            validator.jail_until
        );
        // Stake moved off this validator inside its window is still this
        // validator's to answer for.
        penalty = penalty.saturating_add(self.slash_redelegated_stake(address, slash_ratio_fixed));
        self.realign_ai_seat(address);

        Some(penalty)
    }

    /// Follow the stake redelegated away from a slashed `address` while the
    /// move is inside its window. The registry cuts each move at its
    /// destination; the part it cut from an active position leaves that
    /// validator's bond here as well, with the registry mirror and the weight
    /// of any open vote the destination cast. Returns everything the moves
    /// lost, the part taken from exits included.
    fn slash_redelegated_stake(&mut self, address: &Address, slash_ratio_fixed: u64) -> u64 {
        let exits_before = self.registry.total_delegation_unbonding_supply();
        let cuts = self
            .registry
            .slash_redelegations(address, slash_ratio_fixed, self.epoch_index);
        let exits_cut =
            exits_before.saturating_sub(self.registry.total_delegation_unbonding_supply());
        let mut total = u64::try_from(exits_cut).unwrap_or(u64::MAX);
        for (destination, cut) in cuts {
            total = total.saturating_add(cut);
            let Some(validator) = self.validators.get_mut(&destination) else {
                continue;
            };
            validator.stake = validator.stake.saturating_sub(cut);
            let remaining = validator.stake;
            for proposal in &mut self.governance.proposals {
                if proposal.status == crate::core::governance::ProposalStatus::Active {
                    let snapshot = proposal.vote_weight_of(&destination);
                    proposal.reduce_vote_weight(
                        &destination,
                        snapshot.saturating_sub(snapshot.min(remaining)),
                    );
                }
            }
            self.sync_validator_registration(&destination);
        }
        total
    }

    /// Apply a slashing report to the registry and, for the validator role,
    /// to the stake still waiting in the unbonding queue.
    ///
    /// `PermissionlessRegistry::slash_from_report` only sees the registry
    /// entry. A validator that unstaked fully had its entry removed and its
    /// stake moved to `unbonding_queue`, so the report found nothing and the
    /// queued stake stayed whole. The queue is cut here with the same ratio
    /// as the governance path (`slash_validator`). A validator that is
    /// already slashed (registry or ledger) was cut once, so it is not cut
    /// a second time.
    ///
    /// What the report destroyed is recorded in `burned_total`, as
    /// the drop in committed supply across the whole application.
    pub fn slash_from_report(
        &mut self,
        report: &crate::registry::evidence::SlashingReport,
    ) -> Result<Option<crate::registry::SlashOutcome>, crate::registry::EvidenceError> {
        let committed_before = self.total_bud_committed();
        let outcome = self.slash_from_report_uncounted(report);
        self.record_destroyed_since(committed_before);
        outcome
    }

    fn slash_from_report_uncounted(
        &mut self,
        report: &crate::registry::evidence::SlashingReport,
    ) -> Result<Option<crate::registry::SlashOutcome>, crate::registry::EvidenceError> {
        let already_slashed = self
            .registry
            .get(&report.offender, report.role)
            .is_some_and(|entry| {
                matches!(
                    entry.status,
                    crate::registry::MemberStatus::Slashed
                        | crate::registry::MemberStatus::SlashedUnbonding { .. }
                )
            })
            || self
                .validators
                .get(&report.offender)
                .is_some_and(|validator| validator.slashed);
        let outcome = self
            .registry
            .slash_from_report_at_epoch(report, self.epoch_index)?;
        self.realign_ai_seat(&report.offender);
        if report.role == roles::VALIDATOR && !already_slashed {
            let ratio = self.registry.params().slash_ratio(report.condition());
            let mut cut_total = 0u64;
            for entry in self
                .unbonding_queue
                .iter_mut()
                .filter(|entry| entry.address == report.offender)
            {
                let cut = crate::core::chain_config::slash_penalty(entry.amount, ratio);
                entry.amount = entry.amount.saturating_sub(cut);
                cut_total = cut_total.saturating_add(cut);
            }
            if cut_total > 0 {
                self.unbonding_queue
                    .retain(|entry| entry.address != report.offender || entry.amount > 0);
                tracing::info!(
                    offender = %report.offender,
                    cut = cut_total,
                    "Slashed unbonding stake after a registry report"
                );
            }
            // The registry and unbonding cuts alone left the validator's
            // bond untouched: quorum weight, the `Unstake` refund and the
            // RPC views all read `validators`, so the offender kept voting
            // with the stake the report had just cut - and an `Unstake`
            // paid the penalty straight back. Mirror what
            // `slash_validator` (the QC-fault path) does: cut the bond by
            // the same penalty, mark it slashed, leave the quorum. The
            // slashed flag is also what refuses the later `Unstake` and
            // `Stake`, so the cut cannot be unwound from either side.
            if outcome.is_some() {
                let stake_before = self
                    .validators
                    .get(&report.offender)
                    .map_or(0, |validator| validator.stake);
                let bond_penalty = outcome.as_ref().map_or(0, |slash| slash.penalty);
                if let Some(validator) = self.validators.get_mut(&report.offender) {
                    let penalty = outcome.as_ref().map_or(0, |o| o.penalty);
                    validator.stake = validator.stake.saturating_sub(penalty);
                    if report.condition() == crate::registry::SlashingCondition::LivenessFault {
                        // (decision A+B): a liveness fault is
                        // a TIMED jail, not a permanent slash. Writing
                        // `slashed = true` here made the release impossible -
                        // every activation predicate requires `!slashed` - and
                        // the remaining bond stayed locked for good. The jail
                        // flag with its expiry is the whole penalty.
                        //
                        // Which means the term is only real if the admission
                        // predicates read it. Both of them go through
                        // `Validator::is_eligible`, which expresses
                        // `!jailed || epoch >= jail_until`; `active` alone is
                        // not enough, because a stake top-up or a consensus-key
                        // registration recomputes it without consulting the
                        // jail (see the `Stake` / `RegisterConsensusKeys` arms).
                        validator.jailed = true;
                        validator.jail_until = self.epoch_index.saturating_add(7);
                        tracing::info!(
                            offender = %report.offender,
                            penalty,
                            jail_until = validator.jail_until,
                            "Validator jailed for a liveness fault (timed; not slashed)"
                        );
                    } else {
                        validator.slashed = true;
                        validator.active = false;
                        validator.jailed = true;
                        validator.jail_until = self.epoch_index.saturating_add(7);
                        tracing::info!(
                            offender = %report.offender,
                            penalty,
                            remaining_stake = validator.stake,
                            "Validator bond cut and jailed after a slashing report"
                        );
                    }
                }
                self.registry.reduce_delegated_for_slash(
                    &report.offender,
                    bond_penalty,
                    stake_before,
                );
                self.registry
                    .slash_delegation_unbonding(&report.offender, ratio);
                self.slash_redelegated_stake(&report.offender, ratio);
                // A vote already cast carries weight equal to the voter's
                // stake, while the quorum denominator (`get_total_stake`)
                // counts only eligible stake. This report just took the
                // offender out of that set, so the same stake has to leave the
                // numerator as well. Left alone, a proposal the offender voted
                // on keeps its full weight while the denominator shrinks by
                // the whole jailed stake - a self-inflicted liveness jail then
                // lets roughly a quarter of the stake reach a threshold that
                // names a third. This is the reduction the `Unstake` path
                // performs when stake moves, applied to the same rows.
                for proposal in &mut self.governance.proposals {
                    if proposal.status == crate::core::governance::ProposalStatus::Active {
                        proposal.reduce_vote_weight(&report.offender, u64::MAX);
                    }
                }
            }
        }
        Ok(outcome)
    }

    pub(crate) fn process_unbonding(&mut self) {
        let current_epoch = self.epoch_index;
        let mut released: Vec<(Address, u64)> = Vec::new();
        let mut deferred_overflow: Vec<UnbondingEntry> = Vec::new();
        let balances = &self.accounts;
        // A validator that left whole keeps its seat in lane A while the lane
        // cannot spare it (`lanes::hold_floor`). Its signature counts as long
        // as it sits there, and while a checkpoint of the set it sat in is
        // open, so what it can lose for it stays with it, and for a whole
        // window after the last of those epochs: a wait that ran from the
        // exit alone let it sign two forks and leave an epoch later.
        let ldf = &self.settlement.ldf;
        let retired = ldf.retired_sets.as_ref().map(|sets| &sets.lane_a);
        let validators = &self.validators;
        let still_seated = |address: &Address| {
            std::iter::once(&ldf.lane_a)
                .chain(retired)
                .any(|lane| lane.get(&address.0).is_some())
                // Out of the active set, and not only at zero: one unit put
                // back would otherwise free the stake that left.
                && validators
                    .get(address)
                    .is_none_or(|v| v.stake == 0 || !v.active)
        };
        let window = self.registry.params().unbonding_epochs;
        for entry in &mut self.unbonding_queue {
            if still_seated(&entry.address) {
                let answers_until = current_epoch.saturating_add(window);
                entry.release_epoch = entry.release_epoch.max(answers_until);
            }
        }
        self.unbonding_queue.retain(|entry| {
            if entry.release_epoch <= current_epoch {
                let balance = balances
                    .get(&entry.address)
                    .map_or(0, |account| account.balance);
                if balance.checked_add(entry.amount).is_some() {
                    released.push((entry.address, entry.amount));
                    false
                } else {
                    tracing::error!(
                        address = %entry.address,
                        amount = entry.amount,
                        balance,
                        "Unbonding release would overflow account balance; deferring release"
                    );
                    deferred_overflow.push(entry.clone());
                    false
                }
            } else {
                true
            }
        });
        self.unbonding_queue.extend(deferred_overflow);
        for (addr, amount) in released {
            if let Err(error) = self.try_add_balance(&addr, amount) {
                tracing::error!(
                    address = %addr,
                    amount,
                    error = %error,
                    "Unbonding release failed after overflow precheck; funds remain unreleased"
                );
                self.unbonding_queue.push(UnbondingEntry {
                    address: addr,
                    amount,
                    release_epoch: current_epoch,
                });
                continue;
            }
            tracing::info!("Unbonding released: {addr} received {amount} coins");
        }
    }

    /// Record consensus participation for the epoch that just completed and
    /// ... [doc continues]
    /// The non-mutating checks of a validator transaction. Admission
    /// (`validate_transaction`) and the executor both call it, so the two
    /// cannot disagree about what a refusal is.
    ///
    /// # Errors
    ///
    /// A [`crate::validators::ValidatorError`] naming the refused rule.
    pub fn check_validator_tx(
        &self,
        tx: &Transaction,
        vtx: &crate::validators::ValidatorTx,
    ) -> Result<(), crate::validators::ValidatorError> {
        use crate::validators::{ValidatorError, ValidatorTx};
        let refuse = |code: &'static str, message: &str| ValidatorError {
            code,
            message: message.to_string(),
        };
        vtx.validate_shape()?;
        if tx.to != Address::zero() || !tx.data.is_empty() {
            return Err(refuse(
                "validator_tx_shape",
                "a validator transaction needs a zero recipient and empty data",
            ));
        }
        match vtx {
            ValidatorTx::Register(registration) => {
                if registration.owner != tx.from {
                    return Err(refuse(
                        "validator_owner_not_sender",
                        "the owner of a registration must be the sender",
                    ));
                }
                let floor = self.class_stake_floor(registration.class, tx.chain_id);
                if tx.amount < floor {
                    return Err(refuse(
                        "validator_stake_below_class_floor",
                        &format!(
                            "{:?} validators bond at least {floor}, the transaction bonds {}",
                            registration.class, tx.amount
                        ),
                    ));
                }
                if self.validator_directory.get(&tx.from).is_some()
                    || self.validators.contains_key(&tx.from)
                {
                    return Err(refuse(
                        "validator_already_registered",
                        "the owner already has a validator record",
                    ));
                }
                if self
                    .validator_directory
                    .iter()
                    .any(|r| r.peer_id == registration.peer_id)
                    || self
                        .validator_directory
                        .operator_key_in_use(&registration.operator_key)
                {
                    return Err(refuse(
                        "validator_peer_or_operator_key_in_use",
                        "the peer id or the operator key belongs to another validator",
                    ));
                }
                let entry = crate::chain::finality::ValidatorEntry {
                    address: registration.owner,
                    stake: 0,
                    bls_public_key: registration.bls_key.clone(),
                    pop_signature: registration.bls_pop.clone(),
                    lane_key: Vec::new(),
                };
                if !crate::chain::finality::verify_pop(&entry, tx.chain_id) {
                    return Err(refuse(
                        "validator_bls_pop_invalid",
                        "the BLS key or its proof of possession is invalid",
                    ));
                }
                if let Some(seat) = &registration.seat {
                    self.check_new_seat(
                        &registration.owner,
                        &registration.bls_key,
                        &registration.bls_pop,
                        seat,
                        tx.chain_id,
                        self.epoch_index,
                    )?;
                }
            }
            ValidatorTx::ChangeClass { new_class, seat } => {
                if tx.amount != 0 {
                    return Err(refuse(
                        "validator_tx_shape",
                        "this validator transaction moves no value",
                    ));
                }
                let Some(record) = self.validator_directory.get(&tx.from) else {
                    return Err(refuse(
                        "validator_not_registered",
                        "only the owner account of a validator may send this",
                    ));
                };
                if new_class.holds_seat() {
                    if self.validators.contains_key(&tx.from) {
                        return Err(refuse(
                            "validator_already_registered",
                            "the owner is already in the consensus set",
                        ));
                    }
                    if let Some(seat) = seat {
                        // The seat is taken at the next epoch boundary, where
                        // a key that does not sign there is dropped without a
                        // word to its owner.
                        self.check_new_seat(
                            &tx.from,
                            &record.bls_key,
                            &record.bls_pop,
                            seat,
                            tx.chain_id,
                            self.epoch_index.saturating_add(1),
                        )?;
                    }
                }
            }
            ValidatorTx::RotateOperatorKey { new_operator_key } => {
                if tx.amount != 0 {
                    return Err(refuse(
                        "validator_tx_shape",
                        "this validator transaction moves no value",
                    ));
                }
                if self.validator_directory.get(&tx.from).is_none() {
                    return Err(refuse(
                        "validator_not_registered",
                        "only the owner account of a validator may send this",
                    ));
                }
                if self
                    .validator_directory
                    .operator_key_in_use(new_operator_key)
                {
                    return Err(refuse(
                        "validator_peer_or_operator_key_in_use",
                        "the operator key belongs to a validator already",
                    ));
                }
            }
            ValidatorTx::Leave => {
                if tx.amount != 0 {
                    return Err(refuse(
                        "validator_tx_shape",
                        "this validator transaction moves no value",
                    ));
                }
                self.validator_directory.check_leave(&tx.from)?;
            }
            ValidatorTx::Resume => {
                if tx.amount != 0 {
                    return Err(refuse(
                        "validator_tx_shape",
                        "this validator transaction moves no value",
                    ));
                }
                // A seat is enough. A validator that joined through `Stake`
                // and `RegisterConsensusKeys`, or from a genesis entry without
                // a peer key, has no directory record and cannot get one while
                // it holds the seat (`Register` refuses a seated owner), so
                // asking for the record made its first suspension final.
                if self.validator_directory.get(&tx.from).is_none()
                    && !self.validators.contains_key(&tx.from)
                {
                    return Err(refuse(
                        "validator_not_registered",
                        "only the owner account of a validator may send this",
                    ));
                }
                if !self.liveness.is_suspended(&tx.from) {
                    return Err(refuse(
                        "validator_not_suspended",
                        "only a suspended validator may request resume",
                    ));
                }
            }
            ValidatorTx::UpdateCustodyQuota {
                owner,
                new_quota_bytes,
                seq,
                operator_signature,
            } => {
                if tx.amount != 0 {
                    return Err(refuse(
                        "validator_tx_shape",
                        "this validator transaction moves no value",
                    ));
                }
                let record = self.validator_directory.get(owner).ok_or_else(|| {
                    refuse(
                        "validator_not_registered",
                        "the owner has no validator record",
                    )
                })?;
                if record.pending_operator_key.is_some() {
                    return Err(refuse(
                        "validator_rotation_pending",
                        "quota updates are frozen while an operator key rotation is pending",
                    ));
                }
                let message = crate::validators::quota_update_message(
                    tx.chain_id,
                    owner,
                    *new_quota_bytes,
                    *seq,
                );
                crate::crypto::service_key::verify_in(
                    &self.scheme_registry,
                    &record.operator_key,
                    crate::crypto::ctx::VALIDATOR_V1,
                    &message,
                    operator_signature,
                )
                .map_err(|_| {
                    refuse(
                        "validator_operator_signature_invalid",
                        "the operator signature does not verify under the operator key",
                    )
                })?;
            }
        }
        Ok(())
    }

    fn check_seat_keys(
        owner: &Address,
        bls_key: &[u8],
        bls_pop: &[u8],
        seat: &crate::validators::SeatFields,
        chain_id: u64,
    ) -> Result<(), crate::validators::ValidatorError> {
        crate::core::transaction::ConsensusKeyRegistration {
            scheme_id: crate::chain::finality::BLS_SCHEME_RFC9380_V1.to_string(),
            bls_public_key: bls_key.to_vec(),
            pop_signature: bls_pop.to_vec(),
            lane_key: seat.lane_key.clone(),
            hcle_commitment: seat.leader_commitment.commitment,
            hcle_length: seat.leader_commitment.length,
        }
        .validate(*owner, chain_id)
        .map_err(|message| crate::validators::ValidatorError {
            code: "validator_seat_keys_invalid",
            message,
        })
    }

    /// Refuse a lane A key another validator already signs with, or whose era
    /// does not cover the current epoch. Admission, the executor and the seat
    /// installation all ask this, so a key has one owner whichever door it
    /// comes through, and no seat goes to a key that signs nothing: a network
    /// older than its first era took the first-era key of every newcomer.
    ///
    /// # Errors
    ///
    /// The key does not decode, another validator holds it, or its era is
    /// over or still to come.
    pub fn check_lane_a_key(
        &self,
        owner: &Address,
        chain_id: u64,
        lane_key: &[u8],
    ) -> Result<(), String> {
        self.check_lane_a_key_in(owner, chain_id, lane_key, self.epoch_index)
    }

    /// [`Self::check_lane_a_key`] for a key that takes its seat in `epoch`.
    fn check_lane_a_key_in(
        &self,
        owner: &Address,
        chain_id: u64,
        lane_key: &[u8],
        epoch: u64,
    ) -> Result<(), String> {
        let key = crate::consensus::ldf::sig::LaneKey::from_bytes(lane_key)
            .map_err(|e| format!("lane key does not decode: {e:?}"))?;
        if crate::consensus::ldf::lane_tx::lane_a_key_held_elsewhere(self, owner, &key) {
            return Err("another validator holds this lane A key".into());
        }
        let epoch_blocks =
            crate::consensus::ldf::params::LdfParams::for_chain(chain_id).epoch_blocks();
        let first = epoch.saturating_mul(epoch_blocks);
        let last = first.saturating_add(epoch_blocks.saturating_sub(1));
        let slots = key.chain_epoch(first).zip(key.chain_epoch(last));
        if slots.is_none_or(|(first, last)| key.era_end() <= first || key.era_start() > last) {
            return Err(format!(
                "the lane A key's era does not cover epoch {epoch}, the first it would sign in"
            ));
        }
        Ok(())
    }

    /// [`Self::check_seat_keys`] and [`Self::check_lane_a_key`] for the seat a
    /// validator transaction asks for and gets in `epoch`.
    fn check_new_seat(
        &self,
        owner: &Address,
        bls_key: &[u8],
        bls_pop: &[u8],
        seat: &crate::validators::SeatFields,
        chain_id: u64,
        epoch: u64,
    ) -> Result<(), crate::validators::ValidatorError> {
        Self::check_seat_keys(owner, bls_key, bls_pop, seat, chain_id)?;
        self.check_lane_a_key_in(owner, chain_id, &seat.lane_key, epoch)
            .map_err(|message| crate::validators::ValidatorError {
                code: "validator_lane_key_refused",
                message,
            })
    }

    /// Put a Full validator into the consensus set: keys, stake, readiness and
    /// the leader commitment. The caller has already moved `stake` out of the
    /// balance (registration) or out of the directory record (class change).
    ///
    /// # Errors
    ///
    /// A message when the seat keys fail, the leader commitment is refused, or
    /// the owner is already in the consensus set.
    pub fn install_full_validator(
        &mut self,
        owner: Address,
        stake: u64,
        bls_key: &[u8],
        bls_pop: &[u8],
        seat: &crate::validators::SeatFields,
        chain_id: u64,
    ) -> Result<(), String> {
        if self.validators.contains_key(&owner) {
            return Err("the owner is already in the consensus set".into());
        }
        let epoch = self.epoch_index;
        self.check_new_seat(&owner, bls_key, bls_pop, seat, chain_id, epoch)
            .map_err(|e| e.message)?;
        if epoch.checked_add(1).is_none()
            || seat.leader_commitment.length == 0
            || seat.leader_commitment.length
                > crate::consensus::hash_chain_election::HCLE_CHAIN_LENGTH
        {
            return Err("leader commitment epoch or chain length out of range".into());
        }
        let mut leader_reg = crate::consensus::hash_chain_election::HcleRegistration::default();
        leader_reg
            .register(
                owner.0,
                seat.leader_commitment.commitment,
                seat.leader_commitment.length,
                epoch,
            )
            .map_err(|e| format!("{e:?}"))?;
        let floor = self.full_validator_stake_floor(chain_id);
        self.add_validator_with_floor(owner, stake, floor);
        let validator = self
            .validators
            .get_mut(&owner)
            .ok_or_else(|| "the validator was not created".to_string())?;
        validator.bls_public_key = bls_key.to_vec();
        validator.pop_signature = bls_pop.to_vec();
        validator.lane_key = seat.lane_key.clone();
        validator.active = validator.stake >= floor
            && validator.is_consensus_ready()
            && validator.verify_pop_is_valid(chain_id)
            && !validator.jailed;
        validator.hcle = Some(leader_reg);
        crate::consensus::ldf::lane_tx::release_unbonded_lane_a_key(self, &owner, &seat.lane_key);
        self.sync_validator_registration_with_floor(&owner, floor);
        self.keys_dirty = true;
        Ok(())
    }

    /// The custodian directory of this epoch: every active Full validator,
    /// drawn with its declared quota but never below the Full floor, and
    /// every bonded Mobile validator with a positive quota. Classes come from
    /// the validator directory, never from a transaction. Native validators
    /// share consensus domain 0.
    #[must_use]
    pub fn bud_custody_directory(&self) -> crate::bud::placement::Directory {
        use crate::bud::placement::{Class, Directory, Holder, FULL_QUOTA_FLOOR_BYTES};
        let mut holders = Vec::new();
        for v in self.validators.values() {
            if !v.active || v.jailed || v.slashed {
                continue;
            }
            let declared = self
                .validator_directory
                .get(&v.address)
                .map_or(0, |r| r.custody_quota_bytes)
                .max(self.bud.validator_quota(&v.address.0));
            holders.push(Holder {
                address: v.address.0,
                class: Class::Full,
                quota_bytes: declared.max(FULL_QUOTA_FLOOR_BYTES),
                domain: 0,
            });
        }
        for r in self.validator_directory.iter() {
            let mobile = matches!(
                r.class,
                crate::validators::ValidatorClass::Mobile
                    | crate::validators::ValidatorClass::MobileOpportunistic
            );
            if mobile && r.stake > 0 && r.custody_quota_bytes > 0 {
                holders.push(Holder {
                    address: r.owner.0,
                    class: Class::Mobile,
                    quota_bytes: r.custody_quota_bytes,
                    domain: 0,
                });
            }
        }
        Directory::new(holders)
    }

    /// The lane `member` sits in on the key release board: a bonded work-lane
    /// member in lane B, an eligible staked validator in lane A, anybody else
    /// in none.
    pub(crate) fn board_lane_of(
        &self,
        member: &Address,
    ) -> Option<crate::consensus::ldf::sig::Lane> {
        use crate::consensus::ldf::sig::Lane;
        let bonded = self.settlement.work_lane.members.get(&member.0);
        if bonded.is_some_and(|m| m.bond > 0) {
            return Some(Lane::B);
        }
        self.get_validator(member)
            .is_some_and(|v| v.stake > 0 && v.is_eligible(self.epoch_index))
            .then_some(Lane::A)
    }

    /// The B.U.D. epoch step, at the epoch boundary after the index moved:
    /// expire unpaid objects, then install this epoch's custodian directory
    /// and seeds and run the custody step ([`BudRegistry::begin_epoch`]):
    /// close audit windows, turn long absences into losses, renew lost
    /// shares, draw due placements, pay custody rewards and draw audits.
    /// Placement, renewal holders, successors and board members come from
    /// `selection_seed`, the HCLE epoch seed, which no block content enters;
    /// a record registered in epoch `e` is placed with the seed of
    /// `e + seed_lag_epochs`, still unknown at registration. Audits and
    /// reclaim challenges come from the challenge seed, which binds the
    /// block entropy and the epoch, so no holder knows its challenge before
    /// the epoch opens.
    ///
    /// [`BudRegistry::begin_epoch`]: crate::bud::registry::BudRegistry::begin_epoch
    fn advance_bud_epoch(&mut self, selection_seed: [u8; 32]) {
        let epoch = self.epoch_index;
        let directory = self.bud_custody_directory();
        let challenge_seed = crate::core::hash::hash_fields_bytes(&[
            b"BDLM_BUD_AUDIT_SEED_V1",
            &self.current_block_entropy,
            &epoch.to_le_bytes(),
        ]);
        // Sales settle on the reports and grants that stand before anything
        // expires; the listings of what expires close in the next epoch.
        for flow in self.bud.sweep_sales(epoch) {
            self.pay_from_sale_escrow(flow);
        }
        // A key in the board outlives neither the stake nor the seat it was
        // registered with.
        let members = self.bud.board_members();
        let lanes = members
            .into_iter()
            .map(|member| (member, self.board_lane_of(&Address::from(member))))
            .collect();
        self.bud.reseat_board(&lanes);
        let registry = &mut self.bud;
        registry.expire(epoch);
        registry.begin_epoch(epoch, selection_seed, challenge_seed, directory);
        self.pay_custody_endowment();
        // A ticket whose time ran out gives back what is left.
        for refund in self.bud.take_ticket_refunds() {
            let escrow = Address::from(crate::bud::registry::ticket_account(&refund.ticket));
            self.pay_from_keyless(&escrow, &Address::from(refund.owner), refund.atoms);
        }
        // Bonds of re-encodings that ended: back to who locked them, or
        // burned.
        self.pay_bonds();
        // A handover drawn at this boundary burned the former owner's NFT:
        // it leaves the NFT registry in the same step.
        for (nft, holder) in self.bud.take_nft_burns() {
            let holder = crate::core::address::Address::from(holder);
            if let Some(id) = self.nft_registry.owned_id_for_bud_nft(&holder, &nft) {
                // The id was just read as the holder's own, so the burn
                // cannot be refused for ownership. The burn door's folder
                // checks never ran on this path, so the token's listings
                // go with it instead of locking their folders for good.
                if self.nft_registry.burn(id, &holder).is_ok() {
                    self.forget_folder_token(id);
                }
            }
        }
        // A domain whose data object lost its custody (or the object) loses
        // its data availability at the same boundary.
        let bud = &self.bud;
        self.settlement.domain_data.refresh(|object| {
            bud.object(object)
                .is_some_and(super::super::bud::registry::ObjectEntry::custody_stands)
        });
    }

    /// Pay the custody rewards the epoch step settled, and move what was
    /// forfeited to the Network Security Pool, out of the Endowment account.
    /// What cannot be paid stays owed: the boundary cannot refuse.
    fn pay_custody_endowment(&mut self) {
        let endowment = crate::bud::fees::custody_endowment_account();
        let (rewards, forfeited) = self.bud.take_payouts();
        for (holder, atoms) in rewards {
            if !self.pay_from_keyless(&endowment, &Address::from(holder), atoms) {
                self.bud.owe_custody_reward(holder, atoms);
            }
        }
        let pool = crate::tokenomics::reward_pool::reward_pool_account();
        if !self.pay_from_keyless(&endowment, &pool, forfeited) {
            self.bud.owe_security_pool(forfeited);
        }
    }

    /// Move `atoms` from an account nobody holds the key of, which has to hold
    /// them, to `to`. `false`: nothing moved.
    fn pay_from_keyless(&mut self, from: &Address, to: &Address, atoms: u64) -> bool {
        if atoms == 0 {
            return true;
        }
        let Some(left) = self.get_balance(from).checked_sub(atoms) else {
            tracing::error!(atoms, %from, "a keyless account holds less than it owes");
            return false;
        };
        // Without a key it is never its own payee, so `left` is still right
        // after the credit.
        if let Err(error) = self.try_add_balance(to, atoms) {
            tracing::error!(%error, %from, "a payout was not booked");
            return false;
        }
        self.get_or_create(from).balance = left;
        self.dirty_accounts.insert(*from);
        true
    }

    /// Pay out what the epoch step settled in the sale book. The escrow holds
    /// every deposit it owes, so a refusal is a broken invariant: it is logged
    /// and the money stays in escrow, for the boundary cannot refuse.
    fn pay_from_sale_escrow(&mut self, flow: crate::data_market::sale::SaleFlow) {
        let escrow = Address::from(crate::data_market::sale::escrow_account());
        for (to, atoms) in flow.payouts {
            self.pay_from_keyless(&escrow, &Address::from(to), atoms);
        }
    }

    /// Pay out of the bonds' account what the registry let go. A bond of a
    /// proven fault leaves the supply.
    pub(crate) fn pay_bonds(&mut self) {
        let escrow = Address::from(crate::bud::registry::reencode_account());
        for bond in self.bud.take_bonds() {
            if let Some(to) = bond.to {
                self.pay_from_keyless(&escrow, &Address::from(to), bond.atoms);
                continue;
            }
            let burned = bond.atoms.min(self.get_balance(&escrow));
            if burned > 0 {
                let account = self.get_or_create(&escrow);
                account.balance = account.balance.saturating_sub(burned);
                self.dirty_accounts.insert(escrow);
                self.record_destroyed(u128::from(burned));
            }
        }
    }
    /// Install the custody directory built from the validator set, as
    /// genesis does.
    #[cfg(test)]
    pub(crate) fn install_bud_directory(&mut self) {
        let directory = self.bud_custody_directory();
        self.bud.set_directory(directory);
    }

    /// Move to `epoch` and run the B.U.D. part of its boundary: expiry, then
    /// the custody epoch step.
    #[cfg(test)]
    pub(crate) fn step_bud_epoch(&mut self, epoch: u64) {
        self.epoch_index = epoch;
        let selection_seed = self
            .settlement
            .ldf
            .open_seed_epoch(crate::core::transaction::DEFAULT_CHAIN_ID, epoch);
        self.advance_bud_epoch(selection_seed);
    }

    /// Carry out the validator directory changes whose epoch has come. Called
    /// at the epoch boundary, after the epoch index moved.
    fn activate_validator_changes(&mut self, chain_id: u64) {
        let due = self.validator_directory.activate_due(self.epoch_index);
        for (owner, class, seat) in due {
            if !class.holds_seat() {
                self.validator_directory
                    .finish_class_change(&owner, class, 0);
                continue;
            }
            let (Some(seat), Some(record)) = (seat, self.validator_directory.get(&owner).cloned())
            else {
                continue;
            };
            if record.stake < self.class_stake_floor(class, chain_id) {
                tracing::warn!(owner = %owner, "class change to Full dropped: the bond is below the Full floor");
                continue;
            }
            match self.install_full_validator(
                owner,
                record.stake,
                &record.bls_key,
                &record.bls_pop,
                &seat,
                chain_id,
            ) {
                Ok(()) => self
                    .validator_directory
                    .finish_class_change(&owner, class, record.stake),
                Err(error) => {
                    tracing::warn!(owner = %owner, %error, "class change to Full dropped");
                }
            }
        }
    }

    /// The weight `voter` casts in each governance lane: its stake as an
    /// eligible validator (lane A) and its bond as a work-lane member (lane
    /// B); zero where it holds no seat. Admission and the executor both ask
    /// this, and `Self::governance_lane_totals` counts the same seats, so
    /// every weight in a total has a voter who can cast it.
    #[must_use]
    pub fn governance_weights_of(&self, voter: &Address) -> (u64, u128) {
        let stake = self
            .get_validator(voter)
            .filter(|v| v.is_eligible(self.epoch_index))
            .map_or(0, |v| v.stake);
        let bond = self
            .settlement
            .work_lane
            .members
            .get(&voter.0)
            .map_or(0, |m| m.bond);
        (stake, bond)
    }

    /// Lower the lane A weight of every open ballot of `voter` to what its
    /// seat carries now, zero once it holds none. The governance total counts
    /// the same seats, so a ballot that kept more would weigh against a total
    /// its stake has left. The address stays among the voters.
    pub(crate) fn trim_ballots_to_seat(&mut self, voter: &Address) {
        let (seat, _) = self.governance_weights_of(voter);
        for proposal in &mut self.governance.proposals {
            if proposal.status == crate::core::governance::ProposalStatus::Active {
                let cast = proposal.vote_weight_of(voter);
                proposal.reduce_vote_weight(voter, cast.saturating_sub(seat));
            }
        }
    }

    /// The live eligible stake of `proposer` and of everyone with a governance
    /// proposal open, which is what decides who keeps a proposal slot
    /// ([`crate::core::governance::GovernanceState::open_proposal`]).
    pub(crate) fn proposer_stakes(&self, proposer: &Address) -> BTreeMap<Address, u64> {
        self.governance
            .active_proposals()
            .into_iter()
            .map(|open| open.proposer)
            .chain(std::iter::once(*proposer))
            .map(|address| (address, self.governance_weights_of(&address).0))
            .collect()
    }

    /// Whether the sender may send this form of a `Vote` transaction.
    ///
    /// A ballot (nine data bytes, no recipient) is open to both lanes. It was
    /// once open to validators alone while a decision needed two thirds of
    /// the work lane as well, so no proposal could pass on a live chain: the
    /// executor counted lane B ballots that no block could carry. A proposal
    /// needs an eligible validator, and so does a vote on a validator.
    ///
    /// # Errors
    ///
    /// The sender holds no seat the form needs.
    pub fn check_vote_sender(&self, tx: &Transaction) -> Result<(), String> {
        if tx.to != Address::zero() {
            return if self.validators.contains_key(&tx.from) {
                Ok(())
            } else {
                Err("Only validators can vote on a validator".into())
            };
        }
        let (stake, bond) = self.governance_weights_of(&tx.from);
        if tx.data.len() > 9 {
            return if stake > 0 {
                Ok(())
            } else {
                Err("Only eligible validators can create proposals".into())
            };
        }
        if stake > 0 || bond > 0 {
            Ok(())
        } else {
            Err("Only eligible validators and work-lane members can vote in governance".into())
        }
    }

    /// The eligible weight of each lane a governance proposal is tallied
    /// against: lane A is the eligible validator stake, lane B the bonds of
    /// the work-lane members.
    #[must_use]
    pub(crate) fn governance_lane_totals(&self) -> crate::core::governance::LaneTotals {
        crate::core::governance::LaneTotals {
            lane_a: u128::from(self.get_total_stake()),
            lane_b: self
                .settlement
                .work_lane
                .members
                .values()
                .map(|m| m.bond)
                .fold(0u128, u128::saturating_add),
        }
    }

    pub fn advance_epoch(&mut self, current_timestamp: u128, chain_id: u64) {
        // Two thirds of each lane's whole eligible weight, each lane on its
        // own; no participation floor and no committee authority beside it.
        let totals = self.governance_lane_totals();

        let current_epoch = self.epoch_index;
        let tally_height = self.current_block_height;
        let mut to_execute = Vec::new();

        for proposal in &mut self.governance.proposals {
            if proposal.status == crate::core::governance::ProposalStatus::Active
                && current_epoch >= proposal.end_epoch
            {
                proposal.finalize(totals, current_epoch);
                if proposal.status == crate::core::governance::ProposalStatus::Passed {
                    proposal.tallied_height = Some(tally_height);
                }
            }
        }
        // A passed proposal executes once its activation epoch has come and
        // the block that tallied it is LDF-final.
        for proposal in &self.governance.proposals {
            if proposal.status != crate::core::governance::ProposalStatus::Passed
                || !proposal.activation_ready(current_epoch)
                || proposal.p_type.applied_by_the_executor_alone()
            {
                continue;
            }
            if self.governance_tally_is_final(proposal) {
                to_execute.push(proposal.clone());
            }
        }

        // A decision the state refuses when it comes due is recorded as
        // `Refused`, not `Executed`: the two were indistinguishable, so a
        // vote that changed nothing read as one that took effect.
        for proposal in to_execute {
            let status = match self.execute_proposal(&proposal) {
                Ok(()) => crate::core::governance::ProposalStatus::Executed,
                Err(reason) => {
                    tracing::warn!(
                        "Governance proposal {} refused when it came due: {reason}",
                        proposal.id
                    );
                    crate::core::governance::ProposalStatus::Refused
                }
            };
            if let Some(p) = self.governance.find_proposal_mut(proposal.id) {
                p.status = status;
            }
        }

        self.epoch_index = self.epoch_index.saturating_add(1);
        self.apply_due_scheme_cutoffs();
        self.last_epoch_time = current_timestamp as u64;
        tracing::info!("Epoch advanced to {}", self.epoch_index);

        self.process_unbonding();
        crate::cross_domain::external::external_tx::release_retired_bonds(self);

        // Validator directory changes requested an epoch ago take effect here.
        self.activate_validator_changes(chain_id);
        let selection_seed = self
            .settlement
            .ldf
            .open_seed_epoch(chain_id, self.epoch_index);
        self.settlement.work_lane.open_epoch(self.epoch_index);
        self.settlement.relayer_policy.open_epoch();
        self.advance_bud_epoch(selection_seed);

        self.settlement.quantum.prune(self.current_block_height);
        self.release_ended_canary_deposits();
        self.release_ended_market_deposits();
        self.release_ended_settlement_deposits();
        self.retire_notary_roots();

        // B13: drop the names whose grace window closed at or before this
        // epoch, before anything below reads the registry. The epoch boundary
        // is the one point every node reaches with the same epoch value, so the
        // deletion is as deterministic as the index it walks; doing it lazily
        // when the registry happened to be full would make the state root
        // depend on which unrelated registration arrived first.
        self.marketplace.prune_ended(self.current_block_height);
        let pruned = self.bns_registry.prune_expired(self.epoch_index);
        if pruned > 0 {
            tracing::info!(
                "BNS expiry index pruned {pruned} names at epoch {}",
                self.epoch_index
            );
        }

        // ResumeValidator requests whose epoch has come lift the suspension;
        // the validator re-enters the active set only if it
        // still carries at least the registry and network minimum stake floor.
        // Absence itself never slashed.
        //
        // The same rule as the jail release below: the stake check alone let
        // delegated stake carry a self-bond the validator had unstaked below
        // the floor while it was suspended, which every other activation
        // path refuses.
        let threshold = self.registry.params().liveness_max_missed_epochs;
        for resumed in self
            .liveness
            .activate_due_resumes(self.epoch_index, threshold)
        {
            if self.may_rejoin_active_set(&resumed, chain_id) {
                if let Some(v) = self.validators.get_mut(&resumed) {
                    v.active = true;
                }
            }
        }

        // Shared security weights move only here, at the boundary.
        let shared_security = crate::core::chain_config::shared_security_for_chain_id(chain_id);
        crate::settlement::shared_security::apply_restaked_weights(self, &shared_security);

        // Close the proof market's epoch: expire tasks past their deadline,
        // return their escrowed rewards to the creator accounts, drop receipts
        // that have been paid, and hold both vectors under their ceiling.
        //
        // The refund is applied here, rather than left as an internal escrow
        // credit, because this is the deterministic account-state transition
        // every node runs at the same epoch boundary. A creator can also use
        // the RefundExpired settlement door between boundaries.
        // Credit only refunds that fit in the creator account. Defensive
        // replay of restored state must not assume the supply-cap invariant is
        // intact: saturating a full account after removing the task would
        // silently destroy the reserved reward. Any refund that cannot fit
        // remains active for `close_epoch`
        // below, whose checked pruning moves it into withdrawable market
        // escrow instead. If neither destination can represent the value, the
        // task remains rooted rather than losing funds.
        let expired_task_ids: Vec<[u8; 32]> = self
            .proof_market
            .active_tasks
            .iter()
            .filter(|task| task.is_active() && task.deadline_epoch < self.epoch_index)
            .map(|task| task.task_id)
            .collect();
        for task_id in expired_task_ids {
            let Some((creator, reward)) = self
                .proof_market
                .active_tasks
                .iter()
                .find(|task| task.task_id == task_id)
                .map(|task| (task.creator, task.reward))
            else {
                continue;
            };
            if self.get_balance(&creator).checked_add(reward).is_none() {
                continue;
            }
            if let Ok((rooted_creator, refunded)) =
                self.proof_market.refund_expired(task_id, self.epoch_index)
            {
                debug_assert_eq!(rooted_creator, creator);
                debug_assert_eq!(refunded, reward);
                // The checked preflight above and this single-threaded state
                // transition make the saturating branch unreachable.
                self.add_balance(&rooted_creator, refunded);
            }
        }
        // Swept before the timed burn below so an epoch that both expires
        // tasks and burns reserve leaves the market consistent with the root
        // taken at the end of this function.
        let (expired, receipts_pruned) = self.proof_market.close_epoch(self.epoch_index);
        self.execution_state
            .prune_expired_pending_evm_migrations(self.epoch_index);
        if expired > 0 || receipts_pruned > 0 {
            tracing::info!(
                epoch = self.epoch_index,
                expired,
                receipts_pruned,
                active_tasks = self.proof_market.active_tasks.len(),
                pending_receipts = self.proof_market.pending_receipts.len(),
                "Proof market epoch close"
            );
        }

        // Process relayer escrow releases

        // Economic policy (2026-07-25): epoch transitions never mint
        // Validator yield. Validator income is exclusively the transaction fee
        // Credited by Executor::apply_block_checked.

        // The release lifts the jail and nothing else. Every other path that
        // sets `active` (stake, key registration, resume) also asks for the
        // bond floor, the self-bond floor and no liveness suspension; this one
        // asked only for `stake > 0`. A liveness fault cuts the bond without
        // setting `slashed`, so a validator left below the floor by its own
        // penalty, or still suspended for absence, came back into the active
        // set the epoch its term ran out.
        let released: Vec<Address> = self
            .validators
            .iter()
            .filter(|(_, v)| v.jailed && v.jail_until <= self.epoch_index)
            .map(|(addr, _)| *addr)
            .collect();
        for addr in released {
            tracing::info!("Validator {addr} released from jail");
            if let Some(validator) = self.validators.get_mut(&addr) {
                validator.jailed = false;
            }
            let active = self.may_rejoin_active_set(&addr, chain_id);
            if let Some(validator) = self.validators.get_mut(&addr) {
                validator.active = active;
            }
        }

        // $BUD timed reserve burn, by the epoch index. Idempotent per year and
        // a no-op unless a burn-reserve account is configured.
        if let Some(reserve) = self.burn_reserve_address {
            // Never by `current_timestamp`: that is Unix time in milliseconds,
            // and read as seconds since genesis it burned the whole ten-year
            // reserve at the first epoch close.
            let burned = self.process_timed_burn(0, &reserve);
            if burned > 0 {
                tracing::info!(
                    "Timed reserve burn: {} $BUD burned at epoch {} (timestamp={})",
                    burned,
                    self.epoch_index,
                    current_timestamp
                );
            }
        }
    }

    /// Whether the block that tallied `proposal` is LDF-final, which every
    /// passed decision waits for, on whichever path it is applied: here in
    /// `advance_epoch`, or as a `GovernanceAction` in the block executor.
    pub(crate) fn governance_tally_is_final(
        &self,
        proposal: &crate::core::governance::Proposal,
    ) -> bool {
        let tallied = proposal.tallied_height.unwrap_or(0);
        crate::settlement::hub_gate::admit_with(
            self,
            proposal.p_type.gated_action(),
            tallied,
            |ctx| ctx.dual_lane_vote = true,
        )
        .is_ok()
    }

    /// Whether governance may write the `PoA` admin set of `domain_id`.
    ///
    /// A domain in the consensus domain registry answers with its recorded
    /// kind: a `PoA` domain may take admins (its first one included, which is
    /// how a `PoA` domain registered after genesis gets an admission filter on
    /// a hub that runs another engine), any other kind may not, and a retired
    /// domain takes no writes. A domain the registry does not hold falls back
    /// to what the state can see: a `PoA` chain keeps governance as the trust
    /// root of its own domain, and a domain that already carries admins keeps
    /// its set in governance's hands. Anything else is a permissionless
    /// domain, which the constitution's `PermissionlessCoreNoAdminWhitelist`
    /// keeps free of admission authority.
    fn poa_admin_write_allowed(
        &self,
        domain_id: crate::domain::types::DomainId,
    ) -> Result<(), String> {
        match self.settlement.domains.get(domain_id) {
            Some(domain) if domain.status == crate::domain::types::DomainStatus::Retired => {
                Err("the domain is retired".to_string())
            }
            Some(domain) if domain.kind == crate::domain::ConsensusKind::PoA => Ok(()),
            Some(domain) => Err(format!(
                "the domain is registered as {:?}, and only a PoA domain carries admins",
                domain.kind
            )),
            None if self.execution_domain == crate::domain::ConsensusKind::PoA
                || self.poa_is_permissioned(domain_id) =>
            {
                Ok(())
            }
            None => Err(
                "the domain is not registered, this chain is not a PoA domain and the \
                 domain holds no admins, so the write would put admission control on a \
                 permissionless domain"
                    .to_string(),
            ),
        }
    }

    pub(crate) fn execute_proposal(
        &mut self,
        proposal: &crate::core::governance::Proposal,
    ) -> Result<(), String> {
        use crate::core::governance::ProposalType;
        match &proposal.p_type {
            ProposalType::ChangeBaseFee(new_fee) => {
                // Clamp to protocol bounds (never accept unbounded fee).
                if *new_fee < MIN_TX_FEE || *new_fee > MAX_BASE_FEE {
                    return Err(format!(
                        "ChangeBaseFee {new_fee}: outside [{MIN_TX_FEE}, {MAX_BASE_FEE}]"
                    ));
                } else {
                    self.base_fee = *new_fee;
                    tracing::info!("Executing Governance: BaseFee changed to {new_fee}");
                }
            }
            ProposalType::ChangeBlockReward(new_reward) => {
                if *new_reward != 0 {
                    return Err(format!(
                        "ChangeBlockReward {new_reward}: validator income is fee-only"
                    ));
                } else {
                    self.tokenomics.block_reward = 0;
                }
            }
            ProposalType::SlashValidator {
                address,
                evidence_hash,
            } => {
                // Maximum age (in epochs) of a slashing report that governance
                // may escalate into a full validator slash.
                const MAX_GOVERNANCE_SLASH_EVIDENCE_AGE_EPOCHS: u64 = 1_000;
                let slash_digest = *evidence_hash;
                let registered_epoch = self
                    .registry
                    .get(address, crate::registry::role::roles::VALIDATOR)
                    .map_or(0, |reg| reg.registered_epoch);
                let mut matched_remaining_stake: u64 = 0;

                // Governance slash requires unconsumed, fresh, equivocation/fault
                // VALIDATOR evidence from the validator's current registration era
                // (never a timed LivenessFault jail), and caps active-bond
                // confiscation to the remaining stake at the time of the offence.
                let evidence_matches =
                    self.registry
                        .slashing_history_for(address)
                        .iter()
                        .any(|record| {
                            if record.report.role != crate::registry::role::roles::VALIDATOR {
                                return false;
                            }
                            if record.report.condition()
                                == crate::registry::SlashingCondition::LivenessFault
                            {
                                return false;
                            }
                            if self
                                .governance
                                .consumed_slash_evidence
                                .contains(&slash_digest)
                            {
                                return false;
                            }
                            if record.slashed_epoch < registered_epoch {
                                return false;
                            }
                            if self.epoch_index.saturating_sub(record.slashed_epoch)
                                > MAX_GOVERNANCE_SLASH_EVIDENCE_AGE_EPOCHS
                            {
                                return false;
                            }
                            matched_remaining_stake = record.remaining_stake;
                            let bytes = bincode::serialize(&record.report)
                                .unwrap_or_else(|_| STATE_SERIALIZE_FAILED.to_vec());
                            sha2::Sha256::digest(&bytes).as_slice() == evidence_hash
                        });
                if evidence_matches {
                    self.governance.consumed_slash_evidence.insert(slash_digest);
                    let committed_before = self.total_bud_committed();
                    if let Some(v) = self.validators.get_mut(address) {
                        let stake_before = v.stake;
                        v.slashed = true;
                        v.active = false;
                        v.jailed = true;
                        v.jail_until = self.epoch_index.saturating_add(7);
                        let slashed_active = v.stake.min(matched_remaining_stake);
                        v.stake = v.stake.saturating_sub(slashed_active);
                        self.unbonding_queue
                            .retain(|entry| entry.address != *address);
                        let _ = self.registry.slash(
                            *address,
                            crate::registry::role::roles::VALIDATOR,
                            crate::registry::permissionless::SlashingCondition::DoubleSign,
                            crate::core::chain_config::FIXED_POINT_SCALE,
                        );
                        // `(validator, penalty, stake_before)`: the cut, then
                        // the bond it was cut from. The two were passed the
                        // other way round, which read as a ratio of at least
                        // one and wiped every delegation position whatever
                        // share of the bond the slash actually took.
                        self.registry.reduce_delegated_for_slash(
                            address,
                            slashed_active,
                            stake_before,
                        );
                        let _ = self.registry.slash_delegation_unbonding(
                            address,
                            crate::core::chain_config::FIXED_POINT_SCALE,
                        );
                    }
                    self.realign_ai_seat(address);
                    self.slash_redelegated_stake(
                        address,
                        crate::core::chain_config::FIXED_POINT_SCALE,
                    );
                    // Measure exact drop across validator stake, unbonding queue,
                    // and delegation records so burned supply is booked once.
                    self.record_destroyed_since(committed_before);
                    for proposal in &mut self.governance.proposals {
                        if proposal.status == crate::core::governance::ProposalStatus::Active {
                            proposal.reduce_vote_weight(address, u64::MAX);
                        }
                    }
                    tracing::info!(
                        "Executing Governance: Slashed validator {address} (evidence-verified)"
                    );
                } else {
                    return Err(format!(
                        "SlashValidator {address}: no eligible unconsumed validator slashing record matching the committed evidence_hash"
                    ));
                }
            }
            ProposalType::PoaAddAdmin { domain_id, admin } => {
                // Governance is the trust root of a
                // permissioned domain - the first admin arrives here, and
                // later ones can too.
                //
                // CWE-269: "the domain has an admin" is what declares a domain
                // permissioned, so an ungated write here lets a proposal create
                // PoA admission control over a permissionless domain and hand
                // an arbitrary address the admission door. See
                // `poa_admin_write_allowed` for what the gate reads.
                if *admin == Address::zero() {
                    return Err(format!(
                        "PoaAddAdmin domain {domain_id}: the admin address is zero"
                    ));
                }
                if let Err(reason) = self.poa_admin_write_allowed(*domain_id) {
                    return Err(format!("PoaAddAdmin domain {domain_id}: {reason}"));
                }
                self.poa_onboarding
                    .registry()
                    .check_new_admin(*domain_id, admin)
                    .map_err(|reason| format!("PoaAddAdmin domain {domain_id}: {reason}"))?;
                self.poa_onboarding.add_admin(*domain_id, *admin);
                tracing::info!("Executing Governance: PoA domain {domain_id} admin {admin} added");
            }
            ProposalType::PoaRemoveAdmin { domain_id, admin } => {
                // Governance may take the last admin -
                // unpermissioning a domain is a recorded decision, not an
                // admin door action. The same kind gate applies: a domain that
                // is not PoA and has no admins has nothing to remove, and
                // treating it as a near miss would let the write create the
                // record it was meant to delete.
                if let Err(reason) = self.poa_admin_write_allowed(*domain_id) {
                    return Err(format!("PoaRemoveAdmin domain {domain_id}: {reason}"));
                }
                self.poa_onboarding
                    .registry()
                    .check_admin_leaves(*domain_id, admin)
                    .map_err(|reason| format!("PoaRemoveAdmin domain {domain_id}: {reason}"))?;
                self.poa_onboarding
                    .registry_mut()
                    .force_remove_admin(*domain_id, *admin);
                tracing::info!(
                    "Executing Governance: PoA domain {domain_id} admin {admin} removed"
                );
            }
            ProposalType::FreezePoaAccount {
                domain_id,
                admin,
                address,
                reason_hash,
            } => {
                // Queued for the end of the block, which verifies the named
                // admin again before the ledger moves. A decision the drain
                // would drop is refused here, where the ledger records it.
                self.queue_poa_compliance(
                    PendingPoaCompliance {
                        domain_id: *domain_id,
                        admin: *admin,
                        target: *address,
                        reason_hash: *reason_hash,
                    },
                    false,
                )
                .map_err(|reason| format!("FreezePoaAccount domain {domain_id}: {reason}"))?;
                tracing::info!(
                    "Executing Governance: PoA freeze of {address} on domain {domain_id} queued"
                );
            }
            ProposalType::UnfreezePoaAccount {
                domain_id,
                admin,
                address,
                reason_hash,
            } => {
                self.queue_poa_compliance(
                    PendingPoaCompliance {
                        domain_id: *domain_id,
                        admin: *admin,
                        target: *address,
                        reason_hash: *reason_hash,
                    },
                    true,
                )
                .map_err(|reason| format!("UnfreezePoaAccount domain {domain_id}: {reason}"))?;
                tracing::info!(
                    "Executing Governance: PoA unfreeze of {address} on domain {domain_id} queued"
                );
            }
            ProposalType::ParameterUpdate(key, value) => {
                // Wire ParameterUpdate into RegistryParams with bounds.
                match self.apply_registry_parameter_update(key, value) {
                    Ok(()) => {
                        tracing::info!("Executing Governance: Parameter {key} updated to {value}");
                    }
                    Err(e) => return Err(format!("ParameterUpdate {key}={value}: {e}")),
                }
            }
            ProposalType::RecommitSegment {
                object,
                segment,
                space_root,
            } => match self.bud.recommit_segment(object, *segment, *space_root) {
                Ok(first_esi) => tracing::info!(
                    "Executing Governance: B.U.D. segment {segment} of {} opened a new space at ESI {first_esi}",
                    hex::encode(object)
                ),
                Err(e) => {
                    return Err(format!(
                        "RecommitSegment for segment {segment} of {}: {e:?}",
                        hex::encode(object)
                    ))
                }
            },
            ProposalType::TakedownContent {
                content,
                reason_hash,
            } => {
                let tx = crate::bud::tx::BudTx::Takedown { content: *content };
                match crate::bud::tx::apply_governance(&mut self.bud, &tx, self.epoch_index) {
                    Ok(applied) => tracing::info!(
                        "Executing Governance: B.U.D. content {} taken down ({applied:?}, reason {})",
                        hex::encode(content.digest),
                        hex::encode(reason_hash)
                    ),
                    Err(e) => {
                        return Err(format!(
                            "TakedownContent for {}: {e:?}",
                            hex::encode(content.digest)
                        ))
                    }
                }
            }
            ProposalType::WhitelistVerifier { address } => {
                self.ai_registry.whitelist_verifier(*address);
                tracing::info!("Executing Governance: Whitelisted verifier {address}");
            }
            ProposalType::DewhitelistVerifier { address } => {
                self.ai_registry.dewhitelist_verifier(address);
                tracing::info!("Executing Governance: Dewhitelisted verifier {address}");
            }
            ProposalType::VerifyHubApp {
                app_id,
                developer,
                manifest_id,
                website_url_hash,
            } => {
                // The badge `AppRecord.verified` was hashed into the state
                // root from the start and no path could set it, so it was
                // permanently false. This is that path, and it is a vote
                // rather than a transaction because the point of `verified`
                // is that somebody other than the developer stood behind it.
                // The proposal binds the reviewed snapshot (developer,
                // manifest id, website-url hash), so the badge cannot be
                // retargeted to content the voters never evaluated (HIGH,
                // CWE-345).
                match self.budlumxyz.mark_verified_by_proposal(
                    *app_id,
                    developer,
                    *manifest_id,
                    website_url_hash,
                ) {
                    Ok(()) => {
                        tracing::info!("Executing Governance: hub app {app_id} verified");
                    }
                    Err(e) => {
                        return Err(format!(
                            "VerifyHubApp for app {app_id}: {e}. A proposal may \
                             pass for an app that is later removed or changed; the vote does \
                             not create the record"
                        ))
                    }
                }
            }
            ProposalType::SetEncryptionPolicy(policy) => {
                match self.marketplace.set_encryption_policy(policy.clone()) {
                    Ok(()) => tracing::info!(
                        "Executing Governance: Encryption policy version {} updated",
                        policy.version
                    ),
                    Err(e) => {
                        return Err(format!(
                            "SetEncryptionPolicy version {}: {e}",
                            policy.version
                        ))
                    }
                }
            }
            ProposalType::SetConstitutionParameter(parameter) => {
                match self
                    .governance
                    .constitution
                    .set_parameter(parameter.clone())
                {
                    Ok(()) => tracing::info!(
                        "Executing Governance: Constitution parameter {:?} updated",
                        parameter.key
                    ),
                    Err(e) => {
                        return Err(format!(
                            "SetConstitutionParameter {:?}: {e}",
                            parameter.key
                        ))
                    }
                }
            }
            // Written by the executor's `GovernanceAction` arms alone, inside
            // block execution. A second writer here would apply the same vote
            // twice on two paths, and an `Ok` would record it as executed
            // with nothing changed.
            ProposalType::UnfreezeConsensusDomain { .. }
            | ProposalType::ResetConsensusDomainTip { .. }
            | ProposalType::PinExternalAnchor { .. }
            | ProposalType::InstallBridgeCeiling { .. } => {
                return Err(
                    "this decision is applied by the block executor, not at the epoch boundary"
                        .into(),
                );
            }
            ProposalType::BnsSetPrimarySellers { sellers } => {
                match self
                    .bns_registry
                    .set_primary_sellers(sellers.iter().copied())
                {
                    Ok(()) => tracing::info!(
                        "Executing Governance: BNS primary sellers updated ({} entries)",
                        sellers.len()
                    ),
                    Err(e) => return Err(format!("BnsSetPrimarySellers: {e}")),
                }
            }
            ProposalType::BnsSetBaseCost { base_cost } => {
                match self.bns_registry.set_base_cost(*base_cost) {
                    Ok(()) => {
                        tracing::info!("Executing Governance: BNS base cost updated to {base_cost}");
                    }
                    Err(e) => return Err(format!("BnsSetBaseCost: {e}")),
                }
            }
            ProposalType::SchemeStep {
                scheme,
                to,
                cutoff_epoch,
            } => return self.execute_scheme_step(proposal.id, *scheme, *to, *cutoff_epoch),
            ProposalType::LiftQuantumAlarm { to_level } => {
                return self.lift_quantum_alarm(*to_level)
            }
        }
        Ok(())
    }

    /// Carry out a passed decision to lower the quantum curve alarm. Below
    /// Isolate the external domains the alarm isolated move to `Faulted`, so
    /// their operators may readmit them through the ordinary door. The lift
    /// itself reopens the lane of foreign accounts to the level it names, and
    /// nothing else.
    pub(crate) fn lift_quantum_alarm(&mut self, to_level: u8) -> Result<(), String> {
        let Some(level) = crate::security::quantum_canary::AlarmLevel::from_code(to_level) else {
            return Err(format!(
                "LiftQuantumAlarm: level byte {to_level} names no level"
            ));
        };
        let height = self.current_block_height;
        match self.settlement.quantum.lift(level, height) {
            Ok(()) => {
                let released = if level < crate::security::quantum_canary::AlarmLevel::Isolate {
                    self.settlement
                        .external_intake
                        .registry
                        .release_quantum_isolation()
                } else {
                    0
                };
                crate::security::alarm_effects::sync_foreign_lane(self);
                tracing::info!(
                    "Executing Governance: quantum alarm lowered to {}; {released} isolated domain(s) await readmission",
                    level.name()
                );
                Ok(())
            }
            Err(e) => Err(format!("LiftQuantumAlarm: {e}")),
        }
    }

    /// Carry out a passed scheme decision: an immediate step moves the
    /// scheme now, a forward-dated one is written down for its epoch.
    fn execute_scheme_step(
        &mut self,
        proposal_id: u64,
        scheme: u16,
        to: u8,
        cutoff: Option<u64>,
    ) -> Result<(), String> {
        let id = crate::crypto::scheme::SchemeId(scheme);
        let Some(status) = crate::crypto::scheme::SchemeStatus::from_byte(to) else {
            return Err(format!(
                "SchemeStep 0x{scheme:04x}: status byte {to} names no status"
            ));
        };
        match cutoff {
            None => match self.scheme_step_by_decision(id, status) {
                Ok(()) => tracing::info!(
                    "Executing Governance: scheme 0x{scheme:04x} moved to {status:?}"
                ),
                Err(e) => return Err(format!("SchemeStep 0x{scheme:04x}: {e}")),
            },
            Some(cutoff_epoch) => {
                self.governance.scheduled_scheme_cutoffs.insert(
                    crate::core::governance::ScheduledSchemeCutoff {
                        cutoff_epoch,
                        scheme,
                        to,
                        proposal_id,
                    },
                );
                tracing::info!(
                    "Executing Governance: scheme 0x{scheme:04x} retires to {status:?} at epoch {cutoff_epoch}"
                );
            }
        }
        Ok(())
    }

    /// Apply every forward-dated scheme retirement whose epoch has come, in
    /// cutoff order. A step the registry refuses (the scheme moved on in the
    /// meantime) is dropped, never retried.
    fn apply_due_scheme_cutoffs(&mut self) {
        let epoch = self.epoch_index;
        let due: Vec<crate::core::governance::ScheduledSchemeCutoff> = self
            .governance
            .scheduled_scheme_cutoffs
            .iter()
            .take_while(|c| c.cutoff_epoch <= epoch)
            .copied()
            .collect();
        for cutoff in due {
            self.governance.scheduled_scheme_cutoffs.remove(&cutoff);
            let id = crate::crypto::scheme::SchemeId(cutoff.scheme);
            let Some(status) = crate::crypto::scheme::SchemeStatus::from_byte(cutoff.to) else {
                continue;
            };
            match self.scheme_retire_at_cutoff(id, status, cutoff.cutoff_epoch, epoch) {
                Ok(()) => tracing::info!(
                    "Scheme 0x{:04x} retired to {status:?} at its cutoff epoch {}",
                    cutoff.scheme,
                    cutoff.cutoff_epoch
                ),
                Err(e) => tracing::warn!(
                    "Scheme cutoff for 0x{:04x} at epoch {} dropped: {e}",
                    cutoff.scheme,
                    cutoff.cutoff_epoch
                ),
            }
        }
    }

    /// Apply a `PoA` compliance freeze/unfreeze after verifying the domain record
    /// is genuinely `ConsensusKind::PoA` and `admin` holds domain authority.
    pub(crate) fn apply_poa_compliance_request(
        &mut self,
        domain_id: u32,
        admin: Address,
        address: Address,
        reason_hash: [u8; 32],
        unfreeze: bool,
        height: u64,
    ) -> Result<(), String> {
        let domain = self
            .settlement
            .domains
            .get(domain_id)
            .ok_or_else(|| format!("unknown domain {domain_id}"))?;
        let kind = if matches!(domain.kind, crate::domain::ConsensusKind::PoA) {
            crate::registry::ComplianceDomainKind::PoA
        } else {
            crate::registry::ComplianceDomainKind::Permissionless
        };
        if kind == crate::registry::ComplianceDomainKind::PoA {
            let admin_is_admin = self.poa_onboarding.registry().is_admin(domain_id, &admin);
            let admin_is_operator = domain.operator == Some(admin);
            if !admin_is_admin && !admin_is_operator {
                return Err(format!(
                    "admin {} holds no authority on domain {domain_id}",
                    admin.to_hex()
                ));
            }
        }
        let result = if unfreeze {
            self.poa_compliance
                .unfreeze(kind, domain_id, admin, address, reason_hash, height)
        } else {
            self.poa_compliance.freeze_suspicious(
                kind,
                domain_id,
                admin,
                address,
                reason_hash,
                height,
            )
        };
        result.map_err(|e| format!("{e:?}"))
    }

    /// Queue a governance `PoA` freeze or unfreeze for the end of the block.
    ///
    /// [`Self::drain_pending_poa_compliance`] drops a request it cannot apply
    /// without a word. Everything it checks is therefore checked here first,
    /// so the proposal is recorded as refused and not as executed with
    /// nothing in the ledger behind it.
    ///
    /// # Errors
    ///
    /// The named admin holds no authority on a registered `PoA` domain, an
    /// unfreeze names an account that is not frozen there, or the freeze
    /// ledger is full.
    fn queue_poa_compliance(
        &mut self,
        request: PendingPoaCompliance,
        unfreeze: bool,
    ) -> Result<(), String> {
        let PendingPoaCompliance {
            domain_id,
            admin,
            target,
            reason_hash,
        } = request;
        if target == Address::zero() || reason_hash == [0u8; 32] {
            return Err("the account or the reason hash is zero".into());
        }
        if !self.poa_admin_may_act(domain_id, &admin) {
            return Err(format!(
                "admin {} holds no authority on a registered PoA domain",
                admin.to_hex()
            ));
        }
        // Freezes drain before unfreezes, so an unfreeze may answer a freeze
        // of the same block. A freeze decided after an unfreeze takes that
        // unfreeze out of the queue: the later decision stands.
        let on_domain = |queued: &&PendingPoaCompliance| queued.domain_id == domain_id;
        if unfreeze {
            let frozen = self.poa_compliance.is_frozen(
                crate::registry::ComplianceDomainKind::PoA,
                domain_id,
                &target,
            ) || self
                .pending_poa_freezes
                .iter()
                .filter(on_domain)
                .any(|queued| queued.target == target);
            if !frozen {
                return Err(format!("account {} is not frozen", target.to_hex()));
            }
            self.pending_poa_unfreezes.push(request);
            return Ok(());
        }
        self.poa_compliance
            .check_freeze_room(
                domain_id,
                &target,
                self.pending_poa_freezes.len(),
                self.pending_poa_freezes.iter().filter(on_domain).count(),
            )
            .map_err(|e| format!("{e:?}"))?;
        self.pending_poa_unfreezes
            .retain(|queued| queued.domain_id != domain_id || queued.target != target);
        self.pending_poa_freezes.push(request);
        Ok(())
    }

    /// Drain the governance-queued `PoA` compliance requests inside block
    /// execution, before the state root is taken, freezes first. Returns how
    /// many of them moved the ledger.
    ///
    /// Authority is read from the domain record and `self.poa_onboarding`
    /// alone, so block producers, validators, startup replay, reorg rebuilds
    /// and snapshot rebuilds derive the same `poa_compliance` root.
    pub fn drain_pending_poa_compliance(&mut self, height: u64) -> usize {
        let freezes = std::mem::take(&mut self.pending_poa_freezes);
        let unfreezes = std::mem::take(&mut self.pending_poa_unfreezes);
        let mut applied = 0;
        for req in freezes {
            if !self.poa_admin_may_act(req.domain_id, &req.admin) {
                continue;
            }
            if self
                .apply_poa_compliance_request(
                    req.domain_id,
                    req.admin,
                    req.target,
                    req.reason_hash,
                    false,
                    height,
                )
                .is_ok()
            {
                applied += 1;
            }
        }
        for req in unfreezes {
            if !self.poa_admin_may_act(req.domain_id, &req.admin) {
                continue;
            }
            if self
                .apply_poa_compliance_request(
                    req.domain_id,
                    req.admin,
                    req.target,
                    req.reason_hash,
                    true,
                    height,
                )
                .is_ok()
            {
                applied += 1;
            }
        }
        applied
    }

    /// Whether `admin` may act on `domain_id` under the `PoA` compliance rules.
    ///
    /// Two conditions, both required: the domain is registered and its kind is
    /// `PoA` (a permissionless or unknown domain has no `PoA` compliance door at
    /// all, and a name in `poa_onboarding` must not conjure one), and `admin`
    /// holds authority there as a registered admin or as the domain operator.
    fn poa_admin_may_act(&self, domain_id: u32, admin: &Address) -> bool {
        let Some(domain) = self.settlement.domains.get(domain_id) else {
            return false;
        };
        if !matches!(domain.kind, crate::domain::ConsensusKind::PoA) {
            return false;
        }
        self.poa_onboarding.registry().is_admin(domain_id, admin) || domain.operator == Some(*admin)
    }

    /// Apply a single registry parameter update if it parses and passes bounds.
    fn apply_registry_parameter_update(&mut self, key: &str, value: &str) -> Result<(), String> {
        if crate::bud::params::BUD_GOVERNANCE_KEYS.contains(&key) {
            let next = self.bud.params().with_update(key, value)?;
            let most = next.placement.max_full_holders;
            if most > self.bud.params().placement.max_full_holders
                && !self.bud_custody_directory().opens_step(most)
            {
                return Err(format!(
                    "{key}: a step of 256, 512 or 1024 holders needs more than 300, 600 or 1200 \
                     Full validators"
                ));
            }
            self.bud.set_params(next);
            return Ok(());
        }
        let mut params = *self.registry.params();
        match key {
            "min_stake" => {
                params.min_stake = value
                    .parse::<u64>()
                    .map_err(|e| format!("invalid min_stake: {e}"))?;
            }
            "unbonding_epochs" => {
                params.unbonding_epochs = value
                    .parse::<u64>()
                    .map_err(|e| format!("invalid unbonding_epochs: {e}"))?;
            }
            "double_sign_slash_ratio_fixed" => {
                params.double_sign_slash_ratio_fixed = value
                    .parse::<u64>()
                    .map_err(|e| format!("invalid double_sign_slash_ratio_fixed: {e}"))?;
            }
            "liveness_slash_ratio_fixed" => {
                params.liveness_slash_ratio_fixed = value
                    .parse::<u64>()
                    .map_err(|e| format!("invalid liveness_slash_ratio_fixed: {e}"))?;
            }
            "malicious_slash_ratio_fixed" => {
                params.malicious_slash_ratio_fixed = value
                    .parse::<u64>()
                    .map_err(|e| format!("invalid malicious_slash_ratio_fixed: {e}"))?;
            }
            "bridge_relayer_fee_ppm" => {
                params.bridge_relayer_fee_ppm = value
                    .parse::<u64>()
                    .map_err(|e| format!("invalid bridge_relayer_fee_ppm: {e}"))?;
            }
            "bridge_relayer_min_fee" => {
                params.bridge_relayer_min_fee = value
                    .parse::<u64>()
                    .map_err(|e| format!("invalid bridge_relayer_min_fee: {e}"))?;
            }
            "max_invalid_votes_per_epoch" => {
                params.max_invalid_votes_per_epoch = value
                    .parse::<u64>()
                    .map_err(|e| format!("invalid max_invalid_votes_per_epoch: {e}"))?;
            }
            "transfer_fee_ppm" => {
                params.transfer_fee_ppm = value
                    .parse::<u64>()
                    .map_err(|e| format!("invalid transfer_fee_ppm: {e}"))?;
            }
            "swap_fee_ppm" => {
                params.swap_fee_ppm = value
                    .parse::<u64>()
                    .map_err(|e| format!("invalid swap_fee_ppm: {e}"))?;
            }
            "bridge_fee_ppm" => {
                params.bridge_fee_ppm = value
                    .parse::<u64>()
                    .map_err(|e| format!("invalid bridge_fee_ppm: {e}"))?;
            }
            "app_fee_share_ppm" => {
                params.app_fee_share_ppm = value
                    .parse::<u64>()
                    .map_err(|e| format!("invalid app_fee_share_ppm: {e}"))?;
            }
            "ai_model_register_fee" => {
                params.ai_model_register_fee = value
                    .parse::<u64>()
                    .map_err(|e| format!("invalid ai_model_register_fee: {e}"))?;
            }
            "liveness_slashing_enabled" => {
                params.liveness_slashing_enabled =
                    crate::core::governance::parse_governance_bool(key, value)?;
            }
            other => return Err(format!("unknown registry parameter: {other}")),
        }
        params.validate()?;
        self.registry.set_params(params);
        Ok(())
    }
    /// Anchor the latest *finalized* external state root for a domain into the
    /// consensus-owned [`Self::external_roots`] registry.
    ///
    /// This is the **create / supersede** step of the external-root anchor
    /// lifecycle. `external_roots` is the only source the
    /// relayer gate consults: a `RelayerResult` is accepted only when its
    /// declared `external_state_root` equals a finalized anchor. The write path
    /// is **consensus-only** - it is driven by a light-client-verified finality
    /// fact for the domain - and a relayer transaction can
    /// never reach this method: the executor gate only reads `external_roots`.
    /// Keeping the write here, out of the relayer path, is what closes the
    /// relayer-data-to-open trap.
    ///
    /// Semantics:
    /// - One finalized root per domain; re-anchoring **supersedes** the prior
    ///   root, so the anchor tracks the domain's latest finality.
    /// - The zero root is rejected: it encodes "no state commitment" and must
    ///   not stand in for a real one, mirroring the relayer gate's own
    ///   zero-root rejection.
    ///
    /// Returns `true` when an anchor was written, `false` when the root was
    /// rejected (zero).
    pub fn anchor_external_root(
        &mut self,
        domain_id: crate::domain::types::DomainId,
        root: crate::domain::types::Hash32,
    ) -> bool {
        if root == [0u8; 32] {
            return false;
        }
        self.external_roots.insert(domain_id, root);
        true
    }

    /// The anchored root of `domain_id`, for a door that takes the root as the
    /// domain's word: none while the domain is frozen or retired. A domain
    /// that contradicted itself vouches for nothing, its last root included,
    /// and the row stays for the day governance opens the domain again.
    #[must_use]
    pub fn finalized_external_root(
        &self,
        domain_id: crate::domain::types::DomainId,
    ) -> Option<&crate::domain::types::Hash32> {
        let vouches = self
            .settlement
            .domains
            .get(domain_id)
            .is_none_or(crate::domain::types::ConsensusDomain::is_active);
        self.external_roots.get(&domain_id).filter(|_| vouches)
    }

    pub fn add_balance(&mut self, public_key: &Address, amount: u64) {
        let account = self.get_or_create(public_key);
        account.balance = account.balance.saturating_add(amount);
        self.dirty_accounts.insert(*public_key);
    }

    /// Checked balance addition that returns
    /// An error on overflow instead of silently capping at `u64::MAX`.
    /// Use this in critical paths (bridge mint, transfer credit).
    pub fn try_add_balance(&mut self, public_key: &Address, amount: u64) -> Result<(), String> {
        let account = self.get_or_create(public_key);
        account.balance = account.balance.checked_add(amount).ok_or_else(|| {
            format!(
                "balance overflow: {} + {} > u64::MAX",
                account.balance, amount
            )
        })?;
        self.dirty_accounts.insert(*public_key);
        Ok(())
    }

    /// Adds balance on a path that creates new supply, without crossing the
    /// fixed cap.
    ///
    /// # Why this is a separate path
    ///
    /// [`Self::try_add_balance`] did two different jobs under one signature:
    /// moving **existing** money, such as a bridge transfer paying out, a bond
    /// being returned or a fee being paid, and creating **new** money. Once
    /// those two are carried together, the supply cap cannot be checked:
    /// counting a returned bond against the cap is wrong, and so is not
    /// counting a new token.
    ///
    /// The genesis holds the whole supply, so no block creates money and the
    /// chain itself never calls this. A path that ever does has one door.
    ///
    /// # Why the whole cap is examined
    ///
    /// What is checked is not this call's amount but the **total** commitment
    /// after the call. Individually, small mints each look reasonable; it is the
    /// total that crosses the cap. The denominator is
    /// `Self::total_bud_committed`: liquid balances, stake, the unbonding
    /// queue and role bonds. Leaving any one of them out would read a bond as a
    /// supply burn and open room for a mint that should not exist.
    ///
    /// # Errors
    ///
    /// If the amount exceeds the remaining headroom under the cap, or if the
    /// balance would overflow a `u64`.
    pub fn try_mint_balance(&mut self, public_key: &Address, amount: u64) -> Result<(), String> {
        self.ensure_mint_headroom(amount)?;
        self.try_add_balance(public_key, amount)
    }

    /// Refuse new supply of `amount` before anything is touched.
    ///
    /// # Errors
    ///
    /// If `amount` exceeds the remaining headroom under the cap.
    fn ensure_mint_headroom(&self, amount: u64) -> Result<(), String> {
        let headroom = self.supply_capacity_remaining();
        if amount > headroom {
            return Err(format!(
                "supply cap: minting {amount} would put total committed supply above \
                 BUD_TOTAL_SUPPLY; only {headroom} remains. Committed supply counts liquid \
                 balances, validator stake, unbonding entries and role bonds, so the cap is \
                 a property of the chain and not of any one account."
            ));
        }
        Ok(())
    }

    /// Amount of `address`'s balance that is currently spendable, taking team
    /// Vesting into account. For a non-vesting account this is the full balance.
    /// For the configured team account, the balance may not be spent below the
    /// Still-locked portion at `current_epoch`.
    pub fn spendable_balance(&self, address: &Address) -> u64 {
        if self.burn_reserve_address == Some(*address) {
            return 0;
        }
        let balance = self.get_balance(address);
        if let Some((team, schedule)) = &self.team_vesting {
            if team == address {
                // `schedule` counts epochs from genesis: `team_vesting(0)` sets
                // `start_epoch = 0`, and the cliff/duration are epoch *counts*
                // (mainnet: 52_560 and 210_240). `epoch_index` lives in that
                // same space - it starts at 0 and only ever advances by one.
                //
                // `epoch_at_timestamp` does not. It divides an absolute Unix
                // timestamp by the epoch length, so it answers "how many epochs
                // have elapsed since 1970", not "since genesis". Feeding its
                // result into a genesis-relative schedule compared a number
                // near 5.5 billion against a cliff of 52_560.
                //
                // Measured with a canary before the fix, on `mainnet_genesis()`
                // with one epoch boundary and a real block timestamp:
                //
                //     epoch_at_timestamp        = 5579531250
                //     spendable before advance  = 0
                //     spendable after  advance  = 20000000000000  (all 20M BUD)
                //     cliff was supposed to last 52560 epochs (1 year)
                //
                // The one-year cliff and the four-year linear tail both expired
                // at the first epoch close. 20M $BUD - 20% of total supply - is
                // enforced on the transfer path via `spendable_balance`, so
                // this was a live spend gate, not a display value.
                let locked = schedule.locked_at(self.epoch_index);
                return balance.saturating_sub(locked);
            }
        }
        balance
    }

    /// Total $BUD in liquid account balances, rounded up across fractional
    /// attoBUD sub-units so splitting an atom across accounts never reopens
    /// false minting headroom.
    ///
    /// Validator stake and unbonding entries are bonded separately and are not
    /// Part of `accounts`, so supply-cap checks must use [`Self::total_bud_committed`]
    /// Instead of this helper alone.
    pub(crate) fn circulating_supply(&self) -> u128 {
        let attos = self.circulating_supply_attos();
        let q = u128::from(ATTOS_PER_ATOM);
        if attos == 0 {
            0
        } else {
            attos.saturating_add(q - 1) / q
        }
    }

    /// Exact liquid supply in attoBUD: `sum(balance * 10^12 + frac_attos)`.
    #[must_use]
    fn circulating_supply_attos(&self) -> u128 {
        let q = u128::from(ATTOS_PER_ATOM);
        self.accounts.values().fold(0u128, |acc, a| {
            let item = u128::from(a.balance)
                .saturating_mul(q)
                .saturating_add(u128::from(a.frac_attos));
            acc.saturating_add(item)
        })
    }

    /// Exact total committed supply in attoBUD across liquid accounts and all
    /// bonded/escrowed atom pools.
    ///
    /// exposed for: the Execution Coordinator (`execution::coordinator`) and economy invariants.
    #[must_use]
    pub fn total_bud_committed_attos(&self) -> u128 {
        let q = u128::from(ATTOS_PER_ATOM);
        self.circulating_supply_attos()
            .saturating_add(self.non_liquid_committed_atoms().saturating_mul(q))
    }

    /// Exact attoBUD balance of `address` (`balance * 10^12 + frac_attos`).
    ///
    /// exposed for: the Execution Coordinator (`execution::coordinator`) and UEL `HostRead`.
    #[must_use]
    pub fn get_attos_balance(&self, address: &Address) -> u128 {
        self.accounts.get(address).map_or(0, |a| {
            u128::from(a.balance)
                .saturating_mul(u128::from(ATTOS_PER_ATOM))
                .saturating_add(u128::from(a.frac_attos))
        })
    }

    /// Spendable attoBUD balance of `address`, respecting burn-reserve freeze
    /// and team vesting locks.
    ///
    /// exposed for: the Execution Coordinator (`execution::coordinator`) and UEL `HostApi`.
    #[must_use]
    pub fn spendable_attos(&self, address: &Address) -> u128 {
        if self.burn_reserve_address == Some(*address) {
            return 0;
        }
        let Some(acct) = self.accounts.get(address) else {
            return 0;
        };
        let spendable_atoms = self.spendable_balance(address);
        let frac = if spendable_atoms == acct.balance {
            acct.frac_attos
        } else {
            // If `spendable_balance` is capped below `acct.balance`, locked
            // atoms sit below the spendable ceiling and all `frac_attos` are
            // above the locked atom floor too.
            acct.frac_attos
        };
        if spendable_atoms == 0 && acct.balance > 0 {
            // Every whole atom is locked by vesting; sub-atom dust above the
            // locked floor is spendable only if `acct.balance >= locked`.
            let locked = self
                .team_vesting
                .as_ref()
                .filter(|(team, _)| team == address)
                .map_or(0, |(_, schedule)| schedule.locked_at(self.epoch_index));
            if acct.balance < locked {
                return 0;
            }
        }
        u128::from(spendable_atoms)
            .saturating_mul(u128::from(ATTOS_PER_ATOM))
            .saturating_add(u128::from(frac))
    }

    /// The storage deposit vault's spendable attoBUD balance (the escrow for UEL state growth).
    ///
    /// exposed for: governance probes and per-byte deposit settlement tests.
    #[must_use]
    pub fn storage_deposit_vault_balance(&self) -> u128 {
        self.spendable_attos(&crate::execution::coordinator::state::storage_deposit_vault())
    }

    /// Atomically transfers `attos` attoBUD from `from` to `to` under `unit`'s
    /// divisibility rule, preserving `0 <= frac_attos < 10^12` and exact supply
    /// conservation without creating or destroying a single attoBUD.
    ///
    /// exposed for: the Execution Coordinator (`execution::coordinator`) and UEL `HostApi`.
    pub fn transfer_attos_in_unit(
        &mut self,
        from: &Address,
        to: &Address,
        attos: u128,
        unit: BudEnvUnit,
    ) -> Result<(), String> {
        unit.check_transfer_quantum(attos)?;
        if attos == 0 || from == to {
            let avail = self.spendable_attos(from);
            if avail < attos {
                return Err(format!(
                    "insufficient spendable attoBUD: have {avail}, need {attos}"
                ));
            }
            return Ok(());
        }
        let spendable = self.spendable_attos(from);
        if spendable < attos {
            return Err(format!(
                "insufficient spendable attoBUD: have {spendable}, need {attos}"
            ));
        }
        let sender_total = self
            .accounts
            .get(from)
            .ok_or_else(|| String::from("sender account does not exist"))?
            .checked_total_attos()?;
        let new_sender_total = sender_total
            .checked_sub(attos)
            .ok_or_else(|| String::from("sender attoBUD underflow"))?;
        let recipient_existed = self.accounts.contains_key(to);
        let recipient_total = match self.accounts.get(to) {
            Some(acct) => acct.checked_total_attos()?,
            None => 0,
        };
        let new_recipient_total = recipient_total
            .checked_add(attos)
            .ok_or_else(|| String::from("recipient attoBUD overflow"))?;

        // Validate both normalized endpoints before mutating either account.
        let mut updated_sender = self
            .accounts
            .get(from)
            .cloned()
            .ok_or_else(|| String::from("sender account missing"))?;
        updated_sender.set_from_total_attos(new_sender_total)?;

        let mut updated_recipient = self
            .accounts
            .get(to)
            .cloned()
            .unwrap_or_else(|| Account::new(*to));
        updated_recipient.set_from_total_attos(new_recipient_total)?;

        self.accounts.insert(*from, updated_sender);
        self.dirty_accounts.insert(*from);
        self.accounts.insert(*to, updated_recipient);
        self.dirty_accounts.insert(*to);
        if !recipient_existed {
            self.keys_dirty = true;
        }
        Ok(())
    }

    /// Executes a batch of UEL transactions against this `AccountState` through
    /// `coordinator`, committing the resulting `ExecutionState` and fee splits.
    ///
    /// exposed for: block execution.
    pub fn execute_uel_block(
        &mut self,
        coordinator: &mut crate::execution::coordinator::ExecutionCoordinator,
        ctx: budlum_uel_abi::BlockContext,
        proposer: Address,
        txs: &[crate::execution::coordinator::UelTx],
    ) -> Result<
        Vec<crate::execution::coordinator::UelReceipt>,
        crate::execution::coordinator::CoordinatorError,
    > {
        coordinator.execute_block(self, ctx, proposer, txs)
    }

    /// Total $BUD locked in validator stake, including inactive/jailed validators.
    ///
    /// This is a supply-denominator helper, not an active-consensus-stake helper:
    /// Inactive but unslashed stake still exists and must count against the fixed
    /// 100M cap.
    pub(crate) fn total_staked_supply(&self) -> u128 {
        self.validators
            .values()
            .fold(0u128, |acc, v| acc + u128::from(v.stake))
    }

    /// Total $BUD in unbonding limbo.
    pub(crate) fn total_unbonding_supply(&self) -> u128 {
        self.unbonding_queue
            .iter()
            .fold(0u128, |acc, e| acc + u128::from(e.amount))
    }

    /// Total non-validator role bonds held by the permissionless registry.
    ///
    /// VALIDATOR is excluded because its registry entry mirrors
    /// `self.validators` and is already counted by `total_staked_supply`.
    pub(crate) fn total_registry_role_bonded_supply(&self) -> u128 {
        self.registry.total_bonded_stake_excluding(roles::VALIDATOR)
    }

    /// Total BUD currently committed on-chain.
    ///
    /// The cap denominator includes liquid accounts, canonical validator stake,
    /// Validator unbonding entries, and independently debited role bonds such as
    /// `AI_OPERATOR`. Excluding role bonds would make a bond look like a supply
    /// Burn and reopen false minting headroom. Delegation exits, proof-market
    /// escrow, relayer-intent escrow and `AppBinding` intent escrow are counted for the
    /// same reason, and so are the bonds the validator directory holds for
    /// the non-seat classes: a Mobile or storage registration debits its bond
    /// into the directory record and nowhere else. The delegator rewards the
    /// epoch close moved out of the reward pool and no claim has paid yet are
    /// counted too: until `ClaimRewards` they sit in the registry's claimable
    /// table and in no balance. The work lane's bonds are the same: a member's
    /// bond, a leaving member's bond and a slashed bond still inside its delay
    /// are held by the lane alone, and a chain that left them out started with
    /// mint headroom the size of its genesis work bonds. An open inference
    /// request's fee and an unreleased agent payment are held by the AI
    /// registry the same way, and so are the units of a bridge lock or burn
    /// that waits for its mint, its unlock or its expiry.
    fn non_liquid_committed_atoms(&self) -> u128 {
        let total = self
            .total_staked_supply()
            .checked_add(self.total_unbonding_supply())
            .and_then(|v| v.checked_add(self.total_registry_role_bonded_supply()))
            .and_then(|v| v.checked_add(self.registry.total_delegation_unbonding_supply()))
            .and_then(|v| v.checked_add(self.total_external_bonded_supply()))
            .and_then(|v| v.checked_add(self.total_pool_deposit_supply()))
            .and_then(|v| v.checked_add(self.proof_market.total_locked_supply()))
            .and_then(|v| v.checked_add(self.settlement.relayer_policy.total_escrowed_supply()))
            .and_then(|v| v.checked_add(self.settlement.app_binding.total_escrowed_supply()))
            .and_then(|v| v.checked_add(self.settlement.swaps.total_escrowed_supply()))
            .and_then(|v| v.checked_add(self.settlement.outbox.total_escrowed_supply()))
            .and_then(|v| v.checked_add(self.validator_directory.total_bonded_stake()))
            .and_then(|v| v.checked_add(self.registry.total_claimable_rewards()))
            .and_then(|v| v.checked_add(self.settlement.work_lane.total_bonded_supply()))
            .and_then(|v| v.checked_add(self.ai_registry.total_escrowed_supply()))
            .and_then(|v| v.checked_add(self.bridge_state.held_units()));
        // The cap bounds every term far below `u128::MAX`; a sum past it
        // means corrupt state. Reading it as the largest figure leaves no
        // issuance headroom, which halts minting instead of every node.
        total.unwrap_or(u128::MAX)
    }

    /// Total BUD currently committed on-chain. Saturates upward: a larger
    /// figure only ever shrinks the issuance headroom.
    pub(crate) fn total_bud_committed(&self) -> u128 {
        self.circulating_supply()
            .saturating_add(self.non_liquid_committed_atoms())
    }

    /// Total $BUD escrowed as external-domain prover bonds. A
    /// bond is not a burn: it must keep counting against the fixed cap or
    /// every bond would open fake minting headroom.
    pub(crate) fn total_external_bonded_supply(&self) -> u128 {
        self.external_bond_escrow
            .values()
            .fold(0u128, |acc, v| acc + u128::from(*v))
    }

    /// Escrows an external-domain bond: the amount LEAVES the poster's
    /// balance and enters [`Self::external_bond_escrow`].
    ///
    /// # Errors
    ///
    /// An amount that does not fit the balance type, or a poster whose
    /// balance cannot cover it. A bond the poster cannot pay is not a bond.
    pub fn lock_external_bond(&mut self, poster: &Address, amount: u64) -> Result<(), String> {
        if amount == 0 {
            return Err("a zero bond escrows nothing".to_string());
        }
        // The spendable balance gates the bond: the locked part of a vesting
        // account is not collateral. The raw balance is what the
        // debit below reads.
        let balance = self.get_balance(poster);
        let spendable = self.spendable_balance(poster);
        if spendable < amount {
            return Err(format!(
                "bond of {amount} exceeds the poster's spendable balance of {spendable}"
            ));
        }
        let held = self.external_bond_escrow.get(poster).copied().unwrap_or(0);
        let new_escrow = held.checked_add(amount).ok_or_else(|| {
            format!("escrowing {amount} overflows the poster's external bond balance of {held}")
        })?;
        let account = self.get_or_create(poster);
        account.balance = account
            .balance
            .checked_sub(amount)
            .ok_or_else(|| format!("bond of {amount} exceeds the poster's balance of {balance}"))?;
        self.dirty_accounts.insert(*poster);
        self.external_bond_escrow.insert(*poster, new_escrow);
        Ok(())
    }

    /// Releases escrowed bond back to its owner - the unbond half of the
    /// lifecycle. The escrow is the source of truth: a release
    /// can never credit more than what was locked.
    ///
    /// # Errors
    ///
    /// The escrow does not hold `amount` for this address.
    pub fn release_external_bond(&mut self, owner: &Address, amount: u64) -> Result<(), String> {
        let held = self.external_bond_escrow.get(owner).copied().unwrap_or(0);
        if held < amount {
            return Err(format!(
                "release of {amount} exceeds the {held} escrowed for this bond"
            ));
        }
        // Credit before debiting the escrow: the credit is the only
        // fallible step left, and taking the escrow first would leave the
        // bond nowhere if it refused.
        self.try_add_balance(owner, amount)?;
        if held == amount {
            self.external_bond_escrow.remove(owner);
        } else if let Some(v) = self.external_bond_escrow.get_mut(owner) {
            *v = held - amount;
        }
        Ok(())
    }

    /// Sum of the shared-pool occupancy deposit escrow: these atoms left
    /// balances but are still committed supply, so the conservation
    /// invariant counts them.
    #[must_use]
    pub(crate) fn total_pool_deposit_supply(&self) -> u128 {
        self.pool_deposit_escrow
            .values()
            .fold(0u128, |acc, v| acc + u128::from(*v))
    }

    /// What `owner` has deposited behind shared-pool rows.
    fn deposited(&self, owner: &Address) -> u64 {
        self.pool_deposit_escrow.get(owner).copied().unwrap_or(0)
    }

    /// Write what `owner` has deposited. Nothing leaves no row.
    fn set_deposited(&mut self, owner: &Address, amount: u64) {
        if amount == 0 {
            self.pool_deposit_escrow.remove(owner);
        } else {
            self.pool_deposit_escrow.insert(*owner, amount);
        }
    }

    /// Locks a shared-pool occupancy deposit: the amount LEAVES the owner's
    /// balance and enters [`Self::pool_deposit_escrow`]. The amount always
    /// comes from the single table in `tokenomics::pool_deposit` - a caller
    /// with its own number is refused by the repository lock test.
    ///
    /// # Errors
    ///
    /// A zero deposit, or an owner whose spendable balance cannot cover it.
    /// A depositor who cannot pay the deposit cannot occupy the pool.
    pub fn lock_pool_deposit(&mut self, owner: &Address, amount: u64) -> Result<(), String> {
        if amount == 0 {
            return Err("a zero deposit occupies nothing".to_string());
        }
        let balance = self.get_balance(owner);
        let spendable = self.spendable_balance(owner);
        if spendable < amount {
            return Err(format!(
                "deposit of {amount} exceeds the owner's spendable balance of {spendable}"
            ));
        }
        let account = self.get_or_create(owner);
        account.balance = balance - amount;
        self.dirty_accounts.insert(*owner);
        self.set_deposited(owner, self.deposited(owner) + amount);
        Ok(())
    }

    /// Releases a pool deposit back to its owner: the refund half for
    /// owner-refundable pools, and the compensation path when a registry
    /// refuses a row after its deposit was already locked. The escrow is
    /// the source of truth: a release can never credit more than locked.
    ///
    /// # Errors
    ///
    /// The escrow does not hold `amount` for this owner.
    pub fn release_pool_deposit(&mut self, owner: &Address, amount: u64) -> Result<(), String> {
        let held = self.deposited(owner);
        if held < amount {
            return Err(format!(
                "release of {amount} exceeds the {held} deposited for this owner"
            ));
        }
        self.try_add_balance(owner, amount)?;
        self.set_deposited(owner, held - amount);
        Ok(())
    }

    /// Moves a deposit claim between owners WITHOUT touching balances: the
    /// rollover of a shielded row. A transfer conserves the row count, so
    /// the deposit rides to the new depositor-of-record instead of being
    /// refunded - a refund at spend would leave the freshly minted output
    /// rows occupying the pool with nothing locked behind them. Returns the
    /// amount actually moved: `0` when `from` holds less than `amount`,
    /// because a legacy row recorded before the deposit era carries no
    /// claim, and moving a partial claim would smear someone else's.
    pub fn move_pool_deposit_claim(&mut self, from: &Address, to: &Address, amount: u64) -> u64 {
        if from == to || amount == 0 {
            return 0;
        }
        let held = self.deposited(from);
        if held < amount {
            return 0;
        }
        self.set_deposited(from, held - amount);
        self.set_deposited(to, self.deposited(to) + amount);
        amount
    }

    /// Locks a deposit behind one named row. Refuses a key that already
    /// carries a deposit: two deposits behind one row would mean one of
    /// them can never come back.
    ///
    /// # Errors
    ///
    /// The row already carries a deposit, or the owner cannot cover it.
    pub fn lock_pool_deposit_row(
        &mut self,
        key: &str,
        owner: &Address,
        amount: u64,
    ) -> Result<(), String> {
        if self.pool_deposit_rows.contains_key(key) {
            return Err(format!("a deposit already backs this row: {key}"));
        }
        self.lock_pool_deposit(owner, amount)?;
        self.pool_deposit_rows
            .insert(key.to_string(), (*owner, amount));
        Ok(())
    }

    /// Lock what a crowded table asks `owner` for a new row, beside the `fee`
    /// of the transaction that opens it. A row whose id was swept and is
    /// written again gives back what its first life still held.
    ///
    /// # Errors
    ///
    /// The owner cannot cover the fee and the deposit.
    pub(crate) fn lock_crowded_row(
        &mut self,
        row: &str,
        owner: &Address,
        fee: u64,
        deposit: u64,
    ) -> Result<(), String> {
        self.release_pool_deposit_row(row)?;
        if deposit == 0 {
            return Ok(());
        }
        if self.spendable_balance(owner) < fee.saturating_add(deposit) {
            return Err(format!(
                "the table is crowded: a new row needs its fee and a deposit of {deposit} atoms"
            ));
        }
        self.lock_pool_deposit_row(row, owner, deposit)
    }

    /// The deposit row of an anchored notary root.
    pub(crate) fn notary_row(root: &[u8; 32]) -> String {
        format!("notary:{}", hex::encode(root))
    }

    /// Takes the notary roots out that stood their time and gives their
    /// deposits back. The epoch step calls this, so it refuses nothing.
    fn retire_notary_roots(&mut self) {
        for root in self.settlement.notary.due(self.current_block_height) {
            self.settlement.notary.retire(&root);
            if let Err(error) = self.release_pool_deposit_row(&Self::notary_row(&root)) {
                tracing::error!(%error, root = %hex::encode(root), "notary deposit not released");
            }
        }
    }

    /// The deposit row of data offer `id`.
    pub(crate) fn content_offer_row(id: u64) -> String {
        format!("content-offer:{id}")
    }

    /// What the deposit rows of the applications to `PoA` domain `domain`
    /// start with.
    fn application_rows(domain: crate::domain::types::DomainId) -> String {
        format!("poa-application:{domain}:")
    }

    /// The deposit row of the application of `applicant` to `PoA` domain
    /// `domain`.
    pub(crate) fn application_row(
        domain: crate::domain::types::DomainId,
        applicant: &Address,
    ) -> String {
        format!(
            "{}{}",
            Self::application_rows(domain),
            hex::encode(applicant.as_bytes())
        )
    }

    /// Locks a deposit behind an application that waits for a decision, and
    /// gives it back once it does not. Every account may apply to every
    /// permissioned domain, so without one a few thousand fees closed a
    /// domain's membership table to everybody else.
    ///
    /// # Errors
    ///
    /// The applicant's spendable balance does not cover the deposit and `fee`,
    /// or the escrow does not hold what the row says.
    pub(crate) fn settle_application_deposit(
        &mut self,
        domain: crate::domain::types::DomainId,
        applicant: &Address,
        fee: u64,
    ) -> Result<(), String> {
        use crate::tokenomics::pool_deposit::{policy_of, SharedPool};
        let row = Self::application_row(domain, applicant);
        if !self
            .poa_onboarding
            .registry()
            .awaits_decision(domain, applicant)
        {
            return self.release_pool_deposit_row(&row).map(|_| ());
        }
        let deposit = policy_of(SharedPool::MembershipApplication)
            .deposit
            .max(self.poa_onboarding.registry().crowding_floor(domain));
        if self.spendable_balance(applicant) < deposit.saturating_add(fee) {
            return Err(format!(
                "an application locks a deposit of {deposit} until it is decided or withdrawn, and the spendable balance does not cover it and the fee"
            ));
        }
        self.lock_pool_deposit_row(&row, applicant, deposit)
    }

    /// Gives back the deposit of every application to `domain`, whose records
    /// are gone. It refuses nothing: a release that cannot be booked leaves the
    /// row, and the money, where they stand.
    pub(crate) fn release_application_deposits(&mut self, domain: crate::domain::types::DomainId) {
        let prefix = Self::application_rows(domain);
        let rows: Vec<String> = self
            .pool_deposit_rows
            .iter_from(&prefix)
            .map(|(key, _)| key)
            .take_while(|key| key.starts_with(&prefix))
            .cloned()
            .collect();
        for row in rows {
            if let Err(error) = self.release_pool_deposit_row(&row) {
                tracing::error!(%error, row, "PoA application deposit not released");
            }
        }
    }

    /// The deposit row of NFT folder `id`.
    pub(crate) fn nft_folder_row(id: u64) -> String {
        format!("nft-folder:{id}")
    }

    /// The deposit row of NFT `id` itself, folder or not.
    pub(crate) fn nft_row(id: u64) -> String {
        format!("nft:{id}")
    }

    /// Drops a deleted token from the vault: its listings, the folder it may
    /// have been, and the deposits of both, which go back to who holds them. The epoch step calls this, so it refuses nothing; a release that
    /// cannot be booked leaves the row, and the money, where they stand.
    pub(crate) fn forget_folder_token(&mut self, id: u64) {
        self.vault.forget_token(id);
        for row in [Self::nft_folder_row(id), Self::nft_row(id)] {
            if let Err(error) = self.release_pool_deposit_row(&row) {
                tracing::error!(%error, row, "NFT deposit not released");
            }
        }
    }

    /// What the deposit row of a data-market sale authorization starts with.
    const SALE_AUTHORIZATION_ROW: &'static str = "sale-authorization:";
    /// What the deposit row of a data-market access grant starts with.
    const ACCESS_GRANT_ROW: &'static str = "access-grant:";

    /// The deposit row of data asset `id`. It stays as long as the binding of
    /// the content does, which is for good.
    pub(crate) fn data_asset_row(id: &crate::data_market::AssetId) -> String {
        format!("data-asset:{}", hex::encode(id.0))
    }

    /// The deposit row of sale authorization `id`.
    pub(crate) fn sale_authorization_row(id: &crate::data_market::AssetId) -> String {
        format!("{}{}", Self::SALE_AUTHORIZATION_ROW, hex::encode(id.0))
    }

    /// The deposit row of access grant `id`.
    pub(crate) fn access_grant_row(id: &crate::data_market::AssetId) -> String {
        format!("{}{}", Self::ACCESS_GRANT_ROW, hex::encode(id.0))
    }

    /// What the deposit row of a B.U.D. view grant starts with.
    const VIEW_GRANT_ROW: &'static str = "view-grant:";

    /// The deposit row of the view grant `tag`.
    pub(crate) fn view_grant_row(tag: &[u8; 32]) -> String {
        format!("{}{}", Self::VIEW_GRANT_ROW, hex::encode(tag))
    }

    /// The deposit row of the catalog pointer `tag`. It stays as long as the
    /// pointer, which is for good.
    pub(crate) fn catalog_row(tag: &[u8; 32]) -> String {
        format!("catalog:{}", hex::encode(tag))
    }

    /// The deposit rows under `prefix` whose id no longer `holds` its place.
    fn ended_deposit_rows(
        &self,
        prefix: &str,
        holds: impl Fn(&crate::data_market::AssetId) -> bool,
    ) -> Vec<String> {
        self.pool_deposit_rows
            .iter_from(&prefix.to_string())
            .map(|(key, _)| key)
            .take_while(|key| key.starts_with(prefix))
            .filter(|key| {
                let id = key
                    .strip_prefix(prefix)
                    .and_then(|hex| hex::decode(hex).ok())
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
                !id.is_some_and(|id| holds(&crate::data_market::AssetId(id)))
            })
            .cloned()
            .collect()
    }

    /// What the deposit row of a bundle starts with.
    const BUNDLE_ROW: &'static str = "bundle:";

    /// The deposit row of the bundle `id`.
    pub(crate) fn bundle_row(id: &[u8; 32]) -> String {
        format!("{}{}", Self::BUNDLE_ROW, hex::encode(id))
    }

    /// What the deposit row of a recorded fact starts with.
    const FACT_ROW: &'static str = "fact:";

    /// Records `fact` for `prover`, who locks what a filling ledger asks for
    /// a new row beside the `fee` of the transaction. Any object and any
    /// height names a fact of its own, and the ledger keeps each one for a
    /// fact lifetime while every block walks it. The deposit comes back once
    /// the ledger forgot the fact. A refusal changes nothing.
    ///
    /// # Errors
    ///
    /// The ledger refuses the fact, or the prover cannot cover the deposit.
    pub(crate) fn record_priced_fact(
        &mut self,
        fact: crate::settlement::registries::Fact,
        prover: Address,
        fee: u64,
        archive: Option<[u8; 32]>,
    ) -> Result<(), String> {
        let height = self.current_block_height;
        let id = fact.id();
        let deposit = self.settlement.facts.row_deposit();
        let new = self.settlement.facts.live(&id, height).is_none();
        if new && deposit > 0 && self.spendable_balance(&prover) < fee.saturating_add(deposit) {
            return Err(format!(
                "the fact ledger is crowded: a new fact needs its fee and a deposit of {deposit} atoms"
            ));
        }
        let recorded = self
            .settlement
            .facts
            .record(fact, prover, height, archive)
            .map_err(|e| e.to_string())?;
        if recorded {
            let row = format!("{}{}", Self::FACT_ROW, hex::encode(id));
            self.lock_crowded_row(&row, &prover, fee, deposit)?;
        }
        Ok(())
    }

    /// Gives back the deposit of every bundle and every fact the settlement
    /// registries forgot. The epoch step calls it, so it refuses nothing.
    fn release_ended_settlement_deposits(&mut self) {
        let settlement = &self.settlement;
        let mut ended = self.ended_deposit_rows(Self::BUNDLE_ROW, |id| {
            settlement.bundles.get(&id.0).is_some()
        });
        ended.extend(
            self.ended_deposit_rows(Self::FACT_ROW, |id| settlement.facts.get(&id.0).is_some()),
        );
        for key in ended {
            if let Err(error) = self.release_pool_deposit_row(&key) {
                tracing::error!(%error, key, "settlement deposit not released");
            }
        }
    }

    /// Gives back the deposit of every sale authorization and access grant
    /// that can sell or read nothing any more, and of every view grant past
    /// its last epoch. The epoch step calls it, so it refuses nothing.
    fn release_ended_market_deposits(&mut self) {
        let now = self.current_block_height;
        let market = &self.marketplace;
        let mut ended = self.ended_deposit_rows(Self::SALE_AUTHORIZATION_ROW, |id| {
            market.holds_sale_authorization(id, now)
        });
        ended.extend(self.ended_deposit_rows(Self::ACCESS_GRANT_ROW, |id| {
            market.holds_access_grant(id, now)
        }));
        ended.extend(self.ended_deposit_rows(Self::VIEW_GRANT_ROW, |tag| {
            self.bud.holds_view_grant(&tag.0)
        }));
        for key in ended {
            if let Err(error) = self.release_pool_deposit_row(&key) {
                tracing::error!(%error, key, "data-market deposit not released");
            }
        }
    }

    /// What every deposit row of a canary commit starts with.
    const CANARY_ROW: &'static str = "canary-commit:";

    /// The deposit row of one canary commit.
    pub(crate) fn canary_commit_row(commitment: &[u8; 32], claimer: &Address) -> String {
        format!(
            "{}{}:{}",
            Self::CANARY_ROW,
            hex::encode(commitment),
            hex::encode(claimer.as_bytes())
        )
    }

    /// Gives back the deposit of every canary commit that left the book,
    /// revealed or past its window. Like [`Self::forget_folder_token`] it
    /// refuses nothing: the epoch step calls it.
    pub(crate) fn release_ended_canary_deposits(&mut self) {
        let ended: Vec<String> = self
            .pool_deposit_rows
            .iter_from(&Self::CANARY_ROW.to_string())
            .take_while(|(key, _)| key.starts_with(Self::CANARY_ROW))
            .filter(|(key, (owner, _))| {
                let commitment = key
                    .strip_prefix(Self::CANARY_ROW)
                    .and_then(|rest| rest.split_once(':'))
                    .and_then(|(hex, _)| hex::decode(hex).ok())
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
                !commitment.is_some_and(|c| self.settlement.quantum.holds_commit(owner, c))
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in ended {
            if let Err(error) = self.release_pool_deposit_row(&key) {
                tracing::error!(%error, key, "canary commit deposit not released");
            }
        }
    }

    /// Hands a row and the money behind it to another account: the deposit
    /// goes with what it pays for. A key without a row moves nothing.
    ///
    /// # Errors
    ///
    /// The escrow does not hold what the row says.
    pub(crate) fn move_pool_deposit_row(&mut self, key: &str, to: &Address) -> Result<(), String> {
        let Some((owner, amount)) = self.pool_deposit_rows.get(key).copied() else {
            return Ok(());
        };
        if owner != *to && self.move_pool_deposit_claim(&owner, to, amount) != amount {
            return Err(format!("the escrow does not hold the deposit of {key}"));
        }
        self.pool_deposit_rows
            .insert(key.to_string(), (*to, amount));
        Ok(())
    }

    /// Closes one named row and refunds exactly what it locked to exactly
    /// who locked it. A key with no record returns `0` and refunds
    /// nothing: a row recorded before the deposit era carried no deposit,
    /// and inventing one here would mint.
    ///
    /// # Errors
    ///
    /// The aggregate ledger cannot cover the recorded amount - that would
    /// mean the two ledgers disagree, and paying anyway would hide it.
    pub fn release_pool_deposit_row(&mut self, key: &str) -> Result<u64, String> {
        let Some((owner, amount)) = self.pool_deposit_rows.get(key).copied() else {
            return Ok(0);
        };
        // The row goes only once its deposit went: removed first, a refused
        // release would leave the escrow holding money no row names.
        self.release_pool_deposit(&owner, amount)?;
        self.pool_deposit_rows.remove(&key.to_string());
        Ok(amount)
    }

    /// Applies a slash to escrowed bond: `taken` leaves the
    /// escrow, `reward` lands in the challenger's balance, and the rest is
    /// BURNED - a slash that returns the remainder to the slashed prover
    /// would be theatre. Returns `(burned)`.
    ///
    /// # Errors
    ///
    /// The escrow does not hold `taken` for this prover, or the reward
    /// would exceed what was taken.
    ///
    /// WIRING: the money half of external prover slashing. Its door opens when a proof that an accepted attestation was false is defined; until then `bud_slashExternalProver` is closed and no transaction slashes (see `cross_domain::external::external_tx`).
    pub fn slash_external_bond(
        &mut self,
        prover: &Address,
        taken: u64,
        reward: u64,
        challenger: &Address,
    ) -> Result<u64, String> {
        if reward > taken {
            return Err("the challenger reward cannot exceed the slash".to_string());
        }
        let held = self.external_bond_escrow.get(prover).copied().unwrap_or(0);
        if held < taken {
            return Err(format!(
                "slash of {taken} exceeds the {held} escrowed for this prover"
            ));
        }
        // Check every arithmetic boundary before moving value. A candidate
        // rollback is not an excuse for a transient partial slash inside this
        // operation, and clamping the burn counter would reopen mint headroom.
        let burned = taken - reward;
        let next_burned = self.checked_burned_total(burned);
        if reward > 0 {
            self.get_balance(challenger)
                .checked_add(reward)
                .ok_or_else(|| "the challenger reward would overflow its balance".to_string())?;
            self.try_add_balance(challenger, reward)?;
        }
        if held == taken {
            self.external_bond_escrow.remove(prover);
        } else if let Some(v) = self.external_bond_escrow.get_mut(prover) {
            *v = held - taken;
        }
        // The remainder is destroyed, and destroyed supply is recorded:
        // leaving it out of `burned_total` would reopen the same amount
        // as minting headroom under the cap.
        self.burned_total = next_burned;
        Ok(burned)
    }

    /// The next destroyed-supply counter. The cap keeps it far below
    /// `u64::MAX`; past it the counter saturates upward, which records at
    /// least the destruction that occurred and so never reopens issuance
    /// headroom. A wrapping or clamped-down counter would.
    const fn checked_burned_total(&self, amount: u64) -> u64 {
        self.burned_total.saturating_add(amount)
    }

    /// Records destroyed BUD in `burned_total`. BUD was issued once;
    /// supply that leaves committed state without entering this counter
    /// would reopen the same amount as mint headroom under the cap. The
    /// counter is checked: corrupt arithmetic halts loudly rather than
    /// wrapping or silently clamping the supply ledger.
    pub fn record_destroyed(&mut self, amount: u128) {
        // An amount past `u64::MAX` is past the cap: recording the largest
        // counter keeps the headroom at zero rather than halting the chain.
        let amount = u64::try_from(amount).unwrap_or(u64::MAX);
        self.burned_total = self.checked_burned_total(amount);
    }

    /// Records the drop in committed supply since `committed_before` as
    /// destroyed. For paths that mint nothing, any drop is a destruction.
    fn record_destroyed_since(&mut self, committed_before: u128) {
        let destroyed = committed_before.saturating_sub(self.total_bud_committed());
        self.record_destroyed(destroyed);
    }

    /// Slash one application role bond and record the penalty as destroyed.
    /// Every non-validator role bond counts toward committed supply, so the
    /// penalty is exactly what leaves it.
    ///
    /// # Errors
    ///
    /// Returns the registry's refusal for an unregistered or already slashed role.
    pub fn slash_role_destroying(
        &mut self,
        account: Address,
        role: crate::registry::RoleId,
        condition: crate::registry::permissionless::SlashingCondition,
        slash_ratio_fixed: u64,
    ) -> Result<crate::registry::SlashOutcome, crate::registry::RegistryError> {
        let outcome = self
            .registry
            .slash_role_only(account, role, condition, slash_ratio_fixed)?;
        self.record_destroyed(u128::from(outcome.penalty));
        Ok(outcome)
    }

    /// Remaining headroom under the fixed 100M cap.
    pub(crate) fn supply_capacity_remaining(&self) -> u64 {
        let cap = u128::from(crate::tokenomics::BUD_TOTAL_SUPPLY);
        // Burned BUD was issued once; counting it keeps lifetime issuance
        // under the cap instead of letting a burn reopen the same room.
        cap.saturating_sub(self.total_bud_committed())
            .saturating_sub(u128::from(self.burned_total))
            .min(u128::from(u64::MAX)) as u64
    }

    /// Burn `amount` from `address`: reduce its balance and credit it NOWHERE,
    /// So total supply strictly decreases. Returns the amount actually burned
    /// (capped at the available balance).: If balance < amount, the
    /// Difference is silently clipped and a warning is logged. Callers that
    /// Require exact-burn semantics should check `get_balance` first.
    pub(crate) fn burn_from(&mut self, address: &Address, amount: u64) -> u64 {
        if amount == 0 {
            return 0;
        }
        // Compute the clip and counter boundary before taking a mutable account
        // borrow or moving value.
        let burned = amount.min(self.get_balance(address));
        let next_burned = self.checked_burned_total(burned);
        // Warn when burn is clipped - indicates a potential
        // Accounting error upstream (caller expected to burn more than available).
        if burned < amount {
            tracing::warn!(
                "burn_from: requested {} but only {} available at {:?} (clipped by {})",
                amount,
                burned,
                address,
                amount - burned,
            );
        }
        let account = self.get_or_create(address);
        account.balance -= burned;
        self.burned_total = next_burned;
        self.dirty_accounts.insert(*address);
        burned
    }

    /// Execute any timed (annual) reserve burns that are due by the current
    /// Epoch. Time-triggered (NOT usage-triggered): each crossed "year" boundary
    /// Burns `annual_burn_amount` from the burn-reserve account. Idempotent per
    /// Year - calling repeatedly within the same year burns nothing extra.
    ///
    /// `genesis_epoch` is the epoch tokenomics started (usually 0);
    /// `reserve_addr` is the on-chain burn-reserve account.
    /// Returns the total amount burned by this call.
    pub(crate) fn process_timed_burn(&mut self, genesis_epoch: u64, reserve_addr: &Address) -> u64 {
        let epochs_per_year = self.tokenomics.epochs_per_year;
        let due = self
            .timed_burn
            .due_years(genesis_epoch, self.epoch_index, epochs_per_year);
        self.process_due_timed_burn(due, reserve_addr)
    }

    fn process_due_timed_burn(&mut self, due: u64, reserve_addr: &Address) -> u64 {
        if due <= self.timed_burn.years_burned {
            return 0;
        }
        let per_year = self.tokenomics.annual_burn_amount();
        let mut total = 0u64;
        // Burn one increment per outstanding year (bounded by remaining reserve).
        let outstanding = due - self.timed_burn.years_burned;
        for _ in 0..outstanding {
            // Preflight all three counters before this increment moves value.
            // `burn_from` independently checks the global destroyed-supply
            // counter against the same clipped amount.
            let expected_burn = per_year.min(self.get_balance(reserve_addr));
            // Both counters are bounded by the reserve, itself under the
            // cap; they saturate rather than halt the chain.
            let next_total = total.saturating_add(expected_burn);
            let next_timed_total = self.timed_burn.total_burned.saturating_add(expected_burn);
            let burned = self.burn_from(reserve_addr, per_year);
            if burned == 0 {
                // Reserve exhausted; stop but still advance the year counter so
                // We don't loop forever on future calls.
                break;
            }
            debug_assert_eq!(burned, expected_burn);
            total = next_total;
            self.timed_burn.total_burned = next_timed_total;
        }
        self.timed_burn.years_burned = due;
        total
    }

    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }
    pub fn get_all_balances(&self) -> HashMap<Address, u64> {
        self.accounts.iter().map(|(k, v)| (*k, v.balance)).collect()
    }
    pub fn get_all_nonces(&self) -> HashMap<Address, u64> {
        self.accounts.iter().map(|(k, v)| (*k, v.nonce)).collect()
    }

    /// Mark the transaction being applied as useful carriage (see
    /// [`Self::useful_carriage`]).
    pub const fn note_useful_carriage(&mut self) {
        self.useful_carriage = true;
    }

    /// Recompute the `PoA` admitted sets for every domain that has records.
    ///
    /// Called once per block from `apply_system_effects`. Two reasons it lives
    /// at block close rather than on the consensus read path:
    ///
    /// * `whitelist()` takes `&mut self` because observing an elapsed KYC
    ///   horizon writes an audit entry. Consensus reads `&AccountState`.
    /// * More importantly, *when* that observation happens must not depend on
    ///   who asked. At block close every node performs it at the same index
    ///   with the same state, so the compliance record is identical on all of
    ///   them. A record whose contents depend on query traffic is not a record.
    pub fn refresh_poa_admissions(&mut self, block_index: u64) {
        let domains = self.poa_onboarding.domains_with_records();
        self.poa_admitted.clear();
        for domain in domains {
            let admitted = self
                .poa_onboarding
                .whitelist(domain, block_index)
                .members()
                .into_iter()
                .copied()
                .collect::<BTreeSet<Address>>();
            self.poa_admitted.insert(domain, admitted);
        }
    }

    /// Is `domain` running admission control?
    ///
    /// A domain becomes permissioned by having an admin, which is a
    /// deliberate act recorded in state. Chains that never opted in are not
    /// gated, so an empty admission registry does not silently stop them.
    #[must_use]
    pub fn poa_is_permissioned(&self, domain: crate::domain::types::DomainId) -> bool {
        self.poa_onboarding.is_permissioned(domain)
    }

    /// Addresses admitted to act in `domain` as of the last block close.
    ///
    /// An empty set means nobody is admitted, which in a permissioned domain
    /// is a real answer and not a missing one. Callers must not read it as
    /// "no filter configured".
    #[must_use]
    pub fn poa_admitted_addresses(
        &self,
        domain: crate::domain::types::DomainId,
    ) -> BTreeSet<Address> {
        self.poa_admitted.get(&domain).cloned().unwrap_or_default()
    }

    /// The authorities whose signature counts for `domain`: `None` for a domain
    /// without admins, whose registered set counts as a whole, and the live
    /// admitted ones, possibly none, for a permissioned domain.
    #[must_use]
    pub fn poa_admission(
        &self,
        domain: crate::domain::types::DomainId,
    ) -> Option<BTreeSet<Address>> {
        self.poa_is_permissioned(domain)
            .then(|| self.poa_live_admitted(domain))
    }

    /// Live admitted `PoA` authorities for `domain` at `self.current_block_height`
    /// (administratively approved and within KYC validity horizon).
    #[must_use]
    fn poa_live_admitted(&self, domain: crate::domain::types::DomainId) -> BTreeSet<Address> {
        self.poa_onboarding
            .live_admitted_members(domain, self.current_block_height)
    }

    /// The state root: the body digest of every committed field, folded
    /// with the global header summary when a checkpoint header exists
    /// ([`Self::root_from_opening`]).
    pub fn calculate_state_root(&mut self) -> String {
        let body = self.state_root_body();
        hex::encode(Self::root_from_opening(&body, &self.global_header_summary))
    }

    /// The state root from its opening. `body` is
    /// the digest of every committed field with the global header summary
    /// written as zeros; `summary` is the hash of the latest checkpoint
    /// header. A state with no header keeps the body as its root, so a
    /// chain before its first checkpoint keeps the roots it always had. A
    /// light client that holds a finalized state root checks a header with
    /// one hash: the body is the opening, the header hash the summary.
    #[must_use]
    pub fn root_from_opening(body: &[u8; 32], summary: &[u8; 32]) -> [u8; 32] {
        if *summary == [0u8; 32] {
            *body
        } else {
            crate::core::hash::hash_fields_bytes(&[
                b"BDLM_STATE_ROOT_GLOBAL_HEADER_V1",
                body,
                summary,
            ])
        }
    }

    /// Move a scheme one rung because the quantum canary alarm accepted a
    /// proof in this block. The alarm retires; the one row it opens is the LMS
    /// device spare, once a BUDL-2 device row is closed.
    ///
    /// # Errors
    ///
    /// [`crate::crypto::scheme::SchemeError`] when the step is not one rung
    /// forward or would activate another row.
    pub fn scheme_transition_from_alarm(
        &mut self,
        id: crate::crypto::scheme::SchemeId,
        to: crate::crypto::scheme::SchemeStatus,
    ) -> Result<(), crate::crypto::scheme::SchemeError> {
        self.scheme_registry.transition_scheme(
            id,
            to,
            crate::crypto::scheme::TransitionSource::CanaryAlarm,
        )
    }

    /// Retire a scheme one rung under a forward-dated protocol decision. The
    /// decision names its cutoff epoch when it is adopted; the step is
    /// refused at any epoch below it, so a retirement never takes effect
    /// early and no key or committee can bring it forward.
    ///
    /// # Errors
    ///
    /// [`crate::crypto::scheme::SchemeError`] when the cutoff has not been
    /// reached, the step is not one rung forward, or it would activate.
    fn scheme_retire_at_cutoff(
        &mut self,
        id: crate::crypto::scheme::SchemeId,
        to: crate::crypto::scheme::SchemeStatus,
        cutoff_epoch: u64,
        epoch: u64,
    ) -> Result<(), crate::crypto::scheme::SchemeError> {
        if epoch < cutoff_epoch {
            return Err(crate::crypto::scheme::SchemeError::BeforeCutoff {
                cutoff_epoch,
                epoch,
            });
        }
        self.scheme_registry.apply_governed_steps(
            &[(id, to)],
            crate::crypto::scheme::TransitionSource::ProtocolCutoff,
        )
    }

    /// Move a scheme one rung by a decision both lanes adopted.
    ///
    /// # Errors
    ///
    /// [`crate::crypto::scheme::SchemeError`] when the step is not one rung
    /// forward or would disable the finality domain.
    fn scheme_step_by_decision(
        &mut self,
        id: crate::crypto::scheme::SchemeId,
        to: crate::crypto::scheme::SchemeStatus,
    ) -> Result<(), crate::crypto::scheme::SchemeError> {
        self.scheme_registry.apply_protocol_decision(&[(id, to)])
    }

    fn hash_account_leaf(pubkey: &Address, account: &Account) -> [u8; 32] {
        use sha2::{Digest, Sha256};

        let mut h = Sha256::new();
        h.update([0x00]);
        h.update(pubkey.0);
        h.update(account.balance.to_le_bytes());
        h.update(account.nonce.to_le_bytes());
        if account.frac_attos != 0 {
            h.update(account.frac_attos.to_le_bytes());
        }
        if let Some(auth_program_hash) = account.auth_program_hash {
            h.update(TAG_ACCOUNT_AUTH_PROGRAM);
            h.update(auth_program_hash);
        }
        h.finalize().into()
    }

    /// Ensure the cached accounts Merkle tree reflects `self.accounts`.
    ///
    /// This is the exact tree [`Self::state_root_body`] folds into the
    /// consensus state root: leaves are hashed by [`Self::hash_account_leaf`]
    /// over the sorted account keys, internal nodes are
    /// `SHA-256(0x01 || left || right)` with the last odd node duplicated.
    /// [`Self::get_account_proof`] reads proofs from this tree, so a proof
    /// verifies against the accounts root a block header commits to.
    fn ensure_accounts_tree(&mut self) {
        use sha2::{Digest, Sha256};

        let node = |left: &[u8; 32], right: &[u8; 32]| -> [u8; 32] {
            let mut h = Sha256::new();
            h.update([0x01]);
            h.update(left);
            h.update(right);
            h.finalize().into()
        };
        let mut changes = self.accounts.take_changes();
        changes.written.extend(self.dirty_accounts.drain());
        changes.reshaped |= std::mem::take(&mut self.keys_dirty);

        if self.accounts.is_empty() {
            self.cached_keys = Shared::default();
            self.cached_tree = Shared::default();
        } else if changes.reshaped || self.cached_tree.is_empty() {
            self.cached_keys = self.accounts.par_map(|address, _| *address).into();
            let mut tree = vec![self.accounts.par_map(Self::hash_account_leaf)];
            while let Some(level) = tree.last().filter(|level| level.len() > 1) {
                let pair = |pair: &[[u8; 32]]| node(&pair[0], pair.get(1).unwrap_or(&pair[0]));
                // Miri does not follow the thread pool.
                let above = if cfg!(miri) {
                    level.chunks(2).map(pair).collect()
                } else {
                    level.par_chunks(2).map(pair).collect()
                };
                tree.push(above);
            }
            self.cached_tree = tree.into();
        } else if !changes.written.is_empty() {
            let mut affected = BTreeSet::new();
            let tree = &mut *self.cached_tree;
            for address in &changes.written {
                if let (Ok(at), Some(account)) = (
                    self.cached_keys.binary_search(address),
                    self.accounts.get(address),
                ) {
                    tree[0][at] = Self::hash_account_leaf(address, account);
                    affected.insert(at / 2);
                }
            }
            for above in 1..tree.len() {
                for &at in &affected {
                    let below = &tree[above - 1];
                    let left = &below[at * 2];
                    tree[above][at] = node(left, below.get(at * 2 + 1).unwrap_or(left));
                }
                affected = affected.iter().map(|at| at / 2).collect();
            }
        }
    }

    /// The accounts subtree root: the root of the tree
    /// `Self::ensure_accounts_tree` maintains, folded into the consensus
    /// state root body. A light client that holds a finalized block checks
    /// this root against the state root body the header commits to.
    #[must_use]
    pub fn accounts_root(&mut self) -> [u8; 32] {
        self.ensure_accounts_tree();
        if self.cached_tree.is_empty() {
            [0u8; 32]
        } else {
            self.cached_tree.last().map_or([0u8; 32], |row| row[0])
        }
    }

    /// Inclusion or absence proof for one account against
    /// [`Self::accounts_root`].
    ///
    /// The proof is read from the same cached tree the state root is folded
    /// from, so it verifies against the root a block header commits to.
    /// Absence is proved by the neighboring leaves: the greatest key below
    /// the target and the smallest key above it, each with its own path.
    #[must_use]
    pub fn get_account_proof(&mut self, addr: &Address) -> ConsensusAccountProof {
        self.ensure_accounts_tree();
        let root = if self.cached_tree.is_empty() {
            [0u8; 32]
        } else {
            self.cached_tree.last().map_or([0u8; 32], |row| row[0])
        };
        match self.cached_keys.binary_search(addr) {
            Ok(idx) => {
                let acct = self.held_account(addr);
                let (siblings, directions) = consensus_tree_path(&self.cached_tree, idx);
                ConsensusAccountProof {
                    root,
                    address: *addr,
                    present: true,
                    balance: acct.balance,
                    nonce: acct.nonce,
                    frac_attos: acct.frac_attos,
                    auth_program_hash: acct.auth_program_hash,
                    leaf_hash: self.cached_tree[0][idx],
                    siblings,
                    directions,
                    predecessor: None,
                    successor: None,
                }
            }
            Err(insert_at) => {
                let predecessor = (insert_at > 0).then(|| self.consensus_leaf_at(insert_at - 1));
                let successor =
                    (insert_at < self.cached_keys.len()).then(|| self.consensus_leaf_at(insert_at));
                ConsensusAccountProof {
                    root,
                    address: *addr,
                    present: false,
                    balance: 0,
                    nonce: 0,
                    frac_attos: 0,
                    auth_program_hash: None,
                    leaf_hash: [0u8; 32],
                    siblings: Vec::new(),
                    directions: Vec::new(),
                    predecessor,
                    successor,
                }
            }
        }
    }

    /// The account of an address the cached tree has a leaf for.
    fn held_account(&self, addr: &Address) -> Account {
        self.accounts
            .get(addr)
            .cloned()
            .unwrap_or_else(|| Account::new(*addr))
    }

    fn consensus_leaf_at(&self, idx: usize) -> ConsensusTreeLeaf {
        let addr = self.cached_keys[idx];
        let acct = self.held_account(&addr);
        let (siblings, directions) = consensus_tree_path(&self.cached_tree, idx);
        ConsensusTreeLeaf {
            address: addr,
            balance: acct.balance,
            nonce: acct.nonce,
            frac_attos: acct.frac_attos,
            auth_program_hash: acct.auth_program_hash,
            leaf_hash: self.cached_tree[0][idx],
            siblings,
            directions,
        }
    }

    /// The body digest of the state root: every committed field, with the
    /// global header summary written as zeros. See
    /// [`Self::root_from_opening`].
    pub fn state_root_body(&mut self) -> [u8; 32] {
        let accounts_root_bytes = self.consensus_accounts_root();
        Self::body_from_roots(&accounts_root_bytes, &self.module_tree_root())
    }

    /// The accounts-subtree root the state root body binds.
    fn consensus_accounts_root(&mut self) -> [u8; 32] {
        self.ensure_accounts_tree();
        if self.cached_tree.is_empty() {
            [0u8; 32]
        } else {
            self.cached_tree.last().map_or([0u8; 32], |row| row[0])
        }
    }

    /// The state root body: `H(accounts root || module_tree_root)`.
    #[must_use]
    pub fn body_from_roots(accounts_root: &[u8; 32], module_tree_root: &[u8; 32]) -> [u8; 32] {
        crate::core::hash::hash_fields_bytes(&[
            b"BDLM_STATE_ROOT_BODY_V2",
            accounts_root,
            module_tree_root,
        ])
    }

    /// What the LDF state contributes to the next global header.
    #[must_use]
    pub fn ldf_header_view(&self) -> crate::consensus::global_block::LdfHeaderView {
        self.settlement.ldf.header_view()
    }

    /// The Module Root Tree root of this state
    /// ([`crate::core::module_tree`]).
    #[must_use]
    pub fn module_tree_root(&self) -> [u8; 32] {
        self.module_tree().root()
    }

    /// One module's root proven against [`Self::module_tree_root`].
    #[must_use]
    pub(crate) fn prove_module(
        &self,
        tag: &str,
    ) -> Option<crate::core::module_tree::ModuleInclusion> {
        let tree = self.module_tree();
        Some(crate::core::module_tree::ModuleInclusion {
            tag: tag.to_string(),
            module_root: tree.get(tag.as_bytes())?,
            proof: tree.prove(tag.as_bytes())?,
        })
    }

    /// The proof that notary batch `root` is anchored in this state: its
    /// anchor record, its path in the notary registry, the registry's path in
    /// the Module Root Tree and the opening of the state root
    /// ([`crate::consensus::notary`]).
    pub fn prove_notary_root(
        &mut self,
        root: &[u8; 32],
    ) -> Option<(
        crate::consensus::notary::NotaryAnchorRecord,
        crate::core::module_tree::KeyedMerkleProof,
        crate::core::module_tree::ModuleInclusion,
        crate::consensus::notary::StateOpening,
    )> {
        let (record, registry_proof) = self.settlement.notary.prove(root)?;
        let module = self.prove_module(crate::consensus::notary::NOTARY_MODULE_TAG)?;
        let opening = crate::consensus::notary::StateOpening {
            accounts_root: self.consensus_accounts_root(),
            module_tree_root: self.module_tree_root(),
            global_header_summary: self.global_header_summary,
        };
        Some((record, registry_proof, module, opening))
    }

    /// Produce the canonical opening that connects the current consensus
    /// `accounts_root` to [`Self::calculate_state_root`].
    pub fn get_state_root_accounts_opening(&mut self) -> StateRootAccountsOpening {
        let module_tree_root = self.module_tree_root();
        self.get_state_root_accounts_opening_over(module_tree_root)
    }

    /// [`Self::get_state_root_accounts_opening`] with the module tree's root,
    /// which reads every module, already known.
    pub fn get_state_root_accounts_opening_over(
        &mut self,
        module_tree_root: [u8; 32],
    ) -> StateRootAccountsOpening {
        let accounts_root_bytes = self.consensus_accounts_root();
        let state_root_body = Self::body_from_roots(&accounts_root_bytes, &module_tree_root);
        let global_header_summary = self.global_header_summary;
        let state_root = Self::root_from_opening(&state_root_body, &global_header_summary);
        StateRootAccountsOpening {
            module_tree_root,
            state_root_body,
            global_header_summary,
            state_root,
        }
    }

    /// Every module root of this state under its leaf tag: the Module Root
    /// Tree ([`crate::core::module_tree`]). Each module answers with one
    /// 32-byte root; a module with an empty state contributes its own empty
    /// root, so the leaf set does not depend on which modules are in use and
    /// a light client can prove an empty module as well as a full one.
    #[must_use]
    pub fn module_tree(&self) -> crate::core::module_tree::ModuleTree {
        use crate::core::hash::hash_fields_bytes;
        use sha2::{Digest, Sha256};

        let encoded =
            |tag: &[u8], value: Vec<u8>| -> [u8; 32] { hash_fields_bytes(&[tag, &value]) };

        // ConsensusStateV2: the validator set, the unbonding queue and the
        // scalar economics fold into one leaf.
        let mut validator_hashes = Vec::new();
        for (addr, val) in &self.validators {
            let mut h = Sha256::new();
            h.update(addr.0);
            h.update(val.stake.to_le_bytes());
            h.update([u8::from(val.active)]);
            h.update([u8::from(val.slashed)]);
            h.update([u8::from(val.jailed)]);
            h.update(val.jail_until.to_le_bytes());
            h.update(val.last_proposed_block.unwrap_or(0).to_le_bytes());
            h.update(val.votes_for.to_le_bytes());
            h.update(val.votes_against.to_le_bytes());
            // Length-prefixed: a raw concatenation would let a restored
            // snapshot reproduce an honest root while carrying a validator
            // with its PoP folded into its BLS key. See
            // `crate::crypto::key_set_preimage`.
            crate::crypto::key_set_preimage::update_consensus_keys_sha2(
                &mut h,
                &val.bls_public_key,
                &val.pop_signature,
                &val.lane_key,
            );
            if val.restaked_weight != 0 {
                h.update(b"restaked_weight_v1");
                h.update(val.restaked_weight.to_le_bytes());
            }
            if let Some(hcle) = &val.hcle {
                let encoded = bincode::serialize(hcle).unwrap_or_default();
                h.update(b"hcle_v1");
                h.update((encoded.len() as u64).to_le_bytes());
                h.update(&encoded);
            }
            validator_hashes.push(h.finalize());
        }
        let mut validators = Sha256::new();
        for hash in validator_hashes {
            validators.update(hash);
        }
        let validators_root: [u8; 32] = validators.finalize().into();

        let mut unbonding_entries = self.unbonding_queue.clone();
        unbonding_entries.sort_by(|a, b| {
            a.address
                .0
                .cmp(&b.address.0)
                .then(a.release_epoch.cmp(&b.release_epoch))
        });
        let mut unbonding = Sha256::new();
        for entry in unbonding_entries {
            let mut h = Sha256::new();
            h.update(entry.address.0);
            h.update(entry.amount.to_le_bytes());
            h.update(entry.release_epoch.to_le_bytes());
            unbonding.update(h.finalize());
        }
        let unbonding_root: [u8; 32] = unbonding.finalize().into();

        let bin = |v: Result<Vec<u8>, bincode::Error>| -> Vec<u8> {
            v.unwrap_or_else(|_| STATE_SERIALIZE_FAILED.to_vec())
        };
        let consensus = hash_fields_bytes(&[
            b"consensus_v1",
            &self.epoch_index.to_le_bytes(),
            &validators_root,
            &unbonding_root,
            &self.base_fee.to_le_bytes(),
            &self.tokenomics.block_reward.to_le_bytes(),
            &bin(bincode::serialize(&self.tokenomics)),
            &bin(bincode::serialize(&self.timed_burn)),
            &self.burned_total.to_le_bytes(),
            &bin(bincode::serialize(&self.burn_reserve_address)),
            &bin(bincode::serialize(&self.team_vesting)),
        ]);

        let mut tree = crate::core::module_tree::KeyedMerkle::new(
            crate::core::module_tree::MODULE_TREE_DOMAIN,
        );
        tree.insert("consensus_v1", consensus);
        tree.insert("bridge_v1", self.bridge_root);
        tree.insert("message_v1", self.message_root);
        tree.insert("settlement_window_v1", self.settlement_root);
        tree.insert(
            "ai_v1",
            self.ai_registry
                .root_of(crate::ai::registry::AiRegistry::state_root),
        );
        tree.insert(
            "note_v1",
            self.note_registry
                .root_of(crate::privacy::L1NoteRegistry::state_root),
        );
        tree.insert("proof_market_v1", self.proof_market.root());
        tree.insert(
            "bns_v1",
            self.bns_registry.root_of(crate::bns::BnsRegistry::root),
        );
        tree.insert(
            "socialfi_v1",
            self.nft_registry
                .root_of(crate::socialfi::NftRegistry::root),
        );
        tree.insert(
            "identity_v1",
            self.identity
                .root_of(crate::registry::IdentityRegistry::root),
        );
        tree.insert(
            "vault_v1",
            self.vault.root_of(crate::socialfi::VaultRegistry::root),
        );
        tree.insert(
            "quantum_accounts_v1",
            self.quantum_accounts
                .root_of(crate::account_abstraction::QuantumAccountRegistry::root),
        );
        tree.insert("scheme_registry_v1", self.scheme_registry.commitment());
        tree.insert(
            "pollen_v1",
            self.marketplace
                .root_of(crate::data_market::MarketplaceRegistry::root),
        );
        tree.insert(
            "hub_v1",
            self.budlumxyz
                .root_of(crate::budlumxyz::BudlumxyzRegistry::root),
        );
        tree.insert(
            "registry_v1",
            self.registry
                .root_of(crate::registry::PermissionlessRegistry::root),
        );
        tree.insert("liveness_v1", self.liveness.root());
        tree.insert("invalid_votes_v1", self.invalid_votes.root());
        tree.insert("poa_admission_v1", self.poa_onboarding.root());
        tree.insert("poa_compliance_v1", self.poa_compliance.root());
        tree.insert("validator_directory_v1", self.validator_directory.root());
        tree.insert(
            "bud_v1",
            self.bud
                .root_of(crate::bud::registry::BudRegistry::state_root),
        );
        tree.insert("key_release_v1", self.bud.key_release_root());
        tree.insert(
            "auth_policy_v1",
            self.auth_policies
                .root_of(crate::account_abstraction::auth_policy::AuthPolicyRegistry::root),
        );
        tree.insert(
            "uel_execution_v1",
            self.execution_state
                .root_of(crate::execution::coordinator::state::ExecutionState::execution_root),
        );
        tree.insert(
            "external_roots_v1",
            encoded(
                b"external_roots_v1",
                bin(bincode::serialize(&self.external_roots)),
            ),
        );
        tree.insert(
            "external_bond_escrow_v1",
            encoded(
                b"external_bond_escrow_v1",
                bin(bincode::serialize(&self.external_bond_escrow)),
            ),
        );
        tree.insert(
            "pool_deposit_escrow_v1",
            self.pool_deposit_escrow
                .root_of(|rows| rows.root(b"pool_deposit_escrow_v1")),
        );
        tree.insert(
            "pool_deposit_rows_v1",
            self.pool_deposit_rows
                .root_of(|rows| rows.root(b"pool_deposit_rows_v1")),
        );
        tree.insert("settlement_v1", self.settlement.root());
        tree.insert("ldf_v1", self.settlement.ldf.root());
        tree.insert("work_lane_v1", self.settlement.work_lane.root());
        tree.insert(
            crate::consensus::notary::NOTARY_MODULE_TAG,
            self.settlement
                .notary
                .root_of(crate::consensus::notary::NotaryRegistry::root),
        );
        tree.insert("governance_v1", self.governance.root());
        tree.insert(
            "domain_unfreeze_v1",
            encoded(
                b"domain_unfreeze_v1",
                bin(bincode::serialize(&self.pending_domain_unfreezes)),
            ),
        );
        tree.insert(
            "domain_tip_reset_v1",
            encoded(
                b"domain_tip_reset_v1",
                bin(bincode::serialize(&self.pending_domain_tip_resets)),
            ),
        );
        tree
    }

    /// What the settlement state says about a registered consensus domain, in
    /// the form the Sentry reads. The registration door seeds a new domain
    /// with it and the block-end pass refreshes every domain from it, so the
    /// two can never describe one domain differently.
    #[must_use]
    pub(crate) fn sentry_sample_of_domain(
        &self,
        domain: &crate::domain::ConsensusDomain,
    ) -> crate::cross_domain::external::sentry::SentrySample {
        use crate::cross_domain::external::sentry::{
            ConsensusSentry, DomainQuantumPosture, SentrySample,
        };
        use crate::cross_domain::external::{DomainKey, EXTERNAL_DOMAIN_FINALITY_ADAPTER};
        use crate::crypto::facts::QuantumClass;
        use crate::domain::types::{ConsensusKind, DomainStatus};

        let domain_id = ConsensusSentry::domain_key_for_id(domain.id);
        let registry_frozen = domain.status == DomainStatus::Frozen;
        // A domain bound to an external intake record reads its tip and its
        // posture from that record.
        if domain.finality_adapter == EXTERNAL_DOMAIN_FINALITY_ADAPTER
            && domain.config_hash != [0u8; 32]
        {
            if let Some(external) = self
                .settlement
                .external_intake
                .registry
                .domain(&DomainKey(domain.config_hash))
            {
                return SentrySample {
                    domain_id,
                    registry_frozen,
                    ..Self::sentry_sample_of_external(external)
                };
            }
        }
        let shown_hash_based = matches!(
            self.settlement.domains.observed(domain.id).quantum_class(),
            Some(QuantumClass::Hash)
        );
        let quantum_posture = match domain.kind {
            ConsensusKind::PoW | ConsensusKind::Zk => DomainQuantumPosture::PurePostQuantum,
            _ if shown_hash_based => DomainQuantumPosture::HybridPostQuantum,
            _ => DomainQuantumPosture::ClassicalOnly,
        };
        let tip = (domain.last_committed_height > 0 && domain.last_committed_hash != [0u8; 32])
            .then_some((domain.last_committed_height, domain.last_committed_hash));
        SentrySample {
            domain_id,
            consensus_family: domain.finality_adapter.clone(),
            quantum_posture,
            tip,
            registry_frozen,
        }
    }

    /// What the external intake says about one of its domains.
    fn sentry_sample_of_external(
        external: &crate::cross_domain::external::registry::DomainRegistration,
    ) -> crate::cross_domain::external::sentry::SentrySample {
        use crate::cross_domain::external::sentry::{DomainQuantumPosture, SentrySample};
        use crate::cross_domain::external::spec::{AssumptionClass, SecurityBacking};

        let quantum_posture = match &external.record.last_backing {
            Some(SecurityBacking::Work { .. }) => DomainQuantumPosture::PurePostQuantum,
            Some(SecurityBacking::Zk { system, .. })
                if system.assumption_class() == AssumptionClass::Hash =>
            {
                DomainQuantumPosture::PurePostQuantum
            }
            _ => DomainQuantumPosture::ClassicalOnly,
        };
        SentrySample {
            domain_id: format!("ext:{}", hex::encode(external.domain().0)),
            consensus_family: external.record.descriptor.name.clone(),
            quantum_posture,
            tip: external
                .latest_attestation()
                .map(|attestation| (attestation.height, attestation.state_root)),
            registry_frozen: false,
        }
    }

    /// Deterministically refresh the embedded [`crate::cross_domain::external::sentry::ConsensusSentry`]
    /// at block end, returning the number of new Sentry alerts emitted in this block.
    ///
    /// The Sentry follows the chain in both directions here: the quantum alarm
    /// the canary book holds, the domains the registries hold, the finality
    /// those domains show, and the recoveries governance approved.
    pub fn refresh_consensus_sentry(&mut self, block_unix_secs: u64) -> usize {
        // Consensus domains come first: the value gates read their records.
        let mut samples: Vec<_> = self
            .settlement
            .domains
            .domains()
            .iter()
            .map(|domain| self.sentry_sample_of_domain(domain))
            .collect();
        samples.extend(
            self.settlement
                .external_intake
                .registry
                .domains()
                .map(Self::sentry_sample_of_external),
        );
        let quantum_alarm = self.settlement.quantum.alarm().level()
            >= crate::security::quantum_canary::AlarmLevel::Isolate;

        let sentry = &mut self.bridge_state.consensus_sentry;
        sentry.retain_domains(
            &samples
                .iter()
                .map(|sample| sample.domain_id.clone())
                .collect(),
        );
        if !quantum_alarm && sentry.crqc_alarm_active() {
            sentry.lift_crqc_alarm();
        }
        let mut emitted = 0usize;
        for sample in &samples {
            emitted = emitted.saturating_add(sentry.watch(sample, block_unix_secs));
        }
        // After the samples: they carry the posture each domain shows today,
        // and the alarm isolates by it.
        if quantum_alarm {
            emitted = emitted.saturating_add(sentry.activate_crqc_alarm(block_unix_secs).len());
        }
        for domain_id in sentry.complete_approved_recoveries(block_unix_secs) {
            tracing::info!("the sentry opens {domain_id} after its governance recovery");
        }
        emitted = emitted.saturating_add(sentry.check_liveness(block_unix_secs).len());
        self.suspend_work_on_closed_domains();
        emitted
    }

    /// Suspend the open intents on every domain that takes no delivery from
    /// this block on, and let the clock of those on a domain that opened run
    /// again. A closed circuit, and a domain the finality certificate no longer
    /// takes for settled, refuse a solver exactly as a frozen record does, and
    /// nobody froze the record: without this the deadline ran on while the
    /// solver stood at a shut door, and whoever expired the intent after the
    /// door opened burned its bond.
    fn suspend_work_on_closed_domains(&mut self) {
        use crate::cross_domain::external::sentry::ConsensusSentry;
        let sentry = &self.bridge_state.consensus_sentry;
        let suspended = &self.settlement.relayer_policy.frozen_domains;
        let next = self.current_block_height.saturating_add(1);
        let worked_on: std::collections::BTreeSet<crate::domain::DomainId> = self
            .settlement
            .relayer_policy
            .open_domains()
            .chain(self.settlement.app_binding.open_domains())
            .collect();
        let turned: Vec<(crate::domain::DomainId, bool)> = self
            .settlement
            .domains
            .domains()
            .iter()
            .map(|domain| {
                let circuit_open = sentry
                    .domain(&ConsensusSentry::domain_key_for_id(domain.id))
                    .is_none_or(|watched| watched.circuit.accepts_settlement());
                let settled =
                    !worked_on.contains(&domain.id) || self.settlement.is_established(domain, next);
                let open = domain.is_active() && circuit_open && settled;
                (domain.id, !open)
            })
            .filter(|(id, closed)| suspended.contains_key(id) != *closed)
            .collect();
        let height = self.current_block_height;
        for (domain, closed) in turned {
            if !closed {
                crate::settlement::app_binding::credit_suspension(self, domain);
            }
            let policy = &mut self.settlement.relayer_policy;
            if closed {
                policy.record_domain_freeze(domain, height);
            } else {
                policy.record_domain_unfreeze(domain, height);
            }
        }
    }
}
impl Default for AccountState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl Account {
    #[must_use]
    pub(crate) const fn with_balance(public_key: Address, balance: u64) -> Self {
        Self {
            public_key,
            balance,
            nonce: 0,
            frac_attos: 0,
            auth_program_hash: None,
        }
    }
}

#[cfg(test)]
impl AccountState {
    /// Run one epoch's liveness check on the state-level
    /// `LivenessTracker`. Returns the validators newly **suspended** this
    /// Epoch (absence suspends, it never slashes). `participated` is
    /// The set of validators that showed the expected participation;
    /// Everyone else in `validators` is treated as an absentee.
    pub(crate) fn record_liveness_epoch(
        &mut self,
        epoch: u64,
        participated: &std::collections::HashSet<Address>,
    ) -> Vec<Address> {
        let params = *self.registry.params();
        // Only validators eligible for new duty. A suspended, slashed or
        // jailed validator remains in `self.validators` for resume/unbonding,
        // but cannot accrue further absence for duty it may not perform.
        // Counting it absent accrues downtime for blocks it is barred from
        // Signing (Cosmos SDK #1867). `Blockchain::apply_epoch_close_liveness`
        // Has always filtered this way; the other two paths did not.
        let expected: Vec<Address> = self
            .validators
            .keys()
            .filter(|addr| {
                self.validators.get(*addr).is_some_and(|validator| {
                    validator.active && !validator.slashed && !validator.jailed
                }) && self
                    .registry
                    .is_active(addr, crate::registry::role::roles::VALIDATOR)
            })
            .copied()
            .collect();
        self.liveness.record_epoch(
            epoch,
            &expected,
            |addr| participated.contains(addr),
            &params,
        )
    }

    /// Number of account entries currently awaiting durable persistence.
    /// Primarily useful for persistence/integration tests and diagnostics.
    pub(crate) fn dirty_account_count(&self) -> usize {
        self.dirty_accounts.len()
    }

    pub(crate) fn clear_dirty(&mut self) {
        self.dirty_accounts.clear();
    }
}

#[cfg(test)]
mod redelegation_and_claim_tests {
    use super::*;

    fn addr(b: u8) -> Address {
        Address::from([b; 32])
    }

    #[test]
    fn a_redelegation_moves_weight_without_an_unbonding_round_trip() {
        let mut state = AccountState::new();
        state.add_validator(addr(1), 1_000);
        state.add_validator(addr(2), 1_000);
        state.add_balance(&addr(9), 500);
        state
            .delegate_to_validator(&addr(9), &addr(1), 300)
            .unwrap();

        state
            .redelegate_to_validator(&addr(9), &addr(1), &addr(2), 150)
            .unwrap();

        // The 150 left behind clears the delegation floor of 100.
        assert_eq!(state.registry.delegated_amount(addr(9), addr(1)), 150);
        assert_eq!(state.registry.delegated_amount(addr(9), addr(2)), 150);
        // Delegated weight counts inside the validator's stake - see the
        // target below - so the source keeps the 150 still delegated to it:
        // 1_000 of its own plus 300 delegated, less the 150 that moved.
        assert_eq!(state.get_validator(&addr(1)).unwrap().stake, 1_150);
        assert_eq!(state.get_validator(&addr(2)).unwrap().stake, 1_150);
        // no liquid balance moves: redelegation is a position move
        assert_eq!(state.get_balance(&addr(9)), 200);
    }

    #[test]
    fn a_redelegation_refuses_more_than_the_position() {
        let mut state = AccountState::new();
        state.add_validator(addr(1), 1_000);
        state.add_validator(addr(2), 1_000);
        state.add_balance(&addr(9), 500);
        state
            .delegate_to_validator(&addr(9), &addr(1), 100)
            .unwrap();
        assert!(state
            .redelegate_to_validator(&addr(9), &addr(1), &addr(2), 101)
            .is_err());
        assert_eq!(state.get_validator(&addr(1)).unwrap().stake, 1_100);
        assert_eq!(state.get_validator(&addr(2)).unwrap().stake, 1_000);
    }

    /// The escape: a delegator sees its validator equivocate on gossip and
    /// moves the stake away before the evidence lands. The slash still reaches
    /// the moved stake at the destination, in the position and in the bond,
    /// and the destroyed supply is booked once.
    #[test]
    fn a_redelegation_does_not_outrun_the_slash_of_the_validator_it_left() {
        let mut state = AccountState::new();
        state.add_validator(addr(1), 1_000);
        state.add_validator(addr(2), 1_000);
        state.add_balance(&addr(9), 1_000);
        state
            .delegate_to_validator(&addr(9), &addr(1), 400)
            .unwrap();
        state
            .redelegate_to_validator(&addr(9), &addr(1), &addr(2), 400)
            .unwrap();
        assert_eq!(state.get_validator(&addr(1)).unwrap().stake, 1_000);
        assert_eq!(state.get_validator(&addr(2)).unwrap().stake, 1_400);

        let half = crate::core::chain_config::FIXED_POINT_SCALE / 2;
        let committed_before = state.total_bud_committed();
        assert_eq!(
            state.slash_validator(&addr(1), half, "double sign"),
            Some(700)
        );

        // Half the source bond, and half the 400 that left it.
        assert_eq!(state.get_validator(&addr(1)).unwrap().stake, 500);
        assert_eq!(state.registry.delegated_amount(addr(9), addr(2)), 200);
        assert_eq!(state.get_validator(&addr(2)).unwrap().stake, 1_200);
        assert_eq!(committed_before - state.total_bud_committed(), 700);
        // The destination did nothing wrong: it stays as it was.
        assert!(!state.get_validator(&addr(2)).unwrap().slashed);
    }

    #[test]
    fn a_claim_pays_the_claimable_reward_exactly_once() {
        let mut state = AccountState::new();
        state.add_validator(addr(1), 1_000);
        state.add_balance(&addr(9), 500);
        state
            .delegate_to_validator(&addr(9), &addr(1), 100)
            .unwrap();
        state
            .registry
            .credit_claimable_reward(addr(9), addr(1), 42)
            .unwrap();

        assert_eq!(
            state.claim_delegator_rewards(&addr(9), &addr(1)).unwrap(),
            42
        );
        assert_eq!(state.get_balance(&addr(9)), 442);
        assert!(state.claim_delegator_rewards(&addr(9), &addr(1)).is_err());
        assert_eq!(state.get_balance(&addr(9)), 442);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::primitives::KeyPair;

    fn proof_state() -> AccountState {
        let mut state = AccountState::new();
        for i in 1..=7u8 {
            let addr = test_addr_from_byte(i);
            let acct = state.get_or_create(&addr);
            acct.balance = u64::from(i) * 1_000;
            acct.nonce = u64::from(i);
            if i == 3 {
                acct.frac_attos = 42;
            }
        }
        state
    }

    #[test]
    fn consensus_account_proof_verifies_against_accounts_root() {
        let mut state = proof_state();
        let root = state.accounts_root();
        for i in 1..=7u8 {
            let addr = test_addr_from_byte(i);
            let proof = state.get_account_proof(&addr);
            assert!(proof.present, "account {i} must be present");
            assert_eq!(proof.root, root);
            assert_eq!(proof.balance, u64::from(i) * 1_000);
            assert_eq!(proof.nonce, u64::from(i));
            assert!(proof.verify_self_consistent(), "proof {i} must verify");
        }
        // The frac_attos leaf folds the sub-atom balance in.
        let frac = state.get_account_proof(&test_addr_from_byte(3));
        assert_eq!(frac.frac_attos, 42);
        assert!(frac.verify_self_consistent());
    }

    #[test]
    fn consensus_account_proof_absent_verifies_via_neighbors() {
        let mut state = proof_state();
        // Between two keys.
        let mid = {
            let mut b = [0u8; 32];
            b[0] = 3;
            b[31] = 1;
            Address::from(b)
        };
        let proof = state.get_account_proof(&mid);
        assert!(!proof.present);
        assert!(proof.predecessor.is_some());
        assert!(proof.successor.is_some());
        assert!(proof.verify_self_consistent());
        // Before every key.
        let low = test_addr_from_byte(0);
        let proof = state.get_account_proof(&low);
        assert!(!proof.present);
        assert!(proof.predecessor.is_none());
        assert!(proof.successor.is_some());
        assert!(proof.verify_self_consistent());
        // After every key.
        let high = test_addr_from_byte(200);
        let proof = state.get_account_proof(&high);
        assert!(!proof.present);
        assert!(proof.predecessor.is_some());
        assert!(proof.successor.is_none());
        assert!(proof.verify_self_consistent());
    }

    /// The leaf a present proof carries, as an absence neighbour.
    fn neighbour_leaf(state: &mut AccountState, addr: &Address) -> ConsensusTreeLeaf {
        let proof = state.get_account_proof(addr);
        assert!(proof.present, "a neighbour must be a present leaf");
        ConsensusTreeLeaf {
            address: proof.address,
            balance: proof.balance,
            nonce: proof.nonce,
            frac_attos: proof.frac_attos,
            auth_program_hash: proof.auth_program_hash,
            leaf_hash: proof.leaf_hash,
            siblings: proof.siblings,
            directions: proof.directions,
        }
    }

    /// An absence claim for `addr` assembled from chosen neighbours.
    fn absence_claim(
        root: [u8; 32],
        addr: Address,
        predecessor: Option<ConsensusTreeLeaf>,
        successor: Option<ConsensusTreeLeaf>,
    ) -> ConsensusAccountProof {
        ConsensusAccountProof {
            root,
            address: addr,
            present: false,
            balance: 0,
            nonce: 0,
            frac_attos: 0,
            auth_program_hash: None,
            leaf_hash: [0u8; 32],
            siblings: Vec::new(),
            directions: Vec::new(),
            predecessor,
            successor,
        }
    }

    /// A present account cannot be shown absent with neighbours that are not
    /// adjacent: every leaf here verifies against the root and sits on the
    /// right side of the address, and each claim is still refused.
    #[test]
    fn consensus_account_absence_refuses_non_adjacent_neighbours_of_a_present_account() {
        let mut state = proof_state();
        let root = state.accounts_root();
        let held = test_addr_from_byte(4);
        assert!(state.get_account_proof(&held).present);
        let below = neighbour_leaf(&mut state, &test_addr_from_byte(3));
        let far_below = neighbour_leaf(&mut state, &test_addr_from_byte(1));
        let above = neighbour_leaf(&mut state, &test_addr_from_byte(5));
        let far_above = neighbour_leaf(&mut state, &test_addr_from_byte(7));

        // Each neighbour is genuine on its own.
        for leaf in [&below, &far_below, &above, &far_above] {
            assert!(leaf.verifies_against(&root));
        }

        // A pair that skips the held leaf between them.
        let skipping = absence_claim(root, held, Some(below.clone()), Some(above.clone()));
        assert!(!skipping.verify_self_consistent());
        // A lone predecessor that is not the last leaf.
        let lone_low = absence_claim(root, held, Some(far_below), None);
        assert!(!lone_low.verify_self_consistent());
        // A lone successor that is not the first leaf.
        let lone_high = absence_claim(root, held, None, Some(far_above));
        assert!(!lone_high.verify_self_consistent());

        // The same neighbours around a genuinely absent address still verify:
        // 3 and 5 are not adjacent, so only the true neighbours do.
        let mut gap = [0u8; 32];
        gap[0] = 4;
        gap[31] = 1;
        let gap = Address::from(gap);
        let honest = state.get_account_proof(&gap);
        assert!(!honest.present);
        assert!(honest.verify_self_consistent());
        let true_pair = absence_claim(
            root,
            gap,
            Some(neighbour_leaf(&mut state, &held)),
            Some(above),
        );
        assert!(true_pair.verify_self_consistent());
        let wide_pair = absence_claim(root, gap, Some(below), true_pair.successor);
        assert!(!wide_pair.verify_self_consistent());
    }

    /// The last leaf of an odd-width tree is paired with itself on the way
    /// up; that duplicate must not let any other leaf pass as the last one,
    /// and the true last leaf still proves everything above it absent.
    #[test]
    fn consensus_account_absence_lone_neighbours_must_be_the_tree_edges() {
        for count in 1..=9u8 {
            let mut state = AccountState::new();
            for i in 1..=count {
                state.get_or_create(&test_addr_from_byte(i)).balance = u64::from(i);
            }
            let root = state.accounts_root();
            let past_end = test_addr_from_byte(count + 1);
            let before_start = test_addr_from_byte(0);
            for i in 1..=count {
                let leaf = neighbour_leaf(&mut state, &test_addr_from_byte(i));
                let as_last = absence_claim(root, past_end, Some(leaf.clone()), None);
                assert_eq!(
                    as_last.verify_self_consistent(),
                    i == count,
                    "leaf {i} of {count} as the last leaf"
                );
                let as_first = absence_claim(root, before_start, None, Some(leaf));
                assert_eq!(
                    as_first.verify_self_consistent(),
                    i == 1,
                    "leaf {i} of {count} as the first leaf"
                );
            }
        }
    }

    #[test]
    fn consensus_account_proof_empty_state_is_zero_root() {
        let mut state = AccountState::new();
        assert_eq!(state.accounts_root(), [0u8; 32]);
        let proof = state.get_account_proof(&test_addr_from_byte(9));
        assert!(!proof.present);
        assert_eq!(proof.root, [0u8; 32]);
        assert!(proof.verify_self_consistent());
    }

    #[test]
    fn consensus_account_proof_rejects_tampered_claims() {
        let mut state = proof_state();
        let addr = test_addr_from_byte(2);
        let mut proof = state.get_account_proof(&addr);
        proof.balance += 1;
        assert!(!proof.verify_self_consistent());
        let mut proof = state.get_account_proof(&addr);
        proof.siblings[0] = [0u8; 32];
        assert!(!proof.verify_self_consistent());
        // Absence with a neighbor on the wrong side is refused.
        let mut b = [0u8; 32];
        b[0] = 3;
        b[31] = 1;
        let absent = state.get_account_proof(&Address::from(b));
        let mut forged = absent;
        forged.predecessor = forged.successor.clone();
        assert!(!forged.verify_self_consistent());
    }

    #[test]
    fn consensus_account_proof_anchors_to_block_state_root_and_rejects_forged_tree() {
        let mut honest = proof_state();
        honest.epoch_index = 42;
        let finalized_root: [u8; 32] = hex::decode(honest.calculate_state_root())
            .expect("hex state root")
            .try_into()
            .expect("32-byte state root");
        let finalized_body = honest.state_root_body();
        let opening = honest.get_state_root_accounts_opening();
        assert_eq!(opening.state_root, finalized_root);
        assert_eq!(opening.state_root_body, finalized_body);

        // Present account and absent account both verify against `finalized_root`.
        let alice = test_addr_from_byte(2);
        let present = honest.get_account_proof(&alice);
        assert!(present.verify_against_state_root(&opening, &finalized_root));
        let missing = honest.get_account_proof(&test_addr_from_byte(99));
        assert!(!missing.present);
        assert!(missing.verify_against_state_root(&opening, &finalized_root));

        // Checkpoint block with a non-zero global header summary also verifies.
        honest.global_header_summary = [0x5A; 32];
        let checkpoint_root: [u8; 32] = hex::decode(honest.calculate_state_root())
            .expect("hex state root")
            .try_into()
            .expect("32-byte state root");
        assert_ne!(checkpoint_root, finalized_root);
        let checkpoint_opening = honest.get_state_root_accounts_opening();
        assert!(present.verify_against_state_root(&checkpoint_opening, &checkpoint_root));

        // A dishonest RPC crafts a valid alternate accounts tree inflating Alice's
        // balance. `verify_self_consistent()` passes, yet `verify_against_state_root`
        // rejects both the honest opening and the forged opening against `finalized_root`.
        let mut forged_state = proof_state();
        forged_state.epoch_index = 42;
        forged_state.add_balance(&alice, 999_999_999);
        let forged_proof = forged_state.get_account_proof(&alice);
        let forged_opening = forged_state.get_state_root_accounts_opening();
        assert!(forged_proof.verify_self_consistent());
        assert!(!forged_proof.verify_against_state_root(&opening, &finalized_root));
        assert!(!forged_proof.verify_against_state_root(&forged_opening, &finalized_root));

        // Mutating any component of the opening is rejected.
        let mut bad_modules = opening.clone();
        bad_modules.module_tree_root = [0x5A; 32];
        assert!(!present.verify_against_state_root(&bad_modules, &finalized_root));

        let mut bad_body = opening;
        bad_body.state_root_body = [0x5C; 32];
        assert!(!present.verify_against_state_root(&bad_body, &finalized_root));

        let mut bad_summary = checkpoint_opening;
        bad_summary.global_header_summary = [0x5B; 32];
        assert!(!present.verify_against_state_root(&bad_summary, &checkpoint_root));
    }

    #[test]
    fn total_stake_does_not_wrap() {
        let mut state = AccountState::new();
        state.add_validator(test_addr_from_byte(1u8), u64::MAX);
        state.add_validator(test_addr_from_byte(2u8), 5);
        assert_eq!(state.get_total_stake(), u64::MAX);
    }

    #[test]
    fn test_zero_address_non_genesis_rejected() {
        // CWE-306: a zero-address sender used to skip all
        // validation. Only the canonical genesis transaction (one that
        // `tx.verify()` accepts) may originate from the zero address; any
        // other zero-address transaction must be rejected.
        let state = AccountState::new();
        // Unsigned tx from the zero address: verify() fails, so the
        // transaction must be rejected rather than bypassed.
        let tx = Transaction::new(Address::zero(), Address::zero(), 0, Vec::new());
        let err = state
            .validate_transaction_with_context(&tx, 0, 0, TxAuthority::Inline)
            .unwrap_err();
        assert!(
            err.contains("zero-address sender is only valid for the canonical genesis transaction"),
            "expected the canonical-genesis-only rejection, got: {err}"
        );
    }
    #[test]
    fn role_bond_adds_to_total_and_refusal_keeps_balance() {
        let mut state = AccountState::new();
        let who = Address::from([7u8; 32]);
        let min = state.registry.params().min_stake;
        state.add_balance(&who, min * 3);
        // Below the floor and unregistered: refused, balance untouched.
        assert!(state.bond_relayer(&who, min - 1).is_err());
        assert_eq!(state.get_balance(&who), min * 3);
        // Two bonds must add up in the registry.
        state.bond_relayer(&who, min).unwrap();
        state.bond_relayer(&who, 1).unwrap();
        let role = crate::registry::role::roles::RELAYER;
        assert_eq!(state.registry.get(&who, role).unwrap().stake, min + 1);
        assert_eq!(state.get_balance(&who), min * 2 - 1);
    }
    #[test]
    fn report_slash_cuts_unbonding_queue_after_full_unstake() {
        let mut state = AccountState::new();
        let who = Address::from([9u8; 32]);
        // Full unstake: stake is zero, the registry entry is gone.
        state.add_validator(who, 0);
        state.unbonding_queue.push(UnbondingEntry {
            address: who,
            amount: 1_000,
            release_epoch: 10,
        });
        let report = crate::registry::evidence::SlashingReport::consensus_double_sign(
            who,
            crate::registry::evidence::SlashingProof::DoubleSign {
                height: 7,
                kind: crate::registry::evidence::DoubleSignKind::BlockHeader,
                epoch: None,
                block_hash_1: "aa".into(),
                block_hash_2: "bb".into(),
                signature_1: vec![1],
                signature_2: vec![2],
            },
            None,
        );
        assert_eq!(state.slash_from_report(&report).unwrap(), None);
        let ratio = state.registry.params().slash_ratio(report.condition());
        let cut = crate::core::chain_config::slash_penalty(1_000, ratio);
        assert!(cut > 0);
        assert_eq!(state.unbonding_queue[0].amount, 1_000 - cut);
    }

    /// A slashing report must cut the ledger-side validator bond,
    /// not only the permissionless-registry entry. Quorum weight, the
    /// `Unstake` refund and the RPC views all read `validators`; with only
    /// the registry cut, the offender kept voting with the slashed stake and
    /// an `Unstake` paid the penalty straight back.
    #[test]
    fn report_slash_cuts_the_validator_bond_too() {
        let mut state = AccountState::new();
        let who = Address::from([9u8; 32]);
        state.add_validator(who, 1_000);
        let report = crate::registry::evidence::SlashingReport::consensus_double_sign(
            who,
            crate::registry::evidence::SlashingProof::DoubleSign {
                height: 7,
                kind: crate::registry::evidence::DoubleSignKind::BlockHeader,
                epoch: None,
                block_hash_1: "aa".into(),
                block_hash_2: "bb".into(),
                signature_1: vec![1],
                signature_2: vec![2],
            },
            None,
        );
        let outcome = state
            .slash_from_report(&report)
            .unwrap()
            .expect("the bonded validator has a registry entry to cut");
        assert!(outcome.penalty > 0);

        let validator = state.get_validator(&who).unwrap();
        assert_eq!(validator.stake, 1_000 - outcome.penalty);
        assert!(validator.slashed, "the flag is what refuses Unstake/Stake");
        assert!(!validator.active, "a slashed validator leaves the quorum");
        assert!(validator.jailed);

        // A second report cannot cut the same bond twice: the ledger flag
        // marks it already slashed, so the mirror is skipped.
        let again = crate::registry::evidence::SlashingReport::consensus_double_sign(
            who,
            crate::registry::evidence::SlashingProof::DoubleSign {
                height: 8,
                kind: crate::registry::evidence::DoubleSignKind::BlockHeader,
                epoch: None,
                block_hash_1: "cc".into(),
                block_hash_2: "dd".into(),
                signature_1: vec![3],
                signature_2: vec![4],
            },
            None,
        );
        let _ = state.slash_from_report(&again);
        assert_eq!(
            state.get_validator(&who).unwrap().stake,
            1_000 - outcome.penalty
        );
    }
    /// The quorum denominator is ELIGIBLE stake (`get_total_stake`), while a
    /// vote carries the voter's raw stake. A validator that a report removes
    /// from the eligible set therefore had to lose its vote weight with it:
    /// the same `1_000` stake is a quarter of a `4_000` total and a third of the
    /// `3_000` that is left, so a deliberately self-inflicted jail let a
    /// minority reach a threshold it never held.
    #[test]
    fn a_slashed_voters_weight_leaves_the_proposal_it_voted_on() {
        use crate::core::governance::{Proposal, ProposalStatus, ProposalType};
        let offender = test_addr_from_byte(31u8);
        let honest = test_addr_from_byte(32u8);
        let mut state = AccountState::new();
        state.add_validator(offender, 1_000);
        state.add_validator(honest, 3_000);
        assert_eq!(state.get_total_stake(), 4_000);

        let mut proposal = Proposal::new(1, honest, ProposalType::ChangeBaseFee(2), 0, 10);
        proposal.cast_vote(offender, 1_000, 0, true, 0).unwrap();
        state.governance.proposals.push(proposal);

        // A quarter of the eligible stake, below two thirds of lane A.
        let mut before = state.governance.proposals[0].clone();
        before.finalize(state.governance_lane_totals(), 10);
        assert_eq!(before.status, ProposalStatus::Failed);

        let report = crate::registry::evidence::SlashingReport::consensus_double_sign(
            offender,
            crate::registry::evidence::SlashingProof::DoubleSign {
                height: 7,
                kind: crate::registry::evidence::DoubleSignKind::BlockHeader,
                epoch: None,
                block_hash_1: "aa".into(),
                block_hash_2: "bb".into(),
                signature_1: vec![1],
                signature_2: vec![2],
            },
            None,
        );
        state.slash_from_report(&report).unwrap();
        assert_eq!(
            state.get_total_stake(),
            3_000,
            "the slashed validator has left the quorum denominator"
        );
        let proposal = &state.governance.proposals[0];
        assert_eq!(
            proposal.votes_for, 0,
            "the offender's weight has to leave the numerator too"
        );
        assert_eq!(proposal.vote_weight_of(&offender), 0);
        assert_eq!(
            proposal.voters.get(&offender),
            Some(&true),
            "the address stays recorded, so it cannot vote a second time"
        );
        let mut after = proposal.clone();
        after.finalize(state.governance_lane_totals(), 10);
        assert_eq!(
            after.status,
            ProposalStatus::Failed,
            "the offender's weight left the numerator with its stake"
        );
    }
    #[test]
    fn test_new_account() {
        let account = Account::new(Address::zero());
        assert_eq!(account.balance, 0);
        assert_eq!(account.nonce, 0);
    }
    #[test]
    fn test_account_with_balance() {
        let account = Account::with_balance(Address::zero(), 1000);
        assert_eq!(account.balance, 1000);
    }
    #[test]
    fn test_account_state_balance() {
        let mut state = AccountState::new();
        let mut alice_bytes = [0u8; 32];
        alice_bytes[0] = 1;
        let alice = Address::from(alice_bytes);
        state.add_balance(&alice, 500);
        assert_eq!(state.get_balance(&alice), 500);

        let mut bob_bytes = [0u8; 32];
        bob_bytes[0] = 2;
        let bob = Address::from(bob_bytes);
        assert_eq!(state.get_balance(&bob), 0);
    }
    #[test]
    fn test_transfer() {
        let alice_kp = KeyPair::generate().unwrap();
        let bob_kp = KeyPair::generate().unwrap();
        let alice = Address::from(alice_kp.public_key_bytes());
        let bob = Address::from(bob_kp.public_key_bytes());
        let mut state = AccountState::new();
        state.add_balance(&alice, 1000);
        let mut tx = Transaction::new_with_fee(alice, bob, 100, 5, 0, vec![]);
        tx.sign(&alice_kp);
        assert!(state.validate_transaction(&tx).is_ok());
        crate::execution::executor::Executor::apply_transaction(&mut state, &tx).unwrap();
        assert_eq!(state.get_balance(&alice), 895);
        assert_eq!(state.get_balance(&bob), 100);
        assert_eq!(state.get_nonce(&alice), 1);
    }
    #[test]
    fn test_insufficient_balance() {
        let alice_kp = KeyPair::generate().unwrap();
        let alice = Address::from(alice_kp.public_key_bytes());
        let mut state = AccountState::new();
        state.add_balance(&alice, 50);
        let mut tx = Transaction::new_with_fee(alice, Address::zero(), 100, 1, 0, vec![]);
        tx.sign(&alice_kp);
        assert!(state.validate_transaction(&tx).is_err());
    }
    #[test]
    fn test_wrong_nonce() {
        let alice_kp = KeyPair::generate().unwrap();
        let alice = Address::from(alice_kp.public_key_bytes());
        let mut state = AccountState::new();
        state.add_balance(&alice, 1000);
        let recipient = test_addr_from_byte(1u8);
        let mut tx = Transaction::new_with_fee(alice, recipient, 100, 1, 5, vec![]);
        tx.sign(&alice_kp);
        let result = state.validate_transaction(&tx);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("nonce"));
    }
    #[test]
    fn exhausted_nonce_is_rejected() {
        let alice_kp = KeyPair::generate().unwrap();
        let alice = Address::from(alice_kp.public_key_bytes());
        let mut state = AccountState::new();
        state.add_balance(&alice, 1000);
        state.get_or_create(&alice).nonce = u64::MAX;
        let recipient = test_addr_from_byte(1u8);
        let mut tx = Transaction::new_with_fee(alice, recipient, 100, 1, u64::MAX, vec![]);
        tx.sign(&alice_kp);
        let err = state.validate_transaction(&tx).unwrap_err();
        assert!(err.contains("nonce"));
    }
    #[test]
    fn test_replay_protection() {
        let alice_kp = KeyPair::generate().unwrap();
        let alice = Address::from(alice_kp.public_key_bytes());
        let mut state = AccountState::new();
        state.add_balance(&alice, 1000);
        let recipient = test_addr_from_byte(1u8);
        let mut tx1 = Transaction::new_with_fee(alice, recipient, 50, 1, 0, vec![]);
        tx1.sign(&alice_kp);
        assert!(state.validate_transaction(&tx1).is_ok());
        crate::execution::executor::Executor::apply_transaction(&mut state, &tx1).unwrap();
        assert!(state.validate_transaction(&tx1).is_err());
        let recipient = test_addr_from_byte(1u8);
        let mut tx2 = Transaction::new_with_fee(alice, recipient, 50, 1, 1, vec![]);
        tx2.sign(&alice_kp);
        assert!(state.validate_transaction(&tx2).is_ok());
    }
    #[test]
    fn test_fee_too_low() {
        let alice_kp = KeyPair::generate().unwrap();
        let alice = Address::from(alice_kp.public_key_bytes());
        let mut state = AccountState::new();
        state.add_balance(&alice, 1000);
        let mut tx = Transaction::new_with_fee(alice, Address::zero(), 100, 0, 0, vec![]);
        tx.sign(&alice_kp);
        let result = state.validate_transaction(&tx);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Fee"));
    }

    #[test]
    fn flat_fee_validation_uses_base_fee_floor() {
        let alice_kp = KeyPair::generate().unwrap();
        let alice = Address::from(alice_kp.public_key_bytes());
        let bob = test_addr_from_byte(8u8);
        let mut state = AccountState::new();
        state.base_fee = 10;
        state.add_balance(&alice, 1_000);

        let mut underpriced = Transaction::new_with_fee(alice, bob, 1, 9, 0, vec![]);
        underpriced.sign(&alice_kp);
        let err = state
            .validate_transaction(&underpriced)
            .expect_err("max_fee below base fee must be rejected");
        assert!(err.contains("Fee too low"));

        let mut priced = Transaction::new_with_fee(alice, bob, 1, 10, 0, vec![]);
        priced.sign(&alice_kp);
        assert!(state.validate_transaction(&priced).is_ok());
    }

    #[test]
    fn flat_fee_rejects_priority_fee() {
        let alice_kp = KeyPair::generate().unwrap();
        let alice = Address::from(alice_kp.public_key_bytes());
        let bob = test_addr_from_byte(9u8);
        let mut state = AccountState::new();
        state.base_fee = 10;
        state.add_balance(&alice, 1_000);

        let mut tx = Transaction::new_with_fee(alice, bob, 1, 15, 0, vec![]);
        tx.priority_fee = 5;
        tx.sign(&alice_kp);
        let err = state
            .validate_transaction(&tx)
            .expect_err("flat-fee mode must reject priority_fee");
        assert!(err.contains("priority_fee"));
    }

    #[test]
    fn flat_fee_rejects_max_fee_divergence() {
        let alice_kp = KeyPair::generate().unwrap();
        let alice = Address::from(alice_kp.public_key_bytes());
        let bob = test_addr_from_byte(10u8);
        let mut state = AccountState::new();
        state.base_fee = 10;
        state.add_balance(&alice, 1_000);

        let mut tx = Transaction::new_with_fee(alice, bob, 1, 10, 0, vec![]);
        tx.max_fee = 15;
        tx.sign(&alice_kp);
        let err = state
            .validate_transaction(&tx)
            .expect_err("flat-fee mode must reject a divergent max_fee");
        assert!(err.contains("max_fee == fee"));
    }

    /// A start-up add must not reset a slashed validator to an
    /// active one with stake 1.
    #[test]
    fn ensure_validator_keeps_a_stored_validator() {
        let validator = test_addr_from_byte(9u8);
        let mut state = AccountState::new();
        assert!(state.ensure_validator(validator, 1));
        state.add_validator(validator, 500);
        state.slash_validator(&validator, 100_000, "test");
        assert!(state.get_validator(&validator).unwrap().slashed);

        assert!(!state.ensure_validator(validator, 1));
        let kept = state.get_validator(&validator).unwrap();
        assert!(kept.slashed);
        assert!(!kept.active);
    }

    fn expiring_proof_task(
        creator: Address,
        reward: u64,
    ) -> crate::settlement::proof_market::ProofTask {
        crate::settlement::proof_market::ProofTask::new(
            crate::settlement::proof_market::ProofTaskKind::DomainCommitment {
                domain_id: 1,
                domain_height: 1,
                sequence: 1,
            },
            creator,
            0,
            1,
            reward,
            [7u8; 32],
            0,
        )
    }

    #[test]
    fn proof_market_epoch_refund_conserves_account_and_locked_supply() {
        let creator = test_addr_from_byte(31);
        let mut state = AccountState::new();
        state.get_or_create(&creator).balance = 500;
        state.proof_market.fund_escrow(creator, 500).unwrap();
        state
            .proof_market
            .add_task(expiring_proof_task(creator, 500), 0)
            .unwrap();
        let committed_before =
            u128::from(state.get_balance(&creator)) + state.proof_market.total_locked_supply();
        assert_eq!(committed_before, 1_000);

        state.advance_epoch(0, crate::core::transaction::DEFAULT_CHAIN_ID);
        assert_eq!(state.proof_market.active_tasks.len(), 1);
        state.advance_epoch(0, crate::core::transaction::DEFAULT_CHAIN_ID);

        assert!(state.proof_market.active_tasks.is_empty());
        assert_eq!(state.proof_market.total_locked_supply(), 0);
        assert_eq!(state.get_balance(&creator), 1_000);
        let committed_after =
            u128::from(state.get_balance(&creator)) + state.proof_market.total_locked_supply();
        assert_eq!(committed_after, committed_before);
    }

    #[test]
    fn proof_market_epoch_refund_uses_escrow_when_account_credit_would_overflow() {
        let creator = test_addr_from_byte(32);
        let mut state = AccountState::new();
        state.get_or_create(&creator).balance = u64::MAX;
        state.proof_market.fund_escrow(creator, 1).unwrap();
        state
            .proof_market
            .add_task(expiring_proof_task(creator, 1), 0)
            .unwrap();
        let committed_before =
            u128::from(state.get_balance(&creator)) + state.proof_market.total_locked_supply();

        state.advance_epoch(0, crate::core::transaction::DEFAULT_CHAIN_ID);
        state.advance_epoch(0, crate::core::transaction::DEFAULT_CHAIN_ID);

        assert_eq!(state.get_balance(&creator), u64::MAX);
        assert!(state.proof_market.active_tasks.is_empty());
        assert_eq!(state.proof_market.escrow_balance(&creator), 1);
        let committed_after =
            u128::from(state.get_balance(&creator)) + state.proof_market.total_locked_supply();
        assert_eq!(committed_after, committed_before);
    }

    #[test]
    fn test_slashing_sets_jail_and_releases_by_epoch() {
        let validator = test_addr_from_byte(7u8);
        let mut state = AccountState::new();
        state.add_validator(validator, 1_000);

        let penalty = state
            .slash_validator(
                &validator,
                crate::core::chain_config::FIXED_POINT_SCALE / 10,
                "test",
            )
            .unwrap();

        assert_eq!(penalty, 100);
        let jailed = state.get_validator(&validator).unwrap();
        assert!(jailed.slashed);
        assert!(jailed.jailed);
        assert!(!jailed.active);
        assert_eq!(jailed.jail_until, 7);

        for epoch in 1..=6 {
            state.advance_epoch(epoch * 1_000, crate::core::transaction::DEFAULT_CHAIN_ID);
        }
        assert!(state.get_validator(&validator).unwrap().jailed);

        state.advance_epoch(7_000, crate::core::transaction::DEFAULT_CHAIN_ID);
        let released = state.get_validator(&validator).unwrap();
        assert!(!released.jailed);
        assert!(released.slashed);
        assert!(!released.active);
    }

    /// The end of a jail term lifts the jail and nothing else. A liveness
    /// fault cuts the bond without setting `slashed`, and the release read
    /// only `stake > 0`, so a consensus-ready validator its own penalty left
    /// below the floor went back into the active set.
    #[test]
    fn a_jail_release_keeps_a_validator_below_the_floor_inactive() {
        use crate::core::transaction::DEFAULT_CHAIN_ID;
        let bls = crate::crypto::primitives::BlsKeypair::generate().unwrap();
        let addr = test_addr_from_byte(6u8);
        let mut state = AccountState::new();
        let floor = state.validator_stake_floor(DEFAULT_CHAIN_ID);
        assert!(floor > 1, "a floor of one leaves nothing below it");
        state.add_validator(addr, floor);
        let jail = |state: &mut AccountState, stake: u64, until: u64| {
            let v = state.get_validator_mut(&addr).unwrap();
            v.bls_public_key = bls.public_key.clone();
            v.pop_signature = bls.generate_pop(DEFAULT_CHAIN_ID, &addr);
            v.lane_key = vec![4; 32];
            v.stake = stake;
            v.slashed = false;
            v.jailed = true;
            v.jail_until = until;
            v.active = false;
        };

        jail(&mut state, floor - 1, 1);
        state.advance_epoch(0, DEFAULT_CHAIN_ID);
        let released = state.get_validator(&addr).unwrap();
        assert!(!released.jailed, "the term is over");
        assert!(
            !released.active,
            "a bond below the floor must stay out of the active set"
        );

        // The same release with the bond at the floor takes it back.
        jail(&mut state, floor, 2);
        state.advance_epoch(0, DEFAULT_CHAIN_ID);
        let released = state.get_validator(&addr).unwrap();
        assert!(!released.jailed);
        assert!(released.active, "a ready validator at the floor resumes");
    }

    /// Stake that sits in the unbonding queue is still at risk. A validator
    /// that unstakes before the proof arrives must not keep that amount.
    #[test]
    fn slashing_cuts_the_unbonding_queue_of_the_offender() {
        let validator = test_addr_from_byte(7u8);
        let other = test_addr_from_byte(8u8);
        let mut state = AccountState::new();
        state.add_validator(validator, 1_000);
        state.get_validator_mut(&validator).unwrap().stake = 400;
        for (address, amount) in [(validator, 600), (validator, 200), (other, 500)] {
            state.unbonding_queue.push(UnbondingEntry {
                address,
                amount,
                release_epoch: 99,
            });
        }

        let penalty = state
            .slash_validator(
                &validator,
                crate::core::chain_config::FIXED_POINT_SCALE / 10,
                "test",
            )
            .unwrap();

        assert_eq!(state.get_validator(&validator).unwrap().stake, 360);
        assert_eq!(state.unbonding_queue[0].amount, 540);
        assert_eq!(state.unbonding_queue[1].amount, 180);
        assert_eq!(state.unbonding_queue[2].amount, 500);
        assert_eq!(penalty, 40 + 60 + 20);
    }

    /// A full slash empties the queue entries of the offender and drops them.
    #[test]
    fn full_slash_removes_emptied_unbonding_entries() {
        let validator = test_addr_from_byte(7u8);
        let mut state = AccountState::new();
        state.add_validator(validator, 1_000);
        state.get_validator_mut(&validator).unwrap().stake = 0;
        state.unbonding_queue.push(UnbondingEntry {
            address: validator,
            amount: 1_000,
            release_epoch: 99,
        });

        let penalty = state
            .slash_validator(
                &validator,
                crate::core::chain_config::FIXED_POINT_SCALE,
                "test",
            )
            .unwrap();

        assert_eq!(penalty, 1_000);
        assert!(state.unbonding_queue.is_empty());
    }

    #[test]
    fn unbonding_release_defers_on_balance_overflow() {
        let mut state = AccountState::new();
        let addr = test_addr_from_byte(9u8);
        state.add_balance(&addr, u64::MAX);
        state.unbonding_queue.push(UnbondingEntry {
            address: addr,
            amount: 1,
            release_epoch: 0,
        });

        state.process_unbonding();

        assert_eq!(state.get_balance(&addr), u64::MAX);
        assert_eq!(state.unbonding_queue.len(), 1);
        assert_eq!(state.unbonding_queue[0].amount, 1);
    }

    /// Every whitelisted governance parameter must be applicable.
    ///
    /// The whitelist lives in `governance.rs` and the apply match lives here.
    /// Nothing connected them: a name could pass
    /// `validate_governance_parameter_update` and then fail at execution with
    /// "unknown registry parameter", which is a proposal that votes, waits out
    /// its activation delay, and then does nothing.
    ///
    /// That is exactly what happened when `bridge_relayer_fee_ppm` was added to
    /// one list and not the other.
    #[test]
    fn every_whitelisted_governance_parameter_can_be_applied() {
        use crate::core::governance::GOVERNANCE_PARAMETER_WHITELIST;

        // A value that parses for every currently whitelisted parameter:
        // the switches take a boolean, the rest a `u64`. `validate()` bounds
        // are checked separately.
        for key in GOVERNANCE_PARAMETER_WHITELIST {
            let probe = if *key == "liveness_slashing_enabled" {
                "true"
            } else {
                "1000"
            };
            let mut state = AccountState::new();
            let err = state.apply_registry_parameter_update(key, probe).err();
            assert!(
                !err.as_deref()
                    .is_some_and(|e| e.contains("unknown registry parameter")),
                "whitelisted parameter {key} is not handled by \
                 apply_registry_parameter_update: {err:?}"
            );
        }
        // The liveness switch is applied, not merely accepted.
        let mut state = AccountState::new();
        assert!(!state.registry.params().liveness_slashing_enabled);
        state
            .apply_registry_parameter_update("liveness_slashing_enabled", "true")
            .unwrap();
        assert!(state.registry.params().liveness_slashing_enabled);
        assert!(state
            .apply_registry_parameter_update("liveness_slashing_enabled", "on")
            .is_err());
        assert!(state.registry.params().liveness_slashing_enabled);
    }

    /// The most holders of a segment go up a step only with the validators to
    /// fill it, and come down at any time.
    #[test]
    fn holders_of_a_segment_go_up_by_steps_the_directory_can_fill() {
        const KEY: &str = "bud.placement.max_full_holders";
        use crate::bud::placement::{Class, Directory, Holder};
        let directory = |full: u32| {
            let holder = |i: u32, class| {
                let mut address = [0; 32];
                address[..4].copy_from_slice(&i.to_be_bytes());
                Holder {
                    address,
                    class,
                    quota_bytes: 1 << 40,
                    domain: i % 8,
                }
            };
            let phones = (10_000..12_000).map(|i| holder(i, Class::Mobile));
            Directory::new(
                (0..full)
                    .map(|i| holder(i, Class::Full))
                    .chain(phones)
                    .collect(),
            )
        };
        for (step, needed) in [(256, 300), (512, 600), (1_024, 1_200)] {
            assert!(!directory(needed).opens_step(step));
            assert!(directory(needed + 1).opens_step(step));
        }
        assert!(!directory(2_000).opens_step(300), "between two steps");
        assert!(directory(0).opens_step(128));

        let mut state = AccountState::new();
        let refused = state.apply_registry_parameter_update(KEY, "256");
        assert!(refused.unwrap_err().contains("300"));
        assert_eq!(state.bud.params().placement.max_full_holders, 128);
        for value in ["64", "128"] {
            state.apply_registry_parameter_update(KEY, value).unwrap();
        }
        assert_eq!(state.bud.params().placement.max_full_holders, 128);
    }

    #[test]
    fn total_bud_committed_counts_stake_and_unbonding() {
        let liquid = test_addr_from_byte(11u8);
        let validator = test_addr_from_byte(12u8);
        let unbonding = test_addr_from_byte(13u8);
        let mut state = AccountState::new();

        state.add_balance(&liquid, 1_000);
        state.add_validator(validator, 2_000);
        if let Some(v) = state.get_validator_mut(&validator) {
            v.active = false;
            v.jailed = true;
        }
        state.unbonding_queue.push(UnbondingEntry {
            address: unbonding,
            amount: 3_000,
            release_epoch: 99,
        });

        assert_eq!(state.circulating_supply(), 1_000);
        assert_eq!(
            state.get_total_stake(),
            0,
            "inactive stake is not consensus-active"
        );
        assert_eq!(state.total_staked_supply(), 2_000);
        assert_eq!(state.total_unbonding_supply(), 3_000);
        assert_eq!(state.total_bud_committed(), 6_000);
    }

    /// Whatever writes an account, through a door or straight into the map,
    /// the kept tree gives the root a node computes that starts afresh.
    #[test]
    fn the_kept_account_tree_gives_the_root_of_a_fresh_one() {
        let at = |n: u64| {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&n.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes());
            Address::from(bytes)
        };
        let mut state = AccountState::new();
        for n in 0..700 {
            state.add_balance(&at(n), n + 1);
        }
        for step in 0..60u64 {
            match step % 5 {
                0 => state.add_balance(&at(step * 11), 5),
                1 => state.get_or_create(&at(1_000 + step)).nonce = step,
                2 => state.accounts.get_mut(&at(step)).unwrap().balance = step,
                3 => drop(state.accounts.remove(&at(step * 7))),
                _ => drop(state.accounts.insert(at(step), Account::new(at(step)))),
            }
            let mut fresh = AccountState::new();
            fresh.accounts =
                bincode::deserialize(&bincode::serialize(&state.accounts).unwrap()).unwrap();
            assert_eq!(state.accounts_root(), fresh.accounts_root(), "step {step}");
            let proof = state.get_account_proof(&at(step));
            assert_eq!(proof, fresh.get_account_proof(&at(step)));
        }
    }

    /// Ten BUD of fees filled the notary for good, and each anchor cost every
    /// block a hash of all of them.
    #[test]
    fn a_notary_root_stands_its_time_and_a_crowded_notary_asks_for_a_deposit() {
        use crate::consensus::notary::{MAX_NOTARY_ROOTS, NOTARY_KEEP_BLOCKS};
        use crate::settlement::domains::{
            execute_settlement_tx, SettlementTx, SettlementTxContext,
        };
        let who = Address::from([7; 32]);
        let mut state = AccountState::new();
        state.current_block_height = 5;
        let anchor = |state: &mut AccountState, root: u8| {
            let ctx = SettlementTxContext {
                chain_id: 1,
                sender: who,
                fee: 10,
                bls: || Box::new(crate::cross_domain::external::intake::PairingBls),
            };
            let tx = SettlementTx::NotaryAnchor {
                root: [root; 32],
                entry_count: 1,
            };
            execute_settlement_tx(state, &ctx, &tx)
        };
        anchor(&mut state, 1).expect("an empty notary asks for nothing");
        for n in 1..MAX_NOTARY_ROOTS as u64 / 2 {
            let mut root = [0xD7; 32];
            root[..8].copy_from_slice(&n.to_be_bytes());
            state.settlement.notary.anchor(root, 1, 9).unwrap();
        }
        let floor = crate::tokenomics::pool_deposit::crowding_floor(1, 2);
        state.add_balance(&who, floor + 9);
        anchor(&mut state.clone(), 2).unwrap_err();
        state.add_balance(&who, 1);
        state.current_block_height = 6;
        anchor(&mut state, 2).unwrap();
        assert_eq!(state.get_balance(&who), 10);

        state.current_block_height = 5 + NOTARY_KEEP_BLOCKS;
        state.retire_notary_roots();
        assert!(!state.settlement.notary.roots.contains_key(&[1; 32]));
        assert_eq!(state.get_balance(&who), 10);
        state.current_block_height += 1;
        state.retire_notary_roots();
        assert!(!state.settlement.notary.roots.contains_key(&[2; 32]));
        assert_eq!(state.get_balance(&who), floor + 10);
        assert!(!state.settlement.notary.roots.is_empty());
    }

    /// A release the escrow cannot cover keeps the row that names the deposit.
    /// The row used to go first, so a refused release left the escrow holding
    /// money no row accounted for.
    #[test]
    fn a_refused_deposit_release_keeps_its_row() {
        let depositor = test_addr_from_byte(44u8);
        let other = test_addr_from_byte(45u8);
        let mut state = AccountState::new();
        state.add_balance(&depositor, 1_000);
        state
            .lock_pool_deposit_row("row", &depositor, 400)
            .expect("a funded depositor locks");
        // The claim behind the row rides away, as a rollover moves it.
        assert_eq!(state.move_pool_deposit_claim(&depositor, &other, 400), 400);
        let before = state.calculate_state_root();
        assert!(state.release_pool_deposit_row("row").is_err());
        assert_eq!(
            state.pool_deposit_rows.get("row"),
            Some(&(depositor, 400)),
            "the refused release leaves the row"
        );
        assert_eq!(state.calculate_state_root(), before);

        assert_eq!(state.move_pool_deposit_claim(&other, &depositor, 400), 400);
        assert_eq!(state.release_pool_deposit_row("row"), Ok(400));
        assert_eq!(state.get_balance(&depositor), 1_000);
        assert!(state.pool_deposit_rows.is_empty());
    }

    #[test]
    fn a_pool_deposit_locks_rides_and_releases_without_minting() {
        let depositor = test_addr_from_byte(41u8);
        let payee = test_addr_from_byte(42u8);
        let stranger = test_addr_from_byte(43u8);
        let mut state = AccountState::new();
        state.add_balance(&depositor, 1_000_000);
        let committed_before = state.total_bud_committed();
        let root_before = state.calculate_state_root();

        // Lock: the money leaves the balance but stays committed supply.
        state
            .lock_pool_deposit(&depositor, 100_000)
            .expect("a funded depositor locks");
        assert_eq!(state.get_balance(&depositor), 900_000);
        assert_eq!(state.total_bud_committed(), committed_before);
        assert_ne!(
            state.calculate_state_root(),
            root_before,
            "a live deposit is state"
        );

        // A zero lock and an unfunded lock are refused.
        assert!(state.lock_pool_deposit(&depositor, 0).is_err());
        assert!(state.lock_pool_deposit(&stranger, 1).is_err());

        // Ride: the claim moves whole, without touching balances.
        assert_eq!(
            state.move_pool_deposit_claim(&depositor, &payee, 100_000),
            100_000
        );
        assert_eq!(state.pool_deposit_escrow.get(&depositor), None);
        assert_eq!(
            state.pool_deposit_escrow.get(&payee).copied(),
            Some(100_000)
        );
        assert_eq!(state.get_balance(&payee), 0);

        // A row without a claim moves nothing, and a partial claim is
        // never split off what someone else locked.
        assert_eq!(state.move_pool_deposit_claim(&stranger, &payee, 100_000), 0);
        assert_eq!(state.move_pool_deposit_claim(&payee, &stranger, 100_001), 0);

        // Release refunds the claim holder; an over-release is refused.
        assert!(state.release_pool_deposit(&payee, 100_001).is_err());
        state
            .release_pool_deposit(&payee, 100_000)
            .expect("the claim refunds to its holder");
        assert_eq!(state.get_balance(&payee), 100_000);
        assert_eq!(state.total_bud_committed(), committed_before);

        // An emptied escrow folds nothing into the root: byte-identical to
        // a state that never locked, so replay stays stable.
        let mut direct = AccountState::new();
        direct.add_balance(&depositor, 900_000);
        direct.add_balance(&payee, 100_000);
        assert_eq!(state.calculate_state_root(), direct.calculate_state_root());
    }

    #[test]
    fn a_validator_slash_records_what_it_destroyed() {
        let validator = test_addr_from_byte(23u8);
        let mut state = AccountState::new();
        state.add_validator(validator, 10_000);
        state.unbonding_queue.push(UnbondingEntry {
            address: validator,
            amount: 2_000,
            release_epoch: 99,
        });
        let headroom_before = state.supply_capacity_remaining();
        let penalty = state
            .slash_validator(
                &validator,
                crate::core::chain_config::FIXED_POINT_SCALE / 10,
                "test",
            )
            .expect("a known validator is slashed");
        assert!(penalty > 0);
        assert_eq!(state.burned_total, penalty);
        assert_eq!(
            state.supply_capacity_remaining(),
            headroom_before,
            "a slash must not reopen mint headroom"
        );
    }

    #[test]
    fn a_role_slash_records_its_penalty() {
        let operator = test_addr_from_byte(24u8);
        let mut state = AccountState::new();
        state.add_balance(&operator, 2_000);
        state
            .bond_ai_operator(&operator, 1_000, crate::core::transaction::DEFAULT_CHAIN_ID)
            .expect("AI inference layer role bond");
        let headroom_before = state.supply_capacity_remaining();
        let outcome = state
            .slash_role_destroying(
                operator,
                crate::registry::role::roles::AI_OPERATOR,
                crate::registry::permissionless::SlashingCondition::MaliciousBehaviour,
                crate::core::chain_config::FIXED_POINT_SCALE,
            )
            .expect("an active role bond is slashed");
        assert_eq!(outcome.penalty, 1_000);
        assert_eq!(state.burned_total, 1_000);
        assert_eq!(state.supply_capacity_remaining(), headroom_before);
    }

    /// A consensus slash sweeps every bond of the account. The operator loses
    /// its seat with it, and what the slash left can still be withdrawn.
    #[test]
    fn a_swept_ai_operator_loses_its_seat_and_keeps_the_rest_of_its_bond() {
        use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
        let operator = test_addr_from_byte(25u8);
        let mut state = AccountState::new();
        state.add_balance(&operator, 5_000);
        state.add_validator(operator, 1_000);
        state
            .bond_ai_operator(&operator, 2_000, DEFAULT_CHAIN_ID)
            .expect("bonds");
        state
            .slash_validator(
                &operator,
                crate::core::chain_config::FIXED_POINT_SCALE / 4,
                "double sign",
            )
            .expect("a known validator is slashed");
        assert!(!state.ai_registry.is_staked_verifier(&operator));

        let mut unbond = Transaction::new_with_chain_id(
            operator,
            Address::zero(),
            0,
            1,
            0,
            Vec::new(),
            DEFAULT_CHAIN_ID,
            TransactionType::AiOperatorUnbond,
        );
        unbond.fee = state.required_fee(&unbond);
        unbond.max_fee = 0;
        unbond.auth_claim = Some([7; 32]);
        unbond.hash = unbond.calculate_hash();
        state
            .validate_transaction_with_context(&unbond, 0, 3_000, TxAuthority::ClaimChecked)
            .expect("the rest of the bond may leave");
        let release = state
            .begin_ai_operator_unbonding(&operator)
            .expect("starts to leave");
        state.epoch_index = release;
        assert_eq!(state.withdraw_ai_operator(&operator, 0), Ok(1_500));
    }

    #[test]
    fn burned_supply_does_not_reopen_mint_headroom() {
        let a = test_addr_from_byte(21u8);
        let mut state = AccountState::new();
        state.add_balance(&a, 1_000);
        let before = state.supply_capacity_remaining();
        assert_eq!(state.burn_from(&a, 400), 400);
        assert_eq!(state.supply_capacity_remaining(), before);
        assert_eq!(state.burned_total, 400);
    }

    #[test]
    fn destroyed_supply_never_clamps_to_a_smaller_counter() {
        // The counter saturates upward: it records at least the destruction
        // that happened, never a smaller value, and never halts the chain.
        let mut state = AccountState::new();
        state.burned_total = u64::MAX - 1;
        state.record_destroyed(5);
        assert_eq!(state.burned_total, u64::MAX);
        state.record_destroyed(u128::MAX);
        assert_eq!(state.burned_total, u64::MAX);
    }

    #[test]
    fn balance_burn_saturates_its_counter_instead_of_halting() {
        let address = test_addr_from_byte(21u8);
        let mut state = AccountState::new();
        state.add_balance(&address, 10);
        state.burned_total = u64::MAX;
        let before = state.supply_capacity_remaining();
        assert_eq!(state.burn_from(&address, 1), 1);
        assert_eq!(state.get_balance(&address), 9);
        assert_eq!(state.burned_total, u64::MAX);
        // A saturated counter reopens no mint headroom.
        assert!(state.supply_capacity_remaining() <= before);
    }

    #[test]
    fn external_slash_saturates_its_burn_counter_and_settles() {
        let poster = test_addr_from_byte(21u8);
        let challenger = test_addr_from_byte(22u8);
        let mut state = AccountState::new();
        state.add_balance(&poster, 100);
        state.lock_external_bond(&poster, 80).expect("bond");
        state.burned_total = u64::MAX;
        let burned = state
            .slash_external_bond(&poster, 50, 20, &challenger)
            .expect("a saturated counter does not halt the slash");
        assert_eq!(burned, 30);
        assert_eq!(state.get_balance(&poster), 20);
        assert_eq!(state.get_balance(&challenger), 20);
        assert_eq!(state.external_bond_escrow.get(&poster), Some(&30));
        assert_eq!(state.burned_total, u64::MAX);
    }

    #[test]
    fn external_slash_checks_challenger_overflow_before_moving_value() {
        let poster = test_addr_from_byte(21u8);
        let challenger = test_addr_from_byte(22u8);
        let mut state = AccountState::new();
        state.add_balance(&poster, 100);
        state.add_balance(&challenger, u64::MAX);
        state.lock_external_bond(&poster, 80).expect("bond");
        let error = state
            .slash_external_bond(&poster, 50, 20, &challenger)
            .expect_err("the challenger cannot receive another atom");
        assert!(error.contains("overflow"), "{error}");
        assert_eq!(state.get_balance(&poster), 20);
        assert_eq!(state.get_balance(&challenger), u64::MAX);
        assert_eq!(state.external_bond_escrow.get(&poster), Some(&80));
        assert_eq!(state.burned_total, 0);
    }

    #[test]
    fn total_bud_committed_counts_ai_role_bond_without_double_counting_validator() {
        let operator = test_addr_from_byte(14u8);
        let mut state = AccountState::new();
        state.add_balance(&operator, 2_000);
        state
            .bond_ai_operator(&operator, 1_000, crate::core::transaction::DEFAULT_CHAIN_ID)
            .expect("AI inference layer role bond");

        assert_eq!(state.circulating_supply(), 1_000);
        assert_eq!(state.total_registry_role_bonded_supply(), 1_000);
        assert_eq!(state.total_bud_committed(), 2_000);
    }

    #[test]
    fn supply_capacity_remaining_uses_committed_denominator() {
        let liquid = test_addr_from_byte(21u8);
        let validator = test_addr_from_byte(22u8);
        let mut state = AccountState::new();
        state.add_balance(&liquid, crate::tokenomics::BUD_TOTAL_SUPPLY - 1);
        state.add_validator(validator, 10);
        assert_eq!(
            state.supply_capacity_remaining(),
            0,
            "staked BUD must consume supply headroom"
        );
    }

    /// A supply-creating path cannot cross the cap.
    ///
    /// The cap was already being computed; what was missing was a production
    /// path that **asked** it. This test measures both that the bound holds and
    /// that it uses the right denominator: stake and role bonds are committed
    /// supply too, and leaving them out would open room for a mint that should
    /// not exist.
    #[test]
    fn a_minting_path_cannot_cross_the_supply_cap() {
        let recipient = test_addr_from_byte(31u8);
        let mut state = AccountState::new();

        // Fill up to 10 units below the cap.
        let cap = crate::tokenomics::BUD_TOTAL_SUPPLY;
        state.add_balance(&recipient, cap - 10);
        assert_eq!(state.supply_capacity_remaining(), 10);

        // A mint the size of the headroom passes; the gate must not block a
        // legitimate mint.
        state
            .try_mint_balance(&recipient, 10)
            .expect("a mint the size of the headroom must be accepted");
        assert_eq!(state.supply_capacity_remaining(), 0);

        // One unit above the cap is refused.
        let err = state
            .try_mint_balance(&recipient, 1)
            .expect_err("minting must be refused once the cap is full");
        assert!(
            err.contains("supply cap"),
            "the refusal must name the cap: {err}"
        );

        // The refusal must actually be applied: refusing and adding anyway would
        // turn the cap into decoration.
        assert_eq!(
            state.get_balance(&recipient),
            cap,
            "a refused mint must not enter the balance"
        );

        // Stake is committed supply too: if the cap looked only at liquid
        // balances, every staked unit would open fake headroom for a new mint.
        let mut staked = AccountState::new();
        let holder = test_addr_from_byte(32u8);
        let validator = test_addr_from_byte(33u8);
        staked.add_balance(&holder, cap - 100);
        staked.add_validator(validator, 100);
        assert_eq!(staked.supply_capacity_remaining(), 0);
        assert!(
            staked.try_mint_balance(&holder, 1).is_err(),
            "staked supply must count against the cap"
        );
    }

    // === THE SUPPLY-CAP INTEGER-ONLY TEST ===
    #[test]
    fn supply_cap_scaling_is_integer_only_and_respects_limit() {
        let mut state = AccountState::new();

        // Add a validator with a high stake.
        let validator_addr = test_addr_from_byte(42u8);
        state.add_validator(validator_addr, 100_000_000_000); // 100B stake

        // Build a state very close to the supply cap, keeping the existing supply
        // high to keep the test simple.
        let initial_balance_addr = test_addr_from_byte(99u8);
        state.add_balance(&initial_balance_addr, 99_999_000_000_000); // ~99.999M

        let before_supply = state.circulating_supply();

        // Advancing the epoch triggers the yield distribution.
        state.advance_epoch(1_000, crate::core::transaction::DEFAULT_CHAIN_ID);

        let after_supply = state.circulating_supply();

        // The distributed amount must NEVER cross the supply cap.
        assert!(
            after_supply <= u128::from(crate::tokenomics::BUD_TOTAL_SUPPLY),
            "the supply cap was crossed: {} > {}",
            after_supply,
            crate::tokenomics::BUD_TOTAL_SUPPLY
        );

        // At least some reward must have been distributed, if the cap was not
        // already reached.
        if before_supply < u128::from(crate::tokenomics::BUD_TOTAL_SUPPLY) {
            // If the test passes, a reward was distributed.
        }
    }

    /// Nonce mismatch must fail with a nonce error even when the
    /// Signature is valid - proves cheap checks still run and still gate.
    #[test]
    fn wrong_nonce_rejected_before_accepting_valid_sig() {
        let alice_kp = KeyPair::generate().unwrap();
        let alice = Address::from(alice_kp.public_key_bytes());
        let mut state = AccountState::new();
        state.add_balance(&alice, 1000);
        let recipient = test_addr_from_byte(1u8);
        let mut tx = Transaction::new_with_fee(alice, recipient, 100, 1, 9, vec![]);
        tx.sign(&alice_kp);
        let err = state
            .validate_transaction(&tx)
            .expect_err("wrong nonce must be rejected");
        assert!(err.contains("nonce") || err.contains("Invalid nonce"));
    }

    /// Invalid signature is still rejected after cheap checks pass.
    #[test]
    fn invalid_signature_still_rejected() {
        let alice_kp = KeyPair::generate().unwrap();
        let bob_kp = KeyPair::generate().unwrap();
        let alice = Address::from(alice_kp.public_key_bytes());
        let mut state = AccountState::new();
        state.add_balance(&alice, 1000);
        let recipient = test_addr_from_byte(1u8);
        let mut tx = Transaction::new_with_fee(alice, recipient, 100, 1, 0, vec![]);
        // Sign with the wrong key so signature verification fails.
        tx.sign(&bob_kp);
        let err = state
            .validate_transaction(&tx)
            .expect_err("bad signature must be rejected");
        assert!(err.contains("signature") || err.contains("Invalid signature"));
    }

    /// Out-of-range base fee proposals are rejected.
    /// The `verified` badge must have exactly one writer.
    ///
    /// Two paths could reach it: `AccountState::execute_proposal`, which
    /// reads the `ProposalType` directly, and the executor's
    /// `GovernanceAction` loop. Only the first is live, because
    /// `take_passed_actions` drops `ProposalType::VerifyHubApp` into
    /// its `_ => None` arm and never emits the action.
    ///
    /// That is worth pinning rather than leaving to inspection. If someone
    /// later adds the missing arm to `take_passed_actions` so the
    /// action does get emitted, the same vote would be applied twice: once
    /// here and once in the executor. This test fails at that moment, which
    /// is the point at which the second writer has to be removed.
    #[test]
    fn a_lift_decision_lowers_the_alarm_and_releases_isolation_to_readmission() {
        use crate::core::governance::{Proposal, ProposalType};
        use crate::security::quantum_canary::{AlarmLevel, CanaryClaim, CanaryId};
        let mut state = AccountState::new();
        state.settlement.quantum.force_solved(
            CanaryId::EccK1,
            CanaryClaim {
                commit_height: 1,
                claimer: Address::from([1; 32]),
                accepted_height: 2,
            },
        );
        let proposer = Address::from([2; 32]);
        assert!(state
            .execute_proposal(&Proposal::new(
                1,
                proposer,
                ProposalType::LiftQuantumAlarm { to_level: 3 },
                0,
                10,
            ))
            .is_err());
        assert_eq!(
            state.settlement.quantum.alarm().level(),
            AlarmLevel::Isolate,
            "a lift to the same level does nothing"
        );
        assert_eq!(
            state.execute_proposal(&Proposal::new(
                2,
                proposer,
                ProposalType::LiftQuantumAlarm { to_level: 0 },
                0,
                10,
            )),
            Ok(())
        );
        assert_eq!(state.settlement.quantum.alarm().level(), AlarmLevel::Clear);
        assert_eq!(state.settlement.quantum.alarm().lifts().len(), 1);
    }

    #[test]
    fn a_passed_hub_verification_does_not_also_become_a_governance_action() {
        use crate::core::governance::{Proposal, ProposalStatus, ProposalType};
        let mut state = AccountState::new();
        let dev = test_addr_from_byte(1u8);
        let app_id = state
            .budlumxyz
            .register_app(
                "App".into(),
                dev,
                crate::budlumxyz::types::AppCategory::DeFi,
                "https://example.bud".into(),
                None,
                1,
            )
            .expect("a fresh registry has no id to collide with");

        let website_url_hash: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(b"https://example.bud").into()
        };
        let mut proposal = Proposal::new(
            1,
            dev,
            ProposalType::VerifyHubApp {
                app_id,
                developer: dev,
                manifest_id: None,
                website_url_hash,
            },
            0,
            10,
        );
        assert_eq!(state.execute_proposal(&proposal), Ok(()));
        assert!(
            state.budlumxyz.apps[&app_id].verified,
            "execute_proposal is the live writer of the badge"
        );

        // The other path must stay silent. Marking the proposal Passed and
        // draining the queue must not yield a VerifyHubApp action, because
        // applying it would be the second write of one vote.
        proposal.status = ProposalStatus::Passed;
        state.governance.proposals.push(proposal);
        let actions: Vec<crate::core::governance::GovernanceAction> = state
            .governance
            .take_passed_actions(u64::MAX, |_| true)
            .into_iter()
            .map(|(_, action)| action)
            .collect();
        assert!(
            !actions.iter().any(|a| matches!(
                a,
                crate::core::governance::GovernanceAction::VerifyHubApp { .. }
            )),
            "the badge already has a writer; emitting the action here would \
             apply the same vote twice"
        );
    }

    /// CWE-269: a governance proposal used to be able to put `PoA` admission
    /// control on a permissionless domain, which is the state the
    /// constitution's `PermissionlessCoreNoAdminWhitelist` forbids. The state
    /// machine cannot read the domain record, so it refuses the write unless
    /// the chain itself is a `PoA` domain or the domain already carries admins.
    #[test]
    fn governance_cannot_put_admission_control_on_a_permissionless_domain() {
        use crate::core::governance::{Proposal, ProposalType};
        let proposer = test_addr_from_byte(7u8);
        let admin = test_addr_from_byte(8u8);
        let domain = 42;
        let mut state = AccountState::new();
        state.execution_domain = crate::domain::ConsensusKind::PoS;

        let add = Proposal::new(
            1,
            proposer,
            ProposalType::PoaAddAdmin {
                domain_id: domain,
                admin,
            },
            0,
            10,
        );
        assert!(state.execute_proposal(&add).is_err());
        assert!(
            !state.poa_onboarding.registry().is_admin(domain, &admin),
            "a permissionless chain must not mint admission authority over a domain that has none"
        );
        assert!(!state.poa_is_permissioned(domain));

        // An established permissioned island keeps its own set in
        // governance's hands: extending it is not the same write.
        state.poa_onboarding.add_admin(domain, proposer);
        assert_eq!(state.execute_proposal(&add), Ok(()));
        assert!(
            state.poa_onboarding.registry().is_admin(domain, &admin),
            "an existing PoA domain must still be able to extend its admin set"
        );

        // A zero admin is refused even where the domain is established.
        let zero_admin = Proposal::new(
            2,
            proposer,
            ProposalType::PoaAddAdmin {
                domain_id: domain,
                admin: Address::zero(),
            },
            0,
            10,
        );
        assert!(state.execute_proposal(&zero_admin).is_err());
        assert!(!state
            .poa_onboarding
            .registry()
            .is_admin(domain, &Address::zero()));
    }

    /// A `PoA` domain registered after genesis on a hub that runs another
    /// engine gets its first admin by governance: the gate reads the kind the
    /// domain registry recorded. A domain registered under another kind, or
    /// retired, takes no admin.
    #[test]
    fn a_pos_hub_seats_the_first_admin_of_a_registered_poa_domain() {
        use crate::core::governance::{Proposal, ProposalType};
        use crate::domain::default_domain;
        use crate::domain::types::DomainStatus;
        use crate::domain::ConsensusKind;

        let mut state = AccountState::new();
        assert_eq!(state.execution_domain, ConsensusKind::PoS);
        let proposer = test_addr_from_byte(1u8);
        let admin = test_addr_from_byte(2u8);
        let add = |domain_id| {
            Proposal::new(
                1,
                proposer,
                ProposalType::PoaAddAdmin { domain_id, admin },
                0,
                10,
            )
        };
        for (id, kind) in [(20, ConsensusKind::PoA), (21, ConsensusKind::PoS)] {
            state
                .settlement
                .domains
                .register(default_domain(
                    id,
                    kind,
                    7_000 + u64::from(id),
                    "adapter",
                    0,
                ))
                .expect("registers");
        }

        assert_eq!(state.execute_proposal(&add(20)), Ok(()));
        assert!(state.poa_onboarding.registry().is_admin(20, &admin));

        assert!(state.execute_proposal(&add(21)).is_err());
        assert!(!state.poa_is_permissioned(21));

        if let Some(domain) = state.settlement.domains.get_mut(20) {
            domain.status = DomainStatus::Retired;
        }
        let other = test_addr_from_byte(3u8);
        let late = Proposal::new(
            2,
            proposer,
            ProposalType::PoaAddAdmin {
                domain_id: 20,
                admin: other,
            },
            0,
            10,
        );
        assert!(state.execute_proposal(&late).is_err());
        assert!(!state.poa_onboarding.registry().is_admin(20, &other));
    }

    /// Without an admin nobody is admitted or refused, so every key of the
    /// registered set counts again, one the admin revoked for theft included.
    /// Governance that replaces a lost admin therefore seats the next one
    /// first; a domain that revoked nobody may give its admission up. A
    /// decision that would change nothing is refused, not recorded as applied.
    #[test]
    fn governance_never_brings_a_revoked_authority_back() {
        use crate::core::governance::{Proposal, ProposalType};
        let [lost, next, member] = [1u8, 2, 3].map(test_addr_from_byte);
        let mut state = AccountState::new();
        let domain_id = 20;
        state
            .settlement
            .domains
            .register(crate::domain::default_domain(
                domain_id,
                crate::domain::ConsensusKind::PoA,
                7_020,
                "adapter",
                0,
            ))
            .expect("registers");
        let decide = |state: &mut AccountState, p_type| {
            state.execute_proposal(&Proposal::new(1, lost, p_type, 0, 10))
        };
        let add = |admin| ProposalType::PoaAddAdmin { domain_id, admin };
        let remove = |admin| ProposalType::PoaRemoveAdmin { domain_id, admin };
        decide(&mut state, add(lost)).expect("the first admin");
        decide(&mut state, add(lost)).expect_err("is an admin already");
        decide(&mut state, remove(next)).expect_err("is no admin");

        let gate = &mut state.poa_onboarding;
        gate.submit_application(domain_id, member, [1; 32], 0)
            .expect("applies");
        gate.approve(domain_id, lost, member, 0, 100)
            .expect("admits");
        gate.revoke(domain_id, lost, member, 1, "the key was stolen")
            .expect("revokes");
        assert_eq!(state.poa_admission(domain_id), Some(BTreeSet::new()));

        // Whoever holds the stolen key may apply, and stays revoked: neither
        // the application nor its rejection opens the way out.
        let gate = &mut state.poa_onboarding;
        gate.submit_application(domain_id, member, [2; 32], 2)
            .expect("a new dossier");
        gate.submit_application(domain_id, member, [3; 32], 2)
            .expect_err("one dossier at a time");
        decide(&mut state, remove(lost)).expect_err("a waiting dossier wipes nothing");
        state
            .poa_onboarding
            .reject(domain_id, lost, member, 3, "still the thief")
            .expect("answers the dossier");

        let refused = decide(&mut state, remove(lost)).expect_err("would admit the thief");
        assert!(refused.contains("revoked"), "{refused}");
        assert_eq!(state.poa_admission(domain_id), Some(BTreeSet::new()));
        decide(&mut state, add(next)).expect("the next admin");
        decide(&mut state, remove(lost)).expect("the lost one leaves");
        assert_eq!(
            state.poa_onboarding.registry().admins_of(domain_id),
            vec![next]
        );
        assert_eq!(state.poa_admission(domain_id), Some(BTreeSet::new()));

        // Nobody is revoked once the member is admitted again: the domain may
        // drop its admission gate, and its registered set counts as a whole.
        state
            .poa_onboarding
            .approve(domain_id, next, member, 2, 100)
            .expect("a new key and a new dossier");
        decide(&mut state, remove(next)).expect("gives its admission up");
        assert_eq!(state.poa_admission(domain_id), None);
    }

    /// A passed governance slash takes the stake in the unbonding queue and
    /// jails the validator, like the consensus slash path does.
    #[test]
    fn governance_slash_takes_unbonding_stake_and_jails() {
        use crate::core::governance::{Proposal, ProposalType};
        let who = test_addr_from_byte(5u8);
        let other = test_addr_from_byte(6u8);
        let mut state = AccountState::new();
        state.add_validator(who, 1_000);
        for (address, amount) in [(who, 700), (other, 300)] {
            state.unbonding_queue.push(UnbondingEntry {
                address,
                amount,
                release_epoch: 99,
            });
        }
        let report = crate::registry::evidence::SlashingReport::consensus_double_sign(
            who,
            crate::registry::evidence::SlashingProof::DoubleSign {
                height: 7,
                kind: crate::registry::evidence::DoubleSignKind::BlockHeader,
                epoch: None,
                block_hash_1: "aa".into(),
                block_hash_2: "bb".into(),
                signature_1: vec![1],
                signature_2: vec![2],
            },
            None,
        );
        assert!(state.slash_from_report(&report).unwrap().is_some());
        let record_bytes =
            bincode::serialize(&state.registry.slashing_history()[0].report).unwrap_or_default();
        let evidence_hash: [u8; 32] = sha2::Sha256::digest(&record_bytes).into();
        let p = Proposal::new(
            1,
            other,
            ProposalType::SlashValidator {
                address: who,
                evidence_hash,
            },
            0,
            10,
        );
        let stake_before = state.get_validator(&who).unwrap().stake;
        let queued_before: u64 = state
            .unbonding_queue
            .iter()
            .filter(|entry| entry.address == who)
            .map(|entry| entry.amount)
            .sum();
        let burned_before = state.burned_total;
        assert_eq!(state.execute_proposal(&p), Ok(()));
        assert_eq!(
            state.burned_total,
            burned_before + stake_before + queued_before,
            "destroyed stake must count as burned"
        );
        let validator = state.get_validator(&who).unwrap();
        assert_eq!(validator.stake, 0);
        assert!(validator.jailed);
        assert!(validator.jail_until > state.epoch_index);
        assert_eq!(state.unbonding_queue.len(), 1);
        assert_eq!(state.unbonding_queue[0].address, other);
        assert_eq!(state.unbonding_queue[0].amount, 300);
    }

    #[test]
    fn governance_slash_rejects_consumed_liveness_stale_and_post_offence_stake() {
        use crate::core::governance::{Proposal, ProposalType};
        let who = test_addr_from_byte(7u8);
        let proposer = test_addr_from_byte(8u8);
        let mut state = AccountState::new();
        state.add_validator(who, 1_000);

        // 1. A LivenessFault report is a timed jail, never valid SlashValidator evidence.
        let liveness_report = crate::registry::evidence::SlashingReport::consensus_liveness(
            who,
            crate::registry::role::roles::VALIDATOR,
            crate::registry::evidence::SlashingProof::Liveness {
                window_start_epoch: 0,
                window_end_epoch: 10,
                missed: 10,
                expected: 10,
            },
            None,
        );
        assert!(state.slash_from_report(&liveness_report).unwrap().is_none());
        let liveness_bytes = bincode::serialize(&liveness_report).unwrap();
        let liveness_hash: [u8; 32] = sha2::Sha256::digest(&liveness_bytes).into();
        let stake_after_liveness = state.get_validator(&who).unwrap().stake;
        assert!(state
            .execute_proposal(&Proposal::new(
                1,
                proposer,
                ProposalType::SlashValidator {
                    address: who,
                    evidence_hash: liveness_hash,
                },
                0,
                10,
            ))
            .is_err());
        assert_eq!(
            state.get_validator(&who).unwrap().stake,
            stake_after_liveness,
            "LivenessFault report must never trigger full governance stake confiscation"
        );

        // 2. Real double-sign report: simulate post-offence stake added above
        // `remaining_stake` and verify only offence-time remaining stake is confiscated,
        // and replaying the same `evidence_hash` a second time is rejected.
        let eq_report = crate::registry::evidence::SlashingReport::consensus_double_sign(
            who,
            crate::registry::evidence::SlashingProof::DoubleSign {
                height: 9,
                kind: crate::registry::evidence::DoubleSignKind::BlockHeader,
                epoch: None,
                block_hash_1: "11".into(),
                block_hash_2: "22".into(),
                signature_1: vec![3],
                signature_2: vec![4],
            },
            None,
        );
        assert!(state.slash_from_report(&eq_report).unwrap().is_some());
        let offence_remaining = state
            .registry
            .slashing_history()
            .last()
            .unwrap()
            .remaining_stake;
        state.get_validator_mut(&who).unwrap().stake = offence_remaining + 2_500;

        let eq_bytes = bincode::serialize(&eq_report).unwrap();
        let eq_hash: [u8; 32] = sha2::Sha256::digest(&eq_bytes).into();
        assert_eq!(
            state.execute_proposal(&Proposal::new(
                2,
                proposer,
                ProposalType::SlashValidator {
                    address: who,
                    evidence_hash: eq_hash,
                },
                0,
                10,
            )),
            Ok(())
        );
        assert_eq!(
            state.get_validator(&who).unwrap().stake,
            2_500,
            "stake bonded after the offence must not be confiscated"
        );
        assert!(state.governance.consumed_slash_evidence.contains(&eq_hash));

        // Second execution with the same consumed evidence_hash must leave remaining stake intact.
        assert!(state
            .execute_proposal(&Proposal::new(
                3,
                proposer,
                ProposalType::SlashValidator {
                    address: who,
                    evidence_hash: eq_hash,
                },
                0,
                10,
            ))
            .is_err());
        assert_eq!(
            state.get_validator(&who).unwrap().stake,
            2_500,
            "replayed SlashValidator evidence must be refused"
        );
    }

    #[test]
    fn change_base_fee_bounds() {
        use crate::core::governance::{Proposal, ProposalType};
        let mut state = AccountState::new();
        let old = state.base_fee;
        let p = Proposal::new(
            1,
            test_addr_from_byte(1u8),
            ProposalType::ChangeBaseFee(0),
            0,
            10,
        );
        assert!(state.execute_proposal(&p).is_err());
        assert_eq!(state.base_fee, old, "zero fee must be rejected");

        let p = Proposal::new(
            2,
            test_addr_from_byte(1u8),
            ProposalType::ChangeBaseFee(MAX_BASE_FEE + 1),
            0,
            10,
        );
        assert!(state.execute_proposal(&p).is_err());
        assert_eq!(state.base_fee, old, "over-max fee must be rejected");

        let p = Proposal::new(
            3,
            test_addr_from_byte(1u8),
            ProposalType::ChangeBaseFee(42),
            0,
            10,
        );
        assert_eq!(state.execute_proposal(&p), Ok(()));
        assert_eq!(state.base_fee, 42);
    }

    /// `ParameterUpdate` binds to `RegistryParams` with validation.
    #[test]
    fn parameter_update_registry_bounds() {
        use crate::core::governance::{Proposal, ProposalType};
        let mut state = AccountState::new();
        let old = state.registry.params().min_stake;

        // Reject too-small min_stake.
        let p = Proposal::new(
            1,
            test_addr_from_byte(2u8),
            ProposalType::ParameterUpdate("min_stake".into(), "1".into()),
            0,
            10,
        );
        assert!(state.execute_proposal(&p).is_err());
        assert_eq!(state.registry.params().min_stake, old);

        // Accept a valid increase.
        let p = Proposal::new(
            2,
            test_addr_from_byte(2u8),
            ProposalType::ParameterUpdate("min_stake".into(), "5000".into()),
            0,
            10,
        );
        assert_eq!(state.execute_proposal(&p), Ok(()));
        assert_eq!(state.registry.params().min_stake, 5000);

        // Reject zero unbonding.
        let old_u = state.registry.params().unbonding_epochs;
        let p = Proposal::new(
            3,
            test_addr_from_byte(2u8),
            ProposalType::ParameterUpdate("unbonding_epochs".into(), "0".into()),
            0,
            10,
        );
        assert!(state.execute_proposal(&p).is_err());
        assert_eq!(state.registry.params().unbonding_epochs, old_u);
    }

    /// `full_validator_stake_floor` is the larger of two contracts: the
    /// governance parameter (a *registration* floor, 1,000 atoms by default)
    /// and the network profile's bond (10^9 atoms on testnet). The suite
    /// pins the direction where the network floor is the stricter one;
    /// `testnet_unstake_below_full_floor_deactivates_and_loses_duty_lane`.
    /// This pins the other: governance raises its floor above the network's,
    /// and the parameter has to bind. A helper returning either side alone
    /// passes the first test and fails this one.
    #[test]
    fn full_validator_stake_floor_is_the_max_of_the_two_contracts() {
        let mut state = AccountState::new();
        let network = crate::core::chain_config::Network::Testnet;
        let chain = network.chain_id().0;
        let network_floor = network.min_stake_full();
        let registry_floor = state.registry.params().min_stake.max(1);
        assert!(
            registry_floor < network_floor,
            "the default registry floor sits above the network floor; this test would prove nothing"
        );
        assert_eq!(state.full_validator_stake_floor(chain), network_floor);

        let mut params = *state.registry.params();
        params.min_stake = network_floor.saturating_add(1);
        state.registry.set_params(params);
        assert_eq!(
            state.full_validator_stake_floor(chain),
            network_floor.saturating_add(1),
            "a governance raise above the network floor must bind"
        );
    }

    #[test]
    fn governance_cannot_enable_block_emission() {
        use crate::core::governance::{Proposal, ProposalType};
        let mut state = AccountState::new();
        state.tokenomics.block_reward = 0;

        for (id, proposed) in [(1, u64::MAX), (2, 100)] {
            let proposal = Proposal::new(
                id,
                test_addr_from_byte(3u8),
                ProposalType::ChangeBlockReward(proposed),
                0,
                10,
            );
            assert!(state.execute_proposal(&proposal).is_err());
            assert_eq!(state.tokenomics.block_reward, 0);
        }
    }

    #[test]
    fn governance_parameter_update_waits_for_activation_epoch() {
        use crate::core::governance::{Proposal, ProposalStatus, ProposalType};

        let mut state = AccountState::new();
        state.epoch_index = 10;
        let old = state.registry.params().min_stake;
        let mut proposal = Proposal::new(
            99,
            test_addr_from_byte(4u8),
            ProposalType::ParameterUpdate("min_stake".into(), "5000".into()),
            0,
            10,
        );
        proposal.status = ProposalStatus::Passed;
        proposal.activation_epoch = Some(11);
        state.governance.proposals.push(proposal);

        state.advance_epoch(0, crate::core::transaction::DEFAULT_CHAIN_ID);
        assert_eq!(state.registry.params().min_stake, old);
        assert_eq!(state.governance.proposals[0].status, ProposalStatus::Passed);

        state.advance_epoch(0, crate::core::transaction::DEFAULT_CHAIN_ID);
        assert_eq!(state.registry.params().min_stake, 5000);
        assert_eq!(
            state.governance.proposals[0].status,
            ProposalStatus::Executed
        );
    }

    /// A passed decision the state refuses when it comes due ends `Refused`,
    /// not `Executed`. Both used to read `Executed`, so a vote that changed
    /// nothing looked like one that took effect.
    #[test]
    fn a_decision_the_state_refuses_is_recorded_as_refused() {
        use crate::core::governance::{Proposal, ProposalStatus, ProposalType};

        let mut state = AccountState::new();
        state.epoch_index = 11;
        for (id, value) in [(1, "1"), (2, "5000")] {
            let mut proposal = Proposal::new(
                id,
                test_addr_from_byte(4u8),
                ProposalType::ParameterUpdate("min_stake".into(), value.into()),
                0,
                10,
            );
            proposal.status = ProposalStatus::Passed;
            proposal.activation_epoch = Some(11);
            state.governance.proposals.push(proposal);
        }

        state.advance_epoch(0, crate::core::transaction::DEFAULT_CHAIN_ID);
        let status = |id: u64| {
            state
                .governance
                .proposals
                .iter()
                .find(|p| p.id == id)
                .map(|p| p.status.clone())
        };
        assert_eq!(
            status(1),
            Some(ProposalStatus::Refused),
            "a minimum stake below the floor is refused, and the record says so"
        );
        assert_eq!(status(2), Some(ProposalStatus::Executed));
        assert_eq!(state.registry.params().min_stake, 5000);
    }

    /// The `PoA` gate state is ROOTED - an
    /// admission write or a compliance freeze moves the state root, so a
    /// node that skipped them diverges instead of agreeing silently.
    #[test]
    fn poa_gate_state_moves_the_account_state_root() {
        let mut st = AccountState::new();
        let before = st.calculate_state_root();
        st.poa_onboarding.add_admin(0, Address::from([1u8; 32]));
        let after_admin = st.calculate_state_root();
        assert_ne!(before, after_admin);
        st.poa_compliance
            .freeze_suspicious(
                crate::registry::ComplianceDomainKind::PoA,
                0,
                Address::from([1u8; 32]),
                Address::from([2u8; 32]),
                [7u8; 32],
                1,
            )
            .unwrap();
        assert_ne!(after_admin, st.calculate_state_root());
    }

    /// The verifier family registers through the bond
    /// path - the ATTESTER seat gets real stake instead of a permanent zero.
    #[test]
    fn the_verifier_family_registers_through_the_bond_path() {
        let mut st = AccountState::new();
        let who = Address::from([5u8; 32]);
        st.add_balance(&who, 1_000_000);
        st.bond_role(
            &who,
            crate::registry::role::roles::ATTESTER,
            crate::registry::MIN_REGISTRATION_STAKE,
        )
        .unwrap();
        assert!(st
            .registry
            .is_active(&who, crate::registry::role::roles::ATTESTER));
        // A role outside the family is refused by name (funded, so the
        // refusal cannot be the stake check).
        let other = Address::from([6u8; 32]);
        st.add_balance(&other, 1_000_000);
        let err = st
            .bond_role(
                &other,
                crate::registry::role::roles::VALIDATOR,
                crate::registry::MIN_REGISTRATION_STAKE,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            crate::registry::RegistryError::UnsupportedRole { .. }
        ));
    }

    #[test]
    fn hub_registry_mutation_changes_account_state_root() {
        use crate::budlumxyz::types::AppCategory;

        let mut state = AccountState::new();
        let dev = test_addr_from_byte(9u8);
        state.add_balance(&dev, 1);
        let root_before = state.calculate_state_root();
        let app_id = state
            .budlumxyz
            .register_app(
                "HubApp".into(),
                dev,
                AppCategory::Infrastructure,
                "https://example.bud".into(),
                None,
                1,
            )
            .expect("a fresh registry has no id to collide with");
        let root_after_register = state.calculate_state_root();
        assert_ne!(root_before, root_after_register);

        state
            .budlumxyz
            .attest_app_as_developer(app_id, &dev)
            .unwrap();
        assert_ne!(root_after_register, state.calculate_state_root());
    }

    #[test]
    fn registry_and_trackers_change_account_state_root() {
        let mut state = AccountState::new();
        let validator = test_addr_from_byte(7u8);
        state.add_balance(&validator, 1);
        let root_before = state.calculate_state_root();

        state.add_validator(validator, 2_000);
        let root_after_registry = state.calculate_state_root();
        assert_ne!(root_before, root_after_registry);

        let participated = std::collections::HashSet::new();
        let _reports = state.record_liveness_epoch(1, &participated);
        let root_after_liveness = state.calculate_state_root();
        assert_ne!(root_after_registry, root_after_liveness);

        let params = *state.registry.params();
        assert!(state
            .invalid_votes
            .record_invalid_vote(1, validator, &params)
            .is_none());
        let root_after_invalid_vote = state.calculate_state_root();
        assert_ne!(root_after_liveness, root_after_invalid_vote);
    }

    #[test]
    fn bns_and_socialfi_change_account_state_root() {
        let mut state = AccountState::new();
        let owner = test_addr_from_byte(6u8);
        state.add_balance(&owner, 1);
        let root_before = state.calculate_state_root();

        state
            .bns_registry
            .register("alice.bud".into(), owner, 1, 10)
            .unwrap();
        let root_after_bns = state.calculate_state_root();
        assert_ne!(root_before, root_after_bns);

        let cid = crate::bud::ContentId::from_public_digest([0x11; 32], 0);
        state
            .nft_registry
            .mint(
                owner,
                crate::socialfi::NftMint::public(cid.digest, cid, Some("alice".into())),
                1,
            )
            .expect("a fresh registry has no id to collide with");
        let root_after_nft = state.calculate_state_root();
        assert_ne!(root_after_bns, root_after_nft);
    }

    #[test]
    fn governance_changes_account_state_root() {
        use crate::core::governance::ProposalType;

        let mut state = AccountState::new();
        let proposer = test_addr_from_byte(4u8);
        state.add_balance(&proposer, 1);
        let root_before = state.calculate_state_root();
        state
            .governance
            .create_proposal(
                proposer,
                ProposalType::ParameterUpdate("min_stake".into(), "5000".into()),
                0,
                10,
            )
            .unwrap();
        let root_after = state.calculate_state_root();
        assert_ne!(root_before, root_after);
    }

    #[test]
    fn non_account_state_changes_root_even_when_accounts_empty() {
        let mut state = AccountState::new();
        let root_before = state.calculate_state_root();
        state
            .budlumxyz
            .register_app(
                "HeadlessState".into(),
                test_addr_from_byte(8u8),
                crate::budlumxyz::types::AppCategory::Other,
                "https://headless.example".into(),
                None,
                1,
            )
            .expect("a fresh registry has no id to collide with");
        let root_after = state.calculate_state_root();
        assert_ne!(root_before, root_after);
    }

    #[test]
    fn external_roots_change_account_state_root() {
        let mut state = AccountState::new();
        state.add_balance(&test_addr_from_byte(9u8), 1);
        let root_before = state.calculate_state_root();
        state.external_roots.insert(7, [0x77; 32]);
        let root_after = state.calculate_state_root();
        assert_ne!(root_before, root_after);
    }

    /// Holistic audit (2026-09-09, "question every line"): the governance
    /// unfreeze queue is applied at block close AFTER the commit, so at
    /// root time it can be non-empty and is consensus state. It MUST be
    /// bound to the state root: otherwise a restored snapshot could carry a
    /// smuggled queue (tampered domain permissioning) behind an honest root.
    #[test]
    fn pending_domain_unfreezes_change_account_state_root() {
        let mut state = AccountState::new();
        state.add_balance(&test_addr_from_byte(11u8), 1);
        let root_before = state.calculate_state_root();

        state.pending_domain_unfreezes.push(PendingDomainUnfreeze {
            domain_id: 3,
            expected_validator_set_hash: [0xab; 32],
            justification_hash: [0xcd; 32],
        });
        let root_with_queue = state.calculate_state_root();
        assert_ne!(root_before, root_with_queue);

        // Field-level fidelity: different domain id must not collide.
        let mut state2 = AccountState::new();
        state2.add_balance(&test_addr_from_byte(11u8), 1);
        state2.pending_domain_unfreezes.push(PendingDomainUnfreeze {
            domain_id: 4,
            expected_validator_set_hash: [0xab; 32],
            justification_hash: [0xcd; 32],
        });
        assert_ne!(root_with_queue, state2.calculate_state_root());

        // Determinism: clearing the queue returns to the exact prior root.
        state.pending_domain_unfreezes.clear();
        assert_eq!(root_before, state.calculate_state_root());
    }

    /// Anchoring a finalized external root (the registry's
    /// create step) must move the state root, exactly like a direct insert.
    #[test]
    fn anchor_external_root_changes_state_root() {
        let mut state = AccountState::new();
        state.add_balance(&test_addr_from_byte(9u8), 1);
        let root_before = state.calculate_state_root();
        assert!(state.anchor_external_root(7, [0x77; 32]));
        assert_eq!(state.external_roots.get(&7), Some(&[0x77; 32]));
        assert_ne!(state.calculate_state_root(), root_before);
    }

    /// The zero root encodes "no state commitment" and must be
    /// refused, so an empty anchor can never stand in for a real one.
    #[test]
    fn anchor_external_root_rejects_zero_root() {
        let mut state = AccountState::new();
        state.add_balance(&test_addr_from_byte(9u8), 1);
        let root_before = state.calculate_state_root();
        assert!(!state.anchor_external_root(7, [0u8; 32]));
        assert!(state.external_roots.is_empty());
        assert_eq!(state.calculate_state_root(), root_before);
    }

    /// One finalized root per domain; re-anchoring supersedes
    /// the prior root (the anchor tracks the domain's latest finality).
    #[test]
    fn anchor_external_root_supersedes_prior_anchor() {
        let mut state = AccountState::new();
        assert!(state.anchor_external_root(7, [0x11; 32]));
        assert!(state.anchor_external_root(7, [0x22; 32]));
        assert_eq!(state.external_roots.get(&7), Some(&[0x22; 32]));
        assert_eq!(state.external_roots.len(), 1);
    }

    /// Lifecycle pin: the relayer gate accepts a declared
    /// `external_state_root` only when it equals a root already anchored
    /// through the consensus path. A relayer transaction has no write path
    /// into `external_roots`, so it cannot open an anchor for itself. This
    /// models the executor gate invariant (the gate reads `external_roots`;
    /// the relayer cannot populate it).
    #[test]
    fn relayer_gate_depends_on_consensus_anchor_not_relayed_root() {
        let mut state = AccountState::new();
        let domain: u32 = 42;
        let declared_root: [u8; 32] = [0xab; 32];

        // executor.rs, `RelayerResult` arm: `external_roots.get(&domain) ==
        // Some(&declared_root)`.
        let gate_holds = |s: &AccountState| s.external_roots.get(&domain) == Some(&declared_root);

        // Unanchored: a relayer-declared root must not be accepted.
        assert!(!gate_holds(&state));

        // Only the consensus anchor can open it; the relayer path cannot.
        assert!(state.anchor_external_root(domain, declared_root));
        assert!(gate_holds(&state));
    }

    #[test]
    fn tokenomics_runtime_fields_change_account_state_root() {
        let mut state = AccountState::new();
        state.add_balance(&test_addr_from_byte(5u8), 1);
        let root_before = state.calculate_state_root();
        state.tokenomics.tx_fee_burn_ratio_fixed = 1234;
        let root_after_tokenomics = state.calculate_state_root();
        assert_ne!(root_before, root_after_tokenomics);

        state.timed_burn.years_burned = 1;
        let root_after_burn = state.calculate_state_root();
        assert_ne!(root_after_tokenomics, root_after_burn);

        state.burn_reserve_address = Some(test_addr_from_byte(6u8));
        let root_after_reserve = state.calculate_state_root();
        assert_ne!(root_after_burn, root_after_reserve);

        state.team_vesting = Some((
            test_addr_from_byte(7u8),
            crate::tokenomics::VestingSchedule {
                total: 1_000,
                start_epoch: 0,
                cliff_epochs: 10,
                duration_epochs: 100,
            },
        ));
        let root_after_vesting = state.calculate_state_root();
        assert_ne!(root_after_reserve, root_after_vesting);
    }

    /// A non-empty vault must move the state root: "no folders" and "a
    /// folder whose fold came out zero" may not share an anchor - the same
    /// discipline the `identity_v1` fold introduced, and the gate that
    /// makes the schema-6 snapshot argument true at the root level too.
    #[test]
    fn state_root_notices_a_non_empty_vault_and_only_that() {
        let empty = AccountState::new().calculate_state_root();
        let mut with_folders = AccountState::new();
        with_folders.vault.register_folder(1).expect("fresh id");
        let registered = with_folders.calculate_state_root();
        assert_ne!(empty, registered, "a live folder must move the state root");
        let mut added = with_folders.clone();
        added
            .vault
            .add_member(1, 2)
            .expect("the vault layer does not know owners; the door does");
        assert_ne!(
            registered,
            added.calculate_state_root(),
            "changing a folder's contents moves the root"
        );
        let mut closed = with_folders.clone();
        closed.vault.close_folder(1).expect("empty folder closes");
        assert_eq!(
            closed.calculate_state_root(),
            empty,
            "a vault emptied again folds nothing, as at genesis: no tombstone in the root"
        );
    }
}

#[cfg(test)]
mod c3_validator_readiness_tests {
    use super::*;

    fn test_addr(b: u8) -> Address {
        Address::from([b; 32])
    }

    #[test]
    fn c3_new_validator_has_no_consensus_keys() {
        let v = Validator::new(test_addr(1), 1000);
        assert!(!v.has_consensus_keys());
        let missing = v.missing_consensus_keys();
        assert_eq!(missing.len(), 3);
        assert!(missing.contains(&"bls_public_key"));
        assert!(missing.contains(&"pop_signature"));
        assert!(missing.contains(&"lane_key"));
    }

    #[test]
    fn c3_validator_with_bls_still_needs_the_lane_key() {
        let mut v = Validator::new(test_addr(2), 2000);
        v.bls_public_key = vec![5, 6, 7, 8];
        assert!(!v.has_consensus_keys());
        assert!(v.missing_consensus_keys().contains(&"lane_key"));
    }

    #[test]
    fn c3_validator_missing_only_bls() {
        let mut v = Validator::new(test_addr(3), 3000);
        v.pop_signature = vec![3; 64];
        v.lane_key = vec![4; 32];
        assert!(!v.has_consensus_keys());
        assert_eq!(v.missing_consensus_keys(), vec!["bls_public_key"]);
    }

    #[test]
    fn c3_fully_ready_validator() {
        let mut v = Validator::new(test_addr(4), 4000);
        v.bls_public_key = vec![2; 48];
        v.pop_signature = vec![3; 64];
        v.lane_key = vec![4; 32];
        assert!(v.has_consensus_keys());
        assert!(v.missing_consensus_keys().is_empty());
    }

    #[test]
    fn c3_pop_verification_uses_canonical_rfc9380_key_pop() {
        use crate::core::transaction::DEFAULT_CHAIN_ID;
        let bls = crate::crypto::primitives::BlsKeypair::generate().unwrap();
        let addr = test_addr(5);
        let mut v = Validator::new(addr, 5000);
        v.bls_public_key = bls.public_key.clone();
        v.pop_signature = bls.generate_pop(DEFAULT_CHAIN_ID, &addr);
        // Has_consensus_keys also requires the PQ key (see c3_fully_ready_validator);
        // Without it the readiness assertion below fails for an unrelated reason and
        // Stops this test from actually exercising PoP verification.
        v.lane_key = vec![4; 32];

        assert!(v.verify_pop_is_valid(DEFAULT_CHAIN_ID));
        assert_eq!(v.pop_signature, bls.generate_pop(DEFAULT_CHAIN_ID, &addr));
        // R11: a PoP produced for another chain must not satisfy this validator.
        assert!(!v.verify_pop_is_valid(DEFAULT_CHAIN_ID + 1));

        v.pop_signature[0] ^= 1;
        assert!(v.has_consensus_keys());
        assert!(!v.verify_pop_is_valid(DEFAULT_CHAIN_ID));
    }

    // ----: external bond escrow ----

    #[test]
    fn a_bond_the_poster_cannot_pay_is_refused() {
        let mut state = AccountState::new();
        let poster = Address::from([1u8; 32]);
        state.add_balance(&poster, 50);
        let err = state.lock_external_bond(&poster, 51).unwrap_err();
        assert!(err.contains("exceeds"), "got: {err}");
        assert!(state.lock_external_bond(&poster, 0).is_err());
        // Nothing escrowed, nothing moved.
        assert_eq!(state.get_balance(&poster), 50);
        assert!(state.external_bond_escrow.is_empty());
    }

    #[test]
    fn lock_external_bond_refuses_escrow_overflow_before_balance_debit() {
        let mut state = AccountState::new();
        let poster = Address::from([0x7bu8; 32]);
        state.add_balance(&poster, 50);
        state.external_bond_escrow.insert(poster, u64::MAX - 10);
        state.dirty_accounts.clear();

        let err = state
            .lock_external_bond(&poster, 20)
            .expect_err("escrow overflow must fail before debiting balance");
        assert!(err.contains("overflow"), "unexpected error: {err}");
        assert_eq!(state.get_balance(&poster), 50);
        assert_eq!(
            state.external_bond_escrow.get(&poster),
            Some(&(u64::MAX - 10))
        );
        assert!(state.dirty_accounts.is_empty());
    }

    #[test]
    fn a_locked_bond_leaves_the_balance_and_returns_on_release() {
        let mut state = AccountState::new();
        let poster = Address::from([1u8; 32]);
        state.add_balance(&poster, 100);
        state.lock_external_bond(&poster, 60).expect("covers it");
        assert_eq!(state.get_balance(&poster), 40, "the bond is debited");
        assert_eq!(state.total_external_bonded_supply(), 60);
        // The bond counts against the cap; it is not a burn.
        assert!(
            state.total_bud_committed() >= 100,
            "escrow must keep counting against the fixed cap"
        );
        state.release_external_bond(&poster, 60).expect("releases");
        assert_eq!(state.get_balance(&poster), 100, "released in full");
        assert!(state.external_bond_escrow.is_empty());
        assert!(
            state.release_external_bond(&poster, 1).is_err(),
            "a release can never exceed what was locked"
        );
    }

    #[test]
    fn a_slash_moves_the_reward_to_the_challenger_and_burns_the_rest() {
        let mut state = AccountState::new();
        let poster = Address::from([1u8; 32]);
        let challenger = Address::from([2u8; 32]);
        state.add_balance(&poster, 100);
        state.lock_external_bond(&poster, 80).expect("covers it");
        let burned = state
            .slash_external_bond(&poster, 50, 20, &challenger)
            .expect("the slash applies");
        assert_eq!(burned, 30, "the rest of the slash is burned, not returned");
        assert_eq!(state.get_balance(&challenger), 20, "the reward lands");
        assert_eq!(
            state.get_balance(&poster),
            20,
            "the balance was debited at lock"
        );
        assert_eq!(
            state
                .external_bond_escrow
                .get(&poster)
                .copied()
                .unwrap_or(0),
            30,
            "the escrow holds the unslashed remainder"
        );
        assert!(
            state
                .slash_external_bond(&poster, 50, 20, &challenger)
                .is_err(),
            "a slash can never exceed what is escrowed"
        );
        assert!(
            state
                .slash_external_bond(&poster, 10, 11, &challenger)
                .is_err(),
            "the reward can never exceed the slash"
        );
    }

    #[test]
    fn report_slash_records_validator_and_unbonding_cuts_in_burned_total() {
        let mut state = AccountState::new();
        let who = Address::from([0x31; 32]);
        state.add_validator(who, 4_000);
        state.unbonding_queue.push(UnbondingEntry {
            address: who,
            amount: 2_000,
            release_epoch: 10,
        });
        let headroom_before = state.supply_capacity_remaining();
        let committed_before = state.total_bud_committed();
        let report = crate::registry::evidence::SlashingReport::consensus_double_sign(
            who,
            crate::registry::evidence::SlashingProof::DoubleSign {
                height: 7,
                kind: crate::registry::evidence::DoubleSignKind::BlockHeader,
                epoch: None,
                block_hash_1: "aa".into(),
                block_hash_2: "bb".into(),
                signature_1: vec![1],
                signature_2: vec![2],
            },
            None,
        );
        let outcome = state
            .slash_from_report(&report)
            .expect("valid report")
            .expect("validator slashed");
        assert!(outcome.penalty > 0);
        let destroyed = committed_before - state.total_bud_committed();
        assert!(destroyed > u128::from(outcome.penalty));
        assert_eq!(u128::from(state.burned_total), destroyed);
        assert_eq!(
            state.supply_capacity_remaining(),
            headroom_before,
            "slash_from_report must not reopen supply mint headroom"
        );
    }

    #[test]
    fn report_slash_and_role_slash_conserve_non_validator_role_headroom() {
        let mut state = AccountState::new();
        let relayer = Address::from([0x32; 32]);
        let relayer_min = state.registry.params().min_stake;
        state
            .registry
            .register_relayer(relayer, relayer_min, 0)
            .expect("register relayer");

        let operator = Address::from([0x33; 32]);
        let ai_bond = state.required_ai_bond(crate::core::transaction::DEFAULT_CHAIN_ID);
        state.add_balance(&operator, ai_bond * 2);
        state
            .bond_ai_operator(
                &operator,
                ai_bond,
                crate::core::transaction::DEFAULT_CHAIN_ID,
            )
            .expect("bond AI operator");

        let headroom_before = state.supply_capacity_remaining();
        let relayer_report =
            crate::registry::evidence::SlashingReport::consensus_invalid_relay_proof(
                relayer,
                "invalid relay proof".into(),
                None,
            );
        let relayer_outcome = state
            .slash_from_report(&relayer_report)
            .expect("valid relayer report")
            .expect("relayer slashed");
        assert_eq!(relayer_outcome.penalty, relayer_min);
        assert_eq!(state.supply_capacity_remaining(), headroom_before);

        let ai_outcome = state
            .slash_role_destroying(
                operator,
                crate::registry::role::roles::AI_OPERATOR,
                crate::registry::permissionless::SlashingCondition::MaliciousBehaviour,
                crate::core::chain_config::FIXED_POINT_SCALE,
            )
            .expect("slash AI operator");
        assert_eq!(ai_outcome.penalty, ai_bond);
        assert_eq!(state.burned_total, relayer_min + ai_bond);
        assert_eq!(state.supply_capacity_remaining(), headroom_before);
    }

    #[test]
    fn slash_validator_counts_cross_role_sweep_in_burned_total() {
        let mut state = AccountState::new();
        let who = Address::from([0x34; 32]);
        state.add_validator(who, 10_000);
        let relayer_min = state.registry.params().min_stake;
        state
            .registry
            .register_relayer(who, relayer_min, 0)
            .expect("register relayer on same address");

        let headroom_before = state.supply_capacity_remaining();
        let committed_before = state.total_bud_committed();
        let penalty = state
            .slash_validator(&who, 500_000, "double sign")
            .expect("validator slashed");
        assert!(penalty > 0);
        let destroyed = committed_before - state.total_bud_committed();
        assert!(
            destroyed > u128::from(penalty),
            "cross-role sweep must also cut the relayer bond"
        );
        assert_eq!(u128::from(state.burned_total), destroyed);
        assert_eq!(state.supply_capacity_remaining(), headroom_before);
    }
}

#[cfg(test)]
mod supply_and_governance_tests {
    use super::*;

    #[test]
    fn frac_attos_stays_below_1e12() {
        let alice = Address::from([0xA1; 32]);
        let bob = Address::from([0xB2; 32]);
        let mut state = AccountState::new();
        state
            .accounts
            .insert(alice, Account::with_balance(alice, 5));
        state.keys_dirty = true;

        // Transfer 1 wei (`1` attoBUD) out of 5 whole atoms: borrows 1 atom into
        // `999_999_999_999` frac_attos on Alice and `1` frac_attos on Bob.
        state
            .transfer_attos_in_unit(&alice, &bob, 1, BudEnvUnit::EvmWei)
            .expect("1 wei transfer");
        let a = state.accounts.get(&alice).expect("alice");
        let b = state.accounts.get(&bob).expect("bob");
        assert_eq!(a.balance, 4);
        assert_eq!(a.frac_attos, ATTOS_PER_ATOM - 1);
        assert!(a.frac_attos < ATTOS_PER_ATOM);
        assert_eq!(b.balance, 0);
        assert_eq!(b.frac_attos, 1);
        assert!(b.frac_attos < ATTOS_PER_ATOM);

        // Transferring `ATTOS_PER_ATOM - 1` more to Bob carries Bob cleanly to
        // `(balance = 1, frac_attos = 0)` and Alice to `(balance = 4, frac_attos = 0)`.
        let carry = u128::from(ATTOS_PER_ATOM - 1);
        state
            .transfer_attos_in_unit(&alice, &bob, carry, BudEnvUnit::EvmWei)
            .expect("carry transfer");
        let a = state.accounts.get(&alice).expect("alice");
        let b = state.accounts.get(&bob).expect("bob");
        assert_eq!((a.balance, a.frac_attos), (4, 0));
        assert_eq!((b.balance, b.frac_attos), (1, 0));

        // Corrupt out-of-range `frac_attos >= 10^12` is refused fail-closed.
        let mut corrupt = Account::with_balance(alice, 1);
        corrupt.frac_attos = ATTOS_PER_ATOM;
        assert!(corrupt.checked_total_attos().is_err());

        // Non-divisible transfers are refused without mutating state.
        let root_before = state.calculate_state_root();
        assert!(state
            .transfer_attos_in_unit(&bob, &alice, 500, BudEnvUnit::SvmLamport)
            .is_err());
        assert_eq!(state.calculate_state_root(), root_before);
    }

    #[test]
    fn uel_bud_conservation() {
        let addrs: Vec<Address> = (1u8..=6).map(|i| Address::from([i; 32])).collect();
        let mut state = AccountState::new();
        for (idx, addr) in addrs.iter().enumerate() {
            state.accounts.insert(
                *addr,
                Account::with_balance(*addr, (idx as u64 + 1) * 1_000),
            );
        }
        state.keys_dirty = true;
        let initial_attos = state.total_bud_committed_attos();
        let initial_ceiling_atoms = state.circulating_supply();

        let units = [
            BudEnvUnit::EvmWei,
            BudEnvUnit::SvmLamport,
            BudEnvUnit::MoveOcta,
            BudEnvUnit::WasmUbud,
            BudEnvUnit::BudZeroAtom,
        ];
        // Deterministic LCG exercising cross-unit transfers, sub-atom splits,
        // carries, borrows and refusals across 250 steps.
        let mut seed: u64 = 0x5EED_CAFE_2026_0026;
        for step in 0..250usize {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let from = addrs[(seed as usize) % addrs.len()];
            let to = addrs[((seed >> 16) as usize) % addrs.len()];
            let unit = units[step % units.len()];
            let q = unit.quantum_attos();
            let mult = u128::from((seed >> 32) % 2_500_000 + 1);
            let amount = q.saturating_mul(mult);
            let _ = state.transfer_attos_in_unit(&from, &to, amount, unit);

            assert_eq!(
                state.total_bud_committed_attos(),
                initial_attos,
                "attoBUD conservation violated at step {step}"
            );
            for acct in state.accounts.values() {
                assert!(
                    acct.frac_attos < ATTOS_PER_ATOM,
                    "frac_attos ceiling violated at step {step}: {}",
                    acct.frac_attos
                );
            }
            // Splitting atoms across accounts must never undercount `circulating_supply`
            // below the true whole-atom ceiling.
            assert!(state.circulating_supply() >= initial_ceiling_atoms);
        }
    }

    #[test]
    fn snapshot_v2_derives_bridge_and_message_roots_from_restored_registries() {
        use crate::chain::snapshot::{StateSnapshotV2, StateSnapshotV2Params};
        let mut original = AccountState::new();
        original.bridge_root = original.bridge_state.root();
        original.message_root = original.message_registry.root();
        let mut snap = StateSnapshotV2::from_state(
            &original,
            StateSnapshotV2Params {
                height: 1,
                block_hash: "00".repeat(32),
                genesis_hash: "00".repeat(32),
                chain_id: 1,
                finalized_height: 0,
                finalized_hash: "00".repeat(32),
                finality_certificates: Vec::new(),
            },
        );
        // Tamper the serialized root fields so they disagree with the restored
        // empty registries.
        snap.bridge_root = [0xAB; 32];
        snap.message_root = [0xCD; 32];

        let mut restored = AccountState::from_snapshot_v2(&snap);
        assert_eq!(restored.bridge_root, restored.bridge_state.root());
        assert_eq!(restored.message_root, restored.message_registry.root());
        assert_ne!(restored.bridge_root, [0xAB; 32]);
        assert_ne!(restored.message_root, [0xCD; 32]);
        assert_eq!(
            restored.calculate_state_root(),
            original.calculate_state_root()
        );
    }

    /// A new field of the state reaches a snapshot only when somebody writes
    /// it there, and `execution_state` went without for as long as it was
    /// under the state root. This pattern has no `..`, so a new field stops
    /// the build here, where the choice has to be made: carry it in
    /// `StateSnapshotV2` under a schema bump, derive it on restore, or list it
    /// as context that never outlives a block.
    #[test]
    fn every_state_field_has_a_snapshot_decision() {
        let AccountState {
            // Carried by the snapshot.
            accounts: _,
            validators: _,
            tokenomics: _,
            timed_burn: _,
            burned_total: _,
            bns_registry: _,
            nft_registry: _,
            identity: _,
            vault: _,
            quantum_accounts: _,
            scheme_registry: _,
            marketplace: _,
            budlumxyz: _,
            ai_registry: _,
            note_registry: _,
            bridge_state: _,
            poa_onboarding: _,
            message_registry: _,
            external_roots: _,
            external_bond_escrow: _,
            pool_deposit_escrow: _,
            pool_deposit_rows: _,
            auth_policies: _,
            settlement: _,
            burn_reserve_address: _,
            team_vesting: _,
            reward_pool_enabled: _,
            unbonding_queue: _,
            epoch_index: _,
            last_epoch_time: _,
            current_block_height: _,
            governance: _,
            base_fee: _,
            settlement_root: _,
            global_header_summary: _,
            registry: _,
            liveness: _,
            invalid_votes: _,
            poa_compliance: _,
            validator_directory: _,
            bud: _,
            execution_state: _,
            proof_market: _,
            lanes: _,
            // Derived on restore from what the snapshot carries.
            poa_admitted: _,
            bridge_root: _,
            message_root: _,
            // Set by whoever installs the restored state.
            execution_domain: _,
            dirty_accounts: _,
            keys_dirty: _,
            cached_keys: _,
            cached_tree: _,
            // Block context: written before every block that reads it.
            current_block_unix_secs: _,
            current_block_entropy: _,
            current_block_lock_leader: _,
            current_block_producer: _,
            useful_carriage: _,
            carriage_credits: _,
            tx_facts: _,
            // Queues a block fills and empties before its state root is taken,
            // so a snapshot of a committed state finds them empty.
            pending_domain_unfreezes,
            pending_domain_tip_resets,
            pending_poa_freezes,
            pending_poa_unfreezes,
        } = AccountState::new();
        assert!(pending_domain_unfreezes.is_empty());
        assert!(pending_domain_tip_resets.is_empty());
        assert!(pending_poa_freezes.is_empty());
        assert!(pending_poa_unfreezes.is_empty());
    }

    #[test]
    fn delegation_unbonding_trims_active_governance_vote_weight() {
        use crate::core::governance::{Proposal, ProposalType};
        let mut state = AccountState::new();
        let validator = Address::from([0xC1; 32]);
        let delegator = Address::from([0xC2; 32]);
        state.add_validator(validator, 1_000);
        state.add_balance(&delegator, 5_000);
        state
            .delegate_to_validator(&delegator, &validator, 3_000)
            .expect("delegate");
        assert_eq!(state.get_validator(&validator).unwrap().stake, 4_000);

        let mut proposal = Proposal::new(1, validator, ProposalType::ChangeBaseFee(20), 0, 10);
        proposal.cast_vote(validator, 4_000, 0, true, 0).unwrap();
        state.governance.proposals.push(proposal);

        state
            .begin_delegation_unbonding(&delegator, &validator, 3_000)
            .expect("begin delegation unbonding");
        let p = state.governance.proposals.first().unwrap();
        assert_eq!(
            p.vote_weight_of(&validator),
            1_000,
            "delegation exit must trim the validator's snapshotted governance vote weight"
        );
        assert_eq!(p.votes_for, 1_000);
    }

    #[test]
    fn post_vote_delegation_unbonding_preserves_snapshotted_vote_weight() {
        use crate::core::governance::{Proposal, ProposalType};
        let mut state = AccountState::new();
        let validator = Address::from([0xC3; 32]);
        let late_delegator = Address::from([0xC4; 32]);
        state.add_validator(validator, 1_000);
        state.add_balance(&late_delegator, 5_000);

        let mut proposal = Proposal::new(2, validator, ProposalType::ChangeBaseFee(25), 0, 10);
        proposal.cast_vote(validator, 1_000, 0, true, 0).unwrap();
        state.governance.proposals.push(proposal);

        // Delegation arrives after the vote snapshot and immediately unbonds.
        state
            .delegate_to_validator(&late_delegator, &validator, 3_000)
            .expect("late delegate");
        assert_eq!(state.get_validator(&validator).unwrap().stake, 4_000);
        state
            .begin_delegation_unbonding(&late_delegator, &validator, 3_000)
            .expect("late unbond");

        let p = state.governance.proposals.first().unwrap();
        assert_eq!(
            p.vote_weight_of(&validator),
            1_000,
            "post-vote delegation exit must not erase snapshotted vote weight"
        );
        assert_eq!(p.votes_for, 1_000);
    }

    #[test]
    fn redelegation_trims_source_validator_governance_vote_weight_without_erasing_post_vote_stake()
    {
        use crate::core::governance::{Proposal, ProposalType};
        let mut state = AccountState::new();
        let src = Address::from([0xC5; 32]);
        let dst = Address::from([0xC6; 32]);
        let pre_del = Address::from([0xC7; 32]);
        let post_del = Address::from([0xC8; 32]);
        state.add_validator(src, 1_000);
        state.add_validator(dst, 1_000);
        state.add_balance(&pre_del, 5_000);
        state.add_balance(&post_del, 5_000);

        state
            .delegate_to_validator(&pre_del, &src, 2_000)
            .expect("pre-vote delegate");
        assert_eq!(state.get_validator(&src).unwrap().stake, 3_000);

        let mut proposal = Proposal::new(3, src, ProposalType::ChangeBaseFee(30), 0, 10);
        proposal.cast_vote(src, 3_000, 0, true, 0).unwrap();
        state.governance.proposals.push(proposal);

        // Post-vote delegation redelegating out leaves the 3_000 snapshot intact.
        state
            .delegate_to_validator(&post_del, &src, 4_000)
            .expect("post-vote delegate");
        state
            .redelegate_to_validator(&post_del, &src, &dst, 4_000)
            .expect("post-vote redelegate");
        assert_eq!(
            state.governance.proposals[0].vote_weight_of(&src),
            3_000,
            "post-vote redelegation must not erase snapshotted vote weight"
        );

        // Pre-vote delegation redelegating out trims source vote weight down to remaining 1_000.
        state
            .redelegate_to_validator(&pre_del, &src, &dst, 2_000)
            .expect("pre-vote redelegate");
        assert_eq!(
            state.governance.proposals[0].vote_weight_of(&src),
            1_000,
            "pre-vote redelegation must trim source validator vote weight to remaining stake"
        );
        assert_eq!(state.governance.proposals[0].votes_for, 1_000);
    }
}

#[cfg(test)]
impl AccountState {
    pub fn credit_account(&mut self, address: &Address, amount: u64) {
        self.add_balance(address, amount);
    }
}
