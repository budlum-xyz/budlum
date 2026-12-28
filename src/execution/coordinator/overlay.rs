//! Per-block IPC read cache and nested transaction/universal-call overlays.
//!
//! Contents:
//! - `BlockReadCache` caches committed `(namespace, key)` reads for one block
//!   and invalidates keys touched by committed writes or universal calls.
//! - `TxOverlay` stacks one root transaction frame plus up to 8 cross-EE
//!   `UniversalCall` frames, rolling back failed frames without leaving state
//!   mutations behind.
//!
//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

use crate::core::account::{AccountState, BudEnvUnit};
use crate::core::address::Address;
use crate::execution::coordinator::alias::ALIAS_NAMESPACE;
use crate::execution::coordinator::state::{ExecutionState, RootGroup};
use budlum_uel_abi::{EeId, EeLog, HostError};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum cross-environment `UniversalCall` nesting depth.
const MAX_UNIVERSAL_CALL_DEPTH: usize = 8;

/// Block-scoped read cache in front of committed `ExecutionState`.
type ReadCacheMap = BTreeMap<(String, String), Option<Vec<u8>>>;

#[derive(Debug, Clone, Default)]
pub struct BlockReadCache {
    entries: RefCell<ReadCacheMap>,
}

impl BlockReadCache {
    /// Creates an empty per-block read cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads `(ns, key)` through the cache, populating from `committed` on miss.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn read(
        &self,
        committed: &ExecutionState,
        ns: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, HostError> {
        if RootGroup::for_namespace(ns).is_none() {
            return Err(HostError::Denied(format!("unknown UEL namespace `{ns}`")));
        }
        let cache_key = (ns.to_string(), hex::encode(key));
        if let Some(hit) = self.entries.borrow().get(&cache_key) {
            return Ok(hit.clone());
        }
        let val = committed.read(ns, key).map_err(HostError::Denied)?;
        self.entries.borrow_mut().insert(cache_key, val.clone());
        Ok(val)
    }

    /// Invalidates every cached `(ns, hex_key)` in `keys`.
    fn invalidate<'a, I>(&self, keys: I)
    where
        I: IntoIterator<Item = &'a (String, String)>,
    {
        let mut guard = self.entries.borrow_mut();
        for k in keys {
            guard.remove(k);
        }
    }
}

/// A key of the staged-write map: namespace and hex key.
type WriteKey = (String, String);

/// Lengths of the undo journals at the moment a frame or checkpoint opened.
///
/// Opening one is constant work. It used to copy the whole account table and
/// every staged write, and a contract opens one per `CALL`: a few BGU bought a
/// copy of the chain's accounts, and a recursive contract held a thousand of
/// those copies at once.
#[derive(Debug, Clone, Copy, Default)]
struct JournalMark {
    accounts: usize,
    writes: usize,
    aliases: usize,
    logs: usize,
}

#[derive(Debug, Clone)]
struct FrameCheckpoint {
    id: u64,
    frame_idx: usize,
    mark: JournalMark,
}

#[derive(Debug, Clone)]
struct FrameSnapshot {
    ee: EeId,
    is_static: bool,
    mark: JournalMark,
    frame_gas_limit_bgu: Option<u64>,
    frame_gas_used_bgu: u64,
}

/// Nested overlay for a single UEL transaction and its `UniversalCall` stack.
pub struct TxOverlay {
    frames: Vec<FrameSnapshot>,
    /// Every write staged by the frames that are still open or committed.
    writes: BTreeMap<WriteKey, Option<Vec<u8>>>,
    /// Every key any frame staged, rolled back or not.
    touched_keys: BTreeSet<WriteKey>,
    /// What each staged write replaced: `None` when the key was not staged.
    write_journal: Vec<(WriteKey, Option<Option<Vec<u8>>>)>,
    /// What each account held before a transfer changed it: `None` when the
    /// transfer created the account.
    account_journal: Vec<(Address, Option<(u64, u64)>)>,
    /// Alias rows a universal call registered in the committed state.
    alias_journal: Vec<[u8; 33]>,
    logs: Vec<(EeId, EeLog)>,
    gas_limit_bgu: u64,
    gas_used_bgu: u64,
    /// Price of the rows read since the last charge, which the next one pays.
    /// Atomic because reads borrow the overlay shared and the type is `Sync`.
    unpaid_reads_bgu: AtomicU64,
    next_checkpoint_id: u64,
    checkpoints: Vec<FrameCheckpoint>,
}

impl TxOverlay {
    /// Opens a root transaction overlay for `root_ee` with `gas_limit_bgu`.
    #[must_use]
    pub fn new(_state: &AccountState, root_ee: EeId, gas_limit_bgu: u64) -> Self {
        Self {
            frames: vec![FrameSnapshot {
                ee: root_ee,
                is_static: false,
                mark: JournalMark::default(),
                frame_gas_limit_bgu: None,
                frame_gas_used_bgu: 0,
            }],
            writes: BTreeMap::new(),
            touched_keys: BTreeSet::new(),
            write_journal: Vec::new(),
            account_journal: Vec::new(),
            alias_journal: Vec::new(),
            logs: Vec::new(),
            gas_limit_bgu,
            gas_used_bgu: 0,
            unpaid_reads_bgu: AtomicU64::new(0),
            next_checkpoint_id: 1,
            checkpoints: Vec::new(),
        }
    }

    const fn mark(&self) -> JournalMark {
        JournalMark {
            accounts: self.account_journal.len(),
            writes: self.write_journal.len(),
            aliases: self.alias_journal.len(),
            logs: self.logs.len(),
        }
    }

    /// Undoes, newest first, everything recorded after `mark`.
    fn undo_to(&mut self, state: &mut AccountState, mark: JournalMark) {
        while self.write_journal.len() > mark.writes {
            let Some((key, before)) = self.write_journal.pop() else {
                break;
            };
            match before {
                Some(staged) => {
                    self.writes.insert(key, staged);
                }
                None => {
                    self.writes.remove(&key);
                }
            }
        }
        while self.account_journal.len() > mark.accounts {
            let Some((address, before)) = self.account_journal.pop() else {
                break;
            };
            match before {
                Some((balance, frac_attos)) => {
                    if let Some(acct) = state.accounts.get_mut(&address) {
                        acct.balance = balance;
                        acct.frac_attos = frac_attos;
                    }
                }
                None => {
                    state.accounts.remove(&address);
                    state.keys_dirty = true;
                }
            }
        }
        while self.alias_journal.len() > mark.aliases {
            let Some(key) = self.alias_journal.pop() else {
                break;
            };
            let _ = state.execution_state.write(ALIAS_NAMESPACE, &key, None);
        }
        self.logs.truncate(mark.logs);
    }

    /// Records an alias row the active frame registered, so that undoing the
    /// frame, or anything around it, removes the row again.
    pub(crate) fn record_alias(&mut self, alias_key: [u8; 33]) {
        self.alias_journal.push(alias_key);
    }

    /// Current cross-EE universal-call depth (`0` in the root frame).
    #[must_use]
    pub fn universal_depth(&self) -> usize {
        self.frames.len().saturating_sub(1)
    }

    /// Currently active execution environment at the top of the frame stack.
    #[must_use]
    pub fn current_ee(&self) -> EeId {
        self.frames.last().map_or(EeId::BUDZERO, |f| f.ee)
    }

    /// Returns `true` when the active frame (or an ancestor) is read-only (`static`).
    #[must_use]
    pub fn is_static(&self) -> bool {
        self.frames.last().is_some_and(|f| f.is_static)
    }

    /// Total BGU charged so far across the transaction.
    #[must_use]
    pub const fn gas_used_bgu(&self) -> u64 {
        self.gas_used_bgu
    }

    /// Remaining BGU budget in the transaction (bounded by active nested frame caps).
    #[must_use]
    pub fn remaining_bgu(&self) -> u64 {
        let mut rem = self.gas_limit_bgu.saturating_sub(self.gas_used_bgu);
        for frame in &self.frames {
            if let Some(limit) = frame.frame_gas_limit_bgu {
                rem = rem.min(limit.saturating_sub(frame.frame_gas_used_bgu));
            }
        }
        rem.saturating_sub(self.unpaid_reads_bgu.load(Ordering::Relaxed))
    }

    /// Owes `bgu` for a row the active frame read. A host reads through a
    /// shared reference, so the next charge collects it.
    ///
    /// # Errors
    ///
    /// Returns an error if the remaining budget cannot cover it.
    pub(crate) fn owe_read(&self, bgu: u64) -> Result<(), budlum_uel_abi::OutOfGas> {
        if bgu > self.remaining_bgu() {
            return Err(budlum_uel_abi::OutOfGas);
        }
        let owed = self.unpaid_reads_bgu.load(Ordering::Relaxed);
        self.unpaid_reads_bgu
            .store(owed.saturating_add(bgu), Ordering::Relaxed);
        Ok(())
    }

    /// Charges the reads still owed. [`Self::owe_read`] left room for them.
    pub(crate) fn settle_reads(&mut self) {
        let owed = std::mem::take(self.unpaid_reads_bgu.get_mut());
        let _ = self.charge_bgu(owed);
    }

    /// Charges `bgu` against the transaction and every active frame budget.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn charge_bgu(&mut self, bgu: u64) -> Result<(), budlum_uel_abi::OutOfGas> {
        let bgu = bgu.saturating_add(std::mem::take(self.unpaid_reads_bgu.get_mut()));
        let avail = self.remaining_bgu();
        if bgu > avail {
            for frame in &mut self.frames {
                frame.frame_gas_used_bgu = frame.frame_gas_used_bgu.saturating_add(avail);
            }
            self.gas_used_bgu = self
                .gas_used_bgu
                .saturating_add(avail)
                .min(self.gas_limit_bgu);
            return Err(budlum_uel_abi::OutOfGas);
        }
        for frame in &mut self.frames {
            frame.frame_gas_used_bgu = frame.frame_gas_used_bgu.saturating_add(bgu);
        }
        self.gas_used_bgu = self
            .gas_used_bgu
            .saturating_add(bgu)
            .min(self.gas_limit_bgu);
        Ok(())
    }

    /// Opens a child `UniversalCall` frame, enforcing depth `<= 8` and
    /// cross-EE non-reentrancy (`ReentrancyForbidden`).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn push_universal_frame(
        &mut self,
        state: &AccountState,
        target_ee: EeId,
        call_static: bool,
    ) -> Result<(), HostError> {
        self.push_universal_frame_with_budget(state, target_ee, call_static, None)
    }

    /// Opens a child `UniversalCall` frame with an optional per-frame BGU budget cap.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub(crate) fn push_universal_frame_with_budget(
        &mut self,
        _state: &AccountState,
        target_ee: EeId,
        call_static: bool,
        budget_bgu: Option<u64>,
    ) -> Result<(), HostError> {
        if self.universal_depth() >= MAX_UNIVERSAL_CALL_DEPTH {
            return Err(HostError::DepthExceeded);
        }
        if self.frames.iter().any(|f| f.ee == target_ee) {
            return Err(HostError::Denied(String::from("ReentrancyForbidden")));
        }
        // The caller owes what it read, not the frame it opens.
        self.settle_reads();
        let inherited_static = self.is_static() || call_static;
        let mark = self.mark();
        self.frames.push(FrameSnapshot {
            ee: target_ee,
            is_static: inherited_static,
            mark,
            frame_gas_limit_bgu: budget_bgu,
            frame_gas_used_bgu: 0,
        });
        Ok(())
    }

    /// Merges a succeeded child frame into its parent and invalidates touched
    /// keys in `cache`.
    pub fn commit_universal_frame(&mut self, cache: &BlockReadCache) {
        if self.frames.len() <= 1 {
            return;
        }
        let popped_idx = self.frames.len() - 1;
        self.checkpoints.retain(|cp| cp.frame_idx < popped_idx);
        if let Some(child) = self.frames.pop() {
            cache.invalidate(
                self.write_journal
                    .get(child.mark.writes..)
                    .unwrap_or_default()
                    .iter()
                    .map(|(key, _)| key),
            );
        }
    }

    /// Discards a failed child frame, restoring parent writes, account balances
    /// and log tail while keeping gas spent.
    pub fn rollback_universal_frame(&mut self, state: &mut AccountState) {
        if self.frames.len() <= 1 {
            return;
        }
        let popped_idx = self.frames.len() - 1;
        self.checkpoints.retain(|cp| cp.frame_idx < popped_idx);
        if let Some(child) = self.frames.pop() {
            self.undo_to(state, child.mark);
        }
    }

    /// Rolls back the root transaction frame (zero state or balance mutations).
    pub fn rollback_root(&mut self, state: &mut AccountState) {
        while self.frames.len() > 1 {
            let _ = self.frames.pop();
        }
        self.checkpoints.clear();
        self.undo_to(state, JournalMark::default());
        self.touched_keys.clear();
    }

    /// Opens a LIFO checkpoint inside the active frame for sub-call rollback.
    ///
    /// # Errors
    ///
    /// Returns an error if the frame stack is empty or checkpoint IDs overflow.
    pub fn begin_checkpoint(&mut self, _state: &AccountState) -> Result<u64, HostError> {
        if self.frames.is_empty() {
            return Err(HostError::Invalid(String::from("no active overlay frame")));
        }
        let id = self.next_checkpoint_id;
        self.next_checkpoint_id = self
            .next_checkpoint_id
            .checked_add(1)
            .ok_or_else(|| HostError::Invalid(String::from("checkpoint id overflow")))?;
        self.checkpoints.push(FrameCheckpoint {
            id,
            frame_idx: self.frames.len() - 1,
            mark: self.mark(),
        });
        Ok(id)
    }

    /// Commits checkpoint `id` into the active overlay frame.
    ///
    /// # Errors
    ///
    /// Returns an error if `id` does not match the innermost active checkpoint.
    pub fn commit_checkpoint(&mut self, id: u64) -> Result<(), HostError> {
        let cur_idx = self.frames.len().saturating_sub(1);
        let Some(top) = self.checkpoints.last() else {
            return Err(HostError::Invalid(format!("unknown checkpoint {id}")));
        };
        if top.id != id || top.frame_idx != cur_idx {
            return Err(HostError::Invalid(format!(
                "out-of-order checkpoint commit {id}"
            )));
        }
        self.checkpoints.pop();
        Ok(())
    }

    /// Rolls back checkpoint `id` inside the active overlay frame, restoring
    /// writes, account balances, and emitted logs.
    ///
    /// # Errors
    ///
    /// Returns an error if `id` does not match the innermost active checkpoint.
    pub fn rollback_checkpoint(
        &mut self,
        state: &mut AccountState,
        id: u64,
    ) -> Result<(), HostError> {
        let cur_idx = self.frames.len().saturating_sub(1);
        let Some(top) = self.checkpoints.last() else {
            return Err(HostError::Invalid(format!("unknown checkpoint {id}")));
        };
        if top.id != id || top.frame_idx != cur_idx {
            return Err(HostError::Invalid(format!(
                "out-of-order checkpoint rollback {id}"
            )));
        }
        let Some(cp) = self.checkpoints.pop() else {
            return Err(HostError::Invalid(String::from("missing checkpoint")));
        };
        self.undo_to(state, cp.mark);
        Ok(())
    }

    /// Reads `(ns, key)` through the active overlay frame, falling back to `cache`.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn read(
        &self,
        committed: &ExecutionState,
        cache: &BlockReadCache,
        ns: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, HostError> {
        if RootGroup::for_namespace(ns).is_none() {
            return Err(HostError::Denied(format!("unknown UEL namespace `{ns}`")));
        }
        let lookup = (ns.to_string(), hex::encode(key));
        if let Some(staged) = self.writes.get(&lookup) {
            return Ok(staged.clone());
        }
        cache.read(committed, ns, key)
    }

    /// Stages a write (`Some`) or deletion (`None`) in the active overlay frame.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn write(&mut self, ns: &str, key: &[u8], value: Option<&[u8]>) -> Result<(), HostError> {
        if self.is_static() {
            return Err(HostError::Denied(String::from(
                "static call cannot write state",
            )));
        }
        let Some(group) = RootGroup::for_namespace(ns) else {
            return Err(HostError::Denied(format!("unknown UEL namespace `{ns}`")));
        };
        let uol_write = ns == crate::execution::coordinator::state::NS_UEL_ASSETS
            && self.current_ee() == EeId::EVM
            && key.starts_with(b"uol:");
        if RootGroup::for_ee(self.current_ee()) != Some(group) && !uol_write {
            return Err(HostError::Denied(format!(
                "environment 0x{:02x} may not write namespace `{ns}`",
                self.current_ee().0
            )));
        }
        let entry_key = (ns.to_string(), hex::encode(key));
        let before = self
            .writes
            .insert(entry_key.clone(), value.map(<[u8]>::to_vec));
        self.touched_keys.insert(entry_key.clone());
        self.write_journal.push((entry_key, before));
        Ok(())
    }

    /// Moves `attos` attoBUD in `state` under `unit`, guarded against static frames.
    ///
    /// Every balance change made while the overlay is open has to go through
    /// here: the journal it writes is all a rollback has to restore from.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn transfer_attos(
        &mut self,
        state: &mut AccountState,
        from: &Address,
        to: &Address,
        attos: u128,
        unit: BudEnvUnit,
    ) -> Result<(), HostError> {
        if self.is_static() && attos > 0 {
            return Err(HostError::Denied(String::from(
                "static call cannot transfer BUD",
            )));
        }
        let held = |state: &AccountState, address: &Address| {
            state
                .accounts
                .get(address)
                .map(|acct| (acct.balance, acct.frac_attos))
        };
        let before = [(*from, held(state, from)), (*to, held(state, to))];
        state
            .transfer_attos_in_unit(from, to, attos, unit)
            .map_err(HostError::Denied)?;
        if attos > 0 && from != to {
            self.account_journal.extend(before);
        }
        Ok(())
    }

    /// Appends a log tagged with the emitting environment.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn emit_log(&mut self, log: EeLog) -> Result<(), HostError> {
        if self.is_static() {
            return Err(HostError::Denied(String::from(
                "static call cannot emit logs",
            )));
        }
        let ee = self.current_ee();
        self.logs.push((ee, log));
        Ok(())
    }

    /// Flushes a succeeded root transaction's staged writes into `committed`
    /// and invalidates `cache`, returning emitted `(EeId, EeLog)` pairs.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn commit_root(
        mut self,
        committed: &mut ExecutionState,
        cache: &BlockReadCache,
    ) -> Result<Vec<(EeId, EeLog)>, String> {
        while self.frames.len() > 1 {
            self.commit_universal_frame(cache);
        }
        cache.invalidate(&self.touched_keys);
        for ((ns, hex_key), val) in self.writes {
            let raw_key = hex::decode(&hex_key)
                .map_err(|e| format!("corrupt overlay key hex `{hex_key}`: {e}"))?;
            committed.write(&ns, &raw_key, val.as_deref())?;
        }
        Ok(self.logs)
    }

    /// Quotes the per-byte storage deposit this overlay's staged writes owe:
    /// every namespace's byte growth is priced at the chain's
    /// `storage_deposit_attos_per_byte`, and every deletion refunds the same
    /// rate. Charge and refund net inside the transaction; a net charge the
    /// payer cannot cover must revert the whole transaction before
    /// [`Self::commit_root`] is called (checked at the call site against
    /// `AccountState::spendable_attos`).
    ///
    /// The quote reads the staged writes, which after the EE call returned are
    /// every surviving write of the universal-call stack (a rolled-back frame
    /// undoes its own).
    #[must_use]
    pub fn storage_deposit_quote(&self, committed: &ExecutionState) -> StorageDepositQuote {
        let rate = committed.storage_deposit_attos_per_byte;
        let mut quote = StorageDepositQuote::default();
        if rate == 0 {
            return quote;
        }
        for ((ns, hex_key), val) in &self.writes {
            // A row costs its key and its value, as `namespace_bytes` counts
            // it: a long key over an empty value is state too.
            let row_len = |value: usize| (hex_key.len() / 2).saturating_add(value);
            let old_len = committed
                .namespaces
                .get(ns)
                .and_then(|bucket| bucket.get(hex_key))
                .map_or(0, |value| row_len(value.len()));
            let new_len = val.as_ref().map_or(0, |value| row_len(value.len()));
            let delta = new_len as i128 - old_len as i128;
            if delta == 0 {
                continue;
            }
            let slot = quote.per_namespace.entry(ns.clone()).or_insert(0);
            *slot = slot.saturating_add(delta);
            if delta > 0 {
                let charge = (delta as u128).saturating_mul(rate);
                quote.charge_attos = quote.charge_attos.saturating_add(charge);
            } else {
                let refund = ((-delta) as u128).saturating_mul(rate);
                quote.refund_attos = quote.refund_attos.saturating_add(refund);
            }
        }
        if quote.charge_attos >= quote.refund_attos {
            quote.net_charge_attos = quote.charge_attos - quote.refund_attos;
        } else {
            quote.net_refund_attos = quote.refund_attos - quote.charge_attos;
        }
        quote
    }
}

/// What one transaction's staged writes owe the storage deposit vault.
///
/// `per_namespace` keeps the signed byte delta of every namespace the
/// transaction touched, so state growth is priced (and auditable) per
/// namespace instead of behind one global cap.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StorageDepositQuote {
    /// Signed byte delta per namespace (`> 0` growth, `< 0` deletion).
    pub per_namespace: BTreeMap<String, i128>,
    /// Gross deposit owed for byte growth, in attoBUD.
    pub charge_attos: u128,
    /// Gross refund earned by deletions, in attoBUD.
    pub refund_attos: u128,
    /// `charge_attos - refund_attos` when positive: owed by the payer.
    pub net_charge_attos: u128,
    /// `refund_attos - charge_attos` when positive: owed to the payer.
    pub net_refund_attos: u128,
}

impl StorageDepositQuote {
    /// Moves the netted deposit between `payer` and the storage deposit vault
    /// after the writes committed. A net refund is capped at the vault's
    /// spendable balance so the vault can never be driven negative and
    /// nothing is ever minted; the cap only binds when pricing was switched
    /// on after state already existed, which governance accepts as forgiven
    /// legacy deposits.
    ///
    /// # Errors
    ///
    /// Returns the underlying transfer error when the payer cannot fund a net
    /// charge; the call site must have checked `spendable_attos` first, so an
    /// error here is a deterministic block failure.
    pub fn settle(&self, state: &mut AccountState, payer: &Address) -> Result<(), String> {
        let vault = crate::execution::coordinator::state::storage_deposit_vault();
        if self.net_charge_attos > 0 {
            state.transfer_attos_in_unit(
                payer,
                &vault,
                self.net_charge_attos,
                BudEnvUnit::EvmWei,
            )?;
        }
        if self.net_refund_attos > 0 {
            let amount = self.net_refund_attos.min(state.spendable_attos(&vault));
            if amount > 0 {
                state.transfer_attos_in_unit(&vault, payer, amount, BudEnvUnit::EvmWei)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both are promises of the public type, and a `Cell` field breaks them
    /// without an error anywhere in this crate.
    #[test]
    fn the_overlay_can_be_shared_between_threads_and_across_an_unwind() {
        fn shared<T: Sync + std::panic::RefUnwindSafe>() {}
        shared::<TxOverlay>();
    }

    #[test]
    fn nested_frame_oog_debits_parent_frame_budget_and_burns_on_u64_max() {
        let mut state = AccountState::default();
        let mut overlay = TxOverlay::new(&state, EeId::EVM, 1_000);

        // Parent frame (WASM) capped at 100 BGU spawns child (SVM) capped at 60 BGU.
        overlay
            .push_universal_frame_with_budget(&state, EeId::WASM, false, Some(100))
            .unwrap();
        overlay
            .push_universal_frame_with_budget(&state, EeId::SVM, false, Some(60))
            .unwrap();

        // Child attempts 80 BGU (> 60): burns 60 BGU and returns OutOfGas.
        assert!(overlay.charge_bgu(80).is_err());
        assert_eq!(overlay.gas_used_bgu(), 60);
        overlay.rollback_universal_frame(&mut state);

        // Parent frame (budget 100) MUST have only 40 BGU remaining, not 100.
        assert_eq!(
            overlay.remaining_bgu(),
            40,
            "child OOG burn must debit every enclosing frame budget"
        );

        // A second child asking for u64::MAX must burn the remaining 40 BGU (not 0)
        // and leave the parent frame exhausted, preserving 900 BGU in root tx.
        overlay
            .push_universal_frame_with_budget(&state, EeId::SVM, false, Some(60))
            .unwrap();
        assert!(overlay.charge_bgu(u64::MAX).is_err());
        overlay.rollback_universal_frame(&mut state);
        assert_eq!(overlay.gas_used_bgu(), 100);
        assert_eq!(overlay.remaining_bgu(), 0);

        // Once parent rolls back, root caller still holds its unspent 900 BGU.
        overlay.rollback_universal_frame(&mut state);
        assert_eq!(overlay.remaining_bgu(), 900);
    }

    /// Every balance and staged write comes back exactly as it was, through
    /// nested checkpoints and frames, and an account the undone part created
    /// is gone.
    #[test]
    fn undo_restores_balances_writes_and_logs_through_nested_scopes() {
        let ns = crate::execution::coordinator::state::NS_EVM_STORAGE;
        let [a, b, fresh] = [[1u8; 32], [2; 32], [3; 32]].map(Address::from);
        let mut state = AccountState::default();
        state.add_balance(&a, 100);
        state.add_balance(&b, 50);
        let atom = u128::from(crate::core::account::ATTOS_PER_ATOM);
        let held = |state: &AccountState| [a, b, fresh].map(|x| state.get_attos_balance(&x) / atom);
        let cache = BlockReadCache::new();
        let mut overlay = TxOverlay::new(&state, EeId::EVM, 1_000);
        let unit = BudEnvUnit::EvmWei;

        overlay.write(ns, b"k", Some(b"outer")).unwrap();
        overlay
            .transfer_attos(&mut state, &a, &b, 10 * atom, unit)
            .unwrap();
        let outer = overlay.begin_checkpoint(&state).unwrap();
        overlay.write(ns, b"k", None).unwrap();
        overlay
            .transfer_attos(&mut state, &b, &fresh, 60 * atom, unit)
            .unwrap();
        let inner = overlay.begin_checkpoint(&state).unwrap();
        overlay.write(ns, b"k", Some(b"inner")).unwrap();
        overlay.write(ns, b"new", Some(b"x")).unwrap();
        overlay
            .transfer_attos(&mut state, &fresh, &a, 5 * atom, unit)
            .unwrap();
        assert_eq!(held(&state), [95, 0, 55]);

        // A committed inner scope is still undone with the one around it.
        overlay.commit_checkpoint(inner).unwrap();
        overlay.rollback_checkpoint(&mut state, outer).unwrap();
        assert_eq!(held(&state), [90, 60, 0]);
        assert!(!state.accounts.contains_key(&fresh));
        let read = |overlay: &TxOverlay, state: &AccountState, key: &[u8]| {
            overlay
                .read(&state.execution_state, &cache, ns, key)
                .unwrap()
        };
        assert_eq!(read(&overlay, &state, b"k"), Some(b"outer".to_vec()));
        assert_eq!(read(&overlay, &state, b"new"), None);

        overlay
            .push_universal_frame(&state, EeId::WASM, false)
            .unwrap();
        overlay
            .transfer_attos(&mut state, &a, &fresh, atom, BudEnvUnit::EvmWei)
            .unwrap();
        overlay.commit_universal_frame(&cache);
        overlay.rollback_root(&mut state);
        assert_eq!(held(&state), [100, 50, 0]);
        assert!(!state.accounts.contains_key(&fresh));
        assert_eq!(read(&overlay, &state, b"k"), None);
    }

    /// A row is priced by its key and its value, and deleting it refunds what
    /// writing it cost.
    #[test]
    fn the_storage_deposit_counts_the_key_of_a_row() {
        let ns = crate::execution::coordinator::state::NS_EVM_STORAGE;
        let mut state = AccountState::default();
        state.execution_state.set_storage_deposit_rate(2);
        let cache = BlockReadCache::new();
        let quote = |state: &AccountState, value: Option<&[u8]>| {
            let mut overlay = TxOverlay::new(state, EeId::EVM, 1_000);
            overlay.write(ns, &[7; 40], value).unwrap();
            overlay.storage_deposit_quote(&state.execution_state)
        };
        assert_eq!(quote(&state, Some(b"")).net_charge_attos, 80);
        assert_eq!(quote(&state, Some(b"abc")).net_charge_attos, 86);
        assert_eq!(quote(&state, None), StorageDepositQuote::default());

        let mut overlay = TxOverlay::new(&state, EeId::EVM, 1_000);
        overlay.write(ns, &[7; 40], Some(b"abc")).unwrap();
        overlay
            .commit_root(&mut state.execution_state, &cache)
            .unwrap();
        assert_eq!(quote(&state, Some(b"abcd")).net_charge_attos, 2);
        assert_eq!(quote(&state, None).net_refund_attos, 86);
    }

    /// All an undo has to bring back, copied whole.
    #[derive(Debug, Clone, Default, PartialEq)]
    struct Whole {
        rows: BTreeMap<u8, Vec<u8>>,
        held: BTreeMap<u8, u128>,
        aliases: BTreeSet<u8>,
        logs: Vec<u8>,
    }

    /// A scope of the random history: a frame or a checkpoint inside one.
    struct Scope {
        /// The checkpoint, or none for a frame.
        id: Option<u64>,
        before: Whole,
        is_static: bool,
        /// What the frame may still spend.
        left: u64,
    }

    const ENVIRONMENTS: [(EeId, &str); 5] = [
        (EeId::EVM, "ee/evm/storage"),
        (EeId::WASM, "ee/wasm/store"),
        (EeId::SVM, "ee/svm/account"),
        (EeId::MOVE, "ee/move/state"),
        (EeId::BUDZERO, "ee/budzero/storage"),
    ];

    /// Long random transactions of frames, checkpoints, writes, payments,
    /// aliases, logs and gas. The overlay keeps journals; the test keeps whole
    /// copies. They have to agree after every step, whatever was undone in
    /// whatever order, and a transaction that is rolled back leaves the state
    /// root it found.
    #[test]
    fn undo_agrees_with_whole_copies_through_random_histories() {
        let salt = std::env::var("HISTORY_SALT").ok();
        let salt = salt.and_then(|salt| salt.parse::<u64>().ok()).unwrap_or(1);
        let mut dice = salt.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut roll = |below: usize| {
            dice ^= dice << 13;
            dice ^= dice >> 7;
            dice ^= dice << 17;
            usize::try_from(dice % below as u64).unwrap()
        };
        let who = |n: u8| Address::from([0x60 + n; 32]);
        let mut state = AccountState::default();
        for n in 0..3 {
            state.add_balance(&who(n), 1);
        }
        let cache = BlockReadCache::new();
        // Keys are shared by the environments' own rows: `n` names both.
        let ns_of = |n: u8| ENVIRONMENTS[usize::from(n) % ENVIRONMENTS.len()];
        let mut standing = Whole::default();
        for n in 0..3 {
            standing
                .held
                .insert(n, u128::from(crate::core::account::ATTOS_PER_ATOM));
        }
        let mut undone = [0u32; 4];
        for _ in 0..400 {
            let root_before = state.calculate_state_root();
            let limit = 200 + roll(3_000) as u64;
            let mut now = standing.clone();
            now.logs.clear();
            let mut overlay = TxOverlay::new(&state, EeId::EVM, limit);
            let mut frames = vec![0usize];
            let mut scopes = vec![Scope {
                id: None,
                before: now.clone(),
                is_static: false,
                left: limit,
            }];
            let mut spent = 0u64;
            for step in 0..roll(120) {
                let is_static = scopes.last().unwrap().is_static;
                let env = *frames.last().unwrap();
                let left = scopes
                    .iter()
                    .filter(|scope| scope.id.is_none())
                    .map(|scope| scope.left)
                    .min()
                    .unwrap();
                match roll(14) {
                    0 | 1 => {
                        let id = overlay.begin_checkpoint(&state).unwrap();
                        scopes.push(Scope {
                            id: Some(id),
                            before: now.clone(),
                            is_static,
                            left: 0,
                        });
                    }
                    2 | 3 => {
                        let target = roll(ENVIRONMENTS.len());
                        let budget = left.min(roll(900) as u64);
                        let wants_static = roll(5) == 0;
                        let opened = overlay.push_universal_frame_with_budget(
                            &state,
                            ENVIRONMENTS[target].0,
                            wants_static,
                            Some(budget),
                        );
                        assert_eq!(opened.is_ok(), !frames.contains(&target));
                        if opened.is_ok() {
                            frames.push(target);
                            scopes.push(Scope {
                                id: None,
                                before: now.clone(),
                                is_static: is_static || wants_static,
                                left: budget,
                            });
                        }
                    }
                    4..=6 if scopes.len() > 1 => {
                        // A frame closes with the checkpoints it left open.
                        let keeps = roll(2) == 0;
                        let id = scopes.last().unwrap().id;
                        let scope = if let Some(id) = id {
                            assert!(overlay.commit_checkpoint(id + 1).is_err());
                            if keeps {
                                overlay.commit_checkpoint(id).unwrap();
                            } else {
                                overlay.rollback_checkpoint(&mut state, id).unwrap();
                            }
                            undone[usize::from(keeps)] += 1;
                            scopes.pop().unwrap()
                        } else {
                            if keeps {
                                overlay.commit_universal_frame(&cache);
                            } else {
                                overlay.rollback_universal_frame(&mut state);
                            }
                            undone[2 + usize::from(keeps)] += 1;
                            frames.pop();
                            scopes.pop().unwrap()
                        };
                        if !keeps {
                            now = scope.before;
                        }
                    }
                    7 if frames.len() > 1 => {
                        let scope = loop {
                            let scope = scopes.pop().unwrap();
                            if scope.id.is_none() {
                                break scope;
                            }
                        };
                        overlay.rollback_universal_frame(&mut state);
                        frames.pop();
                        now = scope.before;
                    }
                    8 | 9 => {
                        let n = roll(20) as u8;
                        let value = (roll(3) > 0).then(|| vec![step as u8; roll(4)]);
                        let (_, ns) = ns_of(n);
                        let wrote = overlay.write(ns, &[n], value.as_deref());
                        let may = !is_static && usize::from(n) % ENVIRONMENTS.len() == env;
                        assert_eq!(wrote.is_ok(), may);
                        if may {
                            match value {
                                Some(value) => now.rows.insert(n, value),
                                None => now.rows.remove(&n),
                            };
                        }
                    }
                    10 | 11 => {
                        let (from, to) = (roll(6) as u8, roll(6) as u8);
                        let have = now.held.get(&from).copied().unwrap_or(0);
                        let attos = match roll(4) {
                            0 => have,
                            1 => have + 1,
                            _ => have / 3,
                        };
                        let paid = overlay.transfer_attos(
                            &mut state,
                            &who(from),
                            &who(to),
                            attos,
                            BudEnvUnit::EvmWei,
                        );
                        let may = attos <= have && (attos == 0 || !is_static);
                        assert_eq!(paid.is_ok(), may, "{paid:?}");
                        if may && attos > 0 && from != to {
                            *now.held.get_mut(&from).unwrap() -= attos;
                            *now.held.entry(to).or_default() += attos;
                        }
                    }
                    12 => {
                        let n = roll(6) as u8;
                        let key = crate::execution::coordinator::alias::alias_storage_key(
                            &who(n),
                            EeId::SVM,
                        );
                        if !is_static && !now.aliases.contains(&n) {
                            state
                                .execution_state
                                .ensure_alias_registered(&who(n), EeId::SVM)
                                .unwrap();
                            overlay.record_alias(key);
                            now.aliases.insert(n);
                        }
                        let log = EeLog {
                            emitter: budlum_uel_abi::EeIdentity {
                                ee: ENVIRONMENTS[env].0,
                                id: vec![n],
                            },
                            topics: Vec::new(),
                            data: vec![step as u8],
                        };
                        assert_eq!(overlay.emit_log(log).is_ok(), !is_static);
                        if !is_static {
                            now.logs.push(step as u8);
                        }
                    }
                    _ => {
                        let owed = roll(20) as u64;
                        let owes = overlay.owe_read(owed).is_ok();
                        assert_eq!(owes, owed <= left);
                        let bgu = roll(150) as u64 + if owes { owed } else { 0 };
                        let charged = overlay.charge_bgu(bgu - if owes { owed } else { 0 });
                        assert_eq!(charged.is_ok(), bgu <= left);
                        let taken = bgu.min(left);
                        spent += taken;
                        for scope in scopes.iter_mut().filter(|scope| scope.id.is_none()) {
                            scope.left -= taken;
                        }
                    }
                }
                assert_eq!(overlay.gas_used_bgu(), spent);
                compare(&overlay, &state, &cache, &now);
            }
            if roll(3) == 0 {
                overlay.rollback_root(&mut state);
                assert_eq!(state.calculate_state_root(), root_before);
            } else {
                let logs = overlay
                    .commit_root(&mut state.execution_state, &cache)
                    .unwrap();
                let logs: Vec<u8> = logs.iter().map(|(_, log)| log.data[0]).collect();
                assert_eq!(logs, now.logs);
                standing = now;
            }
            standing.logs.clear();
            compare(
                &TxOverlay::new(&state, EeId::EVM, 0),
                &state,
                &cache,
                &standing,
            );
        }
        assert!(undone.iter().all(|times| *times > 500), "{undone:?}");
    }

    /// What the overlay shows, read back in full, is what the copy has.
    fn compare(overlay: &TxOverlay, state: &AccountState, cache: &BlockReadCache, now: &Whole) {
        let mut shown = Whole::default();
        for n in 0..20u8 {
            let ns = ENVIRONMENTS[usize::from(n) % ENVIRONMENTS.len()].1;
            let row = overlay
                .read(&state.execution_state, cache, ns, &[n])
                .unwrap();
            shown.rows.extend(row.map(|row| (n, row)));
        }
        for n in 0..6u8 {
            let address = Address::from([0x60 + n; 32]);
            if state.accounts.contains_key(&address) {
                shown.held.insert(n, state.get_attos_balance(&address));
            }
            let alias =
                crate::execution::coordinator::alias::derive_alias_bytes(&address, EeId::SVM)
                    .unwrap();
            if state.execution_state.resolve_alias_owner(EeId::SVM, &alias) == Some(address) {
                shown.aliases.insert(n);
            }
        }
        shown.logs = overlay.logs.iter().map(|(_, log)| log.data[0]).collect();
        assert_eq!(&shown, now);
    }
}
