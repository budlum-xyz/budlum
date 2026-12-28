//! `revm::Database` adapters over `HostApi` and `HostRead`.
//!
//! State layout in the coordinator's sparse-Merkle overlay:
//! - `ee/evm/account`: key = 20B EVM address, value = 40B (`nonce` u64 LE || `code_hash` 32B)
//! - `ee/evm/code`: key = 32-byte `keccak256` code hash, value = raw bytecode bytes
//! - `ee/evm/storage`: key = 52 bytes (`address` 20B || `slot` 32B BE), value = 32B BE word
//! - `uel/alias`: key = 21 bytes (`[EeId::EVM.0]` || `address` 20B) or 20 bytes (`address`),
//!   checked to refuse `CREATE`/`CREATE2` collisions against post-quantum local aliases.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;
use std::rc::Rc;

use budlum_uel_abi::types::MAX_LOG_TOPICS;
use budlum_uel_abi::{
    BudAmount, EeId, EeIdentity, EeLog, HostApi, HostError, HostRead, Namespace, UniversalCall,
    UniversalResult,
};
use revm::database_interface::{DBErrorMarker, Database};
use revm::primitives::{
    keccak256, Address, Bytes, Log, StorageKey, StorageValue, B256, KECCAK_EMPTY, U256,
};
use revm::state::{AccountInfo, Bytecode, EvmState};
use sha2::{Digest, Sha256};

pub const NS_EVM_ACCOUNT: &str = "ee/evm/account";
pub const NS_EVM_CODE: &str = "ee/evm/code";
pub const NS_EVM_STORAGE: &str = "ee/evm/storage";
pub const NS_UEL_ALIAS: &str = "uel/alias";

/// Error bridged from `HostRead` / `HostApi` into `revm::Database`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostDbError(pub String);

impl fmt::Display for HostDbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HostDbError {}

impl DBErrorMarker for HostDbError {}

impl From<HostError> for HostDbError {
    fn from(err: HostError) -> Self {
        Self(err.to_string())
    }
}

pub fn ns(name: &str) -> Result<Namespace, HostDbError> {
    Namespace::new(name).map_err(|e| HostDbError(e.to_string()))
}

pub fn evm_identity(address: Address) -> EeIdentity {
    EeIdentity {
        ee: EeId::EVM,
        id: address.as_slice().to_vec(),
    }
}

fn encode_account_meta(nonce: u64, code_hash: B256) -> [u8; 40] {
    let mut out = [0u8; 40];
    if let Some((n_dst, c_dst)) = out.split_at_mut_checked(8) {
        n_dst.copy_from_slice(&nonce.to_le_bytes());
        c_dst.copy_from_slice(code_hash.as_slice());
    }
    out
}

fn decode_account_meta(bytes: &[u8]) -> Result<(u64, B256), HostDbError> {
    if bytes.len() != 40 {
        return Err(HostDbError(format!(
            "corrupt ee/evm/account value of {} bytes",
            bytes.len()
        )));
    }
    let mut nonce_bytes = [0u8; 8];
    if let Some(src) = bytes.get(..8) {
        nonce_bytes.copy_from_slice(src);
    }
    let mut hash_bytes = [0u8; 32];
    if let Some(src) = bytes.get(8..40) {
        hash_bytes.copy_from_slice(src);
    }
    Ok((u64::from_le_bytes(nonce_bytes), B256::from(hash_bytes)))
}

fn storage_slot_key(address: Address, slot: StorageKey) -> [u8; 52] {
    let mut key = [0u8; 52];
    if let Some((addr_dst, slot_dst)) = key.split_at_mut_checked(20) {
        addr_dst.copy_from_slice(address.as_slice());
        slot_dst.copy_from_slice(&slot.to_be_bytes::<32>());
    }
    key
}

fn deterministic_block_hash(chain_id: u64, number: u64) -> B256 {
    let mut hasher = Sha256::new();
    hasher.update(b"BDLM_EVM_BLOCKHASH_V1");
    hasher.update(chain_id.to_le_bytes());
    hasher.update(number.to_le_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    B256::from(digest)
}

/// The value of the running call, which the host moved before the worker ran.
///
/// revm moves the value itself, so it is shown the balances from before the
/// move, and [`commit_evm_state`] leaves this one transfer out. Without it the
/// caller paid twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrepaidValue {
    /// Who paid.
    pub from: Address,
    /// Who holds it already.
    pub to: Address,
    /// How much, in attoBUD.
    pub attos: u128,
}

impl PrepaidValue {
    /// The prepaid value of a call, or `None` when nothing changed hands.
    #[must_use]
    pub fn new(from: Address, to: Address, attos: u128) -> Option<Self> {
        (attos > 0 && from != to).then_some(Self { from, to, attos })
    }

    /// The balance `address` had before the host moved the value.
    fn before(&self, address: Address, now: u128) -> Result<u128, HostDbError> {
        if address == self.from {
            now.checked_add(self.attos)
        } else if address == self.to {
            now.checked_sub(self.attos)
        } else {
            Some(now)
        }
        .ok_or_else(|| HostDbError("the host did not move the value of this call".into()))
    }
}

fn read_basic_from_host(
    host: &dyn HostRead,
    address: Address,
    prepaid: Option<PrepaidValue>,
) -> Result<Option<AccountInfo>, HostDbError> {
    let ns_acc = ns(NS_EVM_ACCOUNT)?;
    let raw_meta = host.read(&ns_acc, address.as_slice())?;
    let BudAmount(held_attos) = host.bud_balance(&evm_identity(address))?;
    let balance_attos = match prepaid {
        Some(value) => value.before(address, held_attos)?,
        None => held_attos,
    };

    match raw_meta {
        None if balance_attos == 0 => Ok(None),
        None => Ok(Some(AccountInfo {
            balance: U256::from(balance_attos),
            nonce: 0,
            code_hash: KECCAK_EMPTY,
            code: None,
            ..AccountInfo::default()
        })),
        Some(bytes) => {
            let (nonce, raw_code_hash) = decode_account_meta(&bytes)?;
            let code_hash = if raw_code_hash.is_zero() {
                KECCAK_EMPTY
            } else {
                raw_code_hash
            };
            let code = if code_hash == KECCAK_EMPTY {
                Some(Bytecode::default())
            } else {
                None
            };
            Ok(Some(AccountInfo {
                balance: U256::from(balance_attos),
                nonce,
                code_hash,
                code,
                ..AccountInfo::default()
            }))
        }
    }
}

fn read_code_from_host(host: &dyn HostRead, code_hash: B256) -> Result<Bytecode, HostDbError> {
    if code_hash == KECCAK_EMPTY || code_hash.is_zero() {
        return Ok(Bytecode::default());
    }
    let ns_code = ns(NS_EVM_CODE)?;
    let Some(bytes) = host.read(&ns_code, code_hash.as_slice())? else {
        return Err(HostDbError(format!(
            "missing ee/evm/code entry for non-empty code_hash {code_hash}"
        )));
    };
    if bytes.is_empty() {
        return Err(HostDbError(format!(
            "empty ee/evm/code entry for non-empty code_hash {code_hash}"
        )));
    }
    if keccak256(&bytes) != code_hash {
        return Err(HostDbError(format!(
            "corrupt ee/evm/code bytecode does not match code_hash {code_hash}"
        )));
    }
    let raw = Bytes::from(bytes);
    Ok(Bytecode::new_raw_checked(raw.clone()).unwrap_or_else(|_| Bytecode::new_legacy(raw)))
}

fn read_storage_from_host(
    host: &dyn HostRead,
    address: Address,
    index: StorageKey,
) -> Result<StorageValue, HostDbError> {
    let ns_store = ns(NS_EVM_STORAGE)?;
    let key = storage_slot_key(address, index);
    let Some(bytes) = host.read(&ns_store, &key)? else {
        return Ok(U256::ZERO);
    };
    if bytes.len() > 32 {
        return Err(HostDbError(format!(
            "corrupt ee/evm/storage value of {} bytes",
            bytes.len()
        )));
    }
    Ok(U256::from_be_slice(&bytes))
}

pub fn check_pq_alias_in_host(host: &dyn HostRead, address: Address) -> Result<bool, HostDbError> {
    let ns_alias = ns(NS_UEL_ALIAS)?;
    let mut tagged = [0u8; 21];
    if let Some((tag, body)) = tagged.split_first_mut() {
        *tag = EeId::EVM.0;
        body.copy_from_slice(address.as_slice());
    }
    if host.read(&ns_alias, &tagged)?.is_some() {
        return Ok(true);
    }
    Ok(host.read(&ns_alias, address.as_slice())?.is_some())
}

/// Read-write `revm::Database` backed by `HostApi`.
pub struct HostDb<'a> {
    pub host: &'a mut dyn HostApi,
    pub chain_id: u64,
    child_gas_charged: Rc<Cell<u64>>,
    prepaid: Option<PrepaidValue>,
}

impl<'a> HostDb<'a> {
    pub fn new(host: &'a mut dyn HostApi, chain_id: u64) -> Self {
        Self::with_child_gas_tracker(host, chain_id, Rc::new(Cell::new(0)))
    }

    /// Track child gas already metered by the coordinator during a Universal Call.
    pub fn with_child_gas_tracker(
        host: &'a mut dyn HostApi,
        chain_id: u64,
        child_gas_charged: Rc<Cell<u64>>,
    ) -> Self {
        Self {
            host,
            chain_id,
            child_gas_charged,
            prepaid: None,
        }
    }

    /// Show the balances from before the host moved the value of this call.
    #[must_use]
    pub const fn with_prepaid(mut self, prepaid: Option<PrepaidValue>) -> Self {
        self.prepaid = prepaid;
        self
    }

    pub fn has_pq_alias(&self, address: Address) -> Result<bool, HostDbError> {
        check_pq_alias_in_host(self.host, address)
    }

    pub fn universal_call(&mut self, call: UniversalCall) -> Result<UniversalResult, HostError> {
        let result = self.host.universal_call(call)?;
        self.child_gas_charged
            .set(self.child_gas_charged.get().saturating_add(result.gas_used));
        Ok(result)
    }
}

impl Database for HostDb<'_> {
    type Error = HostDbError;

    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        read_basic_from_host(self.host, address, self.prepaid)
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        read_code_from_host(self.host, code_hash)
    }

    fn storage(
        &mut self,
        address: Address,
        index: StorageKey,
    ) -> Result<StorageValue, Self::Error> {
        read_storage_from_host(self.host, address, index)
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, Self::Error> {
        Ok(deterministic_block_hash(self.chain_id, number))
    }
}

/// Read-only `revm::Database` backed by `HostRead` for `ExecutionEnvironment::query`.
pub struct ReadOnlyHostDb<'a> {
    pub host: &'a dyn HostRead,
    pub chain_id: u64,
}

impl<'a> ReadOnlyHostDb<'a> {
    pub fn new(host: &'a dyn HostRead, chain_id: u64) -> Self {
        Self { host, chain_id }
    }

    pub fn has_pq_alias(&self, address: Address) -> Result<bool, HostDbError> {
        check_pq_alias_in_host(self.host, address)
    }
}

impl Database for ReadOnlyHostDb<'_> {
    type Error = HostDbError;

    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        read_basic_from_host(self.host, address, None)
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        read_code_from_host(self.host, code_hash)
    }

    fn storage(
        &mut self,
        address: Address,
        index: StorageKey,
    ) -> Result<StorageValue, Self::Error> {
        read_storage_from_host(self.host, address, index)
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, Self::Error> {
        Ok(deterministic_block_hash(self.chain_id, number))
    }
}

fn u256_to_u128_clamped(val: U256) -> Result<u128, HostError> {
    u128::try_from(val).map_err(|_| HostError::Invalid("EVM balance exceeds u128 attoBUD".into()))
}

/// Persist finalized `revm` state diff and logs into `HostApi` in canonical key order.
pub fn commit_evm_state(
    host: &mut dyn HostApi,
    state: &EvmState,
    logs: &[Log],
    host_settled_debits: &BTreeMap<Address, U256>,
    prepaid: Option<PrepaidValue>,
) -> Result<(), HostError> {
    let ns_acc = Namespace::new(NS_EVM_ACCOUNT).map_err(|e| HostError::Invalid(e.to_string()))?;
    let ns_code = Namespace::new(NS_EVM_CODE).map_err(|e| HostError::Invalid(e.to_string()))?;
    let ns_store = Namespace::new(NS_EVM_STORAGE).map_err(|e| HostError::Invalid(e.to_string()))?;

    // Sort touched accounts canonically by 20-byte address for deterministic HostApi writes.
    let mut ordered = BTreeMap::new();
    for (addr, acc) in state {
        if acc.is_touched() {
            ordered.insert(*addr, acc);
        }
    }

    // Every non-zero host-settled debit recorded by 0x...B001 must belong to a
    // touched account so it is reconciled into the commit balance conservation check.
    for (&addr, &settled) in host_settled_debits {
        if !settled.is_zero() && !ordered.contains_key(&addr) {
            return Err(HostError::Invalid(
                "settled host debit for untouched EVM account".into(),
            ));
        }
    }

    // The value of the call was moved before it ran: both ends must have seen it.
    if prepaid.is_some_and(|p| !ordered.contains_key(&p.from) || !ordered.contains_key(&p.to)) {
        return Err(HostError::Invalid(
            "the value of the call did not reach its target".into(),
        ));
    }

    let mut debits: Vec<(Address, u128)> = Vec::new();
    let mut credits: Vec<(Address, u128)> = Vec::new();

    for (&addr, acc) in &ordered {
        let settled = host_settled_debits
            .get(&addr)
            .copied()
            .unwrap_or(U256::ZERO);
        let prepaid_by = |end: fn(&PrepaidValue) -> Address| {
            prepaid
                .filter(|p| end(p) == addr)
                .map_or(U256::ZERO, |p| U256::from(p.attos))
        };
        let settled = settled
            .checked_add(prepaid_by(|p| p.from))
            .ok_or_else(|| HostError::Invalid("EVM settled balance overflow".into()))?;
        // Host already transferred `settled` out of `addr`, so `addr` needs
        // `(curr_bal + settled) - orig_bal` net reconciliation against host balances.
        // Comparing `curr + settled` against `orig` in U256 avoids clamping when
        // `settled > orig_bal` (e.g. a contract receives value and forwards it in one tx).
        let _ = u256_to_u128_clamped(acc.info.balance)?;
        let orig_u256 = acc
            .original_info()
            .balance
            .checked_add(prepaid_by(|p| p.to))
            .ok_or_else(|| HostError::Invalid("EVM settled balance overflow".into()))?;
        let effective_curr_u256 = acc
            .info
            .balance
            .checked_add(settled)
            .ok_or_else(|| HostError::Invalid("EVM settled balance overflow".into()))?;
        if effective_curr_u256 < orig_u256 {
            let diff = u256_to_u128_clamped(orig_u256 - effective_curr_u256)?;
            debits.push((addr, diff));
        } else if effective_curr_u256 > orig_u256 {
            let diff = u256_to_u128_clamped(effective_curr_u256 - orig_u256)?;
            credits.push((addr, diff));
        }

        if acc.is_selfdestructed() {
            host.write(&ns_acc, addr.as_slice(), None)?;
            let mut slots: Vec<_> = acc.storage.iter().collect();
            slots.sort_by_key(|(k, _)| *k);
            for (slot_key, _) in slots {
                let key = storage_slot_key(addr, *slot_key);
                host.write(&ns_store, &key, None)?;
            }
            continue;
        }

        let code_hash = acc.info.code_hash;
        let original = acc.original_info();
        // An account that was only read is not written back, nor is its code.
        let new_code = code_hash != original.code_hash;
        if new_code && code_hash != KECCAK_EMPTY && !code_hash.is_zero() {
            if let Some(code) = &acc.info.code {
                let raw = code.original_byte_slice();
                if !raw.is_empty() {
                    if keccak256(raw) != code_hash {
                        return Err(HostError::Invalid(
                            "EVM account bytecode does not match code_hash at commit".into(),
                        ));
                    }
                    host.write(&ns_code, code_hash.as_slice(), Some(raw))?;
                }
            }
        }

        if !new_code && acc.info.nonce == original.nonce {
            // Nothing in the row changed.
        } else if acc.info.nonce == 0 && (code_hash == KECCAK_EMPTY || code_hash.is_zero()) {
            host.write(&ns_acc, addr.as_slice(), None)?;
        } else {
            let meta = encode_account_meta(acc.info.nonce, code_hash);
            host.write(&ns_acc, addr.as_slice(), Some(&meta))?;
        }

        let mut slots: Vec<_> = acc.storage.iter().collect();
        slots.sort_by_key(|(k, _)| *k);
        for (slot_key, slot) in slots {
            if slot.original_value != slot.present_value {
                let key = storage_slot_key(addr, *slot_key);
                if slot.present_value.is_zero() {
                    host.write(&ns_store, &key, None)?;
                } else {
                    let word = slot.present_value.to_be_bytes::<32>();
                    host.write(&ns_store, &key, Some(&word))?;
                }
            }
        }
    }

    // Reconcile native attoBUD movements across touched EVM accounts.
    let mut d_idx = 0usize;
    let mut c_idx = 0usize;
    while d_idx < debits.len() && c_idx < credits.len() {
        let (from_addr, rem_d) = debits[d_idx];
        let (to_addr, rem_c) = credits[c_idx];
        let step = rem_d.min(rem_c);
        if step > 0 {
            host.bud_transfer(&evm_identity(from_addr), &evm_identity(to_addr), step)?;
        }
        debits[d_idx].1 -= step;
        credits[c_idx].1 -= step;
        if debits[d_idx].1 == 0 {
            d_idx += 1;
        }
        if credits[c_idx].1 == 0 {
            c_idx += 1;
        }
    }
    // Any unpaired positive credit indicates an unbacked balance inflation and fails closed.
    if credits
        .get(c_idx..)
        .unwrap_or(&[])
        .iter()
        .any(|&(_, rem_c)| rem_c > 0)
    {
        return Err(HostError::Invalid(
            "unbacked EVM balance credit refused at commit".into(),
        ));
    }
    // Any remaining debit (e.g. SELFDESTRUCT burn) moves to 0x0000...0000.
    for &(from_addr, rem_d) in debits.get(d_idx..).unwrap_or(&[]) {
        if rem_d > 0 && from_addr != Address::ZERO {
            host.bud_transfer(
                &evm_identity(from_addr),
                &evm_identity(Address::ZERO),
                rem_d,
            )?;
        }
    }

    for log in logs {
        if log.data.topics().len() > MAX_LOG_TOPICS {
            return Err(HostError::Invalid(format!(
                "EVM log topic count {} exceeds MAX_LOG_TOPICS ({MAX_LOG_TOPICS})",
                log.data.topics().len()
            )));
        }
        let topics: Vec<Vec<u8>> = log
            .data
            .topics()
            .iter()
            .map(|t| t.as_slice().to_vec())
            .collect();
        host.emit_log(EeLog {
            emitter: evm_identity(log.address),
            topics,
            data: log.data.data.to_vec(),
        })?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use budlum_uel_abi::mock::MemoryHost;
    use revm::primitives::{keccak256, LogData};
    use revm::state::Account;

    #[test]
    fn evmee01_read_code_fails_closed_on_missing_empty_or_tampered_bytecode() {
        let mut host = MemoryHost::new(1_000_000);
        let ns_acc = Namespace::new(NS_EVM_ACCOUNT).expect("ns_acc");
        let ns_code = Namespace::new(NS_EVM_CODE).expect("ns_code");

        // 1. Missing bytecode for a non-empty code_hash must error (never silently become empty EOA).
        let expected_code = b"\x60\x01\x60\x00\x52\x60\x20\x60\x00\xf3";
        let expected_hash = keccak256(expected_code);
        {
            let mut db = HostDb::new(&mut host, 45_261);
            assert!(
                db.code_by_hash(expected_hash).is_err(),
                "missing bytecode for non-empty code_hash must fail closed"
            );
        }

        // 2. Empty bytecode stored under non-empty code_hash must error.
        host.write(&ns_code, expected_hash.as_slice(), Some(&[]))
            .expect("write empty");
        {
            let mut db = HostDb::new(&mut host, 45_261);
            assert!(
                db.code_by_hash(expected_hash).is_err(),
                "empty bytecode for non-empty code_hash must fail closed"
            );
        }

        // 3. Tampered bytecode whose keccak256 != code_hash must error.
        host.write(&ns_code, expected_hash.as_slice(), Some(b"\x00\x00\x00"))
            .expect("write tampered");
        {
            let mut db = HostDb::new(&mut host, 45_261);
            assert!(
                db.code_by_hash(expected_hash).is_err(),
                "bytecode with mismatched keccak256 must fail closed"
            );
        }

        // 4. Valid matching bytecode succeeds.
        host.write(&ns_code, expected_hash.as_slice(), Some(expected_code))
            .expect("write valid");
        {
            let mut db = HostDb::new(&mut host, 45_261);
            let loaded = db
                .code_by_hash(expected_hash)
                .expect("matching bytecode must load");
            assert_eq!(loaded.original_byte_slice(), expected_code);
        }

        // 5. Stored zero code_hash normalizes to KECCAK_EMPTY for EXTCODEHASH consistency.
        let eoa = Address::from([0x77u8; 20]);
        let meta = encode_account_meta(3, B256::ZERO);
        host.write(&ns_acc, eoa.as_slice(), Some(&meta))
            .expect("write eoa");
        {
            let mut db = HostDb::new(&mut host, 45_261);
            let info = db.basic(eoa).expect("basic").expect("some");
            assert_eq!(
                info.code_hash, KECCAK_EMPTY,
                "zero stored code_hash must normalize to KECCAK_EMPTY"
            );
        }
    }

    #[test]
    fn evmee02_commit_conserves_value_when_settled_exceeds_original_and_rejects_excess_topics() {
        // 1. Alice (orig=1000) sends 500 to Contract C (orig=0); C forwards 400 via B001
        //    (host_settled_debits[C] = 400, C.curr = 100, Alice.curr = 500).
        //    commit_evm_state MUST transfer 500 from Alice to C (ZERO burn to Address::ZERO!).
        let alice = Address::from([0x11u8; 20]);
        let contract = Address::from([0x22u8; 20]);
        let mut host = MemoryHost::new(1_000_000);
        host.balances.insert(evm_identity(alice), 1_000);
        // Simulate host already having debited 400 from contract or settling net balance:
        // start contract at 400 on host so after -400 settled it has 0, then +500 commit -> 500
        // (we check exact transferred deltas: Alice loses 500, contract gains 500, ZERO gets 0).
        host.balances.insert(evm_identity(contract), 0);

        let mut alice_acc = Account::from(AccountInfo {
            balance: U256::from(1_000u64),
            nonce: 0,
            code_hash: KECCAK_EMPTY,
            code: Some(Bytecode::default()),
            ..AccountInfo::default()
        });
        alice_acc.info.balance = U256::from(500u64);
        alice_acc.info.nonce = 1;
        alice_acc.mark_touch();

        let mut contract_acc = Account::from(AccountInfo {
            balance: U256::ZERO,
            nonce: 1,
            code_hash: KECCAK_EMPTY,
            code: Some(Bytecode::default()),
            ..AccountInfo::default()
        });
        contract_acc.info.balance = U256::from(100u64);
        contract_acc.mark_touch();

        let mut state: EvmState = Default::default();
        state.insert(alice, alice_acc);
        state.insert(contract, contract_acc);

        let mut settled = BTreeMap::new();
        settled.insert(contract, U256::from(400u64));

        commit_evm_state(&mut host, &state, &[], &settled, None)
            .expect("commit with settled > original balance must conserve value");
        assert_eq!(host.balances.get(&evm_identity(alice)).copied(), Some(500));
        assert_eq!(
            host.balances.get(&evm_identity(contract)).copied(),
            Some(500),
            "contract must receive full +500 credit (not clamped +100 with 400 burned to ZERO)"
        );
        assert_eq!(
            host.balances
                .get(&evm_identity(Address::ZERO))
                .copied()
                .unwrap_or(0),
            0,
            "zero funds may be burned to Address::ZERO"
        );

        // 2. Non-zero settled debit for an untouched account must fail closed.
        let mut host2 = MemoryHost::new(1_000_000);
        let empty_state: EvmState = Default::default();
        let mut bad_settled = BTreeMap::new();
        bad_settled.insert(Address::from([0x99u8; 20]), U256::from(1u64));
        assert!(
            commit_evm_state(&mut host2, &empty_state, &[], &bad_settled, None).is_err(),
            "settled debit for untouched account must be refused"
        );

        // 3. Log exceeding MAX_LOG_TOPICS must be refused rather than silently truncated.
        let mut host3 = MemoryHost::new(1_000_000);
        let bad_log = Log {
            address: contract,
            data: LogData::new_unchecked(vec![B256::ZERO; MAX_LOG_TOPICS + 1], Bytes::new()),
        };
        assert!(
            commit_evm_state(&mut host3, &empty_state, &[bad_log], &BTreeMap::new(), None).is_err(),
            "log with > MAX_LOG_TOPICS must be refused"
        );

        // 4. Persisting bytecode whose keccak256 != code_hash must fail closed.
        let mut host4 = MemoryHost::new(1_000_000);
        let mut bad_code_acc = Account::from(AccountInfo::default());
        bad_code_acc.info.nonce = 1;
        bad_code_acc.info.code_hash = B256::from([0xABu8; 32]);
        bad_code_acc.info.code = Some(Bytecode::new_legacy(Bytes::from_static(b"\x60\x00")));
        bad_code_acc.mark_touch();
        bad_code_acc.mark_touch();
        let mut bad_code_state: EvmState = Default::default();
        bad_code_state.insert(contract, bad_code_acc);
        assert!(
            commit_evm_state(&mut host4, &bad_code_state, &[], &BTreeMap::new(), None).is_err(),
            "mismatched bytecode hash at commit must fail closed"
        );
    }
}
