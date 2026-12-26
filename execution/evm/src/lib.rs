//! Out-of-process EVM Execution Environment (`EeId::EVM = 0x01`).
//!
//! Runs `revm = "=43.0.3"` at `SpecId::OSAKA` with `1 BGU = 1 EVM gas`, chain ID `45261`,
//! `CREATE`/`CREATE2` post-quantum alias collision protection, and the Universal Call
//! precompile skeleton at `0x000000000000000000000000000000000000B001`.

#![forbid(unsafe_code)]

pub mod abi;
pub mod db;
pub mod precompile_universal;

use std::any::Any;
use std::cell::Cell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;

use budlum_uel_abi::transport::panic_digest;
use budlum_uel_abi::{
    BlockContext, CodeInfo, EeCall, EeCallKind, EeFault, EeId, EeOutcome, EeQuery, EeRefusal,
    ExecutionEnvironment, HostApi, HostRead, OutcomeStatus, RefusalCode,
};
use revm::context::{BlockEnv, CfgEnv, Context, Journal, TxEnv};
use revm::context_interface::result::{ExecutionResult, HaltReason};
use revm::context_interface::JournalTr;
use revm::interpreter::interpreter::EthInterpreter;
use revm::interpreter::{
    CallInputs, CallOutcome, CreateInputs, CreateOutcome, CreateScheme, Gas, InstructionResult,
    InterpreterResult,
};
use revm::primitives::eip3860::MAX_INITCODE_SIZE;
use revm::primitives::hardfork::SpecId;
use revm::primitives::{Address, Bytes, TxKind, U256};
use revm::{InspectEvm, Inspector, MainBuilder};
use sha2::{Digest, Sha256};

use crate::abi::{MAX_PRECOMPILE_BYTES, UNIVERSAL_CALL_PRECOMPILE, UOL_PRECOMPILE};
use crate::db::{commit_evm_state, HostDb, PrepaidValue, ReadOnlyHostDb};
use crate::precompile_universal::{handle_universal_precompile_call, PrecompileValueDebit};

/// Default Budlum EVM chain ID (`EIP-155`).
pub const BUDLUM_EVM_CHAIN_ID: u64 = 45_261;

/// Read-only `query` gas ceiling (`16 Mi` gas, matching Osaka EIP-7825 per-tx cap).
pub const QUERY_GAS_LIMIT: u64 = 16_777_216;

/// Inspector enforcing `CREATE`/`CREATE2` alias-collision refusal, dispatching
/// `0x000000000000000000000000000000000000B001` / `0x...B002`, and rolling back
/// host-side checkpoints when an EVM `CALL`/`CREATE` sub-frame reverts.
#[derive(Debug, Default)]
pub struct BudlumEvmInspector {
    /// Set if an alias collision refused contract creation during execution.
    pub alias_collision_refused: bool,
    /// Set if any host checkpoint commit/rollback failed during nested execution;
    /// forces top-level execution to fail closed with `Revert`.
    checkpoint_error: bool,
    call_checkpoints: Vec<Option<u64>>,
    create_checkpoints: Vec<Option<u64>>,
    frame_value_debits: Vec<Vec<PrecompileValueDebit>>,
    /// Where the contract of a deploy goes; taken by its first create.
    deploy_at: Option<Address>,
}

impl BudlumEvmInspector {
    #[must_use]
    pub fn new() -> Self {
        Self {
            alias_collision_refused: false,
            checkpoint_error: false,
            call_checkpoints: Vec::new(),
            create_checkpoints: Vec::new(),
            frame_value_debits: vec![Vec::new()],
            deploy_at: None,
        }
    }

    /// Create the contract of a deploy at the address the call names.
    const fn deploying_at(mut self, address: Option<Address>) -> Self {
        self.deploy_at = address;
        self
    }

    fn committed_debits(&self) -> std::collections::BTreeMap<Address, U256> {
        let mut out = std::collections::BTreeMap::new();
        for frame in &self.frame_value_debits {
            for d in frame {
                let entry = out.entry(d.caller).or_insert(U256::ZERO);
                *entry = entry.saturating_add(d.amount);
            }
        }
        out
    }

    fn merge_or_revert_debits(&mut self, context: &mut EvmHostCtx<'_>, ok: bool) {
        let Some(debits) = self.frame_value_debits.pop() else {
            return;
        };
        if debits.is_empty() {
            return;
        }
        if ok {
            if let Some(parent) = self.frame_value_debits.last_mut() {
                parent.extend(debits);
            }
        } else {
            // Host checkpoint_rollback undoes the cross-VM host transfer; restore the
            // direct caller balance deduction on the reverting sub-frame.
            // revm already took back what the frame had been paid, so a balance
            // that was sent on is below zero here: the sum has to come round.
            for d in debits.into_iter().rev() {
                if let Some(acc) = context.journaled_state.evm_state_mut().get_mut(&d.caller) {
                    acc.info.balance = acc.info.balance.wrapping_add(d.amount);
                }
            }
        }
    }
}

type EvmHostCtx<'a> = Context<BlockEnv, TxEnv, CfgEnv, HostDb<'a>, Journal<HostDb<'a>>, ()>;

impl<'a> Inspector<EvmHostCtx<'a>, EthInterpreter> for BudlumEvmInspector {
    fn create(
        &mut self,
        context: &mut EvmHostCtx<'a>,
        inputs: &mut CreateInputs,
    ) -> Option<CreateOutcome> {
        let caller = inputs.caller();
        let Ok(caller_acc) = context.journaled_state.load_account(caller) else {
            self.create_checkpoints.push(None);
            self.frame_value_debits.push(Vec::new());
            let gas = Gas::new_spent_with_reservoir(inputs.gas_limit(), inputs.reservoir());
            return Some(CreateOutcome::new(
                InterpreterResult::new(InstructionResult::Revert, Bytes::new(), gas),
                None,
            ));
        };
        let nonce = caller_acc.data.info.nonce;
        // The first create of a deploy is the deploy itself: its address, its
        // value and its receipt were fixed by the host.
        if let Some(address) = self.deploy_at.take() {
            inputs.set_scheme(CreateScheme::Custom { address });
        }
        let candidate = inputs.created_address(nonce);
        let reserved_precompile =
            candidate == UNIVERSAL_CALL_PRECOMPILE || candidate == UOL_PRECOMPILE;
        let collided = reserved_precompile
            || context
                .journaled_state
                .db()
                .has_pq_alias(candidate)
                .unwrap_or(true);
        if collided {
            self.alias_collision_refused = true;
            self.create_checkpoints.push(None);
            self.frame_value_debits.push(Vec::new());
            let gas = Gas::new_spent_with_reservoir(inputs.gas_limit(), inputs.reservoir());
            return Some(CreateOutcome::new(
                InterpreterResult::new(InstructionResult::CreateCollision, Bytes::new(), gas),
                None,
            ));
        }
        let Ok(cp) = context.journaled_state.db_mut().host.checkpoint_begin() else {
            self.create_checkpoints.push(None);
            self.frame_value_debits.push(Vec::new());
            let gas = Gas::new_spent_with_reservoir(inputs.gas_limit(), inputs.reservoir());
            return Some(CreateOutcome::new(
                InterpreterResult::new(InstructionResult::Revert, Bytes::new(), gas),
                None,
            ));
        };
        self.create_checkpoints.push(Some(cp));
        self.frame_value_debits.push(Vec::new());
        None
    }

    fn create_end(
        &mut self,
        context: &mut EvmHostCtx<'a>,
        _inputs: &CreateInputs,
        outcome: &mut CreateOutcome,
    ) {
        let mut ok = outcome.result.result.is_ok();
        if let Some(Some(cp_id)) = self.create_checkpoints.pop() {
            let res = if ok {
                context
                    .journaled_state
                    .db_mut()
                    .host
                    .checkpoint_commit(cp_id)
            } else {
                context
                    .journaled_state
                    .db_mut()
                    .host
                    .checkpoint_rollback(cp_id)
            };
            if res.is_err() {
                self.checkpoint_error = true;
                ok = false;
                outcome.result.result = InstructionResult::Revert;
                outcome.result.output = Bytes::new();
                outcome.address = None;
            }
        }
        self.merge_or_revert_debits(context, ok);
    }

    fn call(
        &mut self,
        context: &mut EvmHostCtx<'a>,
        inputs: &mut CallInputs,
    ) -> Option<CallOutcome> {
        let mut debit = None;
        if let Some(outcome) = handle_universal_precompile_call(context, inputs, &mut debit) {
            if let Some(d) = debit {
                if let Some(parent) = self.frame_value_debits.last_mut() {
                    parent.push(d);
                }
            }
            self.call_checkpoints.push(None);
            self.frame_value_debits.push(Vec::new());
            return Some(outcome);
        }
        let cp = if inputs.is_static {
            None
        } else {
            let Ok(id) = context.journaled_state.db_mut().host.checkpoint_begin() else {
                self.call_checkpoints.push(None);
                self.frame_value_debits.push(Vec::new());
                let gas = Gas::new_spent_with_reservoir(inputs.gas_limit, inputs.reservoir);
                return Some(CallOutcome::new(
                    InterpreterResult::new(InstructionResult::Revert, Bytes::new(), gas),
                    inputs.return_memory_offset.clone(),
                ));
            };
            Some(id)
        };
        self.call_checkpoints.push(cp);
        self.frame_value_debits.push(Vec::new());
        None
    }

    fn call_end(
        &mut self,
        context: &mut EvmHostCtx<'a>,
        _inputs: &CallInputs,
        outcome: &mut CallOutcome,
    ) {
        let mut ok = outcome.result.result.is_ok();
        if let Some(Some(cp_id)) = self.call_checkpoints.pop() {
            let res = if ok {
                context
                    .journaled_state
                    .db_mut()
                    .host
                    .checkpoint_commit(cp_id)
            } else {
                context
                    .journaled_state
                    .db_mut()
                    .host
                    .checkpoint_rollback(cp_id)
            };
            if res.is_err() {
                self.checkpoint_error = true;
                ok = false;
                outcome.result.result = InstructionResult::Revert;
                outcome.result.output = Bytes::new();
            }
        }
        self.merge_or_revert_debits(context, ok);
    }
}

/// Stateless read-only inspector blocking `0x...B001`/`0x...B002` host side effects and `CREATE`.
#[derive(Debug, Default)]
struct QueryInspector;

impl<'a>
    Inspector<
        Context<BlockEnv, TxEnv, CfgEnv, ReadOnlyHostDb<'a>, Journal<ReadOnlyHostDb<'a>>, ()>,
        EthInterpreter,
    > for QueryInspector
{
    fn call(
        &mut self,
        _context: &mut Context<
            BlockEnv,
            TxEnv,
            CfgEnv,
            ReadOnlyHostDb<'a>,
            Journal<ReadOnlyHostDb<'a>>,
            (),
        >,
        inputs: &mut CallInputs,
    ) -> Option<CallOutcome> {
        if inputs.bytecode_address == UNIVERSAL_CALL_PRECOMPILE
            || inputs.target_address == UNIVERSAL_CALL_PRECOMPILE
            || inputs.bytecode_address == UOL_PRECOMPILE
            || inputs.target_address == UOL_PRECOMPILE
        {
            let gas = Gas::new_spent_with_reservoir(inputs.gas_limit, inputs.reservoir);
            return Some(CallOutcome::new(
                InterpreterResult::new(
                    InstructionResult::CallNotAllowedInsideStatic,
                    Bytes::new(),
                    gas,
                ),
                inputs.return_memory_offset.clone(),
            ));
        }
        None
    }

    fn create(
        &mut self,
        _context: &mut Context<
            BlockEnv,
            TxEnv,
            CfgEnv,
            ReadOnlyHostDb<'a>,
            Journal<ReadOnlyHostDb<'a>>,
            (),
        >,
        inputs: &mut CreateInputs,
    ) -> Option<CreateOutcome> {
        let gas = Gas::new_spent_with_reservoir(inputs.gas_limit(), inputs.reservoir());
        Some(CreateOutcome::new(
            InterpreterResult::new(
                InstructionResult::StateChangeDuringStaticCall,
                Bytes::new(),
                gas,
            ),
            None,
        ))
    }
}

/// Out-of-process `budlum-ee-evm` worker implementation (`EeId::EVM = 0x01`).
#[derive(Debug, Default, Clone, Copy)]
pub struct EvmWorker;

fn parse_evm_address(id: &[u8]) -> Option<Address> {
    if id.len() != 20 {
        return None;
    }
    Some(Address::from_slice(id))
}

fn panic_payload_message(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string engine panic".to_string()
    }
}

fn build_block_env(ctx: &BlockContext) -> BlockEnv {
    BlockEnv {
        number: U256::from(ctx.height),
        timestamp: U256::from(ctx.timestamp_ms / 1_000),
        basefee: 0,
        gas_limit: u64::MAX,
        ..BlockEnv::default()
    }
}

fn map_halt_to_status(reason: &HaltReason) -> OutcomeStatus {
    match reason {
        HaltReason::OutOfGas(_) => OutcomeStatus::OutOfGas,
        HaltReason::OpcodeNotFound
        | HaltReason::InvalidFEOpcode
        | HaltReason::InvalidJump
        | HaltReason::NotActivated
        | HaltReason::CreateContractStartingWithEF
        | HaltReason::CreateContractSizeLimit
        | HaltReason::CreateInitCodeSizeLimit => OutcomeStatus::InvalidCode,
        _ => OutcomeStatus::Revert,
    }
}

impl EvmWorker {
    fn execute_inner(ctx: &BlockContext, call: &EeCall, host: &mut dyn HostApi) -> EeOutcome {
        if call.caller.ee != EeId::EVM {
            return EeOutcome {
                status: OutcomeStatus::Revert,
                output: b"invalid caller EE identity".to_vec(),
                gas_used: 0,
            };
        }
        let Some(caller_addr) = parse_evm_address(&call.caller.id) else {
            return EeOutcome {
                status: OutcomeStatus::Revert,
                output: b"invalid caller EVM address".to_vec(),
                gas_used: 0,
            };
        };

        let mut deploy_at = None;
        let tx_kind = match call.kind {
            EeCallKind::Deploy => {
                if !call.target.id.is_empty() && call.target.ee != EeId::EVM {
                    return EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"invalid deploy target EE identity".to_vec(),
                        gas_used: 0,
                    };
                }
                if !call.target.id.is_empty() && call.target.id.len() != 20 {
                    return EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"invalid deploy target EVM address".to_vec(),
                        gas_used: 0,
                    };
                }
                if call.input.is_empty()
                    || call.input.len() > MAX_INITCODE_SIZE
                    || call.input.first() == Some(&0xEF)
                {
                    let _ = host.charge(call.gas_limit);
                    return EeOutcome {
                        status: OutcomeStatus::InvalidCode,
                        output: Vec::new(),
                        gas_used: call.gas_limit,
                    };
                }
                if call.target.id.len() == 20 && call.target.id != [0u8; 20] {
                    let target_addr = Address::from_slice(&call.target.id);
                    if db::check_pq_alias_in_host(host, target_addr).unwrap_or(true) {
                        let _ = host.charge(call.gas_limit);
                        return EeOutcome {
                            status: OutcomeStatus::Revert,
                            output: b"alias collision".to_vec(),
                            gas_used: call.gas_limit,
                        };
                    }
                    deploy_at = Some(target_addr);
                } else if call.value.0 > 0 {
                    return EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"a deploy with value must name its address".to_vec(),
                        gas_used: 0,
                    };
                }
                TxKind::Create
            }
            EeCallKind::Call => {
                if call.target.ee != EeId::EVM {
                    return EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"invalid target EE identity".to_vec(),
                        gas_used: 0,
                    };
                }
                let Some(target_addr) = parse_evm_address(&call.target.id) else {
                    return EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: b"invalid target EVM address".to_vec(),
                        gas_used: 0,
                    };
                };
                TxKind::Call(target_addr)
            }
        };

        let paid_to = match tx_kind {
            TxKind::Call(target) => Some(target),
            TxKind::Create => deploy_at,
        };
        let prepaid = paid_to.and_then(|to| PrepaidValue::new(caller_addr, to, call.value.0));

        let chain_id = if ctx.chain_id == 0 {
            BUDLUM_EVM_CHAIN_ID
        } else {
            ctx.chain_id
        };

        let mut cfg = CfgEnv::new_with_spec(SpecId::OSAKA);
        cfg.chain_id = chain_id;
        cfg.tx_chain_id_check = true;
        cfg.disable_nonce_check = true;
        cfg.disable_base_fee = true;
        cfg.tx_gas_limit_cap = Some(u64::MAX);
        if call.depth > 0 {
            cfg.disable_eip3607 = true;
        }

        let block_env = build_block_env(ctx);
        let tx_env = TxEnv {
            tx_type: 0,
            caller: caller_addr,
            gas_limit: call.gas_limit,
            gas_price: 0,
            kind: tx_kind,
            value: U256::from(call.value.0),
            data: Bytes::from(call.input.clone()),
            nonce: 0,
            chain_id: Some(chain_id),
            ..TxEnv::default()
        };

        let Ok(top_cp) = host.checkpoint_begin() else {
            let _ = host.charge(call.gas_limit);
            return EeOutcome {
                status: OutcomeStatus::Revert,
                output: Vec::new(),
                gas_used: call.gas_limit,
            };
        };
        let child_gas_charged = Rc::new(Cell::new(0u64));
        let (exec_out, settled_debits, checkpoint_error) = {
            let host_db = HostDb::with_child_gas_tracker(host, chain_id, child_gas_charged.clone())
                .with_prepaid(prepaid);
            let evm_ctx = Context::<BlockEnv, _, _, _, _, _>::new(host_db, SpecId::OSAKA)
                .with_cfg(cfg)
                .with_block(block_env);
            let mut evm = evm_ctx
                .build_mainnet_with_inspector(BudlumEvmInspector::new().deploying_at(deploy_at));
            let out = evm.inspect_tx(tx_env);
            let debits = evm.inspector.committed_debits();
            let cp_err = evm.inspector.checkpoint_error;
            (out, debits, cp_err)
        };

        let Ok(mut result_and_state) = exec_out else {
            let _ = host.checkpoint_rollback(top_cp);
            let _ = host.charge(call.gas_limit.saturating_sub(child_gas_charged.get()));
            return EeOutcome {
                status: OutcomeStatus::Revert,
                output: Vec::new(),
                gas_used: call.gas_limit,
            };
        };

        let raw_gas = match &result_and_state.result {
            ExecutionResult::Success { gas, .. }
            | ExecutionResult::Revert { gas, .. }
            | ExecutionResult::Halt { gas, .. } => gas.tx_gas_used(),
        };
        let gas_used = raw_gas.min(call.gas_limit);
        // HostApi::universal_call has already charged the coordinator overlay for
        // child execution. revm includes that same gas in the parent tx total.
        if host
            .charge(gas_used.saturating_sub(child_gas_charged.get()))
            .is_err()
        {
            let _ = host.checkpoint_rollback(top_cp);
            return EeOutcome {
                status: OutcomeStatus::OutOfGas,
                output: Vec::new(),
                gas_used: call.gas_limit,
            };
        }

        if checkpoint_error {
            let _ = host.checkpoint_rollback(top_cp);
            return EeOutcome {
                status: OutcomeStatus::Revert,
                output: Vec::new(),
                gas_used,
            };
        }

        // revm counts every execution as a transaction of its caller. A call
        // from another environment is not one, and the count is a write a
        // static call may not make: every read-only call failed on it.
        if call.depth > 0 {
            if let Some(caller) = result_and_state.state.get_mut(&caller_addr) {
                if caller.info.is_empty_code_hash() {
                    caller.info.nonce = caller.info.nonce.saturating_sub(1);
                }
            }
        }

        match result_and_state.result {
            ExecutionResult::Success { logs, output, .. } => {
                if commit_evm_state(
                    host,
                    &result_and_state.state,
                    &logs,
                    &settled_debits,
                    prepaid,
                )
                .is_err()
                {
                    let _ = host.checkpoint_rollback(top_cp);
                    return EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: Vec::new(),
                        gas_used,
                    };
                }
                if host.checkpoint_commit(top_cp).is_err() {
                    let _ = host.checkpoint_rollback(top_cp);
                    return EeOutcome {
                        status: OutcomeStatus::Revert,
                        output: Vec::new(),
                        gas_used,
                    };
                }
                let out_bytes = match (call.kind, output.address()) {
                    (EeCallKind::Deploy, Some(created)) => created.as_slice().to_vec(),
                    _ => output.into_data().to_vec(),
                };
                EeOutcome {
                    status: OutcomeStatus::Success,
                    output: out_bytes,
                    gas_used,
                }
            }
            ExecutionResult::Revert { output, .. } => {
                let _ = host.checkpoint_rollback(top_cp);
                EeOutcome {
                    status: OutcomeStatus::Revert,
                    output: output.to_vec(),
                    gas_used,
                }
            }
            ExecutionResult::Halt { reason, .. } => {
                let _ = host.checkpoint_rollback(top_cp);
                EeOutcome {
                    status: map_halt_to_status(&reason),
                    output: Vec::new(),
                    gas_used,
                }
            }
        }
    }
}

impl ExecutionEnvironment for EvmWorker {
    fn id(&self) -> EeId {
        EeId::EVM
    }

    fn validate_deploy(&self, code: &[u8]) -> Result<CodeInfo, EeRefusal> {
        if code.is_empty() {
            return Err(EeRefusal {
                code: RefusalCode::InvalidCode,
                message: "EVM deploy initcode cannot be empty".into(),
            });
        }
        if code.len() > MAX_INITCODE_SIZE {
            return Err(EeRefusal {
                code: RefusalCode::TooLarge,
                message: format!(
                    "EVM initcode size {} exceeds EIP-3860 limit {}",
                    code.len(),
                    MAX_INITCODE_SIZE
                ),
            });
        }
        if code.first() == Some(&0xEF) {
            return Err(EeRefusal {
                code: RefusalCode::InvalidCode,
                message: "EIP-3541 forbids 0xEF-prefixed bytecode".into(),
            });
        }
        let code_hash: [u8; 32] = Sha256::digest(code).into();
        Ok(CodeInfo {
            code_hash,
            abi_tag: "evm-osaka".into(),
        })
    }

    fn execute(
        &mut self,
        ctx: &BlockContext,
        call: &EeCall,
        host: &mut dyn HostApi,
    ) -> Result<EeOutcome, EeFault> {
        catch_unwind(AssertUnwindSafe(|| Self::execute_inner(ctx, call, host))).map_err(|payload| {
            let msg = panic_payload_message(&*payload);
            EeFault {
                ee: EeId::EVM,
                panic_digest: panic_digest(EeId::EVM, &msg),
            }
        })
    }

    fn query(
        &self,
        ctx: &BlockContext,
        q: &EeQuery,
        host: &dyn HostRead,
    ) -> Result<Vec<u8>, EeRefusal> {
        if q.target.ee != EeId::EVM {
            return Err(EeRefusal {
                code: RefusalCode::InvalidCode,
                message: "query target EE identity must be EeId::EVM".into(),
            });
        }
        let Some(target_addr) = parse_evm_address(&q.target.id) else {
            return Err(EeRefusal {
                code: RefusalCode::InvalidCode,
                message: "query target must be a 20-byte EVM address".into(),
            });
        };
        if q.input.len() > MAX_PRECOMPILE_BYTES {
            return Err(EeRefusal {
                code: RefusalCode::TooLarge,
                message: format!(
                    "query input size {} exceeds limit {}",
                    q.input.len(),
                    MAX_PRECOMPILE_BYTES
                ),
            });
        }
        let chain_id = if ctx.chain_id == 0 {
            BUDLUM_EVM_CHAIN_ID
        } else {
            ctx.chain_id
        };

        let run_query = || {
            let mut cfg = CfgEnv::new_with_spec(SpecId::OSAKA);
            cfg.chain_id = chain_id;
            cfg.tx_chain_id_check = false;
            cfg.disable_nonce_check = true;
            cfg.disable_balance_check = true;
            cfg.disable_base_fee = true;
            cfg.disable_eip3607 = true;
            cfg.tx_gas_limit_cap = Some(QUERY_GAS_LIMIT);

            let block_env = build_block_env(ctx);
            let tx_env = TxEnv {
                tx_type: 0,
                caller: Address::ZERO,
                gas_limit: QUERY_GAS_LIMIT,
                gas_price: 0,
                kind: TxKind::Call(target_addr),
                value: U256::ZERO,
                data: Bytes::from(q.input.clone()),
                nonce: 0,
                chain_id: Some(chain_id),
                ..TxEnv::default()
            };

            let ro_db = ReadOnlyHostDb::new(host, chain_id);
            let evm_ctx = Context::<BlockEnv, _, _, _, _, _>::new(ro_db, SpecId::OSAKA)
                .with_cfg(cfg)
                .with_block(block_env);
            let mut evm = evm_ctx.build_mainnet_with_inspector(QueryInspector);
            let res = evm.inspect_one_tx(tx_env).map_err(|e| EeRefusal {
                code: RefusalCode::Denied,
                message: format!("EVM query execution error: {e}"),
            })?;

            match res {
                ExecutionResult::Success { output, .. } => Ok(output.into_data().to_vec()),
                ExecutionResult::Revert { output, .. } => Err(EeRefusal {
                    code: RefusalCode::Denied,
                    message: format!("EVM query reverted ({} bytes)", output.len()),
                }),
                ExecutionResult::Halt { reason, .. } => Err(EeRefusal {
                    code: RefusalCode::Denied,
                    message: format!("EVM query halted: {reason:?}"),
                }),
            }
        };

        match catch_unwind(AssertUnwindSafe(run_query)) {
            Ok(outcome) => outcome,
            Err(payload) => Err(EeRefusal {
                code: RefusalCode::Denied,
                message: format!(
                    "EVM query engine panic: {}",
                    panic_payload_message(&*payload)
                ),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::net::UnixListener;
    use std::thread;

    use budlum_uel_abi::mock::MemoryHost;
    use budlum_uel_abi::transport::{serve_connection, EeClient};
    use budlum_uel_abi::{
        BlockContext, BudAmount, EeCall, EeCallKind, EeId, EeIdentity, EeLog, EeQuery,
        ExecutionEnvironment, HostApi, HostError, HostRead, Namespace, OutOfGas, OutcomeStatus,
        UniversalCall, UniversalResult,
    };
    use revm::bytecode::opcode;
    use revm::primitives::{keccak256, Address};

    use crate::abi::{encode_universal_call_input, UNIVERSAL_CALL_PRECOMPILE};
    use crate::db::NS_UEL_ALIAS;
    use crate::{EvmWorker, BUDLUM_EVM_CHAIN_ID};

    /// Minimal two-pass EVM bytecode assembler for test contracts without hardcoded jump offsets.
    #[derive(Default)]
    struct Asm {
        ops: Vec<AsmItem>,
    }

    enum AsmItem {
        Byte(u8),
        Bytes(Vec<u8>),
        Label(&'static str),
        PushLabel(&'static str),
    }

    impl Asm {
        fn op(&mut self, b: u8) -> &mut Self {
            self.ops.push(AsmItem::Byte(b));
            self
        }

        fn push1(&mut self, v: u8) -> &mut Self {
            self.op(opcode::PUSH1).op(v)
        }

        fn push4(&mut self, v: [u8; 4]) -> &mut Self {
            self.op(opcode::PUSH4);
            self.ops.push(AsmItem::Bytes(v.to_vec()));
            self
        }

        fn push20(&mut self, v: [u8; 20]) -> &mut Self {
            self.op(opcode::PUSH20);
            self.ops.push(AsmItem::Bytes(v.to_vec()));
            self
        }

        fn push32(&mut self, v: [u8; 32]) -> &mut Self {
            self.op(opcode::PUSH32);
            self.ops.push(AsmItem::Bytes(v.to_vec()));
            self
        }

        fn label(&mut self, name: &'static str) -> &mut Self {
            self.ops.push(AsmItem::Label(name));
            self
        }

        fn jumpi_to(&mut self, name: &'static str) -> &mut Self {
            self.ops.push(AsmItem::PushLabel(name));
            self.op(opcode::JUMPI)
        }

        fn finish(&self) -> Vec<u8> {
            let mut offsets = BTreeMap::new();
            let mut pos = 0usize;
            for item in &self.ops {
                match item {
                    AsmItem::Byte(_) => pos += 1,
                    AsmItem::Bytes(b) => pos += b.len(),
                    AsmItem::Label(name) => {
                        offsets.insert(*name, pos);
                        pos += 1; // JUMPDEST
                    }
                    AsmItem::PushLabel(_) => pos += 3, // PUSH2 hi lo
                }
            }
            let mut out = Vec::with_capacity(pos);
            for item in &self.ops {
                match item {
                    AsmItem::Byte(b) => out.push(*b),
                    AsmItem::Bytes(b) => out.extend_from_slice(b),
                    AsmItem::Label(_) => out.push(opcode::JUMPDEST),
                    AsmItem::PushLabel(name) => {
                        let Some(&off) = offsets.get(name) else {
                            panic!("missing label {name}");
                        };
                        let Ok(off16) = u16::try_from(off) else {
                            panic!("offset overflow");
                        };
                        out.push(opcode::PUSH2);
                        out.extend_from_slice(&off16.to_be_bytes());
                    }
                }
            }
            out
        }
    }

    fn wrap_initcode(prefix_ops: &[u8], runtime: &[u8]) -> Vec<u8> {
        // prefix_ops + PUSH2(runtime_len) + DUP1 + PUSH2(init_len) + PUSH1(0) + CODECOPY + PUSH1(0) + RETURN + runtime
        let Ok(rt_len) = u16::try_from(runtime.len()) else {
            panic!("runtime too big");
        };
        let init_len = prefix_ops.len() + 13;
        let Ok(init_len16) = u16::try_from(init_len) else {
            panic!("init too big");
        };
        let mut init = Vec::with_capacity(init_len + runtime.len());
        init.extend_from_slice(prefix_ops);
        init.push(opcode::PUSH2);
        init.extend_from_slice(&rt_len.to_be_bytes());
        init.push(opcode::DUP1);
        init.push(opcode::PUSH2);
        init.extend_from_slice(&init_len16.to_be_bytes());
        init.push(opcode::PUSH1);
        init.push(0x00);
        init.push(opcode::CODECOPY);
        init.push(opcode::PUSH1);
        init.push(0x00);
        init.push(opcode::RETURN);
        init.extend_from_slice(runtime);
        init
    }

    /// Build a spec-faithful ERC-20 contract (`totalSupply()`, `balanceOf(address)`,
    /// `transfer(address,uint256)` + `Transfer` `LOG3` event) minting `initial_supply` to `CALLER`.
    ///
    /// Storage layout:
    /// - slot `1`: `totalSupply`
    /// - slot `keccak256(abi.encode(account))`: `balanceOf[account]`
    fn build_erc20_deploy_bytecode(initial_supply: u64) -> Vec<u8> {
        let mut supply_word = [0u8; 32];
        supply_word[24..32].copy_from_slice(&initial_supply.to_be_bytes());

        // Constructor prefix:
        // 1. SSTORE(1, initial_supply)
        // 2. MSTORE(0, CALLER); slot = KECCAK256(0, 32); SSTORE(slot, initial_supply)
        let mut ctor = Asm::default();
        ctor.push32(supply_word)
            .push1(0x01)
            .op(opcode::SSTORE)
            .op(opcode::CALLER)
            .push1(0x00)
            .op(opcode::MSTORE)
            .push32(supply_word)
            .push1(0x20)
            .push1(0x00)
            .op(opcode::KECCAK256)
            .op(opcode::SSTORE);

        let transfer_topic: [u8; 32] = keccak256(b"Transfer(address,address,uint256)").into();
        let addr_mask: [u8; 20] = [0xFF; 20];

        // Runtime dispatcher:
        let mut rt = Asm::default();
        // Extract 4-byte selector: CALLDATALOAD(0) >> 224 (0xE0)
        rt.push1(0x00)
            .op(opcode::CALLDATALOAD)
            .push1(0xE0)
            .op(opcode::SHR);

        // if sel == 0x18160ddd -> totalSupply()
        rt.op(opcode::DUP1)
            .push4([0x18, 0x16, 0x0d, 0xdd])
            .op(opcode::EQ)
            .jumpi_to("total_supply");

        // if sel == 0x70a08231 -> balanceOf(address)
        rt.op(opcode::DUP1)
            .push4([0x70, 0xa0, 0x82, 0x31])
            .op(opcode::EQ)
            .jumpi_to("balance_of");

        // if sel == 0xa9059cbb -> transfer(address,uint256)
        rt.push4([0xa9, 0x05, 0x9c, 0xbb])
            .op(opcode::EQ)
            .jumpi_to("transfer");

        // Fallback: revert(0, 0)
        rt.label("revert_zero")
            .push1(0x00)
            .push1(0x00)
            .op(opcode::REVERT);

        // totalSupply(): return SLOAD(1)
        rt.label("total_supply")
            .op(opcode::POP)
            .push1(0x01)
            .op(opcode::SLOAD)
            .push1(0x00)
            .op(opcode::MSTORE)
            .push1(0x20)
            .push1(0x00)
            .op(opcode::RETURN);

        // balanceOf(address): MSTORE(0, CALLDATALOAD(4) & mask20); RETURN SLOAD(KECCAK256(0, 32))
        rt.label("balance_of")
            .op(opcode::POP)
            .push20(addr_mask)
            .push1(0x04)
            .op(opcode::CALLDATALOAD)
            .op(opcode::AND)
            .push1(0x00)
            .op(opcode::MSTORE)
            .push1(0x20)
            .push1(0x00)
            .op(opcode::KECCAK256)
            .op(opcode::SLOAD)
            .push1(0x00)
            .op(opcode::MSTORE)
            .push1(0x20)
            .push1(0x00)
            .op(opcode::RETURN);

        // transfer(address to, uint256 amount):
        rt.label("transfer")
            // sender_slot = keccak256(CALLER at mem[0..32])
            .op(opcode::CALLER)
            .push1(0x00)
            .op(opcode::MSTORE)
            .push1(0x20)
            .push1(0x00)
            .op(opcode::KECCAK256) // stack: [sender_slot]
            .op(opcode::DUP1)
            .op(opcode::SLOAD) // stack: [sender_bal, sender_slot]
            .push1(0x24)
            .op(opcode::CALLDATALOAD) // stack: [amount, sender_bal, sender_slot]
            .op(opcode::DUP1)
            .op(opcode::DUP3) // stack: [sender_bal, amount, amount, sender_bal, sender_slot]
            .op(opcode::LT) // sender_bal < amount ?
            .jumpi_to("revert_zero")
            // new_sender_bal = sender_bal - amount
            // stack: [amount, sender_bal, sender_slot]
            .op(opcode::DUP1)
            .op(opcode::DUP3) // [sender_bal, amount, amount, sender_bal, sender_slot]
            .op(opcode::SUB) // [new_sender_bal, amount, sender_bal, sender_slot]
            .op(opcode::DUP4) // [sender_slot, new_sender_bal, amount, sender_bal, sender_slot]
            .op(opcode::SSTORE) // stack: [amount, sender_bal, sender_slot]
            // Load `to = CALLDATALOAD(4) & mask20`, compute to_slot = keccak256(to at mem[0..32])
            .push20(addr_mask)
            .push1(0x04)
            .op(opcode::CALLDATALOAD)
            .op(opcode::AND) // stack: [to, amount, sender_bal, sender_slot]
            .op(opcode::DUP1)
            .push1(0x00)
            .op(opcode::MSTORE)
            .push1(0x20)
            .push1(0x00)
            .op(opcode::KECCAK256) // stack: [to_slot, to, amount, sender_bal, sender_slot]
            .op(opcode::DUP1)
            .op(opcode::SLOAD) // stack: [to_bal, to_slot, to, amount, ...]
            .op(opcode::DUP4) // stack: [amount, to_bal, to_slot, to, amount, ...]
            .op(opcode::ADD) // stack: [new_to_bal, to_slot, to, amount, ...]
            .op(opcode::SWAP1)
            .op(opcode::SSTORE) // stack: [to, amount, sender_bal, sender_slot]
            // Emit Transfer(CALLER, to, amount): mem[0..32] = amount
            .op(opcode::DUP2)
            .push1(0x00)
            .op(opcode::MSTORE) // stack: [to, amount, ...]
            .op(opcode::CALLER) // stack: [CALLER, to, amount, ...]
            .push32(transfer_topic) // stack: [topic0, CALLER, to, amount, ...]
            .push1(0x20)
            .push1(0x00)
            .op(opcode::LOG3) // pops 2 + 3 = 5 -> stack: [amount, sender_bal, sender_slot]
            // Return bool true (1 at mem[0..32])
            .push1(0x01)
            .push1(0x00)
            .op(opcode::MSTORE)
            .push1(0x20)
            .push1(0x00)
            .op(opcode::RETURN);

        let ctor_bytes = ctor.finish();
        let rt_bytes = rt.finish();
        wrap_initcode(&ctor_bytes, &rt_bytes)
    }

    fn encode_balance_of(addr: [u8; 20]) -> Vec<u8> {
        let mut out = vec![0u8; 36];
        out[..4].copy_from_slice(&[0x70, 0xa0, 0x82, 0x31]);
        out[16..36].copy_from_slice(&addr);
        out
    }

    fn encode_transfer(to: [u8; 20], amount: u64) -> Vec<u8> {
        let mut out = vec![0u8; 68];
        out[..4].copy_from_slice(&[0xa9, 0x05, 0x9c, 0xbb]);
        out[16..36].copy_from_slice(&to);
        out[60..68].copy_from_slice(&amount.to_be_bytes());
        out
    }

    fn run_erc20_scenario() -> MemoryHost {
        let mut host = MemoryHost::new(50_000_000);
        let deployer = EeIdentity {
            ee: EeId::EVM,
            id: vec![0x11; 20],
        };
        let alice = [0x22u8; 20];
        host.balances
            .insert(deployer.clone(), 10_000_000_000_000_000_000);

        let ctx = BlockContext {
            chain_id: BUDLUM_EVM_CHAIN_ID,
            height: 100,
            timestamp_ms: 1_762_000_000_000,
        };
        let mut worker = EvmWorker;
        let initcode = build_erc20_deploy_bytecode(1_000_000);
        let Ok(info) = worker.validate_deploy(&initcode) else {
            panic!("validate_deploy failed");
        };
        assert_eq!(info.abi_tag, "evm-osaka");

        let deploy_call = EeCall {
            kind: EeCallKind::Deploy,
            caller: deployer.clone(),
            target: EeIdentity {
                ee: EeId::EVM,
                id: vec![0u8; 20],
            },
            value: BudAmount(0),
            input: initcode,
            gas_limit: 2_000_000,
            depth: 0,
            tx_hash: [0x01; 32],
        };
        let Ok(deploy_res) = worker.execute(&ctx, &deploy_call, &mut host) else {
            panic!("deploy faulted");
        };
        assert_eq!(deploy_res.status, budlum_uel_abi::OutcomeStatus::Success);
        assert_eq!(deploy_res.output.len(), 20);
        let token_id = EeIdentity {
            ee: EeId::EVM,
            id: deploy_res.output,
        };

        // Query initial supply & deployer balance.
        let Ok(supply_raw) = worker.query(
            &ctx,
            &EeQuery {
                target: token_id.clone(),
                input: vec![0x18, 0x16, 0x0d, 0xdd],
            },
            &host,
        ) else {
            panic!("totalSupply query failed");
        };
        assert_eq!(
            u64::from_be_bytes(supply_raw[24..32].try_into().unwrap_or([0; 8])),
            1_000_000
        );

        // Transfer 250_000 to Alice.
        let transfer_call = EeCall {
            kind: EeCallKind::Call,
            caller: deployer,
            target: token_id.clone(),
            value: BudAmount(0),
            input: encode_transfer(alice, 250_000),
            gas_limit: 500_000,
            depth: 0,
            tx_hash: [0x02; 32],
        };
        let Ok(tx_res) = worker.execute(&ctx, &transfer_call, &mut host) else {
            panic!("transfer faulted");
        };
        assert_eq!(tx_res.status, budlum_uel_abi::OutcomeStatus::Success);
        assert_eq!(tx_res.output.len(), 32);
        assert_eq!(tx_res.output[31], 1);
        assert_eq!(host.logs.len(), 1);
        assert_eq!(host.logs[0].topics.len(), 3);

        // Verify post-transfer balances via read-only `query`.
        let Ok(dep_bal) = worker.query(
            &ctx,
            &EeQuery {
                target: token_id.clone(),
                input: encode_balance_of([0x11; 20]),
            },
            &host,
        ) else {
            panic!("deployer balanceOf failed");
        };
        let Ok(alice_bal) = worker.query(
            &ctx,
            &EeQuery {
                target: token_id,
                input: encode_balance_of(alice),
            },
            &host,
        ) else {
            panic!("alice balanceOf failed");
        };
        assert_eq!(
            u64::from_be_bytes(dep_bal[24..32].try_into().unwrap_or([0; 8])),
            750_000
        );
        assert_eq!(
            u64::from_be_bytes(alice_bal[24..32].try_into().unwrap_or([0; 8])),
            250_000
        );

        host
    }

    #[test]
    fn erc20_deploy_transfer_and_deterministic_state() {
        let run1 = run_erc20_scenario();
        let run2 = run_erc20_scenario();
        assert_eq!(run1.state, run2.state);
        assert_eq!(run1.gas_charged, run2.gas_charged);
        assert_eq!(run1.logs, run2.logs);
    }

    /// The host moves the value of a call before the worker runs. The worker
    /// moved it again, so a caller paid twice, and a deploy landed at another
    /// address than the one its value and its receipt name.
    #[test]
    fn the_value_of_a_call_is_paid_once_and_a_deploy_lands_where_it_was_sent() {
        let id = |byte: u8| EeIdentity {
            ee: EeId::EVM,
            id: vec![byte; 20],
        };
        let (payer, contract, friend) = (id(0x51), id(0x52), id(0x53));
        let ctx = BlockContext {
            chain_id: BUDLUM_EVM_CHAIN_ID,
            height: 9,
            timestamp_ms: 1_762_000_000_000,
        };
        let held =
            |host: &MemoryHost, who: &EeIdentity| host.balances.get(who).copied().unwrap_or(0);
        // What the coordinator does: move the value, run, undo on failure.
        let send = |host: &mut MemoryHost, kind, target: &EeIdentity, attos, input| {
            let before = host.checkpoint_begin().unwrap();
            host.bud_transfer(&payer, target, attos).unwrap();
            let call = EeCall {
                kind,
                caller: payer.clone(),
                target: target.clone(),
                value: BudAmount(attos),
                input,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x51; 32],
            };
            let out = EvmWorker.execute(&ctx, &call, host).unwrap();
            if out.status == OutcomeStatus::Success {
                host.checkpoint_commit(before).unwrap();
            } else {
                host.checkpoint_rollback(before).unwrap();
            }
            out
        };
        let mut host = MemoryHost::new(50_000_000);
        host.balances.insert(payer.clone(), 1_000);

        // Sends 5 on to a friend, then returns CALLVALUE and SELFBALANCE.
        let mut code = Asm::default();
        for _ in 0..4 {
            code.push1(0);
        }
        code.push1(5)
            .push20([0x53; 20])
            .op(opcode::GAS)
            .op(opcode::CALL)
            .op(opcode::POP)
            .op(opcode::CALLVALUE)
            .push1(0)
            .op(opcode::MSTORE)
            .op(opcode::SELFBALANCE)
            .push1(0x20)
            .op(opcode::MSTORE)
            .push1(0x40)
            .push1(0)
            .op(opcode::RETURN);
        let init = wrap_initcode(&[], &code.finish());
        let out = send(&mut host, EeCallKind::Deploy, &contract, 100, init.clone());
        assert_eq!(out.status, OutcomeStatus::Success);
        assert_eq!(
            out.output, contract.id,
            "the contract is where the call said"
        );
        assert_eq!((held(&host, &payer), held(&host, &contract)), (900, 100));

        let out = send(&mut host, EeCallKind::Call, &contract, 40, Vec::new());
        assert_eq!(out.status, OutcomeStatus::Success);
        assert_eq!((out.output[31], out.output[63]), (40, 135));
        assert_eq!(
            [&payer, &contract, &friend].map(|who| held(&host, who)),
            [860, 135, 5]
        );

        // The whole balance: the payer has nothing left once the host moved it.
        let out = send(&mut host, EeCallKind::Call, &friend, 860, Vec::new());
        assert_eq!(out.status, OutcomeStatus::Success);
        assert_eq!((held(&host, &payer), held(&host, &friend)), (0, 865));

        // An occupied address is refused, and the value goes back.
        host.balances.insert(payer.clone(), 10);
        let out = send(&mut host, EeCallKind::Deploy, &contract, 10, init);
        assert_ne!(out.status, OutcomeStatus::Success);
        assert_eq!((held(&host, &payer), held(&host, &contract)), (10, 135));
    }

    #[test]
    fn create_and_create2_refuse_pq_alias_collision() {
        let mut host = MemoryHost::new(10_000_000);
        let caller_raw = [0x33u8; 20];
        let caller = EeIdentity {
            ee: EeId::EVM,
            id: caller_raw.to_vec(),
        };
        host.balances
            .insert(caller.clone(), 1_000_000_000_000_000_000);

        // Compute the CREATE address that caller (nonce 0) would deploy to and pre-register PQ alias!
        let predicted = Address::from(caller_raw).create(0);
        let Ok(ns_alias) = Namespace::new(NS_UEL_ALIAS) else {
            panic!("bad ns");
        };
        let mut alias_key = vec![EeId::EVM.0];
        alias_key.extend_from_slice(predicted.as_slice());
        let _ = host.write(&ns_alias, &alias_key, Some(&[0xAA; 32]));

        let ctx = BlockContext {
            chain_id: BUDLUM_EVM_CHAIN_ID,
            height: 10,
            timestamp_ms: 1_762_000_000_000,
        };
        let mut worker = EvmWorker;
        let deploy = EeCall {
            kind: EeCallKind::Deploy,
            caller,
            target: EeIdentity {
                ee: EeId::EVM,
                id: vec![0u8; 20],
            },
            value: BudAmount(0),
            input: build_erc20_deploy_bytecode(100),
            gas_limit: 500_000,
            depth: 0,
            tx_hash: [0x09; 32],
        };
        let Ok(res) = worker.execute(&ctx, &deploy, &mut host) else {
            panic!("faulted");
        };
        assert_ne!(res.status, OutcomeStatus::Success);
    }

    #[test]
    fn evm_universal_child_gas_is_charged_once() {
        for child_success in [true, false] {
            let mut host = MemoryHost::new(200_000).with_universal_handler(Box::new(move |_| {
                Ok(UniversalResult {
                    success: child_success,
                    output: Vec::new(),
                    gas_used: 1_200,
                })
            }));
            let call = EeCall {
                kind: EeCallKind::Call,
                caller: EeIdentity {
                    ee: EeId::EVM,
                    id: vec![0x44; 20],
                },
                target: EeIdentity {
                    ee: EeId::EVM,
                    id: UNIVERSAL_CALL_PRECOMPILE.as_slice().to_vec(),
                },
                value: BudAmount(0),
                input: encode_universal_call_input(EeId::WASM.0, b"contract", b"ping", 0, 50_000),
                gas_limit: 100_000,
                depth: 0,
                tx_hash: [0x57; 32],
            };
            let ctx = BlockContext {
                chain_id: BUDLUM_EVM_CHAIN_ID,
                height: 55,
                timestamp_ms: 1_762_000_000_000,
            };
            let mut worker = EvmWorker;
            let Ok(outcome) = worker.execute(&ctx, &call, &mut host) else {
                panic!("EVM must not fault");
            };
            assert_eq!(outcome.status, OutcomeStatus::Success);
            assert_eq!(outcome.output.get(31) == Some(&1), child_success);
            assert_eq!(host.universal_calls.len(), 1);
            assert_eq!(
                host.gas_charged, outcome.gas_used,
                "child gas must not be charged twice"
            );
        }
    }

    #[test]
    fn universal_call_precompile_b001_dispatches() {
        let mut host = MemoryHost::new(5_000_000).with_universal_handler(Box::new(|call| {
            let mut echoed = b"echo:".to_vec();
            echoed.extend_from_slice(&call.input);
            Ok(UniversalResult {
                success: true,
                output: echoed,
                gas_used: 1_200,
            })
        }));
        let caller = EeIdentity {
            ee: EeId::EVM,
            id: vec![0x44; 20],
        };
        host.balances.insert(caller.clone(), 1_000_000_000);

        let payload =
            encode_universal_call_input(EeId::WASM.0, b"cosmos1contract", b"ping", 0, 50_000);
        let ctx = BlockContext {
            chain_id: BUDLUM_EVM_CHAIN_ID,
            height: 55,
            timestamp_ms: 1_762_000_000_000,
        };
        let mut worker = EvmWorker;
        let call = EeCall {
            kind: EeCallKind::Call,
            caller,
            target: EeIdentity {
                ee: EeId::EVM,
                id: UNIVERSAL_CALL_PRECOMPILE.as_slice().to_vec(),
            },
            value: BudAmount(0),
            input: payload,
            gas_limit: 200_000,
            depth: 0,
            tx_hash: [0x55; 32],
        };
        let Ok(res) = worker.execute(&ctx, &call, &mut host) else {
            panic!("precompile call faulted");
        };
        assert_eq!(res.status, OutcomeStatus::Success);
        assert_eq!(host.universal_calls.len(), 1);
        assert_eq!(host.universal_calls[0].to_ee, EeId::WASM);
        assert_eq!(host.universal_calls[0].input, b"ping");
        // ABI return: word0 = 1 (ok), word1 = 64, word2 = 9 ("echo:ping")
        assert_eq!(res.output[31], 1);
        assert_eq!(&res.output[96..105], b"echo:ping");
        // Verify UniversalCallExecuted(uint8,bytes,bool) log was emitted by 0x...B001
        assert_eq!(host.logs.len(), 1);
        assert_eq!(
            host.logs[0].emitter.id.as_slice(),
            UNIVERSAL_CALL_PRECOMPILE.as_slice()
        );
        assert_eq!(
            host.logs[0].topics[0].as_slice(),
            crate::precompile_universal::UNIVERSAL_CALL_EXECUTED_TOPIC0.as_slice()
        );
    }

    /// A sub-call that was paid, sent the money on to another environment and
    /// then failed. revm takes the payment back before the debit is given
    /// back, so the balance is below zero in between. The refund stopped at
    /// the largest number instead of coming round, the callee held it all, and
    /// a caller that had caught the failure lost its whole transaction.
    #[test]
    fn a_caught_failure_after_forwarding_received_value_leaves_the_balances() {
        use revm::primitives::U256;
        let id = |byte: u8| EeIdentity {
            ee: EeId::EVM,
            id: vec![byte; 20],
        };
        let (payer, router, forwarder) = (id(0x61), id(0x62), id(0x63));
        let mut host = MemoryHost::new(50_000_000);
        host.balances.insert(payer.clone(), 1_000);
        let ctx = BlockContext {
            chain_id: BUDLUM_EVM_CHAIN_ID,
            height: 9,
            timestamp_ms: 1_762_000_000_000,
        };

        // Passes its input on to `to` with `value`.
        let pass_on = |to: [u8; 20], value: u8| {
            let mut code = Asm::default();
            code.op(opcode::CALLDATASIZE)
                .push1(0)
                .push1(0)
                .op(opcode::CALLDATACOPY)
                .push1(0)
                .push1(0)
                .op(opcode::CALLDATASIZE)
                .push1(0)
                .push1(value)
                .push20(to)
                .op(opcode::GAS)
                .op(opcode::CALL);
            code
        };
        let mut forward = pass_on(UNIVERSAL_CALL_PRECOMPILE.into_array(), 0);
        forward.push1(0).push1(0).op(opcode::REVERT);
        // Returns whether the sub-call held, and what each of the two holds.
        let mut route = pass_on([0x63; 20], 5);
        route
            .push1(0)
            .op(opcode::MSTORE)
            .op(opcode::SELFBALANCE)
            .push1(0x20)
            .op(opcode::MSTORE)
            .push20([0x63; 20])
            .op(opcode::BALANCE)
            .push1(0x40)
            .op(opcode::MSTORE)
            .push1(0x60)
            .push1(0)
            .op(opcode::RETURN);

        let mut send = |kind, target: &EeIdentity, attos, input| {
            host.bud_transfer(&payer, target, attos).unwrap();
            let call = EeCall {
                kind,
                caller: payer.clone(),
                target: target.clone(),
                value: BudAmount(attos),
                input,
                gas_limit: 900_000,
                depth: 0,
                tx_hash: [0x61; 32],
            };
            EvmWorker.execute(&ctx, &call, &mut host).unwrap()
        };
        for (target, code) in [(&router, &route), (&forwarder, &forward)] {
            let out = send(
                EeCallKind::Deploy,
                target,
                0,
                wrap_initcode(&[], &code.finish()),
            );
            assert_eq!(out.status, OutcomeStatus::Success);
        }
        let input = encode_universal_call_input(EeId::WASM.0, b"cosmos1contract", b"x", 5, 50_000);
        let out = send(EeCallKind::Call, &router, 5, input);
        assert_eq!(out.status, OutcomeStatus::Success);
        let word = |at: usize| U256::from_be_slice(&out.output[at..at + 32]);
        assert_eq!(word(0), U256::ZERO, "the sub-call failed");
        assert_eq!(word(32), U256::from(5), "the router has its money back");
        assert_eq!(word(64), U256::ZERO, "the forwarder holds none of it");
        assert_eq!(host.universal_calls.len(), 1, "the money was sent on");
        assert_eq!(host.balances.get(&router).copied(), Some(5));
        assert_eq!(host.balances.get(&payer).copied(), Some(995));
    }

    #[test]
    fn unix_socket_worker_roundtrip() {
        let sock_path = std::env::temp_dir().join(format!(
            "budlum-ee-evm-test-{}-{:?}.sock",
            std::process::id(),
            thread::current().id()
        ));
        let _ = std::fs::remove_file(&sock_path);
        let Ok(listener) = UnixListener::bind(&sock_path) else {
            panic!("bind failed");
        };
        let srv = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let mut worker = EvmWorker;
                let _ = serve_connection(stream, &mut worker);
            }
        });

        let mut client = EeClient::new(&sock_path, EeId::EVM);
        let initcode = build_erc20_deploy_bytecode(42);
        let Ok(Ok(code_info)) = client.validate_deploy(&initcode) else {
            panic!("ipc validate_deploy failed");
        };
        assert_eq!(code_info.abi_tag, "evm-osaka");
        drop(client);
        let _ = srv.join();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn uol_precompile_b002_payment_expiry_and_revert_checkpoint_rollback() {
        let mut host = MemoryHost::new(10_000_000);
        let caller_raw = [0x11u8; 20];
        let taker_raw = [0x22u8; 20];
        let caller = EeIdentity {
            ee: EeId::EVM,
            id: caller_raw.to_vec(),
        };
        let taker = EeIdentity {
            ee: EeId::EVM,
            id: taker_raw.to_vec(),
        };
        host.balances.insert(caller.clone(), 10_000_000);
        host.balances.insert(taker.clone(), 5_000);

        let class_id = [0xAAu8; 32];
        let asset_id = [0xBBu8; 32];
        let Ok(ns_assets) = Namespace::new(crate::abi::NS_UEL_ASSETS) else {
            panic!("bad ns");
        };
        let mut hk = b"uol:holder:".to_vec();
        hk.extend_from_slice(&asset_id);
        let _ = host.write(&ns_assets, &hk, Some(&caller_raw));

        // Deploy a contract that calls 0x...B002 transfer() and then reverts.
        let mut rt = Asm::default();
        rt.op(opcode::CALLDATASIZE)
            .push1(0x00)
            .push1(0x00)
            .op(opcode::CALLDATACOPY)
            .push1(0x00)
            .push1(0x00)
            .op(opcode::CALLDATASIZE)
            .push1(0x00)
            .push1(0x00)
            .push20(crate::abi::UOL_PRECOMPILE.into_array())
            .op(opcode::GAS)
            .op(opcode::CALL)
            .op(opcode::POP)
            .push1(0x00)
            .push1(0x00)
            .op(opcode::REVERT);
        let initcode = wrap_initcode(&[], &rt.finish());

        let ctx = BlockContext {
            chain_id: BUDLUM_EVM_CHAIN_ID,
            height: 20,
            timestamp_ms: 1_762_000_000_000,
        };
        let mut worker = EvmWorker;
        let Ok(dep) = worker.execute(
            &ctx,
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: caller.clone(),
                target: EeIdentity {
                    ee: EeId::EVM,
                    id: vec![0u8; 20],
                },
                value: BudAmount(0),
                input: initcode,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x61; 32],
            },
            &mut host,
        ) else {
            panic!("deploy faulted");
        };
        assert_eq!(dep.status, OutcomeStatus::Success);
        let contract20 = dep.output;
        let mut contract_hk = b"uol:holder:".to_vec();
        let contract_asset = [0xCCu8; 32];
        contract_hk.extend_from_slice(&contract_asset);
        let _ = host.write(&ns_assets, &contract_hk, Some(&contract20));

        // Call contract with 0x...B002 transfer(class_id, contract_asset, taker_raw, 0).
        let mut xfer_cd = Vec::from(crate::abi::uol_selector(
            "transfer(bytes32,bytes32,bytes,uint128)",
        ));
        xfer_cd.extend_from_slice(&class_id);
        xfer_cd.extend_from_slice(&contract_asset);
        let mut off = [0u8; 32];
        off[31] = 128;
        xfer_cd.extend_from_slice(&off);
        xfer_cd.extend_from_slice(&[0u8; 32]);
        let mut tlen = [0u8; 32];
        tlen[31] = 20;
        xfer_cd.extend_from_slice(&tlen);
        let mut tpad = [0u8; 32];
        tpad[..20].copy_from_slice(&taker_raw);
        xfer_cd.extend_from_slice(&tpad);

        let Ok(rev_res) = worker.execute(
            &ctx,
            &EeCall {
                kind: EeCallKind::Call,
                caller: caller.clone(),
                target: EeIdentity {
                    ee: EeId::EVM,
                    id: contract20.clone(),
                },
                value: BudAmount(0),
                input: xfer_cd,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x62; 32],
            },
            &mut host,
        ) else {
            panic!("call faulted");
        };
        assert_eq!(rev_res.status, OutcomeStatus::Revert);
        assert_eq!(
            host.read(&ns_assets, &contract_hk).ok().flatten(),
            Some(contract20),
            "reverted EVM call must roll back 0x...B002 asset transfer via checkpoint"
        );

        // Create native-payment offer: 1_000 attoBUD, expiry height 50.
        let mut offer_cd = Vec::from(crate::abi::uol_selector(
            "offer(bytes32,bytes32,bytes,bytes,uint128,uint64)",
        ));
        offer_cd.extend_from_slice(&class_id);
        offer_cd.extend_from_slice(&asset_id);
        let mut w_off1 = [0u8; 32];
        w_off1[24..32].copy_from_slice(&192u64.to_be_bytes());
        offer_cd.extend_from_slice(&w_off1);
        let mut w_off2 = [0u8; 32];
        w_off2[24..32].copy_from_slice(&256u64.to_be_bytes());
        offer_cd.extend_from_slice(&w_off2);
        offer_cd.extend_from_slice(&[0u8; 32]);
        let mut w_exp = [0u8; 32];
        w_exp[24..32].copy_from_slice(&50u64.to_be_bytes());
        offer_cd.extend_from_slice(&w_exp);
        offer_cd.extend_from_slice(&tlen);
        offer_cd.extend_from_slice(&tpad);
        let mut plen = [0u8; 32];
        plen[31] = 16;
        offer_cd.extend_from_slice(&plen);
        let mut ppad = [0u8; 32];
        ppad[..16].copy_from_slice(&1_000u128.to_le_bytes());
        offer_cd.extend_from_slice(&ppad);

        let Ok(offer_res) = worker.execute(
            &ctx,
            &EeCall {
                kind: EeCallKind::Call,
                caller: caller.clone(),
                target: EeIdentity {
                    ee: EeId::EVM,
                    id: crate::abi::UOL_PRECOMPILE.as_slice().to_vec(),
                },
                value: BudAmount(0),
                input: offer_cd,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x63; 32],
            },
            &mut host,
        ) else {
            panic!("offer faulted");
        };
        assert_eq!(offer_res.status, OutcomeStatus::Success);
        assert_eq!(offer_res.output.len(), 32);

        let mut accept_cd = Vec::from(crate::abi::uol_selector("accept(bytes32)"));
        accept_cd.extend_from_slice(&offer_res.output);

        // Expired offer reverts cleanly.
        let expired_ctx = BlockContext {
            chain_id: BUDLUM_EVM_CHAIN_ID,
            height: 51,
            timestamp_ms: 1_762_000_000_000,
        };
        let Ok(exp_res) = worker.execute(
            &expired_ctx,
            &EeCall {
                kind: EeCallKind::Call,
                caller: taker.clone(),
                target: EeIdentity {
                    ee: EeId::EVM,
                    id: crate::abi::UOL_PRECOMPILE.as_slice().to_vec(),
                },
                value: BudAmount(0),
                input: accept_cd.clone(),
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x64; 32],
            },
            &mut host,
        ) else {
            panic!("expired accept faulted");
        };
        assert_eq!(exp_res.status, OutcomeStatus::Revert);

        // Live accept settles 1_000 attoBUD payment and transfers the asset.
        let Ok(acc_res) = worker.execute(
            &ctx,
            &EeCall {
                kind: EeCallKind::Call,
                caller: taker.clone(),
                target: EeIdentity {
                    ee: EeId::EVM,
                    id: crate::abi::UOL_PRECOMPILE.as_slice().to_vec(),
                },
                value: BudAmount(0),
                input: accept_cd,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x65; 32],
            },
            &mut host,
        ) else {
            panic!("accept faulted");
        };
        assert_eq!(acc_res.status, OutcomeStatus::Success);
        assert_eq!(host.balances.get(&taker).copied(), Some(4_000));
        assert_eq!(host.balances.get(&caller).copied(), Some(10_001_000));
        assert_eq!(
            host.read(&ns_assets, &hk).ok().flatten(),
            Some(taker_raw.to_vec())
        );
    }

    #[test]
    fn evmee04_inspector_checkpoint_fail_closed_ee_identity_and_query_bounds() {
        use budlum_uel_abi::RefusalCode;

        // 1. Failing host checkpoint_rollback on a reverting sub-call caught by the parent
        //    contract MUST force the entire transaction to fail closed (Revert), NEVER Success!
        struct FailNestedRollbackHost {
            inner: MemoryHost,
            nested_rollback_failed: bool,
        }
        impl HostRead for FailNestedRollbackHost {
            fn read(&self, ns: &Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, HostError> {
                self.inner.read(ns, key)
            }
            fn bud_balance(&self, who: &EeIdentity) -> Result<BudAmount, HostError> {
                self.inner.bud_balance(who)
            }
        }
        impl HostApi for FailNestedRollbackHost {
            fn write(
                &mut self,
                ns: &Namespace,
                key: &[u8],
                value: Option<&[u8]>,
            ) -> Result<(), HostError> {
                self.inner.write(ns, key, value)
            }
            fn universal_call(
                &mut self,
                call: UniversalCall,
            ) -> Result<UniversalResult, HostError> {
                self.inner.universal_call(call)
            }
            fn emit_log(&mut self, log: EeLog) -> Result<(), HostError> {
                self.inner.emit_log(log)
            }
            fn charge(&mut self, bgu: u64) -> Result<(), OutOfGas> {
                self.inner.charge(bgu)
            }
            fn bud_transfer(
                &mut self,
                from: &EeIdentity,
                to: &EeIdentity,
                attos: u128,
            ) -> Result<(), HostError> {
                self.inner.bud_transfer(from, to, attos)
            }
            fn checkpoint_begin(&mut self) -> Result<u64, HostError> {
                self.inner.checkpoint_begin()
            }
            fn checkpoint_commit(&mut self, id: u64) -> Result<(), HostError> {
                self.inner.checkpoint_commit(id)
            }
            fn checkpoint_rollback(&mut self, id: u64) -> Result<(), HostError> {
                if id >= 3 {
                    self.nested_rollback_failed = true;
                    // Simulate a host rollback error that leaves the checkpoint
                    // slot popped without rolling back, so outer commits succeed
                    // unless the inspector tracks the failure and fails closed.
                    let _ = self.inner.checkpoint_commit(id);
                    return Err(HostError::Invalid(
                        "injected nested rollback failure".into(),
                    ));
                }
                self.inner.checkpoint_rollback(id)
            }
        }

        let mut base_host = MemoryHost::new(10_000_000);
        let deployer = EeIdentity {
            ee: EeId::EVM,
            id: vec![0x55; 20],
        };
        base_host.balances.insert(deployer.clone(), 10_000_000);
        let ctx = BlockContext {
            chain_id: BUDLUM_EVM_CHAIN_ID,
            height: 40,
            timestamp_ms: 1_762_000_000_000,
        };
        let mut worker = EvmWorker;

        // Deploy child contract that always reverts: PUSH1 0 PUSH1 0 REVERT
        let child_init = wrap_initcode(
            &[],
            &[opcode::PUSH1, 0x00, opcode::PUSH1, 0x00, opcode::REVERT],
        );
        let Ok(child_dep) = worker.execute(
            &ctx,
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: deployer.clone(),
                target: EeIdentity {
                    ee: EeId::EVM,
                    id: vec![0u8; 20],
                },
                value: BudAmount(0),
                input: child_init,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x71; 32],
            },
            &mut base_host,
        ) else {
            panic!("child deploy faulted");
        };
        assert_eq!(child_dep.status, OutcomeStatus::Success);
        let child_addr: [u8; 20] = child_dep.output.as_slice().try_into().unwrap_or([0; 20]);

        // Deploy parent contract that CALLs child, ignores child's revert (POP), and returns cleanly!
        let mut parent_rt = Asm::default();
        parent_rt
            .push1(0x00)
            .push1(0x00)
            .push1(0x00)
            .push1(0x00)
            .push1(0x00)
            .push20(child_addr)
            .op(opcode::GAS)
            .op(opcode::CALL)
            .op(opcode::POP)
            .op(opcode::STOP);
        let parent_init = wrap_initcode(&[], &parent_rt.finish());
        let Ok(parent_dep) = worker.execute(
            &ctx,
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: deployer.clone(),
                target: EeIdentity {
                    ee: EeId::EVM,
                    id: vec![0u8; 20],
                },
                value: BudAmount(0),
                input: parent_init,
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x72; 32],
            },
            &mut base_host,
        ) else {
            panic!("parent deploy faulted");
        };
        assert_eq!(parent_dep.status, OutcomeStatus::Success);

        let mut faulty_host = FailNestedRollbackHost {
            inner: base_host,
            nested_rollback_failed: false,
        };
        let Ok(call_res) = worker.execute(
            &ctx,
            &EeCall {
                kind: EeCallKind::Call,
                caller: deployer.clone(),
                target: EeIdentity {
                    ee: EeId::EVM,
                    id: parent_dep.output.clone(),
                },
                value: BudAmount(0),
                input: Vec::new(),
                gas_limit: 500_000,
                depth: 0,
                tx_hash: [0x73; 32],
            },
            &mut faulty_host,
        ) else {
            panic!("parent call faulted");
        };
        assert!(
            faulty_host.nested_rollback_failed,
            "test fixture must trigger nested checkpoint_rollback failure"
        );
        assert_eq!(
            call_res.status,
            OutcomeStatus::Revert,
            "failed host checkpoint_rollback must fail closed with Revert, never commit Success"
        );

        // 2. Foreign EE identity in caller/target/query must be rejected.
        let wasm_spoof = EeIdentity {
            ee: EeId::WASM,
            id: vec![0x55; 20],
        };
        let Ok(bad_caller) = worker.execute(
            &ctx,
            &EeCall {
                kind: EeCallKind::Call,
                caller: wasm_spoof.clone(),
                target: EeIdentity {
                    ee: EeId::EVM,
                    id: parent_dep.output.clone(),
                },
                value: BudAmount(0),
                input: Vec::new(),
                gas_limit: 100_000,
                depth: 0,
                tx_hash: [0x74; 32],
            },
            &mut faulty_host.inner,
        ) else {
            panic!("bad caller faulted");
        };
        assert_eq!(
            bad_caller.status,
            OutcomeStatus::Revert,
            "non-EVM caller EE identity must be refused"
        );
        assert_eq!(bad_caller.gas_used, 0);

        let Ok(bad_target) = worker.execute(
            &ctx,
            &EeCall {
                kind: EeCallKind::Call,
                caller: deployer.clone(),
                target: wasm_spoof.clone(),
                value: BudAmount(0),
                input: Vec::new(),
                gas_limit: 100_000,
                depth: 0,
                tx_hash: [0x75; 32],
            },
            &mut faulty_host.inner,
        ) else {
            panic!("bad target faulted");
        };
        assert_eq!(
            bad_target.status,
            OutcomeStatus::Revert,
            "non-EVM target EE identity must be refused"
        );
        assert_eq!(bad_target.gas_used, 0);

        let q_spoof = worker.query(
            &ctx,
            &EeQuery {
                target: wasm_spoof,
                input: Vec::new(),
            },
            &faulty_host.inner,
        );
        assert!(
            matches!(
                q_spoof,
                Err(ref e) if e.code == RefusalCode::InvalidCode
            ),
            "query with non-EVM target EE identity must be refused"
        );

        // 3. Oversized query input must be refused with RefusalCode::TooLarge.
        let q_huge = worker.query(
            &ctx,
            &EeQuery {
                target: EeIdentity {
                    ee: EeId::EVM,
                    id: parent_dep.output,
                },
                input: vec![0u8; crate::abi::MAX_PRECOMPILE_BYTES + 1],
            },
            &faulty_host.inner,
        );
        assert!(
            matches!(
                q_huge,
                Err(ref e) if e.code == RefusalCode::TooLarge
            ),
            "oversized query input must be refused with TooLarge"
        );

        // 4. Deploy with 0xEF-prefixed initcode must be refused as InvalidCode (EIP-3541 parity).
        let Ok(ef_dep) = worker.execute(
            &ctx,
            &EeCall {
                kind: EeCallKind::Deploy,
                caller: deployer,
                target: EeIdentity {
                    ee: EeId::EVM,
                    id: vec![0u8; 20],
                },
                value: BudAmount(0),
                input: vec![0xEF, 0x00, 0x01],
                gas_limit: 100_000,
                depth: 0,
                tx_hash: [0x76; 32],
            },
            &mut faulty_host.inner,
        ) else {
            panic!("ef deploy faulted");
        };
        assert_eq!(
            ef_dep.status,
            OutcomeStatus::InvalidCode,
            "0xEF initcode deploy must return InvalidCode"
        );
    }

    /// A host in a static frame: it reads and refuses every change.
    struct StaticHost(MemoryHost);

    impl HostRead for StaticHost {
        fn read(&self, ns: &Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, HostError> {
            self.0.read(ns, key)
        }
        fn bud_balance(&self, who: &EeIdentity) -> Result<BudAmount, HostError> {
            self.0.bud_balance(who)
        }
    }

    impl HostApi for StaticHost {
        fn write(&mut self, _: &Namespace, _: &[u8], _: Option<&[u8]>) -> Result<(), HostError> {
            Err(HostError::Denied(String::from("static")))
        }
        fn universal_call(&mut self, call: UniversalCall) -> Result<UniversalResult, HostError> {
            self.0.universal_call(call)
        }
        fn emit_log(&mut self, _: EeLog) -> Result<(), HostError> {
            Err(HostError::Denied(String::from("static")))
        }
        fn charge(&mut self, bgu: u64) -> Result<(), OutOfGas> {
            self.0.charge(bgu)
        }
        fn bud_transfer(
            &mut self,
            _: &EeIdentity,
            _: &EeIdentity,
            _: u128,
        ) -> Result<(), HostError> {
            Err(HostError::Denied(String::from("static")))
        }
        fn checkpoint_begin(&mut self) -> Result<u64, HostError> {
            self.0.checkpoint_begin()
        }
        fn checkpoint_commit(&mut self, id: u64) -> Result<(), HostError> {
            self.0.checkpoint_commit(id)
        }
        fn checkpoint_rollback(&mut self, id: u64) -> Result<(), HostError> {
            self.0.checkpoint_rollback(id)
        }
    }

    /// Every static call into this worker reverted: the count of the caller's
    /// transactions was written back even when the contract only read.
    #[test]
    fn a_static_call_from_another_environment_can_read_and_not_write() {
        let ctx = BlockContext {
            chain_id: BUDLUM_EVM_CHAIN_ID,
            height: 40,
            timestamp_ms: 1_762_000_000_000,
        };
        let run = |host: &mut dyn HostApi, kind, target: Vec<u8>, input: Vec<u8>, depth| {
            let call = EeCall {
                kind,
                caller: EeIdentity {
                    ee: EeId::EVM,
                    id: vec![0x55; 20],
                },
                target: EeIdentity {
                    ee: EeId::EVM,
                    id: target,
                },
                value: BudAmount(0),
                input,
                gas_limit: 1_000_000,
                depth,
                tx_hash: [0x77; 32],
            };
            let Ok(out) = EvmWorker.execute(&ctx, &call, host) else {
                panic!("worker fault");
            };
            out
        };
        // Writes the first word of the calldata to slot 0 when there is one,
        // and returns slot 0.
        let mut asm = Asm::default();
        asm.op(opcode::CALLDATASIZE).jumpi_to("write");
        asm.push1(0).op(opcode::SLOAD).push1(0).op(opcode::MSTORE);
        asm.push1(32).push1(0).op(opcode::RETURN);
        asm.label("write");
        asm.push1(0)
            .op(opcode::CALLDATALOAD)
            .push1(0)
            .op(opcode::SSTORE)
            .op(opcode::STOP);
        let mut base = MemoryHost::new(50_000_000);
        let init = wrap_initcode(&[], &asm.finish());
        let deployed = run(&mut base, EeCallKind::Deploy, vec![0; 20], init, 0);
        assert_eq!(deployed.status, OutcomeStatus::Success);
        let contract = deployed.output;
        let word = vec![0x2A; 32];
        let wrote = run(
            &mut base,
            EeCallKind::Call,
            contract.clone(),
            word.clone(),
            1,
        );
        assert_eq!(wrote.status, OutcomeStatus::Success);

        let mut host = StaticHost(base);
        let read = run(&mut host, EeCallKind::Call, contract.clone(), Vec::new(), 1);
        assert_eq!((read.status, read.output), (OutcomeStatus::Success, word));
        let write = run(&mut host, EeCallKind::Call, contract, vec![0x2B; 32], 1);
        assert_eq!(write.status, OutcomeStatus::Revert);
    }
}
