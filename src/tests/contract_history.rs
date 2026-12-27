//! A long random history of contract calls: two kinds of EVM contract that
//! store, delete, pay on, call back and revert, SVM transfers, mints and calls
//! into the EVM, and stateful `BudZero` programs, all in blocks as a node
//! applies them. No call makes or loses money, a refused block changes
//! nothing, and the deposit vault holds exactly the price of the rows that
//! are there.

use std::collections::BTreeMap;

use budlum_uel_abi::EeId;

use crate::chain::snapshot::{StateSnapshotV2, StateSnapshotV2Params};
use crate::core::account::{AccountState, ATTOS_PER_ATOM};
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::execution::coordinator::alias::{
    derive_contract_account, derive_evm_alias, derive_svm_alias, ALIAS_NAMESPACE,
};
use crate::execution::coordinator::gas::MIN_UEL_BASE_FEE_ATTOS;
use crate::execution::coordinator::state::ALL_NAMESPACES;
use crate::execution::coordinator::stateful_contract::StatefulContractEnvelope;
use crate::execution::coordinator::svm_ee::{
    derive_spl_mint_address, svm_universal_program_id, SvmInstructionEnvelope,
};
use crate::execution::coordinator::{
    is_contract_call_data, test_uel_signer, ExecutionCoordinator, UelAction, UelReceiptStatus,
    UelTx, UelTxAuth, UEL_TX_WIRE_MAGIC,
};
use crate::execution::executor::Executor;

const PEOPLE: u64 = 4;
/// Attos per byte of contract state. Not a divisor of an atom.
const RATE: u128 = 7_000_003;

struct Dice(u64);

impl Dice {
    fn roll(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below.max(1)
    }

    fn pick<T: Clone>(&mut self, of: &[T]) -> Option<T> {
        of.get(self.roll(of.len() as u64) as usize).cloned()
    }
}

fn word(value: u128) -> [u8; 32] {
    let mut out = [0; 32];
    out[16..].copy_from_slice(&value.to_be_bytes());
    out
}

fn svm_alias(address: &Address) -> [u8; 32] {
    derive_svm_alias(address).expect("an alias").0
}

fn address_word(address: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out[12..].copy_from_slice(address);
    out
}

/// `sstore(input[0], input[1])`, then `call(input[2], value: input[3])`, then
/// a revert if `input[4]` is set. Every word past the input reads as zero, so
/// a contract called back clears its slot 0 and pays nobody.
fn storing_code() -> Vec<u8> {
    let mut code = vec![0x60, 0x20, 0x35, 0x5f, 0x35, 0x55];
    code.extend([0x5f, 0x5f, 0x5f, 0x5f, 0x60, 0x60, 0x35, 0x60, 0x40, 0x35]);
    code.extend([
        0x62, 0x03, 0x0d, 0x40, 0xf1, 0x50, 0x60, 0x80, 0x35, 0x60, 0x1d, 0x57, 0x00,
    ]);
    code.extend([0x5b, 0x5f, 0x5f, 0xfd]);
    code
}

/// `sstore(callvalue, caller)`, then sends all it has but one attoBUD back.
fn returning_code() -> Vec<u8> {
    let mut code = vec![0x33, 0x34, 0x55, 0x5f, 0x5f, 0x5f, 0x5f];
    code.extend([
        0x60, 0x01, 0x47, 0x03, 0x33, 0x62, 0x03, 0x0d, 0x40, 0xf1, 0x00,
    ]);
    code
}

/// Adds one to slot 0.
fn counting_program() -> Vec<u8> {
    use bud_isa::{Instruction, Opcode};
    [
        (Opcode::Load, 10, 0, 0, 0),
        (Opcode::SRead, 1, 10, 0, 0),
        (Opcode::Load, 2, 0, 0, 1),
        (Opcode::Add, 3, 1, 2, 0),
        (Opcode::SWrite, 0, 3, 10, 0),
        (Opcode::Halt, 0, 0, 0, 0),
    ]
    .into_iter()
    .flat_map(|(opcode, rd, rs1, rs2, imm)| {
        let instruction = Instruction {
            opcode,
            rd,
            rs1,
            rs2,
            imm,
        };
        instruction.encode().to_le_bytes()
    })
    .collect()
}

/// The wire form `UelTx::decode` reads.
fn wire(uel: &UelTx) -> Vec<u8> {
    let sized = |out: &mut Vec<u8>, bytes: &[u8]| {
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(bytes);
    };
    let mut out = UEL_TX_WIRE_MAGIC.to_vec();
    out.extend_from_slice(&uel.tx_hash);
    out.extend_from_slice(uel.sender.as_bytes());
    out.extend_from_slice(&uel.nonce.to_le_bytes());
    out.push(uel.ee.0);
    match &uel.action {
        UelAction::Deploy { code, salt } => {
            out.push(0);
            sized(&mut out, code);
            out.extend_from_slice(salt);
        }
        UelAction::Call { target, input } => {
            out.push(1);
            sized(&mut out, target);
            sized(&mut out, input);
        }
    }
    out.extend_from_slice(&uel.value_attos.to_le_bytes());
    out.extend_from_slice(&uel.gas_limit_bgu.to_le_bytes());
    out.extend_from_slice(&uel.max_fee_per_bgu_attos.to_le_bytes());
    out.extend_from_slice(&uel.max_priority_fee_per_bgu_attos.to_le_bytes());
    sized(&mut out, &uel.auth.policy_keys);
    sized(&mut out, &uel.auth.signature);
    assert_eq!(UelTx::decode(&out).as_ref(), Ok(uel), "the wire form");
    out
}

struct Story {
    state: AccountState,
    dice: Dice,
    seeds: Vec<([u8; 32], Address)>,
    money: u128,
    evm: Vec<Vec<u8>>,
    programs: Vec<Address>,
    mints: Vec<[u8; 32]>,
    counts: BTreeMap<&'static str, usize>,
}

/// All the money there is and all that was burned.
fn money(state: &AccountState) -> u128 {
    state.total_bud_committed_attos() + u128::from(state.burned_total) * u128::from(ATTOS_PER_ATOM)
}

fn producer() -> Address {
    Address([0xE0; 32])
}

impl Story {
    fn new(seed: u64, seeds: Vec<([u8; 32], Address)>) -> Self {
        let mut state = AccountState::new();
        state.execution_state.set_storage_deposit_rate(RATE);
        for (n, (_, address)) in seeds.iter().enumerate() {
            // The last one is poor: it runs out in the middle of things.
            let held = if n + 1 == seeds.len() { 40 } else { 1_000_000 };
            state.add_balance(address, held);
        }
        state.current_block_height = 1;
        let money = money(&state);
        Self {
            state,
            dice: Dice(seed),
            seeds,
            money,
            evm: Vec::new(),
            programs: Vec::new(),
            mints: Vec::new(),
            counts: BTreeMap::new(),
        }
    }

    fn count(&mut self, what: &'static str) {
        *self.counts.entry(what).or_default() += 1;
    }

    /// An amount from dust to more than anyone has.
    fn attos(&mut self) -> u128 {
        let atom = u128::from(ATTOS_PER_ATOM);
        match self.dice.roll(12) {
            0..=3 => 0,
            4..=6 => 1 + u128::from(self.dice.roll(1_000)),
            7 | 8 => atom * u128::from(self.dice.roll(30)) + 7,
            9 | 10 => atom / 1_000 * u128::from(self.dice.roll(5_000)),
            _ => atom * 2_000_000,
        }
    }

    /// Somebody a contract can pay: a contract, a person's alias, a stranger.
    fn evm_payee(&mut self) -> Vec<u8> {
        match self.dice.roll(4) {
            0 => {
                let who = self.dice.roll(PEOPLE) as usize;
                derive_evm_alias(&self.seeds[who].1).to_vec()
            }
            1 => vec![0x55; 20],
            _ => {
                let evm = self.evm.clone();
                self.dice.pick(&evm).unwrap_or_else(|| vec![0x56; 20])
            }
        }
    }

    fn evm_input(&mut self) -> Vec<u8> {
        let mut input = word(u128::from(self.dice.roll(2))).to_vec();
        let value = u128::from(self.dice.roll(2));
        input.extend(word(value));
        if self.dice.roll(2) == 0 {
            input.extend(address_word(&self.evm_payee()));
            input.extend(word(self.attos()));
            input.extend(word(u128::from(self.dice.roll(4) == 0)));
        }
        input
    }

    fn evm_target(&mut self) -> Vec<u8> {
        let evm = self.evm.clone();
        self.dice.pick(&evm).unwrap_or_else(|| vec![0x57; 20])
    }

    fn uel_action(&mut self, sender: Address) -> (EeId, UelAction, &'static str) {
        let who = self.dice.roll(PEOPLE) as usize;
        let other = svm_alias(&self.seeds[who].1);
        let svm = |instruction: &SvmInstructionEnvelope, target: [u8; 32]| UelAction::Call {
            target: target.to_vec(),
            input: serde_json::to_vec(instruction).expect("json"),
        };
        // Few contracts, so that one meets its own rows again.
        let door = if self.evm.is_empty() {
            0
        } else {
            self.dice.roll(12)
        };
        match door {
            0 => {
                let code = if self.dice.roll(2) == 0 {
                    storing_code()
                } else {
                    returning_code()
                };
                let salt = [self.dice.roll(3) as u8; 32];
                (EeId::EVM, UelAction::Deploy { code, salt }, "deploy")
            }
            1..=6 => {
                let target = self.evm_target();
                let input = self.evm_input();
                (EeId::EVM, UelAction::Call { target, input }, "evm")
            }
            7 => {
                let lamports = [0, 1, 5_000_000, u64::MAX][self.dice.roll(4) as usize];
                let transfer = SvmInstructionEnvelope::SystemTransfer {
                    to: other,
                    lamports,
                };
                (EeId::SVM, svm(&transfer, [0; 32]), "svm transfer")
            }
            8 => {
                let caller = svm_alias(&sender);
                let mint_seed = [self.dice.roll(3) as u8; 32];
                let mint = derive_spl_mint_address(&caller, &mint_seed).expect("off the curve");
                if !self.mints.contains(&mint) {
                    self.mints.push(mint);
                }
                let init = SvmInstructionEnvelope::SplInitializeMint {
                    mint_seed,
                    decimals: 6,
                    mint_authority: caller,
                    is_token_2022: false,
                };
                (
                    EeId::SVM,
                    svm(
                        &init,
                        crate::execution::coordinator::svm_ee::SVM_SPL_TOKEN_PROGRAM_ID,
                    ),
                    "mint",
                )
            }
            9 => {
                let mints = self.mints.clone();
                let mint = self.dice.pick(&mints).unwrap_or([9; 32]);
                let amount = self.dice.roll(1_000);
                let token = if self.dice.roll(2) == 0 {
                    SvmInstructionEnvelope::SplMintTo {
                        mint,
                        dest_owner: other,
                        amount,
                    }
                } else {
                    SvmInstructionEnvelope::SplTransfer {
                        mint,
                        to_owner: other,
                        amount,
                    }
                };
                (EeId::SVM, svm(&token, mint), "token")
            }
            _ => {
                let call = SvmInstructionEnvelope::UniversalCpi {
                    target_ee: EeId::EVM.0,
                    target: self.evm_target(),
                    input: self.evm_input(),
                    value_attos: self.attos(),
                    gas_limit_bgu: 30_000 + self.dice.roll(200_000),
                    is_static: self.dice.roll(6) == 0,
                };
                (EeId::SVM, svm(&call, svm_universal_program_id()), "cross")
            }
        }
    }

    fn uel(&mut self, seed: &[u8; 32], sender: Address, nonce: u64) -> (Vec<u8>, &'static str) {
        let (ee, action, what) = self.uel_action(sender);
        let mut tx_hash = [0x5A; 32];
        tx_hash[..8].copy_from_slice(&self.dice.roll(u64::MAX).to_le_bytes());
        let value_attos = self.attos();
        let gas_limit_bgu =
            [1, 21_000, 60_000, 400_000, 400_000, 400_000][self.dice.roll(6) as usize];
        let mut uel = UelTx {
            tx_hash,
            sender,
            nonce,
            ee,
            action,
            value_attos: if self.dice.roll(2) == 0 {
                value_attos
            } else {
                0
            },
            gas_limit_bgu,
            max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
            max_priority_fee_per_bgu_attos: 100,
            auth: UelTxAuth::default(),
        }
        .signed(DEFAULT_CHAIN_ID, seed);
        if self.dice.roll(25) == 0 {
            uel.value_attos ^= 1;
        }
        (wire(&uel), what)
    }

    fn stateful(&mut self) -> (Vec<u8>, &'static str) {
        if self.programs.is_empty() || self.dice.roll(4) == 0 {
            let init_slots = (0..self.dice.roll(3))
                .map(|slot| (slot, slot + 5))
                .collect();
            let deploy = StatefulContractEnvelope::Deploy {
                code: counting_program(),
                init_slots,
            };
            return (deploy.encode(), "program");
        }
        let programs = self.programs.clone();
        let call = StatefulContractEnvelope::Call {
            contract: self.dice.pick(&programs).expect("one is there"),
            declared_slots: if self.dice.roll(8) == 0 {
                vec![]
            } else {
                vec![0]
            },
            call_inputs: vec![],
            gas_limit: if self.dice.roll(6) == 0 { 2 } else { 100_000 },
        };
        (call.encode(), "count")
    }

    fn block(&mut self, step: u32) {
        let mut txs = Vec::new();
        let mut kinds = Vec::new();
        let mut nonces = BTreeMap::new();
        for _ in 0..1 + self.dice.roll(3) {
            let (seed, sender) = {
                // The poor one is asked less often: most of what it sends fails.
                let who = self.dice.roll(4 * PEOPLE - 3) / 4;
                self.seeds[who as usize]
            };
            let next = nonces
                .entry(sender)
                .or_insert_with(|| self.state.get_nonce(&sender));
            let nonce = *next;
            *next += 1;
            let (data, what) = if self.dice.roll(4) == 0 {
                self.stateful()
            } else {
                self.uel(&seed, sender, nonce)
            };
            assert!(is_contract_call_data(&data));
            let fee = self.dice.roll(12);
            let mut tx = Transaction::new_with_chain_id(
                sender,
                Address::zero(),
                0,
                fee,
                nonce,
                data,
                DEFAULT_CHAIN_ID,
                TransactionType::ContractCall,
            );
            tx.hash = tx.calculate_hash();
            txs.push(tx);
            kinds.push(what);
        }
        self.state.current_block_height += 1;
        let before = self.state.calculate_state_root();
        let vault = self.state.storage_deposit_vault_balance();
        self.rehearse(&txs);
        match Executor::apply_block_checked(&mut self.state, &txs, Some(&producer())) {
            Ok(()) => {
                for what in kinds {
                    self.count(what);
                }
                self.remember_contracts();
                if self.state.storage_deposit_vault_balance() < vault {
                    self.count("deposit back");
                }
                let holds = |id: &Vec<u8>| {
                    let account = derive_contract_account(EeId::EVM, id);
                    self.state.get_attos_balance(&account) > 0
                };
                if self.evm.iter().any(holds) {
                    self.count("contract holds money");
                }
            }
            Err(_) => {
                self.count("refused");
                assert_eq!(
                    self.state.calculate_state_root(),
                    before,
                    "step {step}: a refused block changed the state"
                );
            }
        }
        self.check(step);
    }

    /// How the engine ends the first call of the block. The chain keeps no
    /// receipt, so the call is made once on a copy to count the endings.
    fn rehearse(&mut self, txs: &[Transaction]) {
        let Some(Ok(uel)) = txs.first().map(|tx| UelTx::decode(&tx.data)) else {
            return;
        };
        let context = budlum_uel_abi::BlockContext {
            chain_id: DEFAULT_CHAIN_ID,
            height: self.state.current_block_height,
            timestamp_ms: 0,
        };
        let mut copy = self.state.clone();
        let mut coordinator = ExecutionCoordinator::new();
        let sender = uel.sender;
        let Ok(receipts) = copy.execute_uel_block(&mut coordinator, context, sender, &[uel]) else {
            return;
        };
        for receipt in receipts {
            self.count(match receipt.status {
                UelReceiptStatus::Success => "success",
                UelReceiptStatus::Revert => "revert",
                UelReceiptStatus::OutOfGas => "out of gas",
                UelReceiptStatus::InvalidCode => "no code",
                UelReceiptStatus::DeployFrozen | UelReceiptStatus::Fault { .. } => "fault",
            });
        }
    }

    /// What the state now has contracts at.
    fn remember_contracts(&mut self) {
        let rows = |ns: &str| -> Vec<(Vec<u8>, String)> {
            let bucket = self.state.execution_state.namespaces.get(ns);
            bucket.map_or_else(Vec::new, |rows| {
                rows.iter()
                    .map(|(key, value)| {
                        let value = String::from_utf8_lossy(value).into_owned();
                        (hex::decode(key).expect("hex"), value)
                    })
                    .collect()
            })
        };
        // An account record names its code; one of a person names none.
        self.evm = rows(crate::execution::coordinator::state::NS_EVM_ACCOUNT)
            .into_iter()
            .filter(|(_, record)| record.contains("\"code_hash\":\""))
            .map(|(address, _)| address)
            .collect();
        self.programs = rows(crate::execution::coordinator::state::NS_BUDZERO_PROGRAM)
            .into_iter()
            .filter_map(|(key, _)| <[u8; 32]>::try_from(key).ok().map(Address))
            .collect();
    }

    fn check(&mut self, step: u32) {
        assert_eq!(
            money(&self.state),
            self.money,
            "step {step}: a call made or lost money"
        );
        let bytes: u64 = ALL_NAMESPACES
            .iter()
            .filter(|ns| **ns != ALIAS_NAMESPACE)
            .map(|ns| self.state.execution_state.namespace_bytes(ns))
            .sum();
        assert_eq!(
            self.state.storage_deposit_vault_balance(),
            u128::from(bytes) * RATE,
            "step {step}: the vault does not hold the price of the rows"
        );
        for (_, address) in &self.seeds {
            for (ee, alias) in [
                (EeId::EVM, derive_evm_alias(address).to_vec()),
                (EeId::SVM, svm_alias(address).to_vec()),
            ] {
                let owner = self.state.execution_state.resolve_alias_owner(ee, &alias);
                let unowned = derive_contract_account(ee, &alias);
                assert!(
                    owner.is_none() || self.state.spendable_attos(&unowned) == 0,
                    "step {step}: money waits at an alias whose owner is known"
                );
            }
        }
        if step.is_multiple_of(16) {
            let params = StateSnapshotV2Params {
                height: self.state.current_block_height,
                block_hash: "aa".repeat(32),
                genesis_hash: "bb".repeat(32),
                chain_id: DEFAULT_CHAIN_ID,
                finalized_height: 0,
                finalized_hash: "cc".repeat(32),
                finality_certificates: vec![],
            };
            let bytes = StateSnapshotV2::from_state(&self.state, params).to_bytes();
            let snapshot = StateSnapshotV2::from_bytes(&bytes).expect("an honest snapshot loads");
            let mut back = AccountState::from_snapshot_v2(&snapshot);
            assert_eq!(
                back.calculate_state_root(),
                self.state.calculate_state_root(),
                "step {step}: the state read back is another one"
            );
        }
    }
}

#[test]
fn no_random_contract_history_makes_money_or_leaves_a_row_unpaid() {
    let steps = std::env::var("HISTORY_STEPS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(48);
    // Every signature is a real one, so a history is short unless asked for.
    let histories = if steps > 48 { 3 } else { 1u64 };
    // One key is a whole tree: made once for all the histories.
    let people: Vec<_> = (0..PEOPLE)
        .map(|n| test_uel_signer(0x90 + n as u8))
        .collect();
    let mut seen: BTreeMap<&'static str, usize> = BTreeMap::new();
    for seed in 1..=histories {
        let salt = crate::tests::random_history::salt();
        let mut story = Story::new(
            seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ salt.wrapping_mul(0xD6E8_FEB8_6659_FD93),
            people.clone(),
        );
        for step in 1..=steps {
            story.block(step);
        }
        for (what, count) in story.counts {
            *seen.entry(what).or_default() += count;
        }
    }
    println!("{seen:?}");
    for what in [
        "deploy",
        "evm",
        "svm transfer",
        "mint",
        "token",
        "cross",
        "program",
        "count",
        "refused",
        "deposit back",
        "contract holds money",
        "success",
        "revert",
        "out of gas",
    ] {
        assert!(
            seen.contains_key(what),
            "{what} never went through: {seen:?}"
        );
    }
}

/// The priority fee of a call is the block producer's. The door named the
/// sender as the one to be paid, so a call could promise any priority and got
/// all of it back.
#[test]
fn the_priority_fee_of_a_call_goes_to_the_producer() {
    let (seed, sender) = test_uel_signer(0xA7);
    let start = {
        let mut state = AccountState::new();
        state.add_balance(&sender, 1_000_000);
        state.current_block_height = 1;
        state
    };
    // PUSH1 0 PUSH1 0 RETURN: deploys empty runtime code.
    let call = |tip: u128| {
        let uel = UelTx {
            tx_hash: [0xC9; 32],
            sender,
            nonce: 0,
            ee: EeId::EVM,
            action: UelAction::Deploy {
                code: vec![0x60, 0x00, 0x60, 0x00, 0xf3],
                salt: [0xCA; 32],
            },
            value_attos: 0,
            gas_limit_bgu: 250_000,
            max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS + 1_000,
            max_priority_fee_per_bgu_attos: tip,
            auth: UelTxAuth::default(),
        }
        .signed(DEFAULT_CHAIN_ID, &seed);
        let mut tx = Transaction::new_with_chain_id(
            sender,
            Address::zero(),
            0,
            5,
            0,
            wire(&uel),
            DEFAULT_CHAIN_ID,
            TransactionType::ContractCall,
        );
        tx.hash = tx.calculate_hash();
        tx
    };
    let (free, paying) = (call(0), call(700));
    let pool = crate::tokenomics::reward_pool::reward_pool_account();
    for (by, paid) in [(Some(producer()), producer()), (None, pool)] {
        let after = |tx: &Transaction| {
            let mut state = start.clone();
            Executor::apply_block_checked(&mut state, std::slice::from_ref(tx), by.as_ref())
                .expect("the call runs");
            assert_eq!(money(&state), money(&start), "no money is made or lost");
            [sender, paid].map(|who| state.get_attos_balance(&who))
        };
        let ([kept, before], [left, got]) = (after(&free), after(&paying));
        let tip = got - before;
        assert!(tip > 0 && tip % 700 == 0, "{by:?} was paid {tip}");
        assert_eq!(kept - left, tip, "the sender paid the priority fee");
    }
}
