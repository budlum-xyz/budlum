//! The in-tree engines under random programs and messages.
//!
//! A release build aborts on a panic, so the `catch_unwind` around an engine
//! that runs in the node saves nobody: whatever a transaction can make panic
//! here stops every node that applies it. The engines are therefore driven
//! directly, without the cost of a signature, and must never end in a fault.
//! The same calls show that no engine makes or loses money or tokens, and
//! that a call that fails leaves nothing behind.

use std::collections::BTreeMap;

use budlum_uel_abi::{
    BlockContext, BudAmount, EeCall, EeCallKind, EeId, EeIdentity, OutcomeStatus,
};

use super::alias::derive_alias_bytes;
use super::assets::{
    deploy_asset_pointer, register_asset_entry, AssetStandard, MovePointerFlavor, MovePointerOp,
    SplPointerOp,
};
use super::evm_ee::{encode_std_evm_token_code, solidity_selector, StdEvmTokenSpec};
use super::move_ee::{MoveCallEnvelope, MOVE_BINARY_MAGIC};
use super::overlay::{BlockReadCache, TxOverlay};
use super::state::{NS_MOVE_STATE, NS_WASM_STORE};
use super::svm_ee::{derive_spl_mint_address, SvmInstructionEnvelope};
use super::universal_call::{
    encode_precompile_call, encode_precompile_static_call, EVM_UNIVERSAL_PRECOMPILE,
    EVM_UOL_PRECOMPILE,
};
use super::wasm_ee::build_valid_cosmwasm_module;
use super::{
    resolve_identity_address_in_state, run_ee_call, ExecutionCoordinator, WorkerSupervisor,
};
use crate::core::account::{AccountState, BudEnvUnit};
use crate::core::address::Address;
use crate::core::transaction::DEFAULT_CHAIN_ID;

const PEOPLE: usize = 3;
const GAS: u64 = 1_500_000;
const ENGINES: [EeId; 4] = [EeId::EVM, EeId::WASM, EeId::SVM, EeId::MOVE];

struct Dice(u64);

impl Dice {
    fn roll(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % below.max(1) as u64) as usize
    }

    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.roll(of.len())]
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.roll(256) as u8).collect()
    }

    fn amount(&mut self) -> u128 {
        match self.roll(8) {
            0 => 0,
            1 => u128::MAX,
            2 => u128::from(u64::MAX) + 1,
            _ => 1 + self.roll(400) as u128,
        }
    }

    /// Changes, drops or adds a few bytes.
    fn spoil(&mut self, mut bytes: Vec<u8>) -> Vec<u8> {
        for _ in 0..1 + self.roll(3) {
            let at = self.roll(bytes.len());
            match self.roll(3) {
                0 if !bytes.is_empty() => bytes[at] = self.roll(256) as u8,
                1 => bytes.truncate(at),
                _ => bytes.insert(at, self.roll(256) as u8),
            }
        }
        bytes
    }
}

struct World {
    state: AccountState,
    supervisor: WorkerSupervisor,
    dice: Dice,
    people: Vec<Address>,
    money: u128,
    contracts: BTreeMap<u8, Vec<Vec<u8>>>,
    cw20: Vec<u8>,
    module: Vec<u8>,
    made: u8,
    endings: BTreeMap<(u8, &'static str), usize>,
}

fn context() -> BlockContext {
    BlockContext {
        height: 7,
        timestamp_ms: 1_700_000_000_000,
        chain_id: DEFAULT_CHAIN_ID,
    }
}

fn json<T: serde::Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).expect("json")
}

impl World {
    fn new(seed: u64) -> Self {
        let mut state = AccountState::new();
        let people: Vec<_> = (0..PEOPLE).map(|n| Address([0x41 + n as u8; 32])).collect();
        for person in &people {
            state.add_balance(person, 1_000);
            for ee in ENGINES {
                let known = state.execution_state.ensure_alias_registered(person, ee);
                known.expect("alias");
            }
            let lane = &mut state.execution_state.foreign_lane;
            lane.register_native_pq_account(*person);
        }
        let money = state.total_bud_committed_attos();
        let mut world = Self {
            state,
            supervisor: ExecutionCoordinator::new().supervisor,
            dice: Dice(seed),
            people,
            money,
            contracts: BTreeMap::new(),
            cw20: Vec::new(),
            module: Vec::new(),
            made: 0,
            endings: BTreeMap::new(),
        };
        world.found_tokens();
        world
    }

    fn alias(&self, person: usize, ee: EeId) -> Vec<u8> {
        derive_alias_bytes(&self.people[person], ee).expect("alias")
    }

    fn alias32(&self, person: usize, ee: EeId) -> [u8; 32] {
        self.alias(person, ee).try_into().expect("32 bytes")
    }

    /// A token at home in each environment, and pointers to it in the others.
    fn found_tokens(&mut self) {
        let module = build_valid_cosmwasm_module(&["instantiate", "execute", "query"], &[0x01]);
        self.cw20 = self.deploy(EeId::WASM, 0, module).expect("cw20");
        let names: Vec<_> = (0..PEOPLE)
            .map(|n| String::from_utf8(self.alias(n, EeId::WASM)).expect("text"))
            .collect();
        let init = serde_json::json!({ "execute": { "instantiate_cw20": {
            "name": "T", "symbol": "T", "decimals": 6,
            "initial_balances": names.iter()
                .map(|n| serde_json::json!({ "address": n, "amount": "1000" }))
                .collect::<Vec<_>>(),
        }}});
        let cw20 = self.cw20.clone();
        assert!(self.call(EeId::WASM, 0, cw20.clone(), json(&init), 0));

        let token = StdEvmTokenSpec {
            standard: AssetStandard::Fungible,
            name: "E".into(),
            symbol: "E".into(),
            decimals: 6,
            initial_holder: self.alias(0, EeId::EVM).try_into().expect("20 bytes"),
            initial_supply_or_token_id: 3_000,
            base_uri: String::new(),
        };
        let code = encode_std_evm_token_code(&token).expect("token code");
        let erc20 = self.deploy(EeId::EVM, 0, code).expect("erc20");

        let mut module = MOVE_BINARY_MAGIC.to_vec();
        module.extend([1, 2, 3]);
        self.module = self.deploy(EeId::MOVE, 0, module).expect("module");
        let mint = MoveCallEnvelope::EntryFunction {
            module_id: "0x1::fungible_asset".into(),
            function_name: "mint".into(),
            args: vec![hex::encode(self.alias(0, EeId::MOVE)), "3000".into()],
        };
        let module = self.module.clone();
        assert!(self.call(EeId::MOVE, 0, module.clone(), json(&mint), 0));

        let caller = self.alias32(0, EeId::SVM);
        let init = SvmInstructionEnvelope::SplInitializeMint {
            mint_seed: [1; 32],
            decimals: 6,
            mint_authority: caller,
            is_token_2022: false,
        };
        assert!(self.call(EeId::SVM, 0, vec![0; 32], json(&init), 0));
        let spl = derive_spl_mint_address(&caller, &[1; 32]).expect("off the curve");
        self.contracts
            .entry(EeId::SVM.0)
            .or_default()
            .push(spl.to_vec());

        for (home, id) in [
            (EeId::WASM, cw20),
            (EeId::EVM, erc20),
            (EeId::MOVE, module),
            (EeId::SVM, spl.to_vec()),
        ] {
            let (symbol, name) = ("T".to_string(), "T".to_string());
            let asset = register_asset_entry(
                &mut self.state,
                home,
                &id,
                AssetStandard::Fungible,
                6,
                symbol,
                name,
            )
            .expect("an asset");
            for away in ENGINES.into_iter().filter(|ee| *ee != home) {
                let pointer =
                    deploy_asset_pointer(&mut self.state, DEFAULT_CHAIN_ID, &asset.asset_id, away)
                        .expect("a pointer");
                self.contracts.entry(away.0).or_default().push(pointer);
            }
        }
    }

    /// One transaction, as the coordinator runs one. Tells whether it stood.
    fn run(
        &mut self,
        ee: EeId,
        kind: EeCallKind,
        who: usize,
        to: (Vec<u8>, Vec<u8>),
        value: u128,
    ) -> bool {
        let (target, input) = to;
        let sender = self.people[who];
        let root = self.state.execution_state.execution_root();
        let held = self.holdings();
        let mut overlay = TxOverlay::new(&self.state, ee, GAS);
        let account = resolve_identity_address_in_state(&self.state.execution_state, ee, &target);
        let unit = BudEnvUnit::for_ee(ee).expect("a unit");
        let paid = value == 0
            || overlay
                .transfer_attos(&mut self.state, &sender, &account, value, unit)
                .is_ok();
        let shown = hex::encode(&input);
        let status = if paid {
            let call = EeCall {
                kind,
                caller: EeIdentity::new(ee, self.alias(who, ee)).expect("caller"),
                target: EeIdentity { ee, id: target },
                value: BudAmount(value),
                input,
                gas_limit: GAS,
                depth: 0,
                tx_hash: [9; 32],
            };
            let cache = BlockReadCache::new();
            let ended = run_ee_call(
                &mut self.supervisor,
                &mut self.state,
                &cache,
                &mut overlay,
                &context(),
                (ee, &call, sender),
            );
            let Ok(Ok(outcome)) = ended else {
                panic!("engine {} faulted on {kind:?} of {shown}", ee.0);
            };
            if outcome.status == OutcomeStatus::Success {
                let kept = overlay.commit_root(&mut self.state.execution_state, &cache);
                kept.expect("commit");
            } else {
                overlay.rollback_root(&mut self.state);
            }
            outcome.status
        } else {
            overlay.rollback_root(&mut self.state);
            OutcomeStatus::Revert
        };
        let stood = status == OutcomeStatus::Success;
        let ending = match status {
            OutcomeStatus::Success => "success",
            OutcomeStatus::Revert => "revert",
            OutcomeStatus::OutOfGas => "out of gas",
            OutcomeStatus::InvalidCode => "invalid code",
        };
        *self.endings.entry((ee.0, ending)).or_default() += 1;
        if !stood {
            assert_eq!(self.holdings(), held, "engine {}: {shown}", ee.0);
            let after = self.state.execution_state.execution_root();
            assert_eq!(after, root, "engine {}: {shown}", ee.0);
        }
        let money = self.state.total_bud_committed_attos();
        assert_eq!(money, self.money, "engine {}: {shown}", ee.0);
        let faults: u64 = ENGINES
            .iter()
            .map(|ee| self.supervisor.fault_count(*ee))
            .sum();
        assert_eq!(faults, 0, "a nested engine faulted on {shown}");
        stood
    }

    fn holdings(&self) -> Vec<(Address, u128)> {
        let accounts = self.state.accounts.iter();
        accounts
            .map(|(address, _)| (*address, self.state.get_attos_balance(address)))
            .collect()
    }

    fn call(&mut self, ee: EeId, who: usize, target: Vec<u8>, input: Vec<u8>, value: u128) -> bool {
        self.run(ee, EeCallKind::Call, who, (target, input), value)
    }

    fn deploy(&mut self, ee: EeId, who: usize, code: Vec<u8>) -> Option<Vec<u8>> {
        self.made = self.made.wrapping_add(1);
        let mut target = vec![0xC0; if ee == EeId::EVM { 20 } else { 32 }];
        target[1] = self.made;
        let stood = self.run(ee, EeCallKind::Deploy, who, (target.clone(), code), 0);
        if stood {
            self.contracts.entry(ee.0).or_default().push(target.clone());
        }
        stood.then_some(target)
    }

    /// Somebody or something to name in `ee`: mostly one that exists.
    fn party(&mut self, ee: EeId) -> Vec<u8> {
        match self.dice.roll(8) {
            0..=2 => {
                let who = self.dice.roll(PEOPLE);
                self.alias(who, ee)
            }
            3 => {
                let len = self.dice.roll(40);
                self.dice.bytes(len)
            }
            4 if ee == EeId::EVM => {
                let system = [EVM_UNIVERSAL_PRECOMPILE, EVM_UOL_PRECOMPILE, [0; 20]];
                self.dice.pick(&system).to_vec()
            }
            _ => {
                let there = self.contracts.get(&ee.0).cloned().unwrap_or_default();
                self.dice.pick(&there).clone()
            }
        }
    }

    fn party32(&mut self, ee: EeId) -> [u8; 32] {
        let party = self.party(ee);
        party.try_into().unwrap_or([0x77; 32])
    }

    fn evm_word(&mut self) -> Vec<u8> {
        match self.dice.roll(5) {
            0 => {
                let party = self.party(EeId::EVM);
                let mut word = vec![0; 32usize.saturating_sub(party.len())];
                word.extend(party);
                word.truncate(32);
                word
            }
            1 => self.dice.bytes(32),
            2 => vec![0xff; 32],
            _ => {
                let mut word = vec![0; 16];
                word.extend(self.dice.amount().to_be_bytes());
                word
            }
        }
    }

    fn evm_program(&mut self) -> Vec<u8> {
        const OPS: [u8; 31] = [
            0x01, 0x03, 0x14, 0x15, 0x20, 0x30, 0x31, 0x33, 0x34, 0x35, 0x36, 0x37, 0x3d, 0x3e,
            0x46, 0x47, 0x48, 0x50, 0x51, 0x52, 0x54, 0x55, 0x56, 0x57, 0x5b, 0x5f, 0xf0, 0xf5,
            0xf1, 0xf3, 0xfd,
        ];
        let mut code = Vec::new();
        for _ in 0..4 + self.dice.roll(40) {
            match self.dice.roll(12) {
                0..=4 => code.extend([0x60, self.dice.roll(70) as u8]),
                5 => {
                    let len = 1 + self.dice.roll(32);
                    code.push(0x5f + len as u8);
                    let word = self.evm_word();
                    code.extend_from_slice(&word[32 - len..]);
                }
                6 => code.push(0x80 + self.dice.roll(32) as u8),
                7 => code.push(0xa0 + self.dice.roll(5) as u8),
                // Passes the input on to somebody.
                8 => {
                    let op = *self.dice.pick(&[0xf1, 0xf1, 0xf2, 0xf4, 0xfa]);
                    code.extend([0x36, 0x5f, 0x5f, 0x37, 0x60, 0x20, 0x5f, 0x36, 0x5f]);
                    if op < 0xf4 {
                        code.extend([0x60, self.dice.roll(3) as u8]);
                    }
                    code.push(0x73);
                    let mut to = self.party(EeId::EVM);
                    to.resize(20, 0);
                    code.extend(to);
                    code.extend([0x62, 0x07, 0xff, 0xff, op]);
                }
                9 => code.push(self.dice.roll(256) as u8),
                _ => code.push(*self.dice.pick(&OPS)),
            }
        }
        code
    }

    fn evm_input(&mut self, depth: usize) -> Vec<u8> {
        if depth < 3 && self.dice.roll(3) == 0 {
            let ee = *self
                .dice
                .pick(&[EeId::WASM, EeId::SVM, EeId::MOVE, EeId::EVM]);
            let target = self.party(ee);
            let input = self.input(ee, depth + 1);
            let gas = self.dice.roll(900_000) as u64;
            return if self.dice.roll(3) == 0 {
                encode_precompile_static_call(ee, &target, &input, gas)
            } else {
                encode_precompile_call(ee, &target, &input, self.dice.amount(), gas)
            };
        }
        let selector = *self.dice.pick(&[
            "transfer(address,uint256)",
            "approve(address,uint256)",
            "transferFrom(address,address,uint256)",
            "balanceOf(address)",
            "allowance(address,address)",
            "ownerOf(uint256)",
            "balanceOf(bytes32,bytes)",
            "holderOf(bytes32)",
            "transfer(bytes32,bytes32,bytes,uint128)",
            "offer(bytes32,bytes32,bytes,bytes,uint128,uint64)",
            "accept(bytes32)",
            "cancel(bytes32)",
        ]);
        let mut input = solidity_selector(selector).to_vec();
        for _ in 0..self.dice.roll(9) {
            let word = self.evm_word();
            input.extend(word);
        }
        input
    }

    fn wasm_input(&mut self, depth: usize) -> Vec<u8> {
        let mut name = || {
            let party = self.party(EeId::WASM);
            String::from_utf8(party).unwrap_or_else(|raw| hex::encode(raw.into_bytes()))
        };
        let (a, b) = (name(), name());
        let amount = self.dice.amount().to_string();
        let token = self.dice.roll(4).to_string();
        let mut message = match self.dice.roll(14) {
            0 | 1 => {
                serde_json::json!({"execute": {"transfer": {"recipient": a, "amount": amount}}})
            }
            2 => {
                serde_json::json!({"execute": {"set_allowance": {"spender": a, "amount": amount}}})
            }
            3 => {
                serde_json::json!({"execute": {"increase_allowance": {"spender": a, "amount": amount}}})
            }
            4 | 5 => serde_json::json!({"execute": {"transfer_from":
                {"owner": a, "recipient": b, "amount": amount}}}),
            6 => serde_json::json!({"execute": {"mint_nft": {"token_id": token, "owner": a}}}),
            7 => serde_json::json!({"execute": {"approve": {"token_id": token, "spender": a}}}),
            8 => {
                serde_json::json!({"execute": {"transfer_nft": {"token_id": token, "recipient": a}}})
            }
            9 => serde_json::json!({"execute": {"put": {"key": token, "value": amount}}}),
            10 => serde_json::json!({"execute": {"authorize_caller": {"caller": a}}}),
            11 => serde_json::json!({"query": {"balance": {"address": a}}}),
            12 => serde_json::json!({"query": {"allowance": {"owner": a, "spender": b}}}),
            _ => {
                let ee = *self.dice.pick(&[EeId::EVM, EeId::SVM, EeId::MOVE]);
                let target = self.party(ee);
                let input = self.input(ee, depth + 1);
                serde_json::json!({"execute": {"budlum_msg": {"universal_call": {
                    "target_ee": ee.0, "target_hex": hex::encode(target),
                    "input_hex": hex::encode(input), "value_attos": self.dice.roll(3),
                    "gas_limit_bgu": self.dice.roll(900_000),
                }}}})
            }
        };
        // A field of the wrong kind.
        if self.dice.roll(8) == 0 {
            let wrong = [
                serde_json::json!(null),
                serde_json::json!(-1),
                serde_json::json!(["x"]),
            ];
            let wrong = self.dice.pick(&wrong).clone();
            let body = message.as_object_mut().and_then(|m| m.values_mut().next());
            let call = body
                .and_then(serde_json::Value::as_object_mut)
                .and_then(|m| m.values_mut().next());
            if let Some(field) = call
                .and_then(serde_json::Value::as_object_mut)
                .and_then(|m| m.values_mut().next())
            {
                *field = wrong;
            }
        }
        json(&message)
    }

    fn svm_input(&mut self, depth: usize) -> Vec<u8> {
        let (a, b) = (self.party32(EeId::SVM), self.party32(EeId::SVM));
        let there = self.contracts[&EeId::SVM.0].clone();
        let mint: [u8; 32] = self.dice.pick(&there).clone().try_into().expect("32 bytes");
        let wide = self.dice.amount();
        let amount = u64::try_from(wide).unwrap_or(u64::MAX);
        json(&match self.dice.roll(12) {
            0 | 1 => SvmInstructionEnvelope::SplMintTo {
                mint,
                dest_owner: a,
                amount,
            },
            2 | 3 => SvmInstructionEnvelope::SplTransfer {
                mint,
                to_owner: a,
                amount,
            },
            4 => SvmInstructionEnvelope::SplApprove {
                mint,
                delegate: a,
                amount,
            },
            5 => SvmInstructionEnvelope::SplTransferFrom {
                mint,
                owner: a,
                to_owner: b,
                amount,
            },
            6 => SvmInstructionEnvelope::SystemTransfer {
                to: a,
                lamports: amount,
            },
            7 => SvmInstructionEnvelope::CreateAssociatedTokenAccount { wallet: a, mint },
            8 => {
                return json(&SplPointerOp::Transfer {
                    to: a,
                    amount: wide,
                });
            }
            9 => {
                return json(&SplPointerOp::TransferFrom {
                    owner: a,
                    to: b,
                    amount: wide,
                });
            }
            10 => {
                return json(&SplPointerOp::Approve {
                    delegate: a,
                    amount: wide,
                });
            }
            _ => {
                let ee = *self.dice.pick(&[EeId::EVM, EeId::WASM, EeId::MOVE]);
                SvmInstructionEnvelope::UniversalCpi {
                    target_ee: ee.0,
                    target: self.party(ee),
                    input: self.input(ee, depth + 1),
                    value_attos: self.dice.roll(3) as u128 * 1_000_000_000,
                    gas_limit_bgu: self.dice.roll(900_000) as u64,
                    is_static: self.dice.roll(4) == 0,
                }
            }
        })
    }

    fn move_input(&mut self, depth: usize) -> Vec<u8> {
        let (a, b) = (self.party32(EeId::MOVE), self.party32(EeId::MOVE));
        let flavor = MovePointerFlavor::FungibleAsset;
        let amount = self.dice.amount();
        let entry = |module: &str, function: &str, args: Vec<String>| {
            json(&MoveCallEnvelope::EntryFunction {
                module_id: module.into(),
                function_name: function.into(),
                args,
            })
        };
        match self.dice.roll(10) {
            0 | 1 => json(&MovePointerOp::Transfer {
                flavor,
                to: a,
                amount,
            }),
            2 => json(&MovePointerOp::Approve {
                flavor,
                spender: a,
                amount,
            }),
            3 | 4 => json(&MovePointerOp::TransferFrom {
                flavor,
                owner: a,
                to: b,
                amount,
            }),
            5 => entry(
                "0x1::fungible_asset",
                "mint",
                vec![hex::encode(a), amount.to_string()],
            ),
            6 => entry(
                "0x1::aptos_account",
                "transfer",
                vec![hex::encode(a), self.dice.roll(9).to_string()],
            ),
            7 => entry("0x1::randomness", "u64_range", vec![]),
            8 => json(&MovePointerOp::Balance { flavor, owner: a }),
            _ => {
                let ee = *self.dice.pick(&[EeId::EVM, EeId::WASM, EeId::SVM]);
                json(&MoveCallEnvelope::BudlumUniversalCall {
                    target_ee: ee.0,
                    target: self.party(ee),
                    input: self.input(ee, depth + 1),
                    value_octas: self.dice.roll(3) as u64,
                    gas_bgu: self.dice.roll(900_000) as u64,
                    is_static: self.dice.roll(4) == 0,
                })
            }
        }
    }

    fn input(&mut self, ee: EeId, depth: usize) -> Vec<u8> {
        if depth > 3 {
            return self.dice.bytes(4);
        }
        let input = match ee {
            EeId::EVM => self.evm_input(depth),
            EeId::WASM => self.wasm_input(depth),
            EeId::SVM => self.svm_input(depth),
            _ => self.move_input(depth),
        };
        if self.dice.roll(10) == 0 {
            self.dice.spoil(input)
        } else {
            input
        }
    }

    fn step(&mut self) {
        let who = self.dice.roll(PEOPLE);
        if self.dice.roll(6) == 0 {
            match self.dice.roll(4) {
                0 => {
                    let module = build_valid_cosmwasm_module(&["execute"], &[0x41, 0x01, 0x1a]);
                    let module = self.dice.spoil(module);
                    self.deploy(EeId::WASM, who, module);
                }
                _ => {
                    let code = self.evm_program();
                    self.deploy(EeId::EVM, who, code);
                }
            }
            return;
        }
        let ee = *self.dice.pick(&ENGINES);
        let target = self.party(ee);
        if target.is_empty() || (ee == EeId::EVM && target.len() != 20) {
            return;
        }
        let input = self.input(ee, 0);
        let value = if self.dice.roll(5) == 0 {
            1_000_000_000 * self.dice.roll(50) as u128
        } else {
            0
        };
        self.call(ee, who, target, input, value);
    }

    /// Every unit of a token its home contract says there is has a holder.
    fn tokens_add_up(&self) {
        let rows = |ns: &str, contract: &[u8], prefix: &[u8]| -> Vec<Vec<u8>> {
            let rows = self.state.execution_state.namespaces.get(ns).expect("rows");
            let prefix = hex::encode([contract, prefix].concat());
            rows.iter()
                .filter(|(key, _)| key.starts_with(&prefix))
                .map(|(_, value)| value.to_vec())
                .collect()
        };
        let text = |raw: Vec<u8>| -> u128 {
            String::from_utf8(raw)
                .expect("text")
                .parse()
                .expect("a number")
        };
        let held: u128 = rows(NS_WASM_STORE, &self.cw20, b":cw20:bal:")
            .into_iter()
            .map(text)
            .sum();
        assert_eq!(held, 3_000, "a CW20 transfer made or lost tokens");

        let number = |raw: Vec<u8>| u128::from_le_bytes(raw.try_into().expect("16 bytes"));
        let home = [b"res:".as_slice(), &self.module].concat();
        let held: u128 = rows(NS_MOVE_STATE, &home, b":fa:bal:")
            .into_iter()
            .map(number)
            .sum();
        let supply: u128 = rows(NS_MOVE_STATE, &home, b":fa:supply")
            .into_iter()
            .map(number)
            .sum();
        assert_eq!(held, supply, "a Move transfer made or lost tokens");
    }
}

#[test]
fn no_random_program_or_message_makes_an_engine_fault_or_a_coin() {
    let steps = std::env::var("HISTORY_STEPS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(1_500);
    let salt = crate::tests::random_history::salt().wrapping_mul(0xD6E8_FEB8_6659_FD93);
    let mut endings: BTreeMap<_, usize> = BTreeMap::new();
    for seed in 1..=3u64 {
        let mut world = World::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ salt);
        for _ in 0..steps {
            world.step();
        }
        world.tokens_add_up();
        for (ending, count) in world.endings {
            *endings.entry(ending).or_default() += count;
        }
    }
    println!("{endings:?}");
    for ee in ENGINES {
        for ending in ["success", "revert"] {
            let seen = endings.get(&(ee.0, ending)).copied().unwrap_or(0);
            assert!(
                seen > 20,
                "engine {} hardly met {ending}: {endings:?}",
                ee.0
            );
        }
    }
}
