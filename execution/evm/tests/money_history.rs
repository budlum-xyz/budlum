//! Random trees of calls that move BUD through every door a contract has:
//! calls with value, creates, self-destructs, payments into another
//! environment (`0x...B001`) and offers taken for BUD (`0x...B002`), any of
//! them inside a frame that later reverts. A plain book kept beside the worker
//! says after every transaction who holds what, which slots were written and
//! which offers stand.

use std::collections::BTreeMap;

use budlum_ee_evm::abi::{
    encode_universal_call_input, encode_uol_offer_bytes, uol_selector, UolOfferRecord,
    NS_UEL_ASSETS, UNIVERSAL_CALL_PRECOMPILE, UOL_PRECOMPILE,
};
use budlum_ee_evm::db::{NS_EVM_ACCOUNT, NS_EVM_CODE, NS_EVM_STORAGE};
use budlum_ee_evm::{EvmWorker, BUDLUM_EVM_CHAIN_ID};
use budlum_uel_abi::mock::MemoryHost;
use budlum_uel_abi::{
    BlockContext, BudAmount, EeCall, EeCallKind, EeId, EeIdentity, EeLog, ExecutionEnvironment,
    HostApi, HostError, HostRead, Namespace, OutOfGas, OutcomeStatus, UniversalCall,
    UniversalResult,
};
use revm::bytecode::opcode;
use revm::primitives::{keccak256, Address, U256};

const CONTRACTS: usize = 5;
const GAS: u64 = 30_000_000;
const CHILD_GAS: u64 = 700;
const PAYER: [u8; 20] = [0xE0; 20];
const SELLER: [u8; 20] = [0xE1; 20];

type Addr = [u8; 20];

struct Dice(u64);

impl Dice {
    fn roll(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below.max(1)
    }
}

/// What the other environment does with a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Takes,
    Fails,
    Refused,
}

#[derive(Debug, Clone)]
enum Act {
    Call {
        to: usize,
        value: u64,
    },
    Look {
        at: usize,
    },
    Bridge {
        value: u64,
        answer: Answer,
        back: u8,
    },
    Accept {
        offer: usize,
    },
    Create {
        value: u64,
        reverts: bool,
    },
}

#[derive(Debug, Clone)]
enum End {
    Stop,
    Revert,
    Destroy { to: usize },
}

#[derive(Debug, Clone)]
struct Script {
    acts: Vec<Act>,
    end: End,
}

#[derive(Debug, Clone)]
struct Offer {
    maker: Addr,
    asset: [u8; 32],
    price: u64,
}

fn contract(n: usize) -> Addr {
    [0xA0 + u8::try_from(n).unwrap_or(0); 20]
}

fn evm(id: Addr) -> EeIdentity {
    EeIdentity {
        ee: EeId::EVM,
        id: id.to_vec(),
    }
}

fn outside() -> EeIdentity {
    EeIdentity {
        ee: EeId::WASM,
        id: b"the other side".to_vec(),
    }
}

fn space(name: &str) -> Namespace {
    let Ok(ns) = Namespace::new(name) else {
        panic!("namespace {name}");
    };
    ns
}

/// The in-memory host with a coordinator's universal call: the value moves
/// with the call, and part of it can come back to the payer.
struct Purse(MemoryHost);

impl HostRead for Purse {
    fn read(&self, ns: &Namespace, key: &[u8]) -> Result<Option<Vec<u8>>, HostError> {
        self.0.read(ns, key)
    }
    fn bud_balance(&self, who: &EeIdentity) -> Result<BudAmount, HostError> {
        self.0.bud_balance(who)
    }
}

impl HostApi for Purse {
    fn write(&mut self, ns: &Namespace, key: &[u8], value: Option<&[u8]>) -> Result<(), HostError> {
        self.0.write(ns, key, value)
    }
    fn universal_call(&mut self, call: UniversalCall) -> Result<UniversalResult, HostError> {
        let [answer, back] = call.input[..] else {
            panic!("a call the test did not make");
        };
        if answer == 2 {
            return Err(HostError::Denied(String::from("refused")));
        }
        let have = self.0.bud_balance(&call.from)?.0;
        if have < call.value.0 {
            return Err(HostError::Insufficient(String::from("payer")));
        }
        self.charge(CHILD_GAS).map_err(|_| HostError::OutOfGas)?;
        if answer == 0 {
            self.bud_transfer(&call.from, &call.target, call.value.0)?;
            let back = u128::from(back).min(call.value.0);
            self.bud_transfer(&call.target, &evm(PAYER), back)?;
        }
        Ok(UniversalResult {
            success: answer == 0,
            output: Vec::new(),
            gas_used: CHILD_GAS,
        })
    }
    fn emit_log(&mut self, log: EeLog) -> Result<(), HostError> {
        self.0.emit_log(log)
    }
    fn charge(&mut self, bgu: u64) -> Result<(), OutOfGas> {
        self.0.charge(bgu)
    }
    fn bud_transfer(
        &mut self,
        from: &EeIdentity,
        to: &EeIdentity,
        attos: u128,
    ) -> Result<(), HostError> {
        self.0.bud_transfer(from, to, attos)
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

/// Everything a frame can change, and so everything a revert takes back.
#[derive(Debug, Clone, Default)]
struct Book {
    /// What the contracts see.
    holds: BTreeMap<Addr, u64>,
    /// What the host has booked while the transaction runs: a payment into
    /// another environment comes out of this one too.
    booked: BTreeMap<Addr, u64>,
    outside: u64,
    nonces: BTreeMap<Addr, u64>,
    slots: BTreeMap<(Addr, u64), u64>,
    offers: BTreeMap<usize, Offer>,
    holders: BTreeMap<[u8; 32], Addr>,
}

impl Book {
    fn holds(&self, who: &Addr) -> u64 {
        self.holds.get(who).copied().unwrap_or(0)
    }

    fn pay(&mut self, from: Addr, to: Addr, value: u64) -> bool {
        if self.holds(&from) < value {
            return false;
        }
        *self.holds.entry(from).or_default() -= value;
        *self.holds.entry(to).or_default() += value;
        true
    }
}

struct Story {
    host: Purse,
    dice: Dice,
    book: Book,
    turn: u64,
    offers_made: usize,
    seen: BTreeMap<&'static str, u32>,
}

fn push(code: &mut Vec<u8>, value: u64) {
    code.push(opcode::PUSH8);
    code.extend_from_slice(&value.to_be_bytes());
}

fn push_address(code: &mut Vec<u8>, to: Addr) {
    code.push(opcode::PUSH20);
    code.extend_from_slice(&to);
}

/// Lays `data` out in memory from 0.
fn store(code: &mut Vec<u8>, data: &[u8]) {
    for (n, chunk) in data.chunks(32).enumerate() {
        let mut word = [0u8; 32];
        word[..chunk.len()].copy_from_slice(chunk);
        code.push(opcode::PUSH32);
        code.extend_from_slice(&word);
        push(code, n as u64 * 32);
        code.push(opcode::MSTORE);
    }
}

fn call(code: &mut Vec<u8>, to: Addr, value: u64, input: &[u8]) {
    store(code, input);
    push(code, 0);
    push(code, 0);
    push(code, input.len() as u64);
    push(code, 0);
    push(code, value);
    push_address(code, to);
    code.push(opcode::GAS);
    code.push(opcode::CALL);
}

fn offer_id(n: usize) -> [u8; 32] {
    let mut id = [0x0F; 32];
    id[..8].copy_from_slice(&(n as u64).to_be_bytes());
    id
}

impl Story {
    fn new(seed: u64) -> Self {
        let mut story = Self {
            host: Purse(MemoryHost::new(u64::MAX)),
            dice: Dice(seed | 1),
            book: Book::default(),
            turn: 0,
            offers_made: 0,
            seen: BTreeMap::new(),
        };
        for n in 0..CONTRACTS {
            story.book.nonces.insert(contract(n), 1);
            story.fund(contract(n), 12);
        }
        story.fund(PAYER, 100_000);
        story
    }

    fn fund(&mut self, who: Addr, value: u64) {
        *self.book.holds.entry(who).or_default() += value;
        *self.host.0.balances.entry(evm(who)).or_default() += u128::from(value);
    }

    fn note(&mut self, what: &'static str) {
        *self.seen.entry(what).or_default() += 1;
    }

    /// Someone puts an asset up for BUD.
    fn make_offer(&mut self) {
        let n = self.offers_made;
        self.offers_made += 1;
        let maker = if self.dice.roll(3) == 0 {
            SELLER
        } else {
            contract(self.dice.roll(CONTRACTS as u64) as usize)
        };
        // Two offers in a row can sell the same asset.
        let mut asset = [0x5A; 32];
        asset[0] = u8::try_from(n / 2 % 250).unwrap_or(0);
        let offer = Offer {
            maker,
            asset,
            price: self.dice.roll(30),
        };
        let record = UolOfferRecord {
            maker,
            class_id: [1; 32],
            asset_id: asset,
            taker: Vec::new(),
            payment: u128::from(offer.price).to_le_bytes().to_vec(),
            amount: 0,
            expiry: 0,
        };
        let Some(row) = encode_uol_offer_bytes(&record) else {
            panic!("offer");
        };
        let key = [b"uol:offer:".as_slice(), &offer_id(n)].concat();
        self.put(NS_UEL_ASSETS, &key, &row);
        let key = [b"uol:holder:".as_slice(), &asset].concat();
        self.put(NS_UEL_ASSETS, &key, &maker);
        self.book.holders.insert(asset, maker);
        self.book.offers.insert(n, offer);
    }

    fn put(&mut self, ns: &str, key: &[u8], value: &[u8]) {
        assert!(self.host.write(&space(ns), key, Some(value)).is_ok());
    }

    fn script(&mut self, n: usize) -> Script {
        let later = (CONTRACTS - n - 1) as u64;
        let mut acts = Vec::new();
        for _ in 0..self.dice.roll(4) {
            let value = self.dice.roll(30);
            let act = match self.dice.roll(10) {
                0..=3 if later > 0 => Act::Call {
                    to: n + 1 + self.dice.roll(later) as usize,
                    value,
                },
                4 if later > 0 => Act::Look {
                    at: n + 1 + self.dice.roll(later) as usize,
                },
                5 | 6 => Act::Bridge {
                    value,
                    answer: match self.dice.roll(5) {
                        0 => Answer::Fails,
                        1 => Answer::Refused,
                        _ => Answer::Takes,
                    },
                    back: self.dice.roll(12) as u8,
                },
                7 => Act::Create {
                    value: value / 4,
                    reverts: self.dice.roll(3) == 0,
                },
                _ => Act::Accept {
                    offer: self.offers_made - 1 - self.dice.roll(4) as usize,
                },
            };
            acts.push(act);
        }
        let end = match self.dice.roll(6) {
            0 | 1 => End::Revert,
            2 if n > 0 => End::Destroy {
                to: self.dice.roll(CONTRACTS as u64) as usize,
            },
            _ => End::Stop,
        };
        Script { acts, end }
    }

    /// The bytecode of `script`: every act leaves in the slot of its number
    /// what it answered.
    fn assemble(&self, script: &Script) -> Vec<u8> {
        let mut code = Vec::new();
        for (slot, act) in script.acts.iter().enumerate() {
            match act {
                Act::Call { to, value } => call(&mut code, contract(*to), *value, &[]),
                Act::Look { at } => {
                    for _ in 0..4 {
                        push(&mut code, 0);
                    }
                    push_address(&mut code, contract(*at));
                    push(&mut code, 200_000);
                    code.push(opcode::STATICCALL);
                }
                Act::Bridge {
                    value,
                    answer,
                    back,
                } => {
                    let word = [*answer as u8, *back];
                    let input = encode_universal_call_input(
                        EeId::WASM.0,
                        &outside().id,
                        &word,
                        u128::from(*value),
                        50_000,
                    );
                    call(&mut code, UNIVERSAL_CALL_PRECOMPILE.into_array(), 0, &input);
                }
                Act::Accept { offer } => {
                    let mut input = uol_selector("accept(bytes32)").to_vec();
                    input.extend_from_slice(&offer_id(*offer));
                    call(&mut code, UOL_PRECOMPILE.into_array(), 0, &input);
                }
                Act::Create { value, reverts } => {
                    let init = if *reverts {
                        [opcode::PUSH0, opcode::PUSH0, opcode::REVERT]
                    } else {
                        [opcode::PUSH0, opcode::PUSH0, opcode::RETURN]
                    };
                    store(&mut code, &init);
                    push(&mut code, 3);
                    push(&mut code, 0);
                    push(&mut code, *value);
                    code.push(opcode::CREATE);
                    code.extend_from_slice(&[opcode::ISZERO, opcode::ISZERO]);
                }
            }
            push(&mut code, self.turn * 2);
            code.push(opcode::ADD);
            push(&mut code, slot as u64);
            code.push(opcode::SSTORE);
        }
        match script.end {
            End::Stop => code.push(opcode::STOP),
            End::Revert => {
                code.extend_from_slice(&[opcode::PUSH0, opcode::PUSH0, opcode::REVERT]);
            }
            End::Destroy { to } => {
                push_address(&mut code, contract(to));
                code.push(opcode::SELFDESTRUCT);
            }
        }
        code
    }

    /// Runs contract `n` in the book. `false` when the frame reverts.
    fn play(&mut self, n: usize, scripts: &[Script]) -> bool {
        let me = contract(n);
        for (slot, act) in scripts[n].acts.iter().enumerate() {
            let done = match act {
                Act::Call { to, value } => {
                    let before = self.book.clone();
                    let held = self.book.pay(me, contract(*to), *value) && self.play(*to, scripts);
                    if !held {
                        self.book = before;
                        self.note("a caught revert");
                    }
                    held
                }
                Act::Look { at } => {
                    scripts[*at].acts.is_empty() && matches!(scripts[*at].end, End::Stop)
                }
                Act::Bridge {
                    value,
                    answer,
                    back,
                } => self.play_bridge(me, *value, *answer, *back),
                Act::Accept { offer } => self.play_accept(me, *offer),
                Act::Create { value, reverts } => self.play_create(me, *value, *reverts),
            };
            let answer = self.turn * 2 + u64::from(done);
            self.book.slots.insert((me, slot as u64), answer);
        }
        match scripts[n].end {
            End::Stop => true,
            End::Revert => false,
            End::Destroy { to } => {
                let all = self.book.holds(&me);
                self.note("a contract that ends");
                self.book.pay(me, contract(to), all)
            }
        }
    }

    fn play_bridge(&mut self, me: Addr, value: u64, answer: Answer, back: u8) -> bool {
        let booked = self.book.booked.get(&me).copied().unwrap_or(0);
        if self.book.holds(&me) < value || answer == Answer::Refused {
            return false;
        }
        if booked < value {
            self.note("money of this transaction cannot leave yet");
            return false;
        }
        if answer == Answer::Takes {
            let back = u64::from(back).min(value);
            *self.book.holds.entry(me).or_default() -= value;
            *self.book.booked.entry(me).or_default() -= value;
            *self.book.holds.entry(PAYER).or_default() += back;
            *self.book.booked.entry(PAYER).or_default() += back;
            self.book.outside += value - back;
            self.note("money that left");
        }
        true
    }

    fn play_accept(&mut self, me: Addr, n: usize) -> bool {
        let Some(offer) = self.book.offers.get(&n).cloned() else {
            return false;
        };
        if self.book.holds(&me) < offer.price || self.book.holders[&offer.asset] != offer.maker {
            return false;
        }
        assert!(self.book.pay(me, offer.maker, offer.price));
        self.book.holders.insert(offer.asset, me);
        self.book.offers.remove(&n);
        self.note("an offer taken");
        true
    }

    fn play_create(&mut self, me: Addr, value: u64, reverts: bool) -> bool {
        if self.book.holds(&me) < value {
            return false;
        }
        let nonce = self.book.nonces.entry(me).or_insert(1);
        let child = Address::from(me).create(*nonce).into_array();
        *nonce += 1;
        if reverts {
            return false;
        }
        self.note("a create that holds");
        self.book.nonces.insert(child, 1);
        self.book.pay(me, child, value)
    }

    fn transaction(&mut self) {
        self.turn += 1;
        self.make_offer();
        while self.offers_made < 5 {
            self.make_offer();
        }
        let scripts: Vec<Script> = (0..CONTRACTS).map(|n| self.script(n)).collect();
        for (n, script) in scripts.iter().enumerate() {
            let code = self.assemble(script);
            let hash = keccak256(&code);
            self.put(NS_EVM_CODE, hash.as_slice(), &code);
            let nonce = self.book.nonces[&contract(n)];
            let row = [&nonce.to_le_bytes()[..], hash.as_slice()].concat();
            self.put(NS_EVM_ACCOUNT, &contract(n), &row);
        }

        let value = self.dice.roll(60);
        let before = self.book.clone();
        let state_before = self.host.0.state.clone();
        assert!(self.book.pay(PAYER, contract(0), value));
        self.book.booked = self.book.holds.clone();
        let holds = self.play(0, &scripts);
        if !holds {
            self.book = before;
            self.note("a transaction that reverts");
        }

        // The host moves the value first and takes it back with a revert.
        let (from, to) = (evm(PAYER), evm(contract(0)));
        assert!(self
            .host
            .bud_transfer(&from, &to, u128::from(value))
            .is_ok());
        let charged = self.host.0.gas_charged;
        let ctx = BlockContext {
            chain_id: BUDLUM_EVM_CHAIN_ID,
            height: 10 + self.turn,
            timestamp_ms: 1_762_000_000_000,
        };
        let call = EeCall {
            kind: EeCallKind::Call,
            caller: from.clone(),
            target: to.clone(),
            value: BudAmount(u128::from(value)),
            input: Vec::new(),
            gas_limit: GAS,
            depth: 0,
            tx_hash: [0x31; 32],
        };
        let Ok(out) = EvmWorker.execute(&ctx, &call, &mut self.host) else {
            panic!("worker fault");
        };
        let told = format!("transaction {}: {scripts:?}", self.turn);
        assert_eq!(out.status == OutcomeStatus::Success, holds, "{told}");
        if holds {
            *self.book.nonces.entry(PAYER).or_default() += 1;
        } else {
            assert_eq!(out.status, OutcomeStatus::Revert, "{told}");
            assert!(self.host.0.state == state_before, "{told}");
            assert!(self
                .host
                .bud_transfer(&to, &from, u128::from(value))
                .is_ok());
        }
        assert_eq!(
            self.host.0.gas_charged - charged,
            out.gas_used,
            "gas of {told}"
        );
        self.compare(&told);
    }

    fn compare(&self, told: &str) {
        let mut held: BTreeMap<Addr, u64> = BTreeMap::new();
        for (who, value) in &self.host.0.balances {
            let value = u64::try_from(*value).unwrap_or(u64::MAX);
            if who.ee != EeId::EVM {
                assert_eq!(value, self.book.outside, "outside, {told}");
                continue;
            }
            let Ok(id) = Addr::try_from(who.id.as_slice()) else {
                panic!("identity {who:?}");
            };
            held.insert(id, value);
        }
        held.retain(|_, value| *value > 0);
        let mut wanted = self.book.holds.clone();
        wanted.retain(|_, value| *value > 0);
        assert_eq!(held, wanted, "balances, {told}");

        let mut slots = BTreeMap::new();
        let (mut offers, mut holders) = (0, BTreeMap::new());
        for ((ns, key), value) in &self.host.0.state {
            if ns == NS_EVM_STORAGE {
                let mut who = [0u8; 20];
                who.copy_from_slice(&key[..20]);
                let slot = U256::from_be_slice(&key[20..]).to::<u64>();
                slots.insert((who, slot), U256::from_be_slice(value).to::<u64>());
            } else if ns == NS_EVM_ACCOUNT {
                let mut who = [0u8; 20];
                who.copy_from_slice(key);
                let mut nonce = [0u8; 8];
                nonce.copy_from_slice(&value[..8]);
                let nonce = u64::from_le_bytes(nonce);
                let wanted = self.book.nonces.get(&who).copied();
                assert_eq!(Some(nonce), wanted, "nonce, {told}");
            } else if key.starts_with(b"uol:offer:") {
                offers += 1;
            } else if let Some(asset) = key.strip_prefix(b"uol:holder:") {
                holders.insert(asset.to_vec(), value.clone());
            }
        }
        assert_eq!(slots, self.book.slots, "slots, {told}");
        assert_eq!(offers, self.book.offers.len(), "offers, {told}");
        let wanted: BTreeMap<_, _> = self
            .book
            .holders
            .iter()
            .map(|(asset, who)| (asset.to_vec(), who.to_vec()))
            .collect();
        assert_eq!(holders, wanted, "holders, {told}");
    }
}

#[test]
fn money_in_random_call_trees_is_where_the_book_has_it() {
    let salt = std::env::var("HISTORY_SALT")
        .ok()
        .and_then(|salt| salt.parse::<u64>().ok())
        .unwrap_or(1);
    let mut seen: BTreeMap<&'static str, u32> = BTreeMap::new();
    for seed in 0..12u64 {
        let mut story = Story::new(salt * 0x9E37_79B9 + seed * 7_919);
        for turn in 0..60 {
            story.transaction();
            if turn % 10 == 9 {
                for n in 0..CONTRACTS {
                    story.fund(contract(n), 8);
                }
            }
        }
        for (what, times) in story.seen {
            *seen.entry(what).or_default() += times;
        }
    }
    for what in [
        "a caught revert",
        "a contract that ends",
        "money of this transaction cannot leave yet",
        "money that left",
        "an offer taken",
        "a create that holds",
        "a transaction that reverts",
    ] {
        assert!(
            seen.get(what).copied().unwrap_or(0) >= 5,
            "{what}: {seen:?}"
        );
    }
}
