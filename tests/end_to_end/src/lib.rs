//! A town: one chain, its validators, the relays some of them offer, and the
//! door a person's home reaches them through, in one process.
//!
//! Everything but the wires is the real thing. Blocks are produced and
//! checked by the chain, validators answer with signed transactions out of
//! the duty code, a question to a node is sealed and carried by a relay that
//! counts it on a meter, and the homes are the ones `bud-home` runs. What a
//! node or a relay could write to a log is kept, so a test can read it.

use bud_core::mailbox::keepers;
use bud_core::relayed::{hear, ASK_SIZES, FREE_ANSWER, SHORT_ASK};
use bud_core::ticket::purchase_id;
use bud_home::ways::{Node, RelayAt, Route};
use bud_lane::net::{place_answer, NetError, Network};
use budlum_core::bud::duty::{DutySend, DutyStep, DutyTask, DutyWorker};
use budlum_core::bud::lane::rpc::{answer as lane_answer, LANE_METHODS};
use budlum_core::bud::params::BudParams;
use budlum_core::bud::rpc::{BudRpcService, BudRpcView, BUD_RPC_METHODS};
use budlum_core::bud::symbol_protocol::VerifiedSymbolItem;
use budlum_core::bud::tx::BudTx;
use budlum_core::chain::blockchain::{Blockchain, DutyView};
use budlum_core::consensus::ldf::lanes::WorkMember;
use budlum_core::consensus::ldf::sig::LaneKey;
use budlum_core::consensus::pow::PoWEngine;
use budlum_core::core::address::Address;
use budlum_core::crypto::hpke::HpkeKeyPair;
use budlum_core::crypto::primitives::KeyPair;
use budlum_core::network::board_duty::{tasks, BoardSecrets};
use budlum_core::network::mailbox::Mailbox;
use budlum_core::network::shared_lane::{CarryBook, SharedLane};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// The network the town runs: the testnet's clock.
pub const CHAIN: u64 = 45_261;
/// The blocks of one hour of it.
pub const HOUR: u64 = 1_200;
/// The blocks of one epoch of it.
pub const EPOCH: u64 = 50;
/// The epochs of one day of it.
pub const DAY_EPOCHS: u64 = 576;
/// Blocks between the tip and the last final one.
const BEHIND: u64 = 3;
/// Blocks that pass while a home waits once.
const REST_BLOCKS: u64 = 4;
/// What an account starts with, in atoms.
const PURSE: u64 = 1_000_000_000_000;

/// What a validator puts down, in atoms.
const STAKE: u64 = 10_000_000_000;

/// A 32-byte name.
pub type Hash = [u8; 32];
/// Why something did not work, in words.
pub type Words = String;

/// 32 bytes nobody can guess.
#[must_use]
pub fn random() -> Hash {
    rand::random()
}

fn words(e: impl std::fmt::Display) -> Words {
    e.to_string()
}

struct Validator {
    key: KeyPair,
    address: Hash,
    board: BoardSecrets,
    receive: HpkeKeyPair,
    mail: Mailbox,
    worker: DutyWorker,
}

struct Relay {
    url: String,
    /// Which validator offers it.
    of: usize,
    carry: CarryBook,
    lane: SharedLane,
    /// The purchase its lane waits to make.
    wants: Option<BudTx>,
    /// Bytes it carried, and those of them a meter paid.
    carried: u64,
}

/// The parts of a town.
pub struct Parts {
    /// The chain every node keeps.
    pub chain: Blockchain,
    rpc: BudRpcService,
    validators: Vec<Validator>,
    relays: Vec<Relay>,
    /// What the answering nodes could write to a log: method and fields.
    pub heard: Vec<String>,
    /// What the relays could.
    pub carried: Vec<String>,
    /// Transactions the chain refused, with its reason.
    pub refused: Vec<String>,
    started: Instant,
    dir: TempDir,
}

/// One chain with its people.
pub struct Town(Mutex<Parts>);

/// This process's chain as the network a lane speaks to.
struct Here<'a>(&'a mut Blockchain);

impl Network for Here<'_> {
    fn ask(&mut self, method: &'static str, params: Value) -> Result<Value, NetError> {
        lane_answer(self.0, method, &params).map_err(NetError::Refused)
    }
}

fn hash_of(params: &Value, name: &str) -> Result<Hash, Words> {
    let text = params.get(name).and_then(Value::as_str).unwrap_or_default();
    let mut out = [0; 32];
    hex::decode_to_slice(text, &mut out).map_err(|_| format!("bad `{name}`"))?;
    Ok(out)
}

fn bytes_of(params: &Value, name: &str) -> Result<Vec<u8>, Words> {
    let text = params.get(name).and_then(Value::as_str).unwrap_or_default();
    hex::decode(text).map_err(|_| format!("bad `{name}`"))
}

fn number_of(params: &Value, name: &str) -> Result<u64, Words> {
    params
        .get(name)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing `{name}`"))
}

fn refusal(reason: impl std::fmt::Display) -> Words {
    format!("-32050: {reason}")
}

fn due(reason: impl std::fmt::Display) -> Words {
    format!("-32051: {reason}")
}

/// A seat in the work lane. Its key signs nothing: this chain is made by one
/// process and locks no block.
fn work_member() -> WorkMember {
    WorkMember {
        standby: None,
        bond: u128::from(STAKE),
        key: LaneKey::Lms {
            era_start: 0,
            public_key: vec![0; 56],
        },
        hcle_commitment: [0; 32],
        last_leaf: None,
        recent_leaves: Vec::new(),
        work_credit: 0,
        joined_epoch: 0,
    }
}

fn validator(n: u8, dir: &Path) -> Result<Validator, Words> {
    let key = KeyPair::from_seed(&[0x40 + n; 32]).map_err(words)?;
    let board = BoardSecrets::open(&dir.join(format!("{n}.board")))?;
    Ok(Validator {
        address: key.public_key_bytes(),
        receive: board.receive_keys()?,
        mail: Mailbox::open(&dir.join(format!("{n}.mail")), 0).map_err(words)?,
        key,
        board,
        worker: DutyWorker::new(),
    })
}

impl Parts {
    fn height(&self) -> u64 {
        (self.chain.chain.len() as u64).saturating_sub(1)
    }

    /// What the node of `who` says of itself, with its next nonce and the fee.
    fn view(&self, who: &Address) -> DutyView {
        self.chain.bud_duty_view(who)
    }

    fn send(&mut self, key: &KeyPair, tx: BudTx) -> Result<u64, Words> {
        let from = Address::from(key.public_key_bytes());
        let duty = DutySend {
            tx,
            proofs: Vec::new(),
            acks: 0,
            answers: 0,
        };
        let view = self.view(&from);
        let mut tx = view.transaction(from, &duty, view.nonce);
        // What is no duty pays the pool's floor.
        tx.fee = tx.fee.max(1);
        tx.sign(key);
        self.chain.add_transaction(tx).map(|()| view.nonce)
    }

    /// The duties of validator `at` at this block, signed and in the pool.
    /// A relay buys the ticket of its lane among them, so that no nonce is
    /// used twice; what did not go out is drawn again at the next block.
    fn duty(&mut self, at: usize) {
        let relay = self.relays.iter().position(|r| r.of == at);
        let wanted = relay.and_then(|r| self.relays.get_mut(r)?.wants.take());
        let waits = wanted.is_some();
        let bought = self.duties(at, wanted);
        let height = self.height();
        let Some(relay) = relay.and_then(|r| self.relays.get_mut(r)) else {
            return;
        };
        if let Some(id) = bought {
            relay.lane.bought(id, height);
        } else if waits {
            relay.lane.not_bought();
        }
    }

    /// Sends them, `wanted` first, and says which purchase went out.
    fn duties(&mut self, at: usize, wanted: Option<BudTx>) -> Option<Hash> {
        let v = self.validators.get_mut(at)?;
        let me = Address::from(v.address);
        let mut view = self.chain.bud_duty_view(&me);
        view.plan.tasks.extend(tasks(&v.board, CHAIN, &view.board));
        if let Some(tx) = wanted {
            view.plan.tasks.insert(0, DutyTask::Board(Box::new(tx)));
        }
        let step = v
            .worker
            .step(view.height, view.nonce, &view.plan, view.batches);
        let DutyStep::Send { txs, nonce } = step else {
            return None;
        };
        let mut bought = None;
        for (at, duty) in (nonce..).zip(&txs) {
            let mut signed = view.transaction(me, duty, at);
            signed.fee = signed.fee.max(1);
            signed.sign(&v.key);
            if let Err(e) = self.chain.add_transaction(signed) {
                let what: String = format!("{:?}", duty.tx).chars().take(60).collect();
                self.refused.push(format!("{what}: {e}"));
                break;
            }
            v.worker.sent(at, view.height);
            if matches!(duty.tx, BudTx::BuyTickets { .. }) {
                bought = Some(purchase_id(&v.key.public_key_bytes(), at));
            }
        }
        bought
    }

    /// The relays' work at one block: claims, and the hour of the lane.
    fn relay_work(&mut self) {
        let height = self.height();
        let now = self.started + Duration::from_secs(height.saturating_mul(3));
        let lanes = &self.chain.state.lanes;
        let (hour, epoch) = (lanes.hours.hour(), self.chain.state.epoch_index);
        for relay in &mut self.relays {
            let settled: Vec<(u64, u16)> = relay
                .carry
                .meters()
                .into_iter()
                .filter_map(|n| Some((n, self.chain.state.lanes.seat(n)?.owner.authority.at)))
                .collect();
            let claims = relay.carry.claims(hour, &settled);
            if !claims.is_empty() {
                self.chain.submit_lane_messages(&claims, None);
            }
            let mut net = Here(&mut self.chain);
            match relay.lane.step(&mut net, (hour, height, epoch), now) {
                Ok(Some((season, class, blinded))) => {
                    relay.wants = Some(BudTx::BuyTickets {
                        season,
                        class,
                        blinded,
                        max_fee: None,
                        nonce: 0,
                    })
                }
                Ok(None) => {}
                Err(e) => self.refused.push(format!("the lane: {e}")),
            }
        }
    }

    /// One block with everything validators and relays do for it.
    fn block(&mut self) -> Result<(), Words> {
        self.relay_work();
        for at in 0..self.validators.len() {
            self.duty(at);
        }
        self.chain.check_lane_pool();
        // One after the other: who makes no block for long is suspended.
        let turn = usize::try_from(self.height()).map_err(words)?;
        let producer = turn
            .checked_rem(self.validators.len())
            .and_then(|at| self.validators.get(at))
            .map(|v| v.address);
        let producer = Address::from(producer.unwrap_or_default());
        self.chain
            .produce_block(producer)
            .ok_or("the chain made no block")?;
        let height = self.height();
        let ldf = &mut self.chain.state.settlement.ldf;
        ldf.final_height = height.saturating_sub(BEHIND);
        Ok(())
    }

    /// What a node answers to `method`.
    fn answer(&mut self, method: &str, params: &Value) -> Result<Value, Words> {
        if LANE_METHODS.contains(&method) {
            return lane_answer(&mut self.chain, method, params);
        }
        if method == "bud_storagePutSymbols" {
            let items: Vec<VerifiedSymbolItem> =
                serde_json::from_value(params.get("items").cloned().unwrap_or_default())
                    .map_err(words)?;
            let segment = number_of(params, "segment")?;
            let (holder, object) = (hash_of(params, "holder")?, hash_of(params, "object")?);
            let stored = self
                .chain
                .admit_bud_symbols(&holder, &object, segment, &items, false)?;
            return Ok(json!({ "stored": stored }));
        }
        if method == "bud_publicDigestPrefix" {
            let prefix = params
                .get("prefix")
                .and_then(Value::as_str)
                .and_then(budlum_core::bud::dedup_index::DigestPrefix::parse)
                .ok_or("`prefix` is five hex digits")?;
            let rows = self.chain.state.bud.public_digests(prefix);
            return Ok(rows
                .into_iter()
                .map(|(digest, object)| {
                    json!({ "digest": hex::encode(digest), "object": hex::encode(object) })
                })
                .collect());
        }
        if !BUD_RPC_METHODS.contains(&method) {
            return Err(format!("no such method: {method}"));
        }
        let state = &self.chain.state;
        let view = BudRpcView {
            registry: &state.bud,
            nfts: Some(&state.nft_registry),
            epoch: state.epoch_index,
            accounts: Some((state, CHAIN)),
        };
        let source = self.chain.bud_symbol_source();
        self.rpc.handle_in(method, params, view, &source, 0)
    }

    /// The validator `server` opens a question, answers it and seals the
    /// answer.
    fn hear(&mut self, server: &Hash, sealed: &[u8]) -> Result<Vec<u8>, Words> {
        let at = self
            .validators
            .iter()
            .position(|v| v.address == *server)
            .ok_or("no such node")?;
        let keys = &self.validators.get(at).ok_or("no such node")?.receive;
        let mut heard = hear(keys, sealed).map_err(words)?;
        let params = std::mem::take(&mut heard.params);
        self.heard.push(format!("{} {params}", heard.method));
        let answer = if heard.method == "bud_mailboxWait" {
            let tag = hash_of(&params, "tag")?;
            let after = params.get("after").and_then(Value::as_str).unwrap_or("");
            let mail = &self.validators.get(at).ok_or("no such node")?.mail;
            mail.waiting(&tag, after, 0)
        } else {
            self.answer(&heard.method.clone(), &params)
        };
        heard.answer(answer).map_err(words)
    }

    fn relayed(&mut self, at: usize, params: &Value) -> Result<Value, Words> {
        let sealed = bytes_of(params, "sealed").map_err(refusal)?;
        let server = hash_of(params, "server").map_err(refusal)?;
        if !ASK_SIZES.contains(&sealed.len()) {
            return Err(refusal("a length of no sealed question"));
        }
        let meter = params.get("meter").and_then(Value::as_u64);
        self.charge(at, meter, sealed.len(), SHORT_ASK)?;
        let own = self.relays.get(at).and_then(|r| self.validators.get(r.of));
        if own.is_some_and(|v| v.address == server) {
            return Err(refusal("choose another relay"));
        }
        let answer = self.hear(&server, &sealed).map_err(refusal)?;
        self.charge(at, meter, answer.len(), FREE_ANSWER)?;
        Ok(json!({ "sealed": hex::encode(answer) }))
    }

    fn charge(
        &mut self,
        at: usize,
        meter: Option<u64>,
        bytes: usize,
        free: usize,
    ) -> Result<(), Words> {
        let relay = self.relays.get_mut(at).ok_or("no such relay")?;
        match meter {
            Some(meter) => relay.carry.carry(meter, bytes as u64).map_err(due)?,
            None if bytes <= free => {}
            None => return Err(due("a meter pays for more than a scene")),
        }
        relay.carried = relay.carried.saturating_add(bytes as u64);
        Ok(())
    }

    /// The door of relay `at`.
    fn at_relay(&mut self, at: usize, method: &str, params: &Value) -> Result<Value, Words> {
        // What it sees of a question is who asked, the node and the bytes.
        self.carried.push(format!("{method} {params}"));
        let hour = self.chain.state.lanes.hours.hour();
        let height = self.height();
        let final_height = self.chain.state.settlement.ldf.final_height;
        let relay = self.relays.get_mut(at).ok_or("no such relay")?;
        let asked_hour = || u32::try_from(number_of(params, "hour")?).map_err(words);
        match method {
            "bud_relayedServers" => Ok(self
                .validators
                .iter()
                .filter(|v| self.chain.state.bud.board_key(&v.address).is_some())
                .map(|v| {
                    json!({
                        "address": hex::encode(v.address),
                        "key": hex::encode(v.receive.public_key()),
                    })
                })
                .collect()),
            "bud_relayed" => self.relayed(at, params),
            "bud_meterOpen" => {
                let number = number_of(params, "owner")?;
                let seat = self.chain.state.lanes.seat(number);
                let owner = &seat.ok_or_else(|| refusal("no such owner"))?.owner;
                let bound = relay
                    .carry
                    .open_meter(number, owner, (height, final_height))
                    .map_err(refusal)?;
                let (carried, paid) = relay.carry.account(number).unwrap_or_default();
                Ok(json!({ "bound": bound, "carried": carried, "paid": paid }))
            }
            "bud_meterPay" => {
                let number = number_of(params, "owner")?;
                let step = u16::try_from(number_of(params, "at")?).map_err(words)?;
                let key = hash_of(params, "key")?;
                let paid = relay.carry.pay(number, step, &key).map_err(refusal)?;
                Ok(json!({ "paid": paid }))
            }
            "bud_sharedLaneGive" => {
                let root = hash_of(params, "root")?;
                relay
                    .lane
                    .give(asked_hour()?, root, hour)
                    .map_err(refusal)?;
                Ok(json!({ "taken": true }))
            }
            "bud_sharedLanePlace" => {
                let root = hash_of(params, "root")?;
                let place = relay.lane.place(asked_hour()?, &root);
                Ok(place.as_ref().map_or(Value::Null, place_answer))
            }
            "bud_mailboxPut" => {
                let tag = hash_of(params, "tag")?;
                let envelope = bytes_of(params, "envelope")?;
                let meter = number_of(params, "meter")?;
                relay
                    .carry
                    .carry_mail(meter, envelope.len() as u64)
                    .map_err(due)?;
                let all: Vec<Hash> = self.validators.iter().map(|v| v.address).collect();
                let mut kept = 0;
                for keeper in keepers(&tag, &all) {
                    let one = self.validators.iter_mut().find(|v| v.address == keeper);
                    if let Some(v) = one {
                        v.mail.keep(vec![1], &tag, &envelope, 0).map_err(refusal)?;
                        kept += 1;
                    }
                }
                Ok(json!({ "kept": kept }))
            }
            _ => Err(refusal(format!("a relay does not answer {method}"))),
        }
    }
}

impl Town {
    /// A town of `validators`, the first `relays` of which carry for others.
    /// The boards of two seasons have their keys when this returns, and the
    /// relays their lanes.
    ///
    /// # Errors
    ///
    /// What the chain refused.
    pub fn new(validators: u8, relays: u8) -> Result<Self, Words> {
        let dir = tempfile::tempdir().map_err(words)?;
        let mut chain = Blockchain::new(Arc::new(PoWEngine::new(0)), None, CHAIN, None);
        chain.state.bud.set_params(BudParams::NEW_CHAIN);
        let all: Vec<Validator> = (0..validators)
            .map(|n| validator(n, dir.path()))
            .collect::<Result<_, _>>()?;
        for (n, v) in all.iter().enumerate() {
            let who = Address::from(v.address);
            chain.state.add_balance(&who, PURSE);
            chain.state.add_validator(who, STAKE);
            // A board has members of both lanes, and neither fills it alone.
            if n % 2 == 1 {
                let members = &mut chain.state.settlement.work_lane.members;
                members.insert(v.address, work_member());
            }
        }
        let relays = all
            .iter()
            .enumerate()
            .take(usize::from(relays))
            .map(|(of, v)| {
                let at = |kind: &str| dir.path().join(format!("{of}.{kind}"));
                Ok(Relay {
                    url: format!("relay:{of}"),
                    of,
                    carry: CarryBook::open(&at("carry"), v.address)?,
                    lane: SharedLane::open(&at("lane"), CHAIN)?,
                    wants: None,
                    carried: 0,
                })
            })
            .collect::<Result<_, Words>>()?;
        let town = Self(Mutex::new(Parts {
            chain,
            rpc: BudRpcService::default(),
            validators: all,
            relays,
            heard: Vec::new(),
            carried: Vec::new(),
            refused: Vec::new(),
            started: Instant::now(),
            dir,
        }));
        // The directory and the boards come with an epoch, a member's keys
        // with a block after it, and a lane's ticket with one more.
        town.blocks(3 * EPOCH)?;
        Ok(town)
    }

    /// The parts, to look at or to change.
    pub fn parts(&self) -> MutexGuard<'_, Parts> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `count` blocks.
    ///
    /// # Errors
    ///
    /// The chain made none.
    pub fn blocks(&self, count: u64) -> Result<(), Words> {
        let mut parts = self.parts();
        (0..count).try_for_each(|_| parts.block())
    }

    /// Goes to the first block of the next hour, with what it closes.
    ///
    /// # Errors
    ///
    /// As [`Self::blocks`].
    pub fn next_hour(&self) -> Result<u32, Words> {
        let left = HOUR - self.parts().height() % HOUR;
        self.blocks(left)?;
        Ok(self.parts().chain.state.lanes.hours.hour())
    }

    /// The newest root over the hours of the network.
    ///
    /// # Errors
    ///
    /// The chain names none.
    pub fn hours_root(&self) -> Result<Hash, Words> {
        let mut parts = self.parts();
        let last = parts.chain.state.lanes.hours.hour().saturating_sub(1);
        let asked = json!({ "hour": last });
        let answer = parts.answer("bud_laneHour", &asked)?;
        hash_of(&answer, "hours_root")
    }

    /// A day in which nobody does anything: the epochs pass without their
    /// blocks. For a town that keeps no object yet; holders answer no
    /// audits in between.
    ///
    /// # Errors
    ///
    /// As [`Self::blocks`].
    pub fn a_day_passes(&self) -> Result<(), Words> {
        self.parts().chain.state.epoch_index += DAY_EPOCHS;
        self.blocks(EPOCH)
    }

    /// An account with money, out of `seed`.
    ///
    /// # Errors
    ///
    /// The seed gives no key.
    pub fn account(&self, seed: u8) -> Result<KeyPair, Words> {
        let key = KeyPair::from_seed(&[seed; 32]).map_err(words)?;
        let who = Address::from(key.public_key_bytes());
        self.parts().chain.state.add_balance(&who, PURSE);
        Ok(key)
    }

    /// Signs and sends what `bud tickets buy` does with an order of a home.
    /// Returns the purchase's id.
    ///
    /// # Errors
    ///
    /// The chain's refusal.
    pub fn buy(&self, key: &KeyPair, order: &Value) -> Result<Hash, Words> {
        let tx = BudTx::BuyTickets {
            season: u16::try_from(number_of(order, "season")?).map_err(words)?,
            class: u8::try_from(number_of(order, "class")?).map_err(words)?,
            blinded: bytes_of(order, "blinded")?,
            max_fee: Some(number_of(order, "most_atoms")?),
            nonce: 0,
        };
        let nonce = self.parts().send(key, tx)?;
        self.blocks(1)?;
        let id = purchase_id(&key.public_key_bytes(), nonce);
        if self.parts().chain.state.bud.purchase(&id).is_none() {
            return Err("the purchase is not on the chain".into());
        }
        Ok(id)
    }

    /// The way a home takes: every relay of the town.
    #[must_use]
    pub fn route(&self) -> Route {
        let parts = self.parts();
        let relays = parts.relays.iter().filter_map(|r| {
            Some(RelayAt {
                url: r.url.clone(),
                address: parts.validators.get(r.of)?.address,
            })
        });
        Route {
            own: None,
            relays: relays.collect(),
        }
    }

    /// Bytes each relay carried for others.
    #[must_use]
    pub fn carried(&self) -> Vec<u64> {
        self.parts().relays.iter().map(|r| r.carried).collect()
    }

    /// A directory that lives as long as the town.
    #[must_use]
    pub fn room(&self, name: &str) -> std::path::PathBuf {
        self.parts().dir.path().join(name)
    }
}

impl Node for Town {
    fn ask(&self, url: &str, method: &str, params: &Value) -> Result<Value, String> {
        let first = params.get(0).cloned().unwrap_or(Value::Null);
        let mut parts = self.parts();
        match parts.relays.iter().position(|r| r.url == url) {
            Some(at) => parts.at_relay(at, method, &first),
            None => parts.answer(method, &first).map_err(refusal),
        }
    }

    fn rest(&self, _: Duration) {
        // A town whose chain stands still is seen by whoever asks next.
        if let Err(e) = self.blocks(REST_BLOCKS) {
            self.parts().refused.push(e);
        }
    }
}
