//! A long random history of the small settlement doors: notary roots that are
//! anchored, crowd their table and leave it; parts of proofs that are posted,
//! posted again, put together and swept; zk programs that are allowed and
//! revoked; templates that present a domain; and domains that freeze, thaw
//! and end under all of it. A plain book kept beside the state says after
//! every step what stands, and what a refused transaction may not move.

use std::collections::{BTreeMap, BTreeSet};

use crate::consensus::notary::{NotaryAnchorRecord, MAX_NOTARY_ROOTS, NOTARY_KEEP_BLOCKS};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::DEFAULT_CHAIN_ID;
use crate::domain::registry::{
    DOMAIN_INACTIVITY_RETIREMENT_BLOCKS as WINDOW, MAX_ZK_PROGRAMS_PER_DOMAIN,
    MIN_DOMAIN_OPERATOR_BOND as BOND,
};
use crate::domain::sovereign::{
    ComplianceEvidence, DomainLifecycleState, SovereignDomainClass, SovereignDomainTemplate,
};
use crate::domain::types::{ConsensusDomain, ConsensusKind, DomainId, DomainStatus, Hash32};
use crate::settlement::domains::{execute_settlement_tx, SettlementTx, SettlementTxContext};
use crate::settlement::proof_parts::ProofPart;
use crate::tokenomics::pool_deposit::crowding_floor;

const ACCOUNTS: u8 = 4;
const FUNDS: u64 = 12 * BOND;
/// How long a posted part stays, as the module says it.
const PART_BLOCKS: u64 = 60;
const FEE: u64 = 7;

struct Dice(u64);

impl Dice {
    fn roll(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below.max(1)
    }
}

/// One domain as the book has it.
struct Row {
    operator: u8,
    frozen: bool,
    programs: BTreeSet<Hash32>,
    template: Option<SovereignDomainTemplate>,
    last_active: u64,
}

struct Anchor {
    by: u8,
    count: u64,
    height: u64,
    deposit: u64,
}

struct Story {
    state: AccountState,
    dice: Dice,
    domains: BTreeMap<DomainId, Row>,
    spent: BTreeSet<DomainId>,
    anchors: BTreeMap<Hash32, Anchor>,
    /// What each posted part holds, and the last block it is there for.
    parts: BTreeMap<u8, u64>,
    supply: u128,
    seen: BTreeMap<&'static str, u32>,
}

fn who(account: u8) -> Address {
    Address::from([0xD0 + account; 32])
}

/// Part number `n`: another length and other bytes than every other one.
fn bytes_of(n: u8) -> Vec<u8> {
    vec![n; 3 + usize::from(n)]
}

fn part(n: u8) -> ProofPart {
    ProofPart::cut(&bytes_of(n)).next().expect("a part")
}

fn program(n: u64) -> Hash32 {
    let mut hash = [0x9A; 32];
    hash[..8].copy_from_slice(&n.to_le_bytes());
    hash
}

impl Story {
    /// `crowd` roots stand already, anchored by nobody the book follows.
    fn new(seed: u64, crowd: usize) -> Self {
        let mut state = AccountState::new();
        for account in 0..ACCOUNTS {
            state.add_balance(&who(account), FUNDS);
        }
        state.current_block_height = 1;
        for n in 0..crowd {
            let mut root = [0xCC; 32];
            root[..8].copy_from_slice(&(n as u64).to_le_bytes());
            let record = NotaryAnchorRecord {
                height: 1,
                entry_count: 1,
            };
            state.settlement.notary.roots.insert(root, record);
        }
        let supply = state.total_bud_committed();
        Self {
            state,
            dice: Dice(seed | 1),
            domains: BTreeMap::new(),
            spent: BTreeSet::new(),
            anchors: BTreeMap::new(),
            parts: BTreeMap::new(),
            supply,
            seen: BTreeMap::new(),
        }
    }

    fn note(&mut self, what: &'static str) {
        *self.seen.entry(what).or_default() += 1;
    }

    /// Send `tx` from `account`. A refused one leaves every registry and
    /// every balance where it was.
    fn send(&mut self, account: u8, tx: &SettlementTx, due: bool, what: &str) {
        let context = SettlementTxContext {
            sender: who(account),
            chain_id: DEFAULT_CHAIN_ID,
            fee: FEE,
            bls: crate::cross_domain::external::IntakeState::production_bls,
        };
        // A full table of roots is too much to hash at every step.
        let rooted = self.state.settlement.notary.roots.len() < 1_000;
        let before = rooted.then(|| self.state.calculate_state_root());
        let done = execute_settlement_tx(&mut self.state, &context, tx);
        assert_eq!(done.is_ok(), due, "{what} by {account}: {done:?}");
        if let Some(before) = before {
            let moved = self.state.calculate_state_root() != before;
            assert_eq!(moved, due, "{what} by {account}: the state root");
        }
    }

    fn spendable(&self, account: u8) -> u64 {
        let bonds = self
            .domains
            .values()
            .filter(|row| row.operator == account)
            .count() as u64
            * BOND;
        let deposits: u64 = self
            .anchors
            .values()
            .filter(|anchor| anchor.by == account)
            .map(|anchor| anchor.deposit)
            .sum();
        FUNDS - bonds - deposits
    }

    fn pick(&mut self) -> Option<DomainId> {
        let at = self.dice.roll(self.domains.len() as u64) as usize;
        self.domains.keys().nth(at).copied()
    }

    /// The operator of `id`, or now and then somebody else.
    fn hand(&mut self, id: DomainId) -> (u8, bool) {
        let operator = self.domains[&id].operator;
        if self.dice.roll(8) == 0 {
            ((operator + 1) % ACCOUNTS, false)
        } else {
            (operator, true)
        }
    }

    fn register(&mut self) {
        let now = self.state.current_block_height;
        let id = 200 + self.spent.len() as DomainId + self.dice.roll(6) as DomainId;
        let account = self.dice.roll(u64::from(ACCOUNTS)) as u8;
        // A domain nobody uses gives its slot back when another one comes.
        let idle: Vec<DomainId> = self
            .domains
            .iter()
            .filter(|(_, row)| !row.frozen && now - row.last_active >= WINDOW)
            .map(|(id, _)| *id)
            .collect();
        if self.domains.len() >= 5
            || self.spendable(account) < BOND + FEE
            || self.domains.contains_key(&id)
            || self.spent.contains(&id)
        {
            return;
        }
        let first = program(self.dice.roll(200));
        let domain = ConsensusDomain {
            operator: Some(who(account)),
            zk_program_allowlist: vec![first],
            ..crate::domain::default_domain(
                id,
                ConsensusKind::Zk,
                9_000 + u64::from(id),
                "zk-proof-verification",
                1,
            )
        };
        let tx = SettlementTx::RegisterDomain(Box::new(domain));
        self.send(account, &tx, true, "a registration");
        for idle in idle {
            self.domains.remove(&idle);
            self.spent.insert(idle);
            self.note("slot returned");
        }
        self.domains.insert(
            id,
            Row {
                operator: account,
                frozen: false,
                programs: BTreeSet::from([first]),
                template: None,
                last_active: now,
            },
        );
        self.note("registered");
    }

    fn set_program(&mut self) {
        let Some(domain_id) = self.pick() else { return };
        let (account, operator) = self.hand(domain_id);
        let program = program(self.dice.roll(200));
        let allow = self.dice.roll(5) != 0;
        let row = self.domains.get_mut(&domain_id).expect("the row");
        let (due, what) = if allow {
            let full = row.programs.len() >= MAX_ZK_PROGRAMS_PER_DOMAIN;
            let due = operator && !full && !row.programs.contains(&program);
            if due {
                row.programs.insert(program);
            }
            let what = match (due, full) {
                (true, _) => "allowed",
                (_, true) => "allowlist full",
                _ => "allowance refused",
            };
            (due, what)
        } else {
            let due = operator && row.programs.remove(&program);
            (due, if due { "revoked" } else { "revocation refused" })
        };
        let tx = SettlementTx::SetZkProgram {
            domain_id,
            program,
            allow,
        };
        self.send(account, &tx, due, what);
        self.note(what);
    }

    fn present(&mut self) {
        let Some(id) = self.pick() else { return };
        let (account, operator) = self.hand(id);
        let lifecycle = match self.dice.roll(5) {
            0 => DomainLifecycleState::Draft,
            1 => DomainLifecycleState::Frozen,
            _ => DomainLifecycleState::Active,
        };
        let kind = if self.dice.roll(8) == 0 {
            ConsensusKind::PoA
        } else {
            ConsensusKind::Zk
        };
        let kyc = self.dice.roll(10) == 0;
        let compliance = ComplianceEvidence {
            policy_hash: [1 + self.dice.roll(3) as u8; 32],
            authority_set_hash: [2; 32],
            jurisdiction_hash: [3; 32],
            audit_commitment: [4; 32],
        };
        let mut template = SovereignDomainTemplate::new(
            id,
            SovereignDomainClass::PublicSector,
            kind.clone(),
            who(account),
            kyc,
            compliance,
            lifecycle.clone(),
        );
        let forged = self.dice.roll(12) == 0;
        if forged {
            template.template_id = [0x66; 32];
        }
        let row = self.domains.get_mut(&id).expect("the row");
        let due = operator
            && !row.frozen
            && !kyc
            && !forged
            && kind == ConsensusKind::Zk
            && lifecycle != DomainLifecycleState::Frozen
            && row.template.as_ref() != Some(&template);
        if due {
            row.template = Some(template.clone());
        }
        let what = if due { "presented" } else { "template refused" };
        let tx = SettlementTx::RegisterSovereignTemplate(Box::new(template));
        self.send(account, &tx, due, what);
        self.note(what);
    }

    /// The door of a freeze has its own history; here it only changes what
    /// the other doors may do.
    fn turn(&mut self) {
        let Some(id) = self.pick() else { return };
        let row = self.domains.get_mut(&id).expect("the row");
        let next = if row.frozen {
            DomainStatus::Active
        } else {
            DomainStatus::Frozen
        };
        row.frozen = !row.frozen;
        let domains = &mut self.state.settlement.domains;
        domains.transition_status_checked(id, next).expect("moves");
        self.note("turned");
    }

    fn retire(&mut self) {
        let now = self.state.current_block_height;
        let old = |row: &Row| now - row.last_active >= WINDOW;
        let Some(id) = self.pick() else { return };
        let (account, operator) = self.hand(id);
        let row = &self.domains[&id];
        let due = operator && !row.frozen && old(row);
        let what = if due { "retired" } else { "retirement refused" };
        self.send(
            account,
            &SettlementTx::RetireDomain { domain_id: id },
            due,
            what,
        );
        if due {
            self.domains.remove(&id);
            self.spent.insert(id);
        }
        self.note(what);
    }

    fn anchor(&mut self) {
        let account = self.dice.roll(u64::from(ACCOUNTS)) as u8;
        let mut root = [0xAA; 32];
        root[0] = self.dice.roll(40) as u8;
        if self.dice.roll(20) == 0 {
            root = [0; 32];
        }
        let count = self.dice.roll(9);
        let deposit = crowding_floor(self.state.settlement.notary.roots.len(), MAX_NOTARY_ROOTS);
        let funded = deposit == 0 || self.spendable(account) >= FEE + deposit;
        let fresh = root != [0; 32] && count != 0 && !self.anchors.contains_key(&root);
        let due = fresh && funded;
        let what = match (due, deposit) {
            (true, 0) => "anchored",
            (true, _) => "anchored with a deposit",
            _ => "anchor refused",
        };
        let tx = SettlementTx::NotaryAnchor {
            root,
            entry_count: count,
        };
        // An anchor whose deposit does not stand is undone with its
        // transaction by the executor, not by the door.
        if !fresh || funded {
            self.send(account, &tx, due, what);
        }
        if due {
            self.anchors.insert(
                root,
                Anchor {
                    by: account,
                    count,
                    height: self.state.current_block_height,
                    deposit,
                },
            );
        }
        self.note(what);
    }

    fn post(&mut self) {
        let account = self.dice.roll(u64::from(ACCOUNTS)) as u8;
        let n = self.dice.roll(24) as u8;
        let until = self.state.current_block_height + PART_BLOCKS;
        let before = self.parts.insert(n, until);
        let what = match before {
            None => "posted",
            Some(_) => "posted again",
        };
        let tx = SettlementTx::PostProofPart(part(n));
        // The same part in the same block changes nothing, and is no error.
        if before == Some(until) {
            let context = SettlementTxContext {
                sender: who(account),
                chain_id: DEFAULT_CHAIN_ID,
                fee: FEE,
                bls: crate::cross_domain::external::IntakeState::production_bls,
            };
            execute_settlement_tx(&mut self.state, &context, &tx).expect("posted");
        } else {
            self.send(account, &tx, true, what);
        }
        self.note(what);
    }

    /// A submission names its parts in any order, one of them twice too.
    fn assemble(&mut self) {
        let named: Vec<u8> = (0..1 + self.dice.roll(3))
            .map(|_| self.dice.roll(24) as u8)
            .collect();
        let ids: Vec<Hash32> = named.iter().map(|n| part(*n).id()).collect();
        let whole = self.state.settlement.proof_parts.assemble(&ids);
        if named.iter().all(|n| self.parts.contains_key(n)) {
            let expected: Vec<u8> = named.iter().flat_map(|n| bytes_of(*n)).collect();
            assert_eq!(whole.expect("every part is there"), expected);
            self.note("assembled");
        } else {
            assert!(whole.is_err(), "a part is missing: {named:?}");
            self.note("part missing");
        }
    }

    /// The end of a block, and now and then the end of an epoch.
    fn blocks_pass(&mut self) {
        let now = self.state.current_block_height;
        self.state.settlement.on_block_end(now);
        self.parts.retain(|_, until| *until > now);
        if self.dice.roll(12) == 0 {
            self.state.advance_epoch(u128::from(now), DEFAULT_CHAIN_ID);
            let before = self.anchors.len();
            self.anchors
                .retain(|_, anchor| now - anchor.height < NOTARY_KEEP_BLOCKS);
            if self.anchors.len() < before {
                self.note("roots left");
            }
        }
        self.state.current_block_height += match self.dice.roll(150) {
            0 => NOTARY_KEEP_BLOCKS / 2 + self.dice.roll(NOTARY_KEEP_BLOCKS),
            1..=3 => WINDOW / 2 + self.dice.roll(WINDOW),
            _ => 1 + self.dice.roll(4),
        };
    }

    fn check(&self) {
        let settlement = &self.state.settlement;
        assert_eq!(settlement.domains.len(), self.domains.len());
        for (id, row) in &self.domains {
            let domain = settlement.domains.get(*id).expect("the record stands");
            let programs: BTreeSet<Hash32> = domain.zk_program_allowlist.iter().copied().collect();
            assert_eq!(programs, row.programs, "the programs of {id}");
            assert_eq!(domain.zk_program_allowlist.len(), programs.len());
            assert_eq!(domain.status == DomainStatus::Frozen, row.frozen);
            assert_eq!(
                settlement.sovereign.templates.get(id),
                row.template.as_ref(),
                "the template of {id}"
            );
        }
        let presented = self.domains.values().filter(|r| r.template.is_some());
        assert_eq!(settlement.sovereign.templates.len(), presented.count());
        for (root, anchor) in &self.anchors {
            let record = settlement.notary.roots.get(root).expect("the root stands");
            assert_eq!(
                (record.height, record.entry_count),
                (anchor.height, anchor.count)
            );
        }
        let followed = settlement.notary.roots.keys().filter(|r| r[31] == 0xAA);
        assert_eq!(followed.count(), self.anchors.len());
        let backed = self.anchors.values().filter(|a| a.deposit > 0).count();
        assert_eq!(self.state.pool_deposit_rows.len(), backed);
        for account in 0..ACCOUNTS {
            assert_eq!(
                self.state.spendable_balance(&who(account)),
                self.spendable(account),
                "the money of {account}"
            );
        }
        assert_eq!(self.state.total_bud_committed(), self.supply);
    }

    fn step(&mut self) {
        match self.dice.roll(100) {
            0..=5 => self.register(),
            6..=35 => self.set_program(),
            36..=47 => self.present(),
            48..=50 => self.turn(),
            51..=54 => self.retire(),
            55..=66 => self.anchor(),
            67..=78 => self.post(),
            79..=86 => self.assemble(),
            _ => self.blocks_pass(),
        }
        self.check();
    }
}

#[test]
fn a_random_history_of_the_small_doors_against_a_book() {
    let steps: u32 = std::env::var("HISTORY_STEPS")
        .ok()
        .and_then(|steps| steps.parse().ok())
        .unwrap_or(2_500);
    let mut seen: BTreeMap<&'static str, u32> = BTreeMap::new();
    let half = MAX_NOTARY_ROOTS / 2;
    for (seed, crowd) in [(0x51, 0), (0xD0_33, 0), (0xACE5, half), (0xBEE, half - 5)] {
        let mut story = Story::new(super::random_history::salt() ^ seed, crowd);
        for _ in 0..steps {
            story.step();
        }
        for (what, times) in story.seen {
            *seen.entry(what).or_default() += times;
        }
    }
    for what in [
        "registered",
        "slot returned",
        "allowed",
        "allowlist full",
        "allowance refused",
        "revoked",
        "revocation refused",
        "presented",
        "template refused",
        "turned",
        "retired",
        "retirement refused",
        "anchored",
        "anchored with a deposit",
        "anchor refused",
        "roots left",
        "posted",
        "posted again",
        "assembled",
        "part missing",
    ] {
        assert!(seen.contains_key(what), "never {what}: {seen:?}");
    }
}
