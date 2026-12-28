//! A long random history of domains that anybody may register: blocks in
//! order, ahead of their turn, twice, over a wrong parent or against one that
//! stands; votes that thaw a domain or take its tip back; operators that end
//! their domain and slots that return to the pool. A plain book kept beside
//! the state says after every step what each record, its blocks, its anchor
//! and its bond have to be.

use std::collections::{BTreeMap, BTreeSet};

use crate::core::account::{AccountState, PendingDomainTipReset, PendingDomainUnfreeze};
use crate::core::address::Address;
use crate::core::transaction::DEFAULT_CHAIN_ID;
use crate::domain::registry::{
    DOMAIN_INACTIVITY_RETIREMENT_BLOCKS as WINDOW, MIN_DOMAIN_OPERATOR_BOND as BOND,
};
use crate::domain::types::{
    ConsensusDomain, ConsensusKind, DomainCommitment, DomainId, DomainStatus, Hash32,
};
use crate::settlement::domains::{
    accept_verified_commitment, apply_domain_tip_resets, apply_domain_unfreezes,
    execute_settlement_tx, CommitmentOutcome, SettlementTx, SettlementTxContext,
};

const OPERATORS: u8 = 4;
const FUNDS: u64 = 12 * BOND;

struct Dice(u64);

impl Dice {
    fn roll(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below.max(1)
    }
}

/// A block of a domain: its hash and its parent's.
type Link = (Hash32, Hash32);

/// One domain as the book has it.
#[derive(Clone)]
struct Row {
    operator: u8,
    start: Hash32,
    frozen: bool,
    tip: u64,
    /// Every block the hub keeps, those that wait for an earlier one included.
    blocks: BTreeMap<u64, Link>,
    /// The height whose state root stands as the domain's anchor.
    anchor: Option<u64>,
    last_active: u64,
}

impl Row {
    fn tip_hash(&self) -> Hash32 {
        self.blocks
            .get(&self.tip)
            .map_or([0; 32], |(hash, _)| *hash)
    }

    /// What the hub has to answer to a block, and what the book says then.
    fn take(&mut self, height: u64, link: Link, now: u64) -> &'static str {
        if self.frozen {
            return "refused";
        }
        if let Some((standing, _)) = self.blocks.get(&height) {
            if *standing == link.0 {
                return "known";
            }
            self.frozen = true;
            return "frozen";
        }
        self.blocks.insert(height, link);
        let before = self.tip;
        while let Some((_, parent)) = self.blocks.get(&(self.tip + 1)) {
            if self.tip > 0 && *parent != self.tip_hash() {
                self.blocks.remove(&(self.tip + 1));
                self.frozen = true;
                return "frozen";
            }
            self.tip += 1;
            self.last_active = now;
        }
        if self.tip == before {
            return "stored";
        }
        self.anchor = Some(self.tip);
        "advanced"
    }

    fn may_leave(&self, now: u64) -> bool {
        !self.frozen && now - self.last_active >= WINDOW
    }
}

struct Story {
    state: AccountState,
    dice: Dice,
    book: BTreeMap<DomainId, Row>,
    spent: BTreeSet<DomainId>,
    supply: u128,
    seen: BTreeMap<&'static str, u32>,
}

fn boss(who: u8) -> Address {
    Address::from([0xB0 + who; 32])
}

fn state_root(hash: &Hash32) -> Hash32 {
    let mut root = *hash;
    root[31] ^= 0xFF;
    root
}

fn context(who: u8) -> SettlementTxContext {
    SettlementTxContext {
        sender: boss(who),
        chain_id: DEFAULT_CHAIN_ID,
        fee: 0,
        bls: crate::cross_domain::external::IntakeState::production_bls,
    }
}

impl Story {
    fn new(seed: u64) -> Self {
        let mut state = AccountState::new();
        for who in 0..OPERATORS {
            state.add_balance(&boss(who), FUNDS);
        }
        state.current_block_height = 1;
        let supply = state.total_bud_committed();
        Self {
            state,
            dice: Dice(seed | 1),
            book: BTreeMap::new(),
            spent: BTreeSet::new(),
            supply,
            seen: BTreeMap::new(),
        }
    }

    fn note(&mut self, what: &'static str) {
        *self.seen.entry(what).or_default() += 1;
    }

    fn pick(&mut self) -> Option<DomainId> {
        let at = self.dice.roll(self.book.len() as u64) as usize;
        self.book.keys().nth(at).copied()
    }

    fn hash(&mut self) -> Hash32 {
        let mut hash = [0x5A; 32];
        hash[..8].copy_from_slice(&self.dice.roll(u64::MAX).to_le_bytes());
        hash
    }

    fn register(&mut self) {
        let now = self.state.current_block_height;
        // Ids come back often enough to meet a standing and a spent one.
        let id = 100 + self.dice.roll(4 + 2 * self.spent.len() as u64) as DomainId;
        let who = self.dice.roll(u64::from(OPERATORS)) as u8;
        let start = if self.dice.roll(2) == 0 {
            [0; 32]
        } else {
            self.hash()
        };
        let domain = ConsensusDomain {
            operator: Some(boss(who)),
            genesis_state_root: start,
            ..crate::domain::default_domain(
                id,
                ConsensusKind::PoA,
                9_000 + u64::from(id),
                "poa-authority-quorum",
                1,
            )
        };
        let held = self.book.values().filter(|row| row.operator == who).count() as u64;
        let funded = held * BOND + BOND <= FUNDS;
        // The slots of domains nobody ever used go first, whether the
        // registration itself then stands or not.
        if funded {
            let idle: Vec<DomainId> = self
                .book
                .iter()
                .filter(|(_, row)| row.may_leave(now) && row.blocks.is_empty())
                .map(|(id, _)| *id)
                .collect();
            for idle in idle {
                self.book.remove(&idle);
                self.spent.insert(idle);
                self.note("slot returned");
            }
        }
        let taken = self.book.contains_key(&id) || self.spent.contains(&id);
        let done = execute_settlement_tx(
            &mut self.state,
            &context(who),
            &SettlementTx::RegisterDomain(Box::new(domain)),
        );
        assert_eq!(done.is_ok(), funded && !taken, "domain {id}: {done:?}");
        if done.is_err() {
            self.note("registration refused");
            return;
        }
        self.note("registered");
        self.book.insert(
            id,
            Row {
                operator: who,
                start,
                frozen: false,
                tip: 0,
                blocks: BTreeMap::new(),
                anchor: None,
                last_active: now,
            },
        );
    }

    fn block(&mut self) {
        let Some(id) = self.pick() else { return };
        let row = self.book[&id].clone();
        let (height, link) = match self.dice.roll(20) {
            // A block the hub has, once more or with a rival.
            0..=3 if !row.blocks.is_empty() => {
                let at = self.dice.roll(row.blocks.len() as u64) as usize;
                let (height, link) = row.blocks.iter().nth(at).expect("a block");
                if self.dice.roll(10) == 0 {
                    (*height, (self.hash(), link.1))
                } else {
                    (*height, *link)
                }
            }
            // Ahead of its turn: over the block that stands below, if one does.
            4..=8 => {
                let height = row.tip + 2 + self.dice.roll(3);
                let parent = match row.blocks.get(&(height - 1)) {
                    Some((below, _)) => *below,
                    None => self.hash(),
                };
                (height, (self.hash(), parent))
            }
            9 => (row.tip + 1, (self.hash(), self.hash())),
            // The next one, and the parent of the one that waits behind it.
            _ => {
                let mine = match row.blocks.get(&(row.tip + 2)) {
                    Some((_, wanted)) if self.dice.roll(6) != 0 => *wanted,
                    _ => self.hash(),
                };
                (row.tip + 1, (mine, row.tip_hash()))
            }
        };
        let now = self.state.current_block_height;
        let expected = self
            .book
            .get_mut(&id)
            .expect("the row")
            .take(height, link, now);
        let outcome = accept_verified_commitment(
            &mut self.state,
            DomainCommitment {
                domain_id: id,
                domain_height: height,
                domain_block_hash: link.0,
                parent_domain_block_hash: link.1,
                state_root: state_root(&link.0),
                tx_root: [0x22; 32],
                event_root: [0x33; 32],
                finality_proof_hash: [0x44; 32],
                consensus_kind: ConsensusKind::PoA,
                validator_set_hash: [0; 32],
                timestamp_ms: u128::from(now),
                sequence: height,
                producer: None,
                state_updates: BTreeMap::new(),
                hub_echo: None,
                echo_opening: None,
                delivered: Vec::new(),
            },
        );
        let answer = match &outcome {
            Err(_) => "refused",
            Ok(CommitmentOutcome::Idempotent) => "known",
            Ok(CommitmentOutcome::Stored) => "stored",
            Ok(CommitmentOutcome::Advanced) => "advanced",
            Ok(CommitmentOutcome::Frozen(_)) => "frozen",
        };
        assert_eq!(answer, expected, "domain {id} at {height}: {outcome:?}");
        self.note(answer);
    }

    fn thaw(&mut self) {
        let Some(id) = self.pick() else { return };
        let row = self.book.get_mut(&id).expect("the row");
        let frozen = row.frozen;
        if frozen {
            row.frozen = false;
            row.last_active = self.state.current_block_height;
        }
        let request = PendingDomainUnfreeze {
            domain_id: id,
            expected_validator_set_hash: [0; 32],
            justification_hash: [0x4E; 32],
        };
        let thawed = apply_domain_unfreezes(&mut self.state, &[request]);
        assert_eq!(thawed, if frozen { vec![id] } else { Vec::new() });
        self.note(if frozen { "thawed" } else { "thaw refused" });
    }

    fn take_back(&mut self) {
        let Some(id) = self.pick() else { return };
        let row = self.book[&id].clone();
        let target = row.tip.saturating_sub(self.dice.roll(4));
        let honest = match row.blocks.get(&target) {
            Some((hash, _)) if target > 0 => *hash,
            _ => row.start,
        };
        let wrong = self.dice.roll(5) == 0;
        let request = PendingDomainTipReset {
            domain_id: id,
            target_height: target,
            target_hash: if wrong { self.hash() } else { honest },
            justification_hash: [0x4F; 32],
        };
        let moved = apply_domain_tip_resets(&mut self.state, &[request]);
        assert_eq!(moved, if wrong { Vec::new() } else { vec![id] });
        if wrong {
            self.note("reset refused");
            return;
        }
        let row = self.book.get_mut(&id).expect("the row");
        row.tip = target;
        row.blocks.retain(|height, _| *height <= target);
        row.anchor = (target > 0).then_some(target);
        row.last_active = self.state.current_block_height;
        self.note(if target == 0 {
            "reset to the start"
        } else {
            "reset"
        });
    }

    fn retire(&mut self) {
        let Some(id) = self.pick() else { return };
        let row = self.book[&id].clone();
        let who = if self.dice.roll(6) == 0 {
            (row.operator + 1) % OPERATORS
        } else {
            row.operator
        };
        let due = who == row.operator && row.may_leave(self.state.current_block_height);
        let done = execute_settlement_tx(
            &mut self.state,
            &context(who),
            &SettlementTx::RetireDomain { domain_id: id },
        );
        assert_eq!(done.is_ok(), due, "domain {id}: {done:?}");
        if due {
            self.book.remove(&id);
            self.spent.insert(id);
        }
        self.note(if due { "retired" } else { "retirement refused" });
    }

    fn check(&self) {
        let settlement = &self.state.settlement;
        assert_eq!(settlement.domains.len(), self.book.len());
        assert!(settlement.domains.filed_by_id());
        assert!(settlement.commitments.rows_agree());
        let kept: usize = self.book.values().map(|row| row.blocks.len()).sum();
        assert_eq!(settlement.commitments.len(), kept);
        for (id, row) in &self.book {
            let domain = settlement.domains.get(*id).expect("the record stands");
            assert_eq!(
                (
                    domain.last_committed_height,
                    domain.last_committed_hash,
                    domain.status == DomainStatus::Frozen
                ),
                (row.tip, row.tip_hash(), row.frozen),
                "domain {id}"
            );
            for (height, link) in &row.blocks {
                let stored = settlement
                    .commitments
                    .find_by_height(*id, *height)
                    .expect("the block stands");
                assert_eq!(
                    (stored.domain_block_hash, stored.parent_domain_block_hash),
                    *link
                );
            }
            let anchor = row.anchor.map(|height| state_root(&row.blocks[&height].0));
            assert_eq!(self.state.external_roots.get(id).copied(), anchor, "{id}");
        }
        assert_eq!(
            self.state.external_roots.len(),
            self.book
                .values()
                .filter(|row| row.anchor.is_some())
                .count(),
            "an anchor of a domain that left"
        );
        for who in 0..OPERATORS {
            let held = self.book.values().filter(|row| row.operator == who).count() as u64;
            assert_eq!(self.state.get_balance(&boss(who)), FUNDS - held * BOND);
        }
        assert_eq!(self.state.total_bud_committed(), self.supply);
    }

    fn step(&mut self) {
        self.state.current_block_height += match self.dice.roll(60) {
            0 => WINDOW / 2 + self.dice.roll(WINDOW),
            _ => self.dice.roll(3),
        };
        match self.dice.roll(100) {
            0..=7 => self.register(),
            8..=13 => self.thaw(),
            14..=17 => self.take_back(),
            18..=21 => self.retire(),
            _ => self.block(),
        }
        self.check();
    }
}

#[test]
fn a_random_history_of_domains_against_a_book() {
    let steps: u32 = std::env::var("HISTORY_STEPS")
        .ok()
        .and_then(|steps| steps.parse().ok())
        .unwrap_or(1_500);
    let mut seen: BTreeMap<&'static str, u32> = BTreeMap::new();
    for seed in [0x51, 0xD0_33, 0xACE5] {
        let mut story = Story::new(super::random_history::salt() ^ seed);
        for _ in 0..steps {
            story.step();
        }
        for (what, times) in story.seen {
            *seen.entry(what).or_default() += times;
        }
    }
    for what in [
        "registered",
        "registration refused",
        "slot returned",
        "advanced",
        "stored",
        "known",
        "frozen",
        "refused",
        "thawed",
        "thaw refused",
        "reset",
        "reset to the start",
        "reset refused",
        "retired",
        "retirement refused",
    ] {
        assert!(seen.contains_key(what), "never {what}: {seen:?}");
    }
}
