//! A long random history of the shared security door: operators of two
//! chains report, move, exit and are slashed, validators register and rotate
//! keys, strangers name validators that are not theirs, and reports arrive
//! late, twice and in any order.

use super::*;

const VALIDATORS: [u8; 4] = [0x21, 0x22, 0x23, 0x24];
const OPERATORS: [u8; 4] = [0x51, 0x52, 0x53, 0x54];
const KEYS: [u8; 5] = [0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
const BITCOIN_REGISTRAR: [u8; 20] = [0xBB; 20];

struct Dice(u64);

impl Dice {
    fn roll(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below.max(1)
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.roll(from.len() as u64) as usize]
    }
}

struct Story {
    state: AccountState,
    dice: Dice,
    ethereum: u64,
    bitcoin: u64,
    nonce: u64,
    /// Reports of the registrars nobody has carried over yet, or that were
    /// carried and may come again.
    reports: Vec<SharedSecurityTx>,
    accepted: usize,
    slashed: usize,
}

fn bitcoin() -> u32 {
    crate::core::transaction::ExternalChain::Bitcoin.domain_id()
}

fn key(tag: u8) -> Vec<u8> {
    vec![tag; BLS_PUBLIC_KEY_BYTES]
}

impl Story {
    fn new(seed: u64) -> Self {
        let owner = Address::from([1u8; 32]);
        let mut state = state_with_registrar(owner);
        let mut domain = crate::domain::default_domain(
            bitcoin(),
            crate::domain::ConsensusKind::PoW,
            20_002,
            crate::domain::POW_HEADER_CHAIN_ADAPTER,
            6,
        );
        domain.operator = Some(owner);
        state.add_balance(&owner, domain.operator_bond.saturating_add(FEE));
        crate::settlement::domains::register_domain(&mut state, domain).expect("domain");
        execute_shared_security_tx(
            &mut state,
            &ctx(owner, devnet()),
            &SharedSecurityTx::SetRegistrar {
                domain_key: bitcoin(),
                registrar: BITCOIN_REGISTRAR.to_vec(),
            },
        )
        .expect("registrar");
        Self {
            state,
            dice: Dice(seed),
            ethereum: 22_000_000,
            bitcoin: 900_000,
            nonce: 0,
            reports: Vec::new(),
            accepted: 0,
            slashed: 0,
        }
    }

    /// The event the registrar of `source` emits for these values now.
    fn report(
        &mut self,
        source: RestakeSource,
        validator: u8,
        operator: u8,
        units: u64,
        bls: Vec<u8>,
    ) -> SharedSecurityTx {
        let (domain_key, registrar, height) = if source == RestakeSource::Babylon {
            self.bitcoin += 1;
            (bitcoin(), BITCOIN_REGISTRAR, self.bitcoin)
        } else {
            self.ethereum += 1;
            (DOMAIN, REGISTRAR, self.ethereum)
        };
        let allocation = AllocationClaim {
            budlum_validator: Address::from([validator; 32]),
            eth_operator: [operator; 20],
            allocated_units: units,
            observed_epoch: height,
            bls_public_key: bls,
        };
        self.nonce += 1;
        let evidence = anchored_for_source(
            &mut self.state,
            domain_key,
            &registrar,
            source,
            &allocation,
            self.nonce,
        );
        SharedSecurityTx::Observe {
            domain_key,
            source,
            allocation,
            evidence,
        }
    }

    fn registered_key(&self, validator: &Address) -> Option<Vec<u8>> {
        let row = self.state.validators.get(validator)?;
        Some(row.bls_public_key.clone()).filter(|key| !key.is_empty())
    }

    /// Whether `row` is backing the validator asked for: it stands and names
    /// the key the validator registered.
    fn backs(&self, registry: &SharedSecurityRegistry, row: &RestakedValidator) -> bool {
        registry.row_stands(&row.budlum_validator, row, self.state.epoch_index)
            && self.registered_key(&row.budlum_validator).as_ref() == Some(&row.bls_public_key)
    }

    fn deliver(&mut self, tx: &SharedSecurityTx) -> Result<(), SettlementTxError> {
        let SharedSecurityTx::Observe {
            source, allocation, ..
        } = tx
        else {
            unreachable!("the story only delivers reports");
        };
        let before = self.state.settlement.shared_security.clone();
        let carrier = ctx(Address::from([3u8; 32]), devnet());
        let done = execute_shared_security_tx(&mut self.state, &carrier, tx);
        let after = &self.state.settlement.shared_security;
        if done.is_err() {
            assert_eq!(after, &before, "a refusal wrote something");
            return done;
        }
        self.accepted += 1;
        for (validator, row) in &before.validators {
            if after.validators.get(validator) == Some(row) || !self.backs(&before, row) {
                continue;
            }
            // Only the operator itself ends its backing, or the key the
            // validator registered names another one.
            let by_itself = row.source == *source && row.eth_operator == allocation.eth_operator;
            let by_the_key = allocation.budlum_validator == *validator
                && allocation.bls_public_key == row.bls_public_key;
            assert!(
                by_itself || by_the_key,
                "a stranger ended {row:?} with {allocation:?}"
            );
            assert_ne!(
                row.status,
                RestakeStatus::Slashed,
                "a slash was erased: {row:?}"
            );
        }
        done
    }

    fn step(&mut self) {
        match self.dice.roll(20) {
            0 => self.state.epoch_index += self.dice.roll(MAX_ALLOCATION_AGE_EPOCHS),
            1 | 2 => {
                // A validator registers, or rotates to a key nobody else has.
                let validator = Address::from([self.dice.pick(&VALIDATORS); 32]);
                let bls = key(self.dice.pick(&KEYS));
                let taken = self
                    .state
                    .validators
                    .values()
                    .any(|v| v.bls_public_key == bls);
                if !taken {
                    let mut row = Validator::new(validator, 1_000_000);
                    row.active = true;
                    row.bls_public_key = bls;
                    self.state.validators.insert(validator, row);
                }
            }
            3 if self.dice.roll(12) == 0 && self.slashed < 2 => {
                let source = self.dice.pick(&ALL_RESTAKE_SOURCES);
                let operator = [self.dice.pick(&OPERATORS); 20];
                quarantine_correlated_sources(
                    &mut self.state,
                    source,
                    &[operator],
                    RestakeStatus::Slashed,
                );
                self.slashed += 1;
            }
            4..=8 if !self.reports.is_empty() => {
                let at = self.dice.roll(self.reports.len() as u64) as usize;
                let late = if self.dice.roll(3) == 0 {
                    self.reports[at].clone()
                } else {
                    self.reports.swap_remove(at)
                };
                let _ = self.deliver(&late);
            }
            _ => {
                let source = self.dice.pick(&ALL_RESTAKE_SOURCES);
                let validator = self.dice.pick(&VALIDATORS);
                let operator = self.dice.pick(&OPERATORS);
                let units = self.dice.roll(4) * 1_000_000;
                // Mostly the validator's own key: the registrar lets nobody
                // else name it. Otherwise a key of the claimant.
                let bls = self
                    .registered_key(&Address::from([validator; 32]))
                    .filter(|_| self.dice.roll(4) != 0)
                    .unwrap_or_else(|| key(self.dice.pick(&KEYS)));
                let tx = self.report(source, validator, operator, units, bls);
                if self.dice.roll(3) == 0 {
                    self.reports.push(tx);
                } else {
                    let _ = self.deliver(&tx);
                }
            }
        }
        self.check();
    }

    fn check(&mut self) {
        let registry = &self.state.settlement.shared_security;
        let mut backing = BTreeSet::new();
        for (validator, row) in &registry.validators {
            assert_eq!(*validator, row.budlum_validator);
            assert!(registry.attested_at.contains_key(validator));
            if row.status == RestakeStatus::Active {
                assert!(row.allocated_units > 0, "{row:?}");
                let operator = row.source.operator_map_key(&row.eth_operator);
                assert!(
                    !registry.slashed_operators.contains_key(&operator),
                    "a slashed operator backs somebody: {row:?}"
                );
                assert!(
                    backing.insert(operator),
                    "one allocation backs two: {row:?}"
                );
            }
        }

        let params = SharedSecurityParams {
            enabled: true,
            max_restaked_share_ppm: 300_000,
            units_to_weight_ppm: 1_000_000,
        };
        apply_restaked_weights(&mut self.state, &params);
        let registry = &self.state.settlement.shared_security;
        let (mut own, mut restaked) = (0u128, 0u128);
        for (address, validator) in &self.state.validators {
            own += u128::from(validator.stake);
            restaked += u128::from(validator.restaked_weight);
            if validator.restaked_weight > 0 {
                let row = &registry.validators[address];
                assert_eq!(row.status, RestakeStatus::Active);
                assert!(self.backs(registry, row), "weight without backing: {row:?}");
            }
        }
        assert!(restaked * 1_000_000 <= (own + restaked) * 300_000);
    }

    /// Whatever happened, a validator that was not slashed can be backed again
    /// once the old rows say nothing any more, on either chain.
    fn finish(mut self) -> (usize, usize) {
        self.state.epoch_index += MAX_ALLOCATION_AGE_EPOCHS + 1;
        let mut served = 0;
        let owners: Vec<(Address, Vec<u8>)> = self
            .state
            .validators
            .iter()
            .map(|(address, row)| (*address, row.bls_public_key.clone()))
            .collect();
        for (at, (validator, bls)) in owners.into_iter().enumerate() {
            let mut rows = self.state.settlement.shared_security.validators.values();
            if rows.any(|row| row.status == RestakeStatus::Slashed && row.bls_public_key == bls) {
                continue;
            }
            let source = self
                .dice
                .pick(&[RestakeSource::EigenLayer, RestakeSource::Babylon]);
            let operator = 0xE0 + at as u8;
            let tag = validator.as_bytes()[0];
            let tx = self.report(source, tag, operator, 5, bls);
            self.deliver(&tx)
                .expect("an honest validator is backed again");
            served += 1;
        }
        (self.accepted, served)
    }
}

#[test]
fn a_random_history_of_reports_keeps_every_backing_its_owners() {
    let steps = std::env::var("HISTORY_STEPS")
        .ok()
        .and_then(|steps| steps.parse().ok())
        .unwrap_or(400u64);
    let (mut accepted, mut served) = (0, 0);
    for seed in 0x5EED_0001..=0x5EED_0020u64 {
        let mut story = Story::new(
            crate::tests::random_history::salt() ^ seed.wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        for _ in 0..steps {
            story.step();
        }
        let (a, s) = story.finish();
        accepted += a;
        served += s;
    }
    assert!(accepted > 100, "the story hardly happened: {accepted}");
    assert!(served > 0, "nobody was left to serve");
}
