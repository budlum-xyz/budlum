//! A long random history of transactions of many types, epoch closes and
//! slashes, and what has to hold after every step of it.
//!
//! The unit tests of a door start from a state built for that door. What they
//! leave out is one door acting on what another left behind: a slash between a
//! redelegation and its release, a token burned while its deposit stands, a
//! name sold while an offer for it is open.

use crate::chain::snapshot::{StateSnapshotV2, StateSnapshotV2Params};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::execution::executor::Executor;
use crate::registry::poa_onboarding::PoAOnboardingTx;
use crate::registry::role::roles;
use crate::tokenomics::reward_pool::{pay_epoch, reward_pool_account};
use crate::tokenomics::BUD_UNIT;

const PEOPLE: u8 = 6;
const VALIDATORS: u8 = 3;
const POA_DOMAIN: u32 = 9;

struct Dice(u64);

impl Dice {
    fn roll(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below.max(1)
    }

    fn person(&mut self) -> Address {
        Address([1 + self.roll(u64::from(PEOPLE)) as u8; 32])
    }

    fn validator(&mut self) -> Address {
        Address([1 + self.roll(u64::from(VALIDATORS)) as u8; 32])
    }

    fn amount(&mut self) -> u64 {
        match self.roll(4) {
            0 => 1 + self.roll(9),
            1 => BUD_UNIT + self.roll(BUD_UNIT),
            2 => 100 * BUD_UNIT + self.roll(1_000 * BUD_UNIT),
            _ => 1 + self.roll(BUD_UNIT),
        }
    }

    fn name(&mut self) -> String {
        format!("name{}.bud", self.roll(5))
    }
}

fn start() -> AccountState {
    let mut state = AccountState::new();
    state.add_balance(&reward_pool_account(), 1_000_000 * BUD_UNIT);
    for n in 1..=PEOPLE {
        let who = Address([n; 32]);
        state.add_balance(&who, 200_000 * BUD_UNIT);
        for tag in 0..4u8 {
            state
                .nft_registry
                .mint(
                    who,
                    crate::socialfi::NftMint::public(
                        [n; 32],
                        crate::bud::ContentId::public(&[n, tag]),
                        None,
                    ),
                    0,
                )
                .expect("a fresh token");
        }
    }
    let sellers = (1..=PEOPLE).map(|n| Address([n; 32]));
    state
        .bns_registry
        .set_primary_sellers(sellers)
        .expect("everybody may list a new name");
    for n in 1..=VALIDATORS {
        state.add_validator(Address([n; 32]), 20_000 * BUD_UNIT);
    }
    state
        .poa_onboarding
        .add_admin(POA_DOMAIN, Address([PEOPLE; 32]));
    state.current_block_height = 1;
    state
}

/// The payload types that carry their arguments in `Transaction::data`.
fn data<T: serde::Serialize>(value: &T) -> Vec<u8> {
    bincode::serialize(value).expect("a payload")
}

/// One transaction of a random type: who sends it, to whom, the amount, the
/// type and its data. Most are refused; the rest meet what came before.
fn draw(
    dice: &mut Dice,
    state: &AccountState,
) -> (Address, Address, u64, TransactionType, Vec<u8>) {
    use crate::socialfi::VaultTx;
    use TransactionType as T;
    let zero = Address::zero();
    let from = dice.person();
    let bare = |kind| (from, zero, 0, kind, Vec::new());
    let nft = |dice: &mut Dice| dice.roll(u64::from(PEOPLE) * 4);
    let role = |dice: &mut Dice| {
        let all = [
            roles::VERIFIER,
            roles::RELAYER,
            roles::PROVER,
            roles::ATTESTER,
            roles::AI_VERIFIER,
            roles::CONTENT_VALIDATOR,
            roles::AI_OPERATOR,
        ];
        all[dice.roll(all.len() as u64) as usize].0
    };
    match dice.roll(36) {
        0 | 1 => (from, dice.person(), dice.amount(), T::Transfer, vec![]),
        2 => (from, zero, dice.amount(), T::Stake, vec![]),
        3 | 4 => (from, zero, dice.amount(), T::Unstake, vec![]),
        5 | 6 => {
            let validator = dice.validator();
            (from, zero, dice.amount(), T::Delegate { validator }, vec![])
        }
        7 | 8 => {
            let validator = dice.validator();
            (
                from,
                zero,
                dice.amount(),
                T::Undelegate { validator },
                vec![],
            )
        }
        9 => bare(T::WithdrawDelegation {
            validator: dice.validator(),
        }),
        10 | 11 => {
            let (from_validator, to_validator) = (dice.validator(), dice.validator());
            let kind = T::Redelegate {
                from_validator,
                to_validator,
            };
            (from, zero, dice.amount(), kind, vec![])
        }
        12 => bare(T::ClaimRewards {
            validator: dice.validator(),
        }),
        13 => bare(T::SetValidatorCommission {
            commission_ppm: dice.roll(60_000) as u32,
        }),
        14 | 15 => {
            let amount = 100_000 * dice.amount().min(BUD_UNIT);
            let kind = T::RoleBond { role: role(dice) };
            (from, zero, amount.min(20_000 * BUD_UNIT), kind, vec![])
        }
        16 => bare(T::RoleUnbond { role: role(dice) }),
        17 => bare(T::RoleWithdraw { role: role(dice) }),
        18 => {
            let to = dice.person();
            let mut payment_id = [0x77; 32];
            payment_id[..8].copy_from_slice(&dice.roll(12).to_le_bytes());
            let payment = crate::ai::types::AiAgentPayment {
                payment_id,
                from_agent: from,
                to_agent: to,
                amount: dice.amount(),
                request_id: (dice.roll(2) == 0)
                    .then_some(crate::ai::types::AiRequestId([0x78; 32])),
                require_proof: dice.roll(2) == 0,
                submitted_at_block: state.current_block_height,
                expiry_block: state.current_block_height + 1 + dice.roll(40),
            };
            (from, to, payment.amount, T::AiAgentPayment(payment), vec![])
        }
        19 | 20 => {
            let mut id = [0x77; 32];
            id[..8].copy_from_slice(&dice.roll(12).to_le_bytes());
            if dice.roll(2) == 0 {
                bare(T::AiAgentPaymentRelease(id))
            } else {
                bare(T::AiAgentPaymentReclaim(id))
            }
        }
        21 => bare(T::PrivacyNoteInsert(budlum_note_packing::hash_from_field(
            dice.roll(1_000),
        ))),
        22 => {
            let payload = data(&(nft(dice), dice.person()));
            (from, zero, 0, T::NftTransfer, payload)
        }
        23 => (from, zero, 0, T::NftBurn, data(&nft(dice))),
        24 => {
            let (nft_id, amount) = (nft(dice), dice.amount());
            (from, zero, 0, T::NftBoost { nft_id, amount }, vec![])
        }
        25 | 26 => {
            let (folder, member) = (nft(dice), nft(dice));
            bare(T::Vault(match dice.roll(5) {
                0 => VaultTx::CloseFolder { folder },
                1 => VaultTx::AddMember { folder, member },
                2 => VaultTx::ExtractMember { folder, member },
                _ => VaultTx::RegisterFolder { folder },
            }))
        }
        27 | 28 => {
            let member = dice.person();
            let domain = POA_DOMAIN;
            let step = match dice.roll(7) {
                0 | 1 => PoAOnboardingTx::SubmitApplication {
                    domain,
                    kyc_commitment: [1; 32],
                },
                2 => PoAOnboardingTx::Withdraw { domain },
                3 => PoAOnboardingTx::Approve {
                    domain,
                    member,
                    validity_horizon: 1 + dice.roll(100),
                },
                4 => PoAOnboardingTx::Reject {
                    domain,
                    member,
                    reason: "no".into(),
                },
                _ => PoAOnboardingTx::Revoke {
                    domain,
                    member,
                    reason: "left".into(),
                },
            };
            let sender = match step.application_of(&from) {
                Some((_, applicant)) if applicant == from => from,
                _ => Address([PEOPLE; 32]),
            };
            (sender, zero, 0, T::PoaOnboarding(step), vec![])
        }
        29 | 30 => {
            let kind = if dice.roll(2) == 0 {
                crate::bns::OfferKind::Primary
            } else {
                crate::bns::OfferKind::Resale
            };
            let offer = crate::bns::CreateNameOffer {
                name: dice.name(),
                price_atoms: dice.amount(),
                duration: 365,
                kind,
                expires_at_epoch: state.epoch_index + 1 + dice.roll(5),
            };
            (from, zero, 0, T::BnsCreateOffer, data(&offer))
        }
        31 | 32 => {
            let id = dice.roll(state.marketplace.next_name_offer_id.max(1));
            let price = state
                .marketplace
                .get_name_offer(id)
                .map_or(1, |offer| offer.price_atoms);
            (from, zero, price, T::BnsBuyName, data(&id))
        }
        33 => {
            let payload = data(&(dice.name(), dice.person()));
            (from, zero, 0, T::BnsTransfer, payload)
        }
        34 => {
            let kind = T::BudlumxyzRegisterApp {
                name: format!("app {}", dice.roll(9)),
                category: crate::budlumxyz::types::AppCategory::Other,
                website_url: "https://app.example".into(),
                manifest_id: None,
            };
            let fee = crate::app_registry::REGISTRATION_FEE;
            (from, zero, fee, kind, vec![])
        }
        _ => {
            let mut commitment = [0x44; 32];
            commitment[0] = dice.roll(200) as u8;
            bare(T::CanaryCommit { commitment })
        }
    }
}

/// The state a node holds that stored this one and read it back: every
/// remembered root is computed again.
fn read_back(state: &AccountState) -> AccountState {
    let params = StateSnapshotV2Params {
        height: state.current_block_height,
        block_hash: "aa".repeat(32),
        genesis_hash: "bb".repeat(32),
        chain_id: DEFAULT_CHAIN_ID,
        finalized_height: 0,
        finalized_hash: "cc".repeat(32),
        finality_certificates: vec![],
    };
    let bytes = StateSnapshotV2::from_state(state, params).to_bytes();
    let snapshot = StateSnapshotV2::from_bytes(&bytes).expect("an honest snapshot loads");
    AccountState::from_snapshot_v2(&snapshot)
}

/// The money and the rows it stands behind agree.
fn ledgers_agree(state: &AccountState, step: u32) {
    let rows: u128 = state
        .pool_deposit_rows
        .values()
        .map(|(_, amount)| u128::from(*amount))
        .sum();
    let note = crate::tokenomics::pool_deposit::policy_of(
        crate::tokenomics::pool_deposit::SharedPool::PrivacyNote,
    )
    .deposit;
    let notes = state.note_registry.live_count() as u128 * u128::from(note);
    assert_eq!(
        state.total_pool_deposit_supply(),
        rows + notes,
        "step {step}: a deposit no row names, or a row no deposit backs"
    );
    for (address, validator) in state.validators.iter() {
        let delegated = state.registry.delegated_stake(address);
        assert!(
            delegated <= validator.stake,
            "step {step}: {address} holds {} and owes {delegated} to its delegators",
            validator.stake
        );
    }
}

#[test]
fn a_random_history_keeps_the_supply_the_roots_and_the_ledgers() {
    let steps: u32 = std::env::var("BUDLUM_HISTORY_STEPS")
        .ok()
        .and_then(|steps| steps.parse().ok())
        .unwrap_or(800);
    let mut taken = std::collections::BTreeMap::<String, u32>::new();
    let schedule = crate::core::chain_config::Network::Testnet
        .reward_pool()
        .expect("the testnet pays its epochs from a pool");
    let mut seeds = Dice(0x9E37_79B9_7F4A_7C15);
    for _ in 0..4 {
        let mut dice = Dice(seeds.roll(u64::MAX) | 1);
        let mut state = start();
        let supply = state.total_bud_committed() + u128::from(state.burned_total);
        for step in 0..steps {
            let what = match dice.roll(400) {
                0..10 => {
                    let epochs = if dice.roll(4) == 0 { 130 } else { dice.roll(8) };
                    for _ in 0..=epochs {
                        let closed = state.epoch_index;
                        pay_epoch(&mut state, &schedule, closed, DEFAULT_CHAIN_ID);
                        state.advance_epoch(u128::from(step), DEFAULT_CHAIN_ID);
                    }
                    "epoch".to_string()
                }
                // A slashed validator takes no delegation again, so the first
                // half of the history slashes nobody.
                10 if step > steps / 2 => {
                    let ratio = 1 + dice.roll(400_000);
                    state.slash_validator(&dice.validator(), ratio, "random history");
                    "slash".to_string()
                }
                _ => {
                    let (from, to, amount, kind, payload) = draw(&mut dice, &state);
                    let name = format!("{kind:?}");
                    let end = name.find([' ', '(', '{']).unwrap_or(name.len());
                    let nonce = state.get_nonce(&from);
                    let tx = Transaction::new_with_chain_id(
                        from,
                        to,
                        amount,
                        1 + dice.roll(50),
                        nonce,
                        payload,
                        DEFAULT_CHAIN_ID,
                        kind,
                    );
                    let before = state.calculate_state_root();
                    let producer = Address([0x90; 32]);
                    match Executor::apply_block_checked(&mut state, &[tx], Some(&producer)) {
                        Ok(()) => {
                            *taken.entry(name[..end].to_string()).or_default() += 1;
                        }
                        Err(_) => assert_eq!(
                            state.calculate_state_root(),
                            before,
                            "step {step}: a refused {} wrote state",
                            &name[..end]
                        ),
                    }
                    name[..end].to_string()
                }
            };
            state.current_block_height += 1;
            assert_eq!(
                state.total_bud_committed() + u128::from(state.burned_total),
                supply,
                "step {step}: {what} made or lost money"
            );
            ledgers_agree(&state, step);
            if step % 50 == 0 {
                assert_eq!(
                    read_back(&state).calculate_state_root(),
                    state.calculate_state_root(),
                    "step {step}: after {what} a remembered root is not the one of the rows"
                );
            }
        }
    }
    println!("{taken:?}");
    // The history is worth nothing if the doors stay shut.
    assert!(taken.len() >= 20, "{taken:?}");
}
