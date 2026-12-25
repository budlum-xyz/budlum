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
    match dice.roll(60) {
        35..47 => draw_ai(dice, state, from),
        47..60 => draw_market(dice, state, from),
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
            // Half the payments are for an answer the payee has given.
            let outcomes = &state.ai_registry.outcomes;
            let earned = (dice.roll(2) == 0)
                .then(|| {
                    outcomes
                        .iter()
                        .nth(dice.roll(outcomes.len() as u64) as usize)
                })
                .flatten()
                .and_then(|(id, outcome)| Some((*id, *outcome.agreeing_verifiers.first()?)));
            let to = earned.map_or_else(|| dice.person(), |(_, verifier)| verifier);
            let mut payment_id = [0x77; 32];
            payment_id[..8].copy_from_slice(&dice.roll(2_000).to_le_bytes());
            let payment = crate::ai::types::AiAgentPayment {
                payment_id,
                from_agent: from,
                to_agent: to,
                amount: dice.amount(),
                request_id: earned.map(|(request, _)| request),
                require_proof: dice.roll(2) == 0,
                submitted_at_block: state.current_block_height,
                expiry_block: state.current_block_height + 1 + dice.roll(40),
            };
            (from, to, payment.amount, T::AiAgentPayment(payment), vec![])
        }
        19 | 20 => {
            let held = &state.ai_registry.agent_payments;
            let id = held
                .keys()
                .nth(dice.roll(held.len() as u64) as usize)
                .copied()
                .unwrap_or([0x77; 32]);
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
        _ => {
            let mut commitment = [0x44; 32];
            commitment[0] = dice.roll(200) as u8;
            bare(T::CanaryCommit { commitment })
        }
    }
}

type Drawn = (Address, Address, u64, TransactionType, Vec<u8>);

/// Models, the requests escrowed for them, the operators who answer and the
/// disputes between them. A few models and a few blocks of deadline, so that
/// the same request is answered, cancelled, expired and reclaimed.
fn draw_ai(dice: &mut Dice, state: &AccountState, from: Address) -> Drawn {
    use crate::ai::types as ai;
    use crate::ai_inference::perception;
    use TransactionType as T;
    let zero = Address::zero();
    let height = state.current_block_height;
    let hash = [0xA0 + dice.roll(2) as u8; 32];
    let owner = dice.person();
    let model_id = ai::AiModelId::of(&owner, &hash, 1);
    // Mostly a request that still waits for its answers.
    let all = dice.roll(4) == 0;
    let requests: Vec<ai::AiRequestId> = state
        .ai_registry
        .requests
        .iter()
        .filter(|(_, request)| all || request.deadline_block >= height)
        .map(|(id, _)| *id)
        .collect();
    let request = requests
        .get(dice.roll(requests.len() as u64) as usize)
        .copied()
        .unwrap_or_default();
    let bond = state.required_ai_bond(DEFAULT_CHAIN_ID);
    let bytes = |body: &[u8]| ai::BoundedBytes::try_new(body.to_vec()).expect("a short body");
    let (amount, kind) = match dice.roll(16) {
        0 | 1 => (bond, T::AiOperatorBond),
        2 if dice.roll(3) == 0 => (0, T::AiOperatorUnbond),
        2 | 3 => (0, T::AiOperatorWithdraw),
        4 | 5 => {
            let spec = ai::AiModelSpec {
                model_id: ai::AiModelId::of(&from, &hash, 1),
                model_hash: hash,
                owner: from,
                min_verifier_count: 2,
                agreement_threshold: 1 + dice.roll(2) as u32,
                max_input_ref_bytes: 64,
                max_output_ref_bytes: 64,
                request_deadline_blocks: 200,
                result_deadline_blocks: 200,
                version: 1,
                active: true,
                require_execution_proof: false,
                execution_program_hash: None,
                execution_class: 0,
                execution_dims: None,
                execution_weights_digest: None,
                modalities: perception::ModalitySet::text_only(),
            };
            let fee = state.registry.params().ai_model_register_fee;
            (fee, T::AiModelRegister(spec))
        }
        6 if dice.roll(4) == 0 => (0, T::AiModelDeactivate(model_id)),
        6 => (0, T::AiModelReactivate(model_id)),
        7..10 => {
            let input = [b'p', dice.roll(200) as u8];
            let mut request = ai::AiInferenceRequest {
                request_id: ai::AiRequestId::default(),
                requester: from,
                model_id,
                input_commitment: ai::canonical_input_commitment(&input),
                input_ref: bytes(&input),
                max_fee: dice.amount(),
                callback: None,
                submitted_at_block: height,
                deadline_block: height + 1 + dice.roll(60),
                perception: Some(perception::PerceptionRequest {
                    asset_id: crate::data_market::AssetId::default(),
                    content_id: crate::bud::ContentId::from_public_digest([2; 32], 0),
                    kind: perception::PerceptionKind::Text,
                    declared_units: 6,
                }),
                effort: crate::ai_inference::effort::EffortTier::default(),
            };
            request.request_id = request.calculate_id();
            (0, T::AiInferenceRequest(request))
        }
        10..13 => {
            let body = [b'r', u8::from(dice.roll(5) == 0)];
            let result = ai::AiInferenceResult {
                request_id: request,
                verifier: from,
                output_commitment: ai::canonical_output_commitment(&body),
                output_ref: bytes(&body),
                result_nonce: 1 + dice.roll(3),
                signature: Vec::new(),
                submitted_at_block: height,
            };
            (0, T::AiInferenceResult(result))
        }
        13 => (0, T::AiFeeReclaim(request)),
        14 => (0, T::AiRequestCancel(request)),
        _ => {
            let verifier = dice.person();
            let request_id = request;
            let kind = T::AiDisputeSlash {
                request_id,
                verifier,
            };
            (0, kind)
        }
    };
    (from, zero, amount, kind, Vec::new())
}

/// The name records and the listings, with their deposits.
fn draw_market(dice: &mut Dice, state: &AccountState, from: Address) -> Drawn {
    use TransactionType as T;
    let zero = Address::zero();
    let label = || "sub".to_string();
    let name = dice.name();
    let (amount, kind, payload) = match dice.roll(13) {
        0 | 1 => {
            let cid = crate::bud::ContentId::public(&[dice.roll(200) as u8]);
            let price = dice.amount();
            (0, T::AiOfferData { cid, price }, vec![])
        }
        2 | 3 => {
            let offer_id = dice.roll(state.marketplace.next_offer_id.max(1));
            (0, T::AiPurchaseData { offer_id }, vec![])
        }
        4 => {
            let kind = T::BudlumxyzRegisterApp {
                name: format!("app{}", dice.roll(500)),
                category: crate::budlumxyz::types::AppCategory::Other,
                website_url: "https://example.org".into(),
                manifest_id: None,
            };
            (crate::app_registry::REGISTRATION_FEE, kind, vec![])
        }
        5 => {
            let app_id = dice.roll(20);
            (0, T::BudlumxyzAttestApp { app_id }, vec![])
        }
        6 => (
            0,
            T::BnsCancelOffer,
            data(&dice.roll(state.marketplace.next_name_offer_id.max(1))),
        ),
        7 => {
            let days = 365u64;
            let cost = state.bns_registry.calculate_cost(&name, days);
            (cost, T::BnsRenew, data(&(name, days)))
        }
        8 => {
            let target = Some(dice.person());
            (0, T::BnsSetAddress, data(&(name, target, None::<u32>)))
        }
        9 => (
            0,
            T::BnsSetPrimary,
            data(&(dice.roll(3) > 0).then_some(name)),
        ),
        10 => {
            let value = (dice.roll(3) > 0).then(|| "x".repeat(dice.roll(40) as usize));
            let records = std::collections::BTreeMap::from([("url".to_string(), value)]);
            (0, T::BnsSetRecords, data(&(name, records)))
        }
        11 => (
            0,
            T::BnsRegisterSubdomain,
            data(&(name, label(), dice.person())),
        ),
        _ => (0, T::BnsRemoveSubdomain, data(&(name, label()))),
    };
    (from, zero, amount, kind, payload)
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
    let steps: u32 = std::env::var("HISTORY_STEPS")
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
    assert!(taken.len() >= 36, "{taken:?}");
}
