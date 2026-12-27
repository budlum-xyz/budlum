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
/// Validators nobody else plays: they stay bonded, so objects have holders.
const KEEPERS: std::ops::Range<u8> = 0x40..0x45;
/// Accounts the validator directory holds, for the records of a session.
const PARTIES: [u8; 3] = [0x50, 0x51, 0x52];
const POA_DOMAIN: u32 = 9;
/// The registered chain the applications live on and the outbox sends to.
const ETHEREUM: u32 = 1;
/// The chain relayer intents ask for, which no domain of the hub follows.
const POLYGON: u32 = 5;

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
    // Three of the five names have a holder from the start: a name is bought
    // too seldom to meet the doors that write to it.
    for n in 1..=3u8 {
        state
            .bns_registry
            .register(format!("name{n}.bud"), Address([n; 32]), 0, 365)
            .expect("a free name");
    }
    for n in 1..=VALIDATORS {
        state.add_validator(Address([n; 32]), 20_000 * BUD_UNIT);
    }
    state
        .poa_onboarding
        .add_admin(POA_DOMAIN, Address([PEOPLE; 32]));
    for n in KEEPERS {
        let keeper = Address([n; 32]);
        state.add_balance(&keeper, 1_000 * BUD_UNIT);
        state.add_validator(keeper, 20_000 * BUD_UNIT);
    }
    for n in PARTIES {
        let registration = crate::validators::ValidatorRegistration {
            owner: Address([n; 32]),
            class: crate::validators::ValidatorClass::Mobile,
            operator_key: vec![n; 64],
            bls_key: vec![n; crate::validators::BLS_KEY_LEN],
            bls_pop: vec![n; crate::validators::BLS_POP_LEN],
            seat: None,
            custody_quota_bytes: 0,
            relay_offer: None,
            gateway_offer: None,
            peer_id: [n; 32],
        };
        state
            .validator_directory
            .register(&registration, BUD_UNIT, 1, 0)
            .expect("a directory row");
        state.add_balance(&Address([n; 32]), 1_000 * BUD_UNIT);
    }
    let mut ethereum = crate::domain::default_domain(
        ETHEREUM,
        crate::domain::ConsensusKind::PoA,
        crate::core::transaction::ExternalChain::Ethereum.canonical_chain_id(),
        "poa-authority-quorum",
        1,
    );
    for n in 4..=PEOPLE {
        let who = Address([n; 32]);
        state
            .bond_relayer(&who, 5_000 * BUD_UNIT)
            .expect("a relayer");
        state.bond_prover(&who, 5_000 * BUD_UNIT).expect("a prover");
    }
    let operator = Address([PEOPLE; 32]);
    ethereum.operator = Some(operator);
    state.add_balance(&operator, ethereum.operator_bond);
    crate::settlement::domains::register_domain(&mut state, ethereum).expect("a chain");
    state.external_roots.insert(ETHEREUM, [0x7F; 32]);
    state.install_bud_directory();
    state.execution_domain = crate::domain::ConsensusKind::PoA;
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
    match dice.roll(134) {
        130 => {
            let mut payload = (10 + dice.roll(20)).to_le_bytes().to_vec();
            let address = dice.person();
            let proposal = crate::core::governance::ProposalType::WhitelistVerifier { address };
            payload.extend(serde_json::to_vec(&proposal).expect("a proposal"));
            (dice.validator(), zero, 0, T::Vote, payload)
        }
        131..134 => {
            let next = state.governance.next_proposal_id;
            let mut payload = vec![u8::from(dice.roll(3) > 0)];
            payload.extend(next.saturating_sub(1 + dice.roll(4)).to_le_bytes());
            (dice.validator(), zero, 0, T::Vote, payload)
        }
        110..130 => draw_settlement(dice, state, from),
        60..80 => draw_bud(dice, state, from),
        80..85 => draw_references(dice, state, from),
        85..95 => draw_identity(dice, state, from),
        95..110 => draw_rights(dice, state, from),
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

/// What a name or a subdomain is told to serve: an object that is stored or
/// not, with a token bound to it, a token of something else, or none.
fn draw_site(dice: &mut Dice, state: &AccountState) -> Option<crate::bud::content_ref::ContentRef> {
    if dice.roll(5) == 0 {
        return None;
    }
    let (record, _) = &contents()[dice.roll(6) as usize];
    let wanted = if dice.roll(4) == 0 {
        [0xEE; 32]
    } else {
        record.commitment
    };
    let mut tokens: Vec<u64> = state.nft_registry.nfts.keys().copied().collect();
    tokens.sort_unstable();
    let token = tokens
        .into_iter()
        .map(crate::socialfi::derive_bud_nft_id)
        .find(|id| state.bud.nft_object(id) == Some(wanted));
    Some(crate::bud::content_ref::ContentRef {
        content_id: record.content_id,
        object_commitment: record.commitment,
        nft_id: token,
    })
}

/// The name records and the listings, with their deposits.
fn draw_market(dice: &mut Dice, state: &AccountState, from: Address) -> Drawn {
    use TransactionType as T;
    let zero = Address::zero();
    let label = || "sub".to_string();
    let name = dice.name();
    // Most writes to a name come from whoever holds it.
    let held = state.bns_registry.names().get(&name);
    let mut from = from;
    let mut as_owner = |dice: &mut Dice, owner: Option<Address>| {
        from = owner.filter(|_| dice.roll(4) > 0).unwrap_or(from);
    };
    let (amount, kind, payload) = match dice.roll(15) {
        11 | 12 => {
            as_owner(dice, held.map(|record| record.owner));
            let site = draw_site(dice, state);
            (0, T::BnsSetContent, data(&(name, site)))
        }
        13 => {
            let sub = held.and_then(|record| record.subdomains.get("sub"));
            as_owner(dice, sub.map(|sub| sub.owner));
            let site = draw_site(dice, state);
            (0, T::BnsSetSubdomainContent, data(&(name, label(), site)))
        }
        14 => {
            as_owner(dice, held.map(|record| record.owner));
            // The root the chain holds for the domain, or one nobody finalized.
            let root = state
                .finalized_external_root(ETHEREUM)
                .copied()
                .filter(|_| dice.roll(4) > 0)
                .unwrap_or([0x7E; 32]);
            (0, T::BnsSetStorage, data(&(name, root, ETHEREUM)))
        }
        0 | 1 => {
            let cid = crate::bud::ContentId::public(&[dice.roll(200) as u8]);
            let price = dice.amount();
            (0, T::AiOfferData { cid, price }, vec![])
        }
        2 | 3 => {
            let offer_id = dice.roll(state.marketplace.next_offer_id.max(1));
            (0, T::AiPurchaseData { offer_id }, vec![])
        }
        4 => (
            0,
            T::BnsCancelOffer,
            data(&dice.roll(state.marketplace.next_name_offer_id.max(1))),
        ),
        5 => {
            let days = 365u64;
            let cost = state.bns_registry.calculate_cost(&name, days);
            (cost, T::BnsRenew, data(&(name, days)))
        }
        6 => {
            let target = Some(dice.person());
            (0, T::BnsSetAddress, data(&(name, target, None::<u32>)))
        }
        7 => (
            0,
            T::BnsSetPrimary,
            data(&(dice.roll(3) > 0).then_some(name)),
        ),
        8 => {
            let value = (dice.roll(3) > 0).then(|| "x".repeat(dice.roll(40) as usize));
            let records = std::collections::BTreeMap::from([("url".to_string(), value)]);
            (0, T::BnsSetRecords, data(&(name, records)))
        }
        9 => {
            as_owner(dice, held.map(|record| record.owner));
            let member = dice.person();
            (0, T::BnsRegisterSubdomain, data(&(name, label(), member)))
        }
        _ => (0, T::BnsRemoveSubdomain, data(&(name, label()))),
    };
    (from, zero, amount, kind, payload)
}

/// What the history stores: three public contents and three sealed ones, each
/// with the key it is sold under.
fn contents() -> &'static [(crate::bud::pipeline::ObjectRecord, [u8; 32])] {
    use crate::bud::{limits, pipeline};
    static CONTENTS: std::sync::OnceLock<Vec<(pipeline::ObjectRecord, [u8; 32])>> =
        std::sync::OnceLock::new();
    CONTENTS.get_or_init(|| {
        let profile = limits::Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let limit = limits::BudLimits::default();
        let space = pipeline::committed_symbols(&profile, &crate::bud::BudParams::default())
            .expect("the default space");
        (0..6u8)
            .map(|n| {
                let key = [n + 1; 32];
                let body = [n; 300];
                let upload = if n < 3 {
                    pipeline::prepare_public_upload(&body, &profile, &limit, space)
                } else {
                    pipeline::prepare_sealed_upload(
                        &body,
                        &crate::bud::content_id::ContentKey(key),
                        [n; crate::bud::seal::SEAL_SALT_LEN],
                        &profile,
                        &limit,
                        space,
                    )
                };
                (upload.expect("a small upload").record, key)
            })
            .collect()
    })
}

/// The receive key every seller lists, and what a purchase encapsulates to it
/// from each of four seeds.
fn sale_keys() -> &'static (crate::crypto::hpke::HpkeKeyPair, Vec<Vec<u8>>) {
    use crate::crypto::hpke::{encapsulate_seeded, HpkeKeyPair};
    static KEYS: std::sync::OnceLock<(HpkeKeyPair, Vec<Vec<u8>>)> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let pair = HpkeKeyPair::from_seed(&[0x61; 32]).expect("a key pair");
        let encapsulate = |n: u8| encapsulate_seeded(pair.public_key(), &[n; 32]);
        let made = (0..4u8)
            .map(|n| encapsulate(n).expect("a receive key").0)
            .collect();
        (pair, made)
    })
}

/// Objects, the shares that hold them, the NFTs over them and their sales.
/// The signer is mostly the party the step needs, for a chain of steps this
/// long is not met by chance.
fn draw_bud(dice: &mut Dice, state: &AccountState, stranger: Address) -> Drawn {
    use crate::bud::tx::BudTx;
    use crate::data_market::sale;
    let zero = Address::zero();
    // Half the time a sealed object with a token bound to it, the only kind
    // that is sold.
    let saleable: Vec<_> = contents()
        .iter()
        .filter(|(record, _)| {
            let sealed = record.content_id.kind == crate::bud::ContentIdKind::Sealed;
            sealed
                && state.nft_registry.nfts.values().any(|nft| {
                    let id = crate::socialfi::derive_bud_nft_id(nft.id);
                    state.bud.nft_object(&id) == Some(record.commitment)
                })
        })
        .collect();
    let (record, sale_key) = saleable
        .get(dice.roll(2 * saleable.len() as u64) as usize)
        .copied()
        .unwrap_or(&contents()[dice.roll(6) as usize]);
    let object = record.commitment;
    let entry = state.bud.object(&object);
    let honest = dice.roll(8) > 0;
    let party = |account: Option<[u8; 32]>| match account {
        Some(account) if honest => Address(account),
        _ => stranger,
    };
    let owner = party(entry.map(|entry| entry.owner));
    // An NFT over the object, mostly one that is bound to it, and its holder.
    let mut tokens: Vec<_> = state
        .nft_registry
        .nfts
        .values()
        .filter(|nft| nft.object == object)
        .collect();
    tokens.sort_by_key(|nft| {
        let id = crate::socialfi::derive_bud_nft_id(nft.id);
        state.bud.nft_object(&id) != Some(object)
    });
    let token = tokens.get(dice.roll(4).saturating_sub(1) as usize);
    let holder = party(token.map(|nft| nft.owner.0));
    let nft = token.map_or([0xEE; 32], |nft| crate::socialfi::derive_bud_nft_id(nft.id));
    let book = state.bud.sales();
    let listed = book.listing_of(&object);
    let listing = listed.map_or([0xEE; 32], |(id, _)| id);
    let seller = party(listed.map(|(_, listing)| listing.seller));
    let sales = book.sales_of(&listing);
    let sold = sales.get(dice.roll(sales.len() as u64) as usize);
    let sale = sold.map_or([0xEE; 32], |(id, _)| *id);
    let buyer = party(sold.map(|(_, sale)| sale.buyer));
    let (receive, made) = sale_keys();
    let seed = dice.roll(4) as u8;
    let unacked: Vec<Address> = KEEPERS
        .chain(1..=VALIDATORS)
        .map(|n| Address([n; 32]))
        .filter(|keeper| {
            let shares = state.bud.holder_shares(&object, &keeper.0);
            shares.iter().any(|share| !share.acked)
        })
        .collect();
    let keeper = match unacked.get(dice.roll(unacked.len() as u64) as usize) {
        Some(keeper) if honest => *keeper,
        _ => dice.validator(),
    };
    let (from, step) = match dice.roll(26) {
        0..3 => {
            let gateway = (dice.roll(3) == 0).then(|| dice.person().0);
            let step = BudTx::RegisterObject {
                record: record.clone(),
                lifetime_epochs: 1 + dice.roll(2_000),
                gateway,
                max_fee: None,
                ticket: None,
            };
            (stranger, step)
        }
        3 => {
            let extra_epochs = dice.roll(300);
            let step = BudTx::RenewObject {
                object,
                extra_epochs,
                max_fee: None,
            };
            (stranger, step)
        }
        4 if dice.roll(4) == 0 => (owner, BudTx::DeleteObject { object }),
        4..8 => (keeper, BudTx::CustodyAck { object }),
        8 => {
            let step = BudTx::ReleaseShares {
                object,
                segment: None,
                lower_quota_bytes: dice.roll(2) * 1_000,
            };
            (dice.validator(), step)
        }
        9..11 => {
            let meta = if record.content_id.kind == crate::bud::ContentIdKind::Sealed {
                crate::socialfi::NftMeta::Sealed {
                    meta_commitment: [0x4d; 32],
                }
            } else {
                crate::socialfi::NftMeta::Public {
                    author_name: None,
                    tags: Vec::new(),
                }
            };
            let mint = data(&crate::socialfi::NftMintData { object, meta });
            return (owner, zero, 0, TransactionType::NftMint, mint);
        }
        11..13 => (holder, BudTx::BindNft { nft, object }),
        13 => (holder, BudTx::BurnReference { nft }),
        14 => {
            let to = contents()[dice.roll(6) as usize].0.commitment;
            let step = BudTx::MoveNft {
                nft,
                object: to,
                sealed_meta: None,
            };
            (holder, step)
        }
        15..18 => {
            let price_atoms = dice.amount();
            let step = BudTx::ListForSale {
                nft,
                object,
                price_atoms,
                key_digest: sale::sale_key_digest(&object, sale_key),
                receive_key: receive.public_key().to_vec(),
                board_grant: None,
                bond_atoms: price_atoms.saturating_mul(1 + dice.roll(3)),
                preview: None,
            };
            (holder, step)
        }
        18..20 => {
            let encapsulated = made[usize::from(seed)].clone();
            let step = BudTx::BuySale {
                listing,
                encapsulated,
            };
            (stranger, step)
        }
        20..22 => {
            let masked_key = sold
                .and_then(|(id, sale)| {
                    let secret = receive.decapsulate(&sale.encapsulated).ok()?;
                    let key = if dice.roll(2) == 0 {
                        *sale_key
                    } else {
                        [0xEE; 32]
                    };
                    Some(sale::apply_mask(&key, &sale::sale_mask(id, &secret)))
                })
                .unwrap_or_default();
            (seller, BudTx::AnswerSale { sale, masked_key })
        }
        22 | 23 => {
            // The seed the purchase was made with, for a buyer keeps it.
            let kept = made
                .iter()
                .position(|enc| sold.is_some_and(|(_, sale)| sale.encapsulated == *enc));
            let seed = [kept.map_or(seed, |n| n as u8); 32];
            (buyer, BudTx::DisputeSale { sale, seed })
        }
        24 => (stranger, BudTx::CloseSale { sale }),
        _ => (seller, BudTx::Delist { listing }),
    };
    let kind = TransactionType::Bud(Box::new(step));
    (from, zero, 0, kind, Vec::new())
}

/// The records that stand on public contents: a map over those that live, and
/// a derivative of the first.
fn standing() -> &'static [crate::bud::pipeline::ObjectRecord; 2] {
    use crate::bud::{limits, pipeline};
    static RECORDS: std::sync::OnceLock<[pipeline::ObjectRecord; 2]> = std::sync::OnceLock::new();
    RECORDS.get_or_init(|| {
        [6u8, 7].map(|n| {
            let profile = limits::Profile {
                id: 0,
                qr_version: 40,
                symbol_size: 128,
                fps: 10,
                k_max: 16,
            };
            let space = pipeline::committed_symbols(&profile, &crate::bud::BudParams::default())
                .expect("the default space");
            let limit = limits::BudLimits::default();
            let upload = pipeline::prepare_public_upload(&[n; 300], &profile, &limit, space);
            let mut record = upload.expect("a small upload").record;
            record.reference = crate::bud::reference::ReferenceFields::default();
            record
        })
    })
}

/// What stands on another object, the views paid for one, and the records of
/// a session.
fn draw_references(dice: &mut Dice, state: &AccountState, stranger: Address) -> Drawn {
    use crate::bud::party::chain::PartyHead;
    use crate::bud::tx::BudTx;
    let lifetime_epochs = 1 + dice.roll(400);
    let gateway = (dice.roll(2) == 0).then(|| dice.person().0);
    let [map, derived] = standing();
    let member = |dice: &mut Dice| Address([PARTIES[dice.roll(3) as usize]; 32]);
    let sessions: Vec<[u8; 32]> = PARTIES
        .iter()
        .flat_map(|n| state.bud.party_records_of(&[*n; 32]))
        .collect();
    let session = |dice: &mut Dice| {
        let at = dice.roll(sessions.len() as u64) as usize;
        sessions.get(at).copied().unwrap_or([0xEE; 32])
    };
    let object = contents()[dice.roll(3) as usize].0.commitment;
    let (from, step) = match dice.roll(9) {
        0 | 1 => {
            let mut bases: Vec<_> = contents()
                .iter()
                .take(3)
                .map(|(record, _)| record.commitment)
                .filter(|base| state.bud.object(base).is_some())
                .collect();
            bases.sort_unstable();
            let owns = |base: &[u8; 32]| {
                let entry = state.bud.object(base);
                entry.is_some_and(|entry| entry.owner == stranger.0)
            };
            let parts = (0u16..)
                .zip(&bases)
                .filter(|(_, base)| owns(base))
                .map(|(place, _)| place)
                .collect();
            let mut record = map.clone();
            record.codec = bud_codec::REFERENCE_MAP;
            record.content_id.len = 300 * (1 + dice.roll(4));
            record.reference.map = crate::bud::reference::MapRef::of(&bases);
            let step = BudTx::RegisterMap {
                record,
                bases,
                parts,
                lifetime_epochs,
                gateway,
                max_fee: None,
                ticket: None,
            };
            (stranger, step)
        }
        2 => {
            let mut record = derived.clone();
            record.codec = bud_codec::codecs::DERIVATION;
            record.reference.base = Some(object);
            let step = BudTx::RegisterObject {
                record,
                lifetime_epochs,
                gateway,
                max_fee: None,
                ticket: None,
            };
            (stranger, step)
        }
        3 => {
            let object = standing()[dice.roll(2) as usize].commitment;
            let entry = state.bud.object(&object);
            let owner = entry.map_or(stranger, |entry| Address(entry.owner));
            let step = match dice.roll(3) {
                0 => BudTx::DeleteObject { object },
                _ => BudTx::RenewObject {
                    object,
                    extra_epochs: dice.roll(300),
                    max_fee: None,
                },
            };
            (owner, step)
        }
        4 => {
            let step = BudTx::PayFallbackView {
                object,
                receipt_id: [dice.roll(256) as u8; 32],
                amount_atoms: dice.amount(),
            };
            (stranger, step)
        }
        5 => {
            let mut parties: Vec<[u8; 32]> = PARTIES.iter().map(|n| [*n; 32]).collect();
            parties.truncate(2 + dice.roll(2) as usize);
            let head = PartyHead {
                head: [0x33; 32],
                objects: 1,
                bytes: 10,
            };
            let step = BudTx::RegisterPartyRecord {
                session_id: [dice.roll(3) as u8; 32],
                heads: vec![head; parties.len()],
                parties,
                lifetime_epochs,
            };
            (member(dice), step)
        }
        6 | 7 => {
            let record = session(dice);
            (member(dice), BudTx::ConfirmPartyRecord { record })
        }
        _ => {
            let record = session(dice);
            let step = match dice.roll(3) {
                0 => BudTx::LeavePartyRecord { record },
                _ => BudTx::RenewPartyRecord {
                    record,
                    extra_epochs: dice.roll(300),
                },
            };
            (member(dice), step)
        }
    };
    let kind = TransactionType::Bud(Box::new(step));
    (from, Address::zero(), 0, kind, Vec::new())
}

/// DID records and the credentials a subject issues itself. The guardian of
/// everybody is the next person, so a recovery has somebody to send it.
fn draw_identity(dice: &mut Dice, state: &AccountState, from: Address) -> Drawn {
    use crate::registry::identity as id;
    let after = |who: Address| Address([1 + who.0[0] % PEOPLE; 32]);
    let now = state.epoch_index;
    let step = match dice.roll(10) {
        // One of nine accounts of another chain: free, bound to the sender or
        // to somebody else.
        8 => {
            let number = state.identity.account_bindings().nonce_of(&from);
            let seed = 0x40 + dice.roll(9) as u8;
            super::account_binding_door::signed_binding(&from, seed, number).1
        }
        9 => {
            let bindings = state.identity.account_bindings();
            let Some(bound) = bindings.accounts_of(&from).first() else {
                return (from, from, 1, TransactionType::Transfer, vec![]);
            };
            let account = bound.account.clone();
            id::IdentityTx::UnbindAccount { account }
        }
        0 | 1 => {
            let method = id::VerificationMethod::new(from.0, id::MethodKind::AccountPolicy);
            let record = id::IdentityRecord::new(from, vec![method], vec![after(from)], 1)
                .expect("a well-formed record");
            id::IdentityTx::Register { record }
        }
        2..5 => id::IdentityTx::Issue {
            credential: id::CredentialCommitment {
                issuer: from,
                subject: from,
                schema: "residence".into(),
                fields: vec![id::FieldCommitment {
                    name: "city".into(),
                    commitment: [1 + dice.roll(9) as u8; 32],
                }],
                issued_at: now,
                expires_at: (dice.roll(2) == 0).then(|| now + 1 + dice.roll(20)),
            },
            consent: None,
        },
        5 | 6 => {
            let mut issued: Vec<_> = state
                .identity
                .credentials()
                .filter(|credential| credential.issuer == from)
                .collect();
            issued.sort_by_key(|credential| id::credential_id(credential));
            let at = dice.roll(issued.len() as u64) as usize;
            let Some(credential) = issued.get(at) else {
                return (from, from, 1, TransactionType::Transfer, vec![]);
            };
            let credential = (*credential).clone();
            id::IdentityTx::Revoke { credential }
        }
        _ => {
            let subject = dice.person();
            let step = id::IdentityTx::Recover {
                subject,
                new_key: [0x80 + dice.roll(100) as u8; 32],
                approvals: vec![],
            };
            let kind = TransactionType::Identity(step);
            return (after(subject), Address::zero(), 0, kind, vec![]);
        }
    };
    let kind = TransactionType::Identity(step);
    (from, Address::zero(), 0, kind, vec![])
}

/// The view grants of a token, the data rights that stand on them, the
/// catalogs, the tags and the app records.
fn draw_rights(dice: &mut Dice, state: &AccountState, stranger: Address) -> Drawn {
    use crate::bud::grants;
    use crate::bud::tx::BudTx;
    use crate::data_market::{AccessGrant, DataAsset, SaleAuthorization, Signature64};
    use TransactionType as T;
    let zero = Address::zero();
    let (record, _) = &contents()[dice.roll(6) as usize];
    let object = record.commitment;
    let holder = |object: &[u8; 32]| state.bud.object(object).map(|entry| Address(entry.owner));
    let owner = holder(&object).unwrap_or(stranger);
    let height = state.current_block_height;
    let secret = |tag: &[u8; 32]| crate::core::hash::calculate_hash_bytes(tag);
    let asset = {
        let assets = &state.marketplace.data_assets;
        let at = dice.roll(assets.len() as u64) as usize;
        assets.values().nth(at).cloned()
    };
    let nonce = |n: u64| {
        let mut nonce = [0x33; 32];
        nonce[0] = n as u8;
        nonce
    };
    // A token bound to a sealed object, and the grant one of its nonces names.
    let mut bound: Vec<_> = state
        .nft_registry
        .nfts
        .values()
        .map(|nft| (crate::socialfi::derive_bud_nft_id(nft.id), nft))
        .filter(|(id, nft)| {
            nft.content_id.kind == crate::bud::ContentIdKind::Sealed
                && state.bud.nft_object(id).is_some()
        })
        .collect();
    bound.sort_by_key(|(_, nft)| nft.id);
    let token = bound.get(dice.roll(bound.len() as u64) as usize);
    let grant_nonce = nonce(dice.roll(6));
    let nft = token.map_or([0xEE; 32], |(id, _)| *id);
    let grant_tag = grants::compute_grant_tag(&nft, &grant_nonce);
    // A grant that stands, for the steps that need one.
    let live: Vec<[u8; 32]> = bound
        .iter()
        .flat_map(|(id, _)| (0..6).map(|n| grants::compute_grant_tag(id, &nonce(n))))
        .filter(|tag| state.bud.active_grant(tag, state.epoch_index).is_some())
        .collect();
    let live = live
        .get(dice.roll(live.len() as u64) as usize)
        .copied()
        .unwrap_or(grant_tag);
    let token_holder = token.map_or(stranger, |(_, nft)| nft.owner);
    match dice.roll(15) {
        0..3 => {
            let (receive, _) = sale_keys();
            let capsule = grants::Capsule::direct(
                receive.public_key(),
                &grant_tag,
                &object,
                &crate::bud::content_id::ContentKey([9; 32]),
            )
            .expect("a receive key");
            let terms = grants::GrantTerms {
                revoke_secret: &secret(&grant_tag),
                capsule: &capsule,
                policy: grants::GrantPolicy::DIRECT,
                expires_at_epoch: state.epoch_index + 1 + dice.roll(40),
                opens_at_epoch: 0,
            };
            let (row, capsule) = grants::build_grant(&nft, &grant_nonce, &terms, 0)
                .expect("the terms of a direct grant");
            let step = BudTx::IssueViewGrant {
                nft,
                grant_nonce,
                row,
                capsule,
            };
            (token_holder, zero, 0, T::Bud(Box::new(step)), vec![])
        }
        3 => {
            let step = BudTx::RevokeViewGrant {
                grant_tag: live,
                revoke_secret: secret(&live),
            };
            (stranger, zero, 0, T::Bud(Box::new(step)), vec![])
        }
        4 => {
            let grant_shreds = (0..6)
                .map(|n| grants::compute_grant_tag(&nft, &nonce(n)))
                .filter(|tag| state.bud.grant_row(tag).is_some())
                .map(|tag| crate::bud::delete::GrantShredAuth {
                    grant_tag: tag,
                    revoke_secret: secret(&tag),
                })
                .collect();
            let step = BudTx::SocialDelete { nft, grant_shreds };
            (token_holder, zero, 0, T::Bud(Box::new(step)), vec![])
        }
        5 => {
            let tag = [1 + dice.roll(20) as u8; 32];
            let step = BudTx::SetCatalog { tag, object };
            (owner, zero, 0, T::Bud(Box::new(step)), vec![])
        }
        6 | 7 => {
            let note = [dice.roll(6) as u8; 32];
            let asset = DataAsset::new(owner, record.content_id, note, true);
            (owner, zero, 0, T::PollenRegisterDataAsset(asset), vec![])
        }
        8 | 9 => {
            let Some(asset) = asset else {
                return (stranger, stranger, 1, T::Transfer, vec![]);
            };
            let mut grant = AccessGrant::new_unsigned(
                asset.asset_id,
                asset.owner,
                dice.person(),
                dice.person(),
                dice.amount(),
                height,
                height + 1 + dice.roll(200),
                1 + dice.roll(5) as u32,
                [7; 32],
            )
            .bound_to_bud_grant(live);
            // The owner speaks through the transaction; the field is only
            // refused when it is left blank.
            grant.owner_signature = Signature64([1; 64]);
            (asset.owner, zero, 0, T::PollenGrantAccess(grant), vec![])
        }
        10 => {
            let Some(asset) = asset else {
                return (stranger, stranger, 1, T::Transfer, vec![]);
            };
            let mut sale = SaleAuthorization::new_unsigned(
                asset.asset_id,
                asset.owner,
                dice.amount(),
                height,
                height + 1 + dice.roll(200),
                1 + dice.roll(5) as u32,
                [8; 32],
            );
            sale.seller_signature = Signature64([1; 64]);
            (asset.owner, zero, 0, T::PollenAuthorizeSale(sale), vec![])
        }
        11 => {
            let grants = &state.marketplace.access_grants;
            let at = dice.roll(grants.len() as u64) as usize;
            let Some((id, grant)) = grants.iter().nth(at) else {
                return (stranger, stranger, 1, T::Transfer, vec![]);
            };
            (grant.owner, zero, 0, T::PollenRevokeGrant(*id), vec![])
        }
        12 => {
            let Some(asset) = asset.filter(|_| dice.roll(3) == 0) else {
                return (stranger, stranger, 1, T::Transfer, vec![]);
            };
            let kind = T::PollenRevokeDataAsset(asset.asset_id);
            (asset.owner, zero, 0, kind, vec![])
        }
        13 => {
            let nft_id = 1 + dice.roll(u64::from(PEOPLE) * 4);
            let holder = state.nft_registry.get_nft(nft_id);
            let from = holder.map_or(stranger, |nft| nft.owner);
            let kind = if dice.roll(2) == 0 {
                let tag = format!("tag{}", dice.roll(20));
                T::NftTag { nft_id, tag }
            } else {
                let delta_mcd = dice.roll(2_000) as i64 - 1_000;
                T::NftUpdateLight { nft_id, delta_mcd }
            };
            (from, zero, 0, kind, vec![])
        }
        _ => {
            let app_id = dice.roll(8);
            if dice.roll(2) == 0 {
                return (stranger, zero, 0, T::BudlumxyzAttestApp { app_id }, vec![]);
            }
            let kind = T::BudlumxyzRegisterApp {
                name: format!("app{app_id}"),
                category: crate::budlumxyz::types::AppCategory::Other,
                website_url: "https://app.example".into(),
                manifest_id: None,
            };
            let fee = crate::app_registry::REGISTRATION_FEE;
            (stranger, zero, fee, kind, vec![])
        }
    }
}

/// The escrows of the settlement door: swaps, proof tasks, relayer intents,
/// the applications of another chain and the messages sent to it.
fn draw_settlement(dice: &mut Dice, state: &AccountState, stranger: Address) -> Drawn {
    use crate::relayer::RelayerIntentTx as Relay;
    use crate::settlement::app_binding::{self as binding, AppBindingTx as App};
    use crate::settlement::domains::SettlementTx as S;
    use crate::settlement::outbox::OutboxTx;
    use crate::settlement::proof_market::{ProofMarketTx as Market, ProofTaskKind};
    use crate::settlement::swap::{swap_id, SwapTx};
    use sha2::Digest;
    let height = state.current_block_height;
    let send = |from: Address, tx: S| -> Drawn {
        let kind = TransactionType::Settlement(tx);
        (from, Address::zero(), 0, kind, vec![])
    };
    // Whoever can act in a role, when somebody can.
    let member = |dice: &mut Dice, role: crate::registry::role::RoleId| {
        let active: Vec<Address> = (1..=PEOPLE)
            .map(|n| Address([n; 32]))
            .filter(|who| state.registry.is_active(who, role))
            .collect();
        let at = dice.roll(active.len() as u64) as usize;
        active.get(at).copied().unwrap_or(stranger)
    };
    let origin_app = vec![0xA0 + dice.roll(4) as u8; 20];
    let app_binding_id = binding::app_binding_id(ETHEREUM, &origin_app);
    let settlement = &state.settlement;
    let intents = &settlement.app_binding.intents;
    let app_intent = intents
        .values()
        .nth(dice.roll(intents.len() as u64) as usize);
    let jobs = &settlement.relayer_policy.intents;
    // The one with the most time left, or any: old ones wait for `Expire`.
    let job = if dice.roll(3) == 0 {
        jobs.values().nth(dice.roll(jobs.len() as u64) as usize)
    } else {
        jobs.values().max_by_key(|job| job.deadline_block)
    };
    let tasks = &state.proof_market.active_tasks;
    let task = tasks.get(dice.roll(tasks.len() as u64) as usize);
    match dice.roll(24) {
        0 | 1 => {
            let salt = [dice.roll(4) as u8; 32];
            let open = SwapTx::Open {
                salt,
                counterparty: dice.person(),
                amount: dice.amount(),
                hash_lock: Some(sha2::Sha256::digest(salt).into()),
                payment: None,
                timeout_height: height + 5 + dice.roll(100),
            };
            send(stranger, S::Swap(Box::new(open)))
        }
        2 | 3 => {
            let open: Vec<_> = (1..=PEOPLE)
                .flat_map(|n| (0..4u8).map(move |salt| (Address([n; 32]), [salt; 32])))
                .filter(|(opener, salt)| settlement.swaps.get(&swap_id(opener, salt)).is_some())
                .collect();
            let Some((opener, salt)) = open.get(dice.roll(open.len() as u64) as usize) else {
                return (stranger, stranger, 1, TransactionType::Transfer, vec![]);
            };
            let id = swap_id(opener, salt);
            let secret = salt.to_vec();
            let close = if dice.roll(2) == 0 {
                SwapTx::Claim { id, secret }
            } else {
                SwapTx::Refund { id }
            };
            send(stranger, S::Swap(Box::new(close)))
        }
        4 | 5 => {
            let amount = dice.amount();
            let step = if dice.roll(3) == 0 {
                Market::WithdrawEscrow { amount }
            } else {
                Market::FundEscrow { amount }
            };
            send(stranger, S::ProofMarket(Box::new(step)))
        }
        6 | 7 => {
            let create = Market::CreateTask {
                kind: ProofTaskKind::SyncCommitteeSig {
                    domain_id: ETHEREUM,
                    epoch: 1 + dice.roll(3),
                },
                deadline_epoch: state.epoch_index + dice.roll(6),
                reward: dice.amount(),
                slash_condition_hash: [1; 32],
                min_prover_stake: 1,
            };
            send(stranger, S::ProofMarket(Box::new(create)))
        }
        8 | 9 => {
            let task_id = task.map_or([1; 32], |task| task.task_id);
            let prover = member(dice, roles::PROVER);
            let step = if dice.roll(2) == 0 {
                Market::AssignTask { task_id }
            } else {
                Market::RefundExpired { task_id }
            };
            send(prover, S::ProofMarket(Box::new(step)))
        }
        10 | 11 => {
            let policy = crate::relayer::PolicyEnvelope {
                owner: stranger,
                session_key: None,
                spending_cap: u64::MAX,
                allowed_domains: vec![],
                requires_multisig: false,
                requires_hsm: false,
                expires_at_block: u64::MAX,
            };
            let intent = crate::relayer::UserIntent::new(
                stranger,
                2,
                POLYGON,
                crate::relayer::RelayerActionKind::ExternalTransaction {
                    chain: crate::core::transaction::ExternalChain::Polygon,
                    target_address: "0x00000000000000000000000000000000000000B2".into(),
                    payload_hash: [0x51; 32],
                },
                dice.amount(),
                height + 10 + dice.roll(150),
                dice.roll(1_000),
                policy.policy_hash(),
                Address([0xE1; 32]),
            )
            .with_chain_id(DEFAULT_CHAIN_ID);
            let open = Relay::Open {
                intent: Box::new(intent),
                policy: Box::new(policy),
            };
            send(stranger, S::RelayerIntent(Box::new(open)))
        }
        12..16 => {
            let Some(job) = job else {
                return (stranger, stranger, 1, TransactionType::Transfer, vec![]);
            };
            let intent_id = job.intent_id;
            let bids = settlement.relayer_policy.bids.get(&intent_id);
            let solver = bids.and_then(|bids| bids.first()).map(|bid| bid.relayer);
            match (dice.roll(3), solver) {
                (0, Some(solver)) => {
                    let award = Relay::Award { intent_id, solver };
                    send(job.owner, S::RelayerIntent(Box::new(award)))
                }
                (1, _) => {
                    let expire = Relay::Expire { intent_id };
                    send(stranger, S::RelayerIntent(Box::new(expire)))
                }
                _ => {
                    let relayer = member(dice, roles::RELAYER);
                    let bid = crate::relayer::SolverBid {
                        intent_id,
                        relayer,
                        quoted_fee: 1 + dice.roll(job.max_fee),
                        proof_commitment: [0x43; 32],
                        bond: 1,
                        expires_at_block: job.deadline_block + dice.roll(3),
                    };
                    send(
                        relayer,
                        S::RelayerIntent(Box::new(Relay::Bid(Box::new(bid)))),
                    )
                }
            }
        }
        16 => {
            let step = App::Register {
                domain_key: ETHEREUM,
                origin_app,
                manifest_hash: [0x11; 32],
            };
            send(stranger, S::AppBinding(Box::new(step)))
        }
        17 => {
            let step = App::SetExecutor {
                domain_key: ETHEREUM,
                executor: vec![0xD0 + dice.roll(2) as u8; 20],
            };
            send(Address([PEOPLE; 32]), S::AppBinding(Box::new(step)))
        }
        18 => {
            let step = App::Pay {
                app_binding_id,
                amount: dice.amount(),
                memo_hash: [0; 32],
                origin_recipient: vec![1; 20],
                target_chain_id: 0,
                target_receiver: vec![],
            };
            send(stranger, S::AppBinding(Box::new(step)))
        }
        19 => {
            let max_payment = 3 + dice.amount();
            let step = App::OpenIntent {
                app_binding_id,
                call_hash: [0x22; 32],
                value: 0,
                max_payment,
                solver_fee_cap: max_payment / 3,
                service_price: max_payment / 3,
                origin_beneficiary: vec![0x33; 20],
                deadline_block: height + 600 + dice.roll(400),
            };
            send(stranger, S::AppBinding(Box::new(step)))
        }
        20 | 21 => {
            let Some(intent) = app_intent else {
                return (stranger, stranger, 1, TransactionType::Transfer, vec![]);
            };
            let intent_id = intent.intent_id;
            let (from, step) = match (dice.roll(4), intent.bids.first()) {
                (0..3, Some(bid)) => {
                    let solver = bid.solver;
                    (intent.owner, App::Award { intent_id, solver })
                }
                (3, _) => (stranger, App::Refund { intent_id }),
                _ => {
                    let (cost, fee) = (1, dice.roll(intent.solver_fee_cap));
                    let bid = App::Bid {
                        intent_id,
                        cost,
                        fee,
                    };
                    (member(dice, roles::RELAYER), bid)
                }
            };
            send(from, S::AppBinding(Box::new(step)))
        }
        22 => {
            let step = OutboxTx::Send {
                target: ETHEREUM,
                payload_hash: [7; 32],
                value: dice.amount(),
                beneficiary: dice.person(),
                deadline_target_height: 1 + dice.roll(100),
            };
            send(stranger, S::Outbox(Box::new(step)))
        }
        _ => {
            let step = OutboxTx::Refund {
                target: ETHEREUM,
                sequence: dice.roll(40),
            };
            send(stranger, S::Outbox(Box::new(step)))
        }
    }
}

/// The transaction that hands in awarded work, or claims an application, with
/// the result anchored it is proven against.
fn delivery(dice: &mut Dice, state: &mut AccountState) -> Option<(Address, TransactionType)> {
    use crate::core::transaction::{ExternalChain, RelayerExternalResult};
    use crate::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams, MessageKind};
    use crate::settlement::app_binding::{self as binding, AppBindingTx};
    use crate::settlement::domains::SettlementTx;
    let height = state.current_block_height;
    let proven = |state: &mut AccountState,
                  chain: ExternalChain,
                  target_domain: u32,
                  (sender, recipient): (Address, Address),
                  payload_hash: [u8; 32],
                  kind: &[u8],
                  correlation: [u8; 32]| {
        let params = CrossDomainMessageParams {
            source_domain: chain.domain_id(),
            target_domain,
            source_height: height,
            event_index: 0,
            nonce: 0,
            sender,
            recipient,
            payload_hash,
            kind: MessageKind::Custom(kind.to_vec()),
            expiry_height: 0,
        };
        let mut result = RelayerExternalResult {
            chain,
            tx_hash: format!("0x{height:x}"),
            success: true,
            message: Some(CrossDomainMessage::new_correlated(params, correlation)),
            receipt_proof: Vec::new(),
            external_state_root: [0; 32],
        };
        let leaf = result.result_leaf();
        let path = crate::cross_domain::event_tree::MerkleProof {
            leaf,
            index: 0,
            siblings: Vec::new(),
        };
        result.receipt_proof = data(&path);
        result.external_state_root = leaf;
        assert!(state.anchor_external_root(chain.domain_id(), leaf));
        Box::new(result)
    };
    match dice.roll(3) {
        0 => {
            let policy = &state.settlement.relayer_policy;
            let at = dice.roll(policy.awards.len() as u64) as usize;
            let (id, award) = policy.awards.iter().nth(at)?;
            let (intent_id, relayer) = (*id, award.relayer);
            let intent = policy.intents.get(id)?.clone();
            let bid = policy.bids.get(id)?.iter().find(|b| b.relayer == relayer)?;
            let paid_fee = 1 + dice.roll(bid.quoted_fee);
            let result = proven(
                state,
                ExternalChain::Polygon,
                intent.source_domain,
                (intent.expected_emitter, relayer),
                [0x51; 32],
                crate::relayer::policy::INTENT_EXECUTED_KIND,
                intent_id,
            );
            let settle = crate::relayer::RelayerIntentTx::Settle {
                intent_id,
                paid_fee,
                result,
            };
            let step = SettlementTx::RelayerIntent(Box::new(settle));
            Some((relayer, TransactionType::Settlement(step)))
        }
        1 => {
            let intents = &state.settlement.app_binding.intents;
            let awarded: Vec<_> = intents
                .values()
                .filter(|intent| intent.awarded_solver.is_some())
                .collect();
            let intent = (*awarded.get(dice.roll(awarded.len() as u64) as usize)?).clone();
            let solver = intent.awarded_solver?;
            let app = state.settlement.app_binding.get(&intent.app_binding_id)?;
            let payload = binding::fulfilled_payload_hash(&intent, &app.origin_app, solver);
            let evidence = proven(
                state,
                ExternalChain::Ethereum,
                2,
                (binding::origin_emitter(&intent.executor), solver),
                payload,
                binding::APP_BINDING_FULFILLED_KIND,
                intent.intent_id,
            );
            let step = AppBindingTx::Fulfill {
                intent_id: intent.intent_id,
                evidence,
            };
            let step = SettlementTx::AppBinding(Box::new(step));
            Some((solver, TransactionType::Settlement(step)))
        }
        _ => {
            let apps = &state.settlement.app_binding.apps;
            let app = apps.values().nth(dice.roll(apps.len() as u64) as usize)?;
            let (app_binding_id, origin) = (app.app_binding_id, app.origin_app.clone());
            let payout = dice.person();
            let evidence = proven(
                state,
                ExternalChain::Ethereum,
                2,
                (binding::origin_emitter(&origin), payout),
                binding::claim_payload_hash(app_binding_id, payout),
                binding::APP_BINDING_CLAIM_KIND,
                app_binding_id,
            );
            let step = AppBindingTx::Claim {
                app_binding_id,
                payout,
                evidence,
            };
            let step = SettlementTx::AppBinding(Box::new(step));
            Some((payout, TransactionType::Settlement(step)))
        }
    }
}

/// A block in which every keeper confirms the shares it was given.
fn acknowledgements(state: &AccountState) -> Vec<Transaction> {
    let mut block = Vec::new();
    for keeper in KEEPERS.chain(1..=VALIDATORS).map(|n| Address([n; 32])) {
        let mut nonce = state.get_nonce(&keeper);
        for (record, _) in contents() {
            let object = record.commitment;
            if !state.bud.ack_would_confirm(&object, &keeper.0) {
                continue;
            }
            let step = crate::bud::tx::BudTx::CustodyAck { object };
            block.push(Transaction::new_with_chain_id(
                keeper,
                Address::zero(),
                0,
                1,
                nonce,
                Vec::new(),
                DEFAULT_CHAIN_ID,
                TransactionType::Bud(Box::new(step)),
            ));
            nonce += 1;
        }
    }
    block
}

/// A decision on one of the storage rules, on a chain that stores objects.
fn decide(dice: &mut Dice, state: &mut AccountState) -> &'static str {
    let choices = [
        ("bud.placement.min_full_holders", ["4", "5", "8"]),
        ("bud.placement.max_full_holders", ["8", "9", "128"]),
        ("bud.fees.price_per_gib_year", ["1", "3000", "1000000000"]),
        ("bud.fees.min_fee", ["1", "999", "1000"]),
        ("bud.fees.reference_share_ppm", ["0", "333333", "1000000"]),
        ("bud.audit.full_ppm", ["0", "50000", "1000000"]),
        (
            "bud.reference.retire_mode",
            ["Rebase", "Handover", "Handover"],
        ),
        ("bud.reference.max_dependents", ["1", "2", "65536"]),
        ("bud.party.max_records_per_account", ["1", "2", "4096"]),
    ];
    let (key, values) = choices[dice.roll(choices.len() as u64) as usize];
    let value = values[dice.roll(3) as usize];
    // A value the others do not go with is refused, as on the chain.
    if let Ok(params) = state.bud.params().with_update(key, value) {
        let held = |state: &AccountState| {
            contents()
                .iter()
                .map(|(record, _)| state.bud.shares_of(&record.commitment))
                .collect::<Vec<_>>()
        };
        let before = held(state);
        state.bud.set_params(params);
        assert_eq!(held(state), before, "{key} = {value} moved a stored object");
    }
    key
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
    let records = state
        .pool_deposit_rows
        .keys()
        .filter(|row| row.starts_with("identity-record:"));
    assert_eq!(
        records.count(),
        state.identity.record_count(),
        "step {step}: a DID record and its deposit went separate ways"
    );
    let mut backed: Vec<&str> = state
        .pool_deposit_rows
        .keys()
        .filter_map(|row| row.strip_prefix("identity-credential:"))
        .collect();
    let mut unrevoked: Vec<String> = state
        .identity
        .credentials()
        .map(crate::registry::identity::credential_id)
        .filter(|id| !state.identity.is_revoked(id))
        .map(hex::encode)
        .collect();
    backed.sort_unstable();
    unrevoked.sort_unstable();
    assert_eq!(
        backed, unrevoked,
        "step {step}: a credential and its deposit went separate ways"
    );
    let escrow = Address(crate::data_market::sale::escrow_account());
    assert_eq!(
        u128::from(state.get_balance(&escrow)),
        state.bud.sales().escrowed(),
        "step {step}: the sale escrow does not hold what the book owes"
    );
    assert!(
        state.bud.map_edges_agree(),
        "step {step}: a map and what it stands on disagree"
    );
    assert!(
        state.bud.every_base_lives(),
        "step {step}: an object lost the base it stands on"
    );
    let endowment = crate::bud::fees::custody_endowment_account();
    assert_eq!(
        u128::from(state.get_balance(&endowment)),
        state.bud.endowment_owed(),
        "step {step}: the custody endowment does not hold what the objects are owed"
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

/// Another set of histories for a hunt by hand: `HISTORY_SALT=N` changes the
/// seed of every random history. A test that also counts how often each door
/// opened may then miss a rare one, which is no finding.
pub(crate) fn salt() -> u64 {
    std::env::var("HISTORY_SALT")
        .ok()
        .and_then(|salt| salt.parse().ok())
        .unwrap_or(0)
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
    let mut seeds = Dice(0x9E37_79B9_7F4A_7C15 ^ salt());
    for _ in 0..8 {
        let mut dice = Dice(seeds.roll(u64::MAX) | 1);
        let mut state = start();
        let supply = state.total_bud_committed() + u128::from(state.burned_total);
        for step in 0..steps {
            let what = match dice.roll(400) {
                0..10 => {
                    let epochs = if dice.roll(10) == 0 {
                        130
                    } else {
                        dice.roll(8)
                    };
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
                13..23 => {
                    let block = acknowledgements(&state);
                    let producer = Address([0x90; 32]);
                    let done = Executor::apply_block_checked(&mut state, &block, Some(&producer));
                    done.expect("a holder still in place confirms its own shares");
                    "acknowledgements".to_string()
                }
                11..13 => decide(&mut dice, &mut state).to_string(),
                _ => {
                    let handed_in = (dice.roll(30) == 0)
                        .then(|| delivery(&mut dice, &mut state))
                        .flatten();
                    let (from, to, amount, kind, payload) = match handed_in {
                        Some((from, kind)) => (from, Address::zero(), 0, kind, vec![]),
                        None => draw(&mut dice, &state),
                    };
                    let name = format!("{kind:?}").replacen("Settlement(", "", 1);
                    // Steps of different doors share a name, so the door stays in front.
                    let name = name
                        .replacen("AppBinding(", "App", 1)
                        .replacen("RelayerIntent(", "Relay", 1)
                        .replacen("ProofMarket(", "Task", 1)
                        .replacen("Swap(", "Swap", 1)
                        .replacen("Outbox(", "Outbox", 1);
                    let name = name.strip_prefix("Bud(").unwrap_or(&name);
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
            // What a block does after its transactions, now and then after a
            // silence longer than the window the AI records are kept for.
            if dice.roll(400) == 0 {
                // Seldom, longer than a message to another chain waits for its proof.
                state.current_block_height += if dice.roll(6) == 0 { 210_000 } else { 11_000 };
            }
            let height = state.current_block_height;
            crate::chain::blockchain::Blockchain::apply_ai_registry_maintenance(&mut state, height);
            crate::settlement::app_binding::sweep_expired_intents(&mut state, height)
                .expect("an expired intent is always refunded");
            assert_eq!(
                state.total_bud_committed() + u128::from(state.burned_total),
                supply,
                "step {step}: {what} made or lost money"
            );
            ledgers_agree(&state, step);
            super::seat_history::ballots_are_backed(&state, step);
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
    for name in [
        "BnsSetContent",
        "BnsSetSubdomainContent",
        "BnsSetStorage",
        "Vote",
    ] {
        assert!(taken.contains_key(name), "no {name} was taken: {taken:?}");
    }
    assert!(taken.len() >= 70, "{taken:?}");
}

/// Where in the snapshot a value may differ without the restored state being
/// another one, and why. `*` stands for a row.
const FREE_TO_DIFFER: &[&str] = &[
    // What the snapshot says about itself: checked against the stored chain.
    "block_hash",
    "chain_id",
    "created_at",
    "finalized_hash",
    "finalized_height",
    "genesis_hash",
    "height",
    "schema_version",
    "snapshot_hash",
    // Fixed by the genesis and checked against it.
    "reward_pool_enabled",
    // Computed again from the restored rows, whatever the file says.
    "bridge_root.*",
    "message_root.*",
    // Read by no rule of the chain.
    "ai_registry.requests.*.perception.content_id.kind",
    "ai_registry.requests.*.perception.content_id.len",
    "bridge_state.consensus_sentry.evicted_alert_count",
    "identity.credentials.*.fields.*.name",
    "last_epoch_time",
    "validators.*.roles",
    "validators.*.roles.*",
    // Overwritten on restore by the top-level field, which is bound.
    "tokenomics.block_reward",
    // Two names of one value: an old method name, and a scheme row left out
    // or given twice.
    "identity.records.*.methods.*.kind",
    "scheme_registry.schemes",
    "scheme_registry.schemes.*.*",
];

/// The path with every row number and row key as `*`.
fn shape(path: &[String]) -> String {
    let named = |part: &String| {
        part.len() < 40
            && part.starts_with(|c: char| c.is_ascii_alphabetic())
            && !(part.len() >= 16 && part.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    let parts: Vec<&str> = path
        .iter()
        .map(|part| if named(part) { part.as_str() } else { "*" })
        .collect();
    parts.join(".")
}

/// Up to three places of every shape that holds a value or a list.
fn places(
    value: &serde_json::Value,
    path: &mut Vec<String>,
    out: &mut std::collections::BTreeMap<String, Vec<String>>,
) {
    use serde_json::Value;
    let children: Vec<(String, &Value)> = match value {
        Value::Object(rows) => rows
            .iter()
            .map(|(key, row)| (key.replace('~', "~0").replace('/', "~1"), row))
            .collect(),
        Value::Array(rows) => rows
            .iter()
            .enumerate()
            .map(|(at, row)| (at.to_string(), row))
            .collect(),
        _ => Vec::new(),
    };
    if !value.is_object() && !value.is_null() {
        let seen = out.entry(shape(path)).or_default();
        if seen.len() < 3 {
            seen.push(format!("/{}", path.join("/")));
        }
    }
    for (key, child) in children {
        path.push(key);
        places(child, path, out);
        path.pop();
    }
}

/// Up to two rows of every table: the pointer of the table and the row's key.
fn rows(
    value: &serde_json::Value,
    path: &mut Vec<String>,
    out: &mut std::collections::BTreeMap<String, Vec<(String, String)>>,
) {
    use serde_json::Value;
    let children: Vec<(String, &Value)> = match value {
        Value::Object(table) => {
            for key in table.keys() {
                if shape(std::slice::from_ref(key)) == "*" {
                    let seen = out.entry(shape(path)).or_default();
                    if seen.len() < 2 {
                        let at = path.iter().map(|part| format!("/{part}")).collect();
                        seen.push((at, key.clone()));
                    }
                }
            }
            table
                .iter()
                .map(|(key, row)| (key.replace('~', "~0").replace('/', "~1"), row))
                .collect()
        }
        Value::Array(list) => list
            .iter()
            .enumerate()
            .map(|(at, row)| (at.to_string(), row))
            .collect(),
        _ => Vec::new(),
    };
    for (key, child) in children {
        path.push(key);
        rows(child, path, out);
        path.pop();
    }
}

/// The keys next to `key`: each of its parts changed in the last character.
fn other_keys(key: &str) -> Vec<String> {
    let parts: Vec<&str> = key.split(':').collect();
    (0..parts.len())
        .map(|changed| {
            let part = |(at, part): (usize, &&str)| {
                let mut part = (*part).to_string();
                if at == changed {
                    let end = part.pop();
                    part.push(if end == Some('0') { '1' } else { '0' });
                }
                part
            };
            let parts: Vec<String> = parts.iter().enumerate().map(part).collect();
            parts.join(":")
        })
        .collect()
}

/// Rows of the tables between domains, which no transaction of the history
/// reaches.
fn fill_between_domains(state: &mut AccountState) {
    use crate::consensus::ldf::echo::EchoAttestation;
    use crate::consensus::universal_finality::{FinalityFamily, FinalityGuarantee};
    use crate::cross_domain::event_tree::{DomainEvent, DomainEventKind};
    use crate::cross_domain::external::sentry::{DomainQuantumPosture, SentryDomainPolicy};
    use crate::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams, MessageKind};
    use crate::domain::types::{ConsensusKind, DomainCommitment};
    use crate::domain::DomainLifecycleState;
    use crate::prover::{AcceptedProofClaim, ProofClaimKey};

    let sender = Address([0x21; 32]);
    let bridge = &mut state.bridge_state;
    bridge.replay.next_nonce(1, 2, sender);
    bridge
        .replay
        .mark_processed_at(2, 1, &sender, 0, 7)
        .expect("a first message");
    let policy = SentryDomainPolicy::standard("work", DomainQuantumPosture::ClassicalOnly);
    bridge
        .consensus_sentry
        .register_domain("domain:1", policy)
        .expect("a first watch");
    bridge.consensus_sentry.activate_crqc_alarm(500);
    assert!(
        !bridge.consensus_sentry.alerts().is_empty(),
        "a classical domain is watched"
    );

    let payload_hash = [0x22; 32];
    let message = CrossDomainMessage::new(CrossDomainMessageParams {
        source_domain: 1,
        target_domain: 2,
        source_height: 5,
        event_index: 0,
        nonce: 0,
        sender,
        recipient: sender,
        payload_hash,
        kind: MessageKind::BridgeLock,
        expiry_height: 900,
    });
    let event = DomainEvent {
        domain_id: 1,
        domain_height: 5,
        event_index: 0,
        kind: DomainEventKind::BridgeLocked,
        emitter: sender,
        message: Some(message.clone()),
        payload_hash,
    };
    let settlement = &mut state.settlement;
    settlement
        .relayer
        .enqueue_relay(event, &message, 5)
        .expect("a first relay");
    state.message_registry.insert(message).expect("a message");
    settlement
        .commitments
        .insert_at_height(
            DomainCommitment {
                domain_id: 1,
                domain_height: 3,
                domain_block_hash: [1; 32],
                parent_domain_block_hash: [2; 32],
                state_root: [3; 32],
                tx_root: [4; 32],
                event_root: [5; 32],
                finality_proof_hash: [6; 32],
                consensus_kind: ConsensusKind::PoW,
                validator_set_hash: [7; 32],
                timestamp_ms: 8,
                sequence: 0,
                producer: None,
                state_updates: std::collections::BTreeMap::new(),
                hub_echo: None,
                echo_opening: None,
                delivered: Vec::new(),
            },
            4,
        )
        .expect("a first commitment");
    settlement
        .proof_claims
        .record(AcceptedProofClaim {
            key: ProofClaimKey {
                domain_id: 1,
                target_height: 3,
            },
            final_state_root: [9; 32],
            prover: sender,
            rewarded: true,
            accepted_at: 0,
            state: vec![(1, 2)],
        })
        .expect("a first claim");
    settlement
        .sovereign
        .register_template(crate::domain::sovereign::SovereignDomainTemplate::new(
            1,
            crate::domain::sovereign::SovereignDomainClass::Consortium,
            ConsensusKind::PoA,
            sender,
            true,
            crate::domain::sovereign::ComplianceEvidence {
                policy_hash: [1; 32],
                authority_set_hash: [2; 32],
                jurisdiction_hash: [3; 32],
                audit_commitment: [4; 32],
            },
            DomainLifecycleState::Active,
        ))
        .expect("a template");
    settlement.ldf.record_echo_attestation(
        &EchoAttestation {
            checkpoint: 10,
            checkpoint_hash: [1; 32],
            certificate_digest: [2; 32],
            domain_id: 1,
            family: FinalityFamily::Work,
            domain_height: 1,
            commitment_digest: [3; 32],
            domain_finality_digest: [4; 32],
            confirmations: 6,
            guarantee: FinalityGuarantee::settlement_hub(),
        },
        &[([0x11; 32], 5), ([0x12; 32], 7)].into(),
    );
    // What the end of a block does.
    state.bridge_root = state.bridge_state.root();
    state.message_root = state.message_registry.root();
}

/// What a file could hold in place of `value`.
fn others(value: &serde_json::Value) -> Vec<serde_json::Value> {
    use serde_json::Value;
    match value {
        Value::Bool(flag) => vec![Value::Bool(!flag)],
        Value::Number(number) => number
            .as_u64()
            .map(|n| vec![n.saturating_sub(1).into(), (n ^ 1).into()])
            .unwrap_or_default(),
        Value::String(text) => {
            let mut last = text.clone();
            let end = last.pop();
            last.push(if end == Some('0') { '1' } else { '0' });
            vec![last.into(), format!("{text}00").into()]
        }
        Value::Array(rows) if !rows.is_empty() => vec![rows[..rows.len() - 1].to_vec().into()],
        _ => Vec::new(),
    }
}

/// A state with rows in nearly every table: a history of signed doors, then
/// the tables between domains.
pub(crate) fn lived_state() -> AccountState {
    let mut dice = Dice(0x1234_5678_9ABC_DEF1);
    let mut state = start();
    let schedule = crate::core::chain_config::Network::Testnet
        .reward_pool()
        .expect("the testnet pays its epochs from a pool");
    for step in 0..1500u32 {
        match dice.roll(400) {
            0..4 => {
                let closed = state.epoch_index;
                pay_epoch(&mut state, &schedule, closed, DEFAULT_CHAIN_ID);
                state.advance_epoch(u128::from(step), DEFAULT_CHAIN_ID);
            }
            4..6 => drop(decide(&mut dice, &mut state)),
            _ => {
                let (from, to, amount, kind, payload) = draw(&mut dice, &state);
                let nonce = state.get_nonce(&from);
                let tx = Transaction::new_with_chain_id(
                    from,
                    to,
                    amount,
                    1,
                    nonce,
                    payload,
                    DEFAULT_CHAIN_ID,
                    kind,
                );
                let producer = Address([0x90; 32]);
                // Many are refused; the ones that are not fill the tables.
                let _ = Executor::apply_block_checked(&mut state, &[tx], Some(&producer));
            }
        }
        state.current_block_height += 1;
    }
    // What this history has no door for. A price below the floor is the floor,
    // so only one above it is a value of its own.
    state.execution_state.base_fee_per_bgu_attos =
        8 * crate::execution::coordinator::gas::MIN_UEL_BASE_FEE_ATTOS;
    fill_between_domains(&mut state);
    state
}

/// A node that starts from a snapshot file believes it because its state root
/// is the one a block committed. So no value of the file may differ while the
/// root and the check beside it stay content: a table the root forgets, or
/// binds by its key alone, lets whoever writes the file choose the row.
#[test]
fn every_value_of_a_snapshot_file_is_bound() {
    let mut state = lived_state();
    let params = StateSnapshotV2Params {
        height: state.current_block_height,
        block_hash: "aa".repeat(32),
        genesis_hash: "bb".repeat(32),
        chain_id: DEFAULT_CHAIN_ID,
        finalized_height: 0,
        finalized_hash: "cc".repeat(32),
        finality_certificates: vec![],
    };
    let mut file = serde_json::to_value(StateSnapshotV2::from_state(&state, params))
        .expect("a snapshot is JSON");
    let root = state.calculate_state_root();
    // The lanes stand beside the state root: a restore compares them with the
    // roots the header names (`Blockchain::check_snapshot_lanes`).
    let lanes = (
        state.lanes.root(DEFAULT_CHAIN_ID),
        state.lanes.hours.root(DEFAULT_CHAIN_ID),
    );
    let believed = |file: &serde_json::Value| {
        serde_json::from_value::<StateSnapshotV2>(file.clone()).is_ok_and(|snapshot| {
            let mut restored = AccountState::from_snapshot_v2(&snapshot);
            restored.calculate_state_root() == root
                && restored.lanes.root(DEFAULT_CHAIN_ID) == lanes.0
                && restored.lanes.hours.root(DEFAULT_CHAIN_ID) == lanes.1
                && restored.check_read_back().is_ok()
        })
    };
    assert!(believed(&file), "the true file is believed");
    let mut found = std::collections::BTreeMap::new();
    places(&file, &mut Vec::new(), &mut found);
    assert!(found.len() > 500, "the history filled {}", found.len());
    let mut unbound = Vec::new();
    for (name, at) in &found {
        if FREE_TO_DIFFER.contains(&name.as_str()) {
            continue;
        }
        for path in at {
            let held = file.pointer(path).expect("the place exists").clone();
            for other in others(&held).into_iter().filter(|other| *other != held) {
                *file.pointer_mut(path).expect("the place exists") = other.clone();
                if believed(&file) {
                    unbound.push(format!("{name}: {held} -> {other}"));
                }
            }
            *file.pointer_mut(path).expect("the place exists") = held;
        }
    }
    let mut tables = std::collections::BTreeMap::new();
    rows(&file, &mut Vec::new(), &mut tables);
    assert!(tables.len() > 45, "the history filled {}", tables.len());
    for (name, at) in &tables {
        for (path, key) in at {
            let held = file.pointer(path).expect("the table exists").clone();
            let filed = held.as_object().expect("a table");
            let elsewhere = other_keys(key).into_iter().map(Some);
            for new in std::iter::once(None).chain(elsewhere) {
                if new.as_ref().is_some_and(|new| filed.contains_key(new)) {
                    continue;
                }
                let mut table = filed.clone();
                let row = table.remove(key).expect("the row exists");
                if let Some(new) = &new {
                    table.insert(new.clone(), row);
                }
                *file.pointer_mut(path).expect("the table exists") = table.into();
                if believed(&file) {
                    unbound.push(format!("{name}: the row {key} under {new:?}"));
                }
            }
            *file.pointer_mut(path).expect("the table exists") = held;
        }
    }
    assert!(unbound.is_empty(), "{unbound:#?}");
}
