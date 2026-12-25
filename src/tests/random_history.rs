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
    match dice.roll(110) {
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

/// The name records and the listings, with their deposits.
fn draw_market(dice: &mut Dice, state: &AccountState, from: Address) -> Drawn {
    use TransactionType as T;
    let zero = Address::zero();
    let label = || "sub".to_string();
    let name = dice.name();
    let (amount, kind, payload) = match dice.roll(11) {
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
        9 => (
            0,
            T::BnsRegisterSubdomain,
            data(&(name, label(), dice.person())),
        ),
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
            };
            (stranger, step)
        }
        3 => {
            let extra_epochs = dice.roll(300);
            let step = BudTx::RenewObject {
                object,
                extra_epochs,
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
            record.reference.map = crate::bud::registry::BudRegistry::map_ref(&bases);
            let step = BudTx::RegisterMap {
                record,
                bases,
                parts,
                lifetime_epochs,
                gateway,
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
    let step = match dice.roll(8) {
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
                    let (from, to, amount, kind, payload) = draw(&mut dice, &state);
                    let name = format!("{kind:?}");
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
                state.current_block_height += 11_000;
            }
            let height = state.current_block_height;
            crate::chain::blockchain::Blockchain::apply_ai_registry_maintenance(&mut state, height);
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
    assert!(taken.len() >= 50, "{taken:?}");
}
