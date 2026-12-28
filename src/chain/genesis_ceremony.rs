//! The genesis ceremony.
//!
//! Each operator generates its validator keys on its own machine
//! (`bud validator init`) and publishes an [`OperatorRecord`]: the validator
//! address and the public consensus-key registration (VRF key, BLS key with
//! its proof of possession bound to the chain and the address, PQ key). The
//! coordinator assembles the genesis from the network template, the records
//! and the destination accounts, checks it with
//! `GenesisConfig::validate_consensus_ceremony`, and publishes the file and
//! its hash. Nothing secret passes through the ceremony, and every input is
//! public, so any operator can repeat the assembly and compare the hash.
//!
//! A work-lane member (lane B) runs `bud work init` and publishes a
//! [`WorkMemberRecord`]: its account, its LMS public key and the head of its
//! HCLE chain. The `PoA` authorities and the BFT validators of the echo
//! domains publish a [`DomainQuorumRecord`] (`bud domain quorum-init`): their
//! public keys, which the hub checks every block of their domain against. The
//! genesis seats both lanes of dual-lane finality from these records.

use crate::chain::genesis::GenesisConfig;
use crate::core::address::Address;
use crate::core::chain_config::Network;
use crate::core::transaction::ConsensusKeyRegistration;
use crate::domain::quorum_keys::{poa_authority_keys, DomainQuorumRecord};
use crate::tokenomics::TokenomicsAddresses;
use serde::{Deserialize, Serialize};

/// One operator's public contribution to the ceremony.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorRecord {
    /// The validator's account address (its signing key).
    pub validator: Address,
    /// The public consensus keys and the proof of possession.
    pub registration: ConsensusKeyRegistration,
    /// A display name. Not part of the genesis.
    #[serde(default)]
    pub moniker: String,
    /// The libp2p Ed25519 public key of the validator's node. Genesis seats
    /// the validator in the directory under it, so custody pushes and
    /// repairs can reach the node that holds its shares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_key: Option<[u8; 32]>,
    /// The validator's LMS lane A standby key, hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane_standby_key: Option<String>,
}

/// One work-lane member's public contribution to the ceremony.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkMemberRecord {
    /// The member's account address; its bytes are the member id.
    pub address: Address,
    /// The member's lane B (LMS) public key, hex.
    pub lane_key: String,
    /// The head of the member's HCLE chain, hex.
    pub hcle_commitment: String,
    /// The member's BUDL-2 standby key, hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standby_key: Option<String>,
    /// A display name. Not part of the genesis.
    #[serde(default)]
    pub moniker: String,
}

impl WorkMemberRecord {
    /// The genesis entry this record contributes.
    #[must_use]
    fn genesis_member(&self) -> crate::chain::genesis::GenesisWorkMember {
        crate::chain::genesis::GenesisWorkMember {
            address: self.address,
            lane_key: self.lane_key.clone(),
            hcle_commitment: self.hcle_commitment.clone(),
            standby_key: self.standby_key.clone(),
        }
    }
}

/// Everything the coordinator supplies besides the operator records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CeremonyInputs {
    /// The operator records, in any order.
    pub operators: Vec<OperatorRecord>,
    /// The five distribution destinations. On the testnet the faucet account
    /// is the `community` destination.
    pub tokenomics_addresses: TokenomicsAddresses,
    /// The genesis timestamp in milliseconds; the template's when absent.
    pub timestamp_ms: Option<u128>,
    /// Extra genesis balances, on top of the template's. With a tokenomics
    /// distribution the fixed supply leaves no room for any, and the
    /// ceremony check refuses them; the devnet rehearsal funds a validator
    /// that joins later this way.
    pub allocations: Vec<(Address, u64)>,
    /// Authorized `.bud` marketplace primary sellers. Empty keeps the
    /// template's default (`crate::bns::BNS_PRIMARY_SELLERS`), which is a
    /// placeholder nobody holds a key for, so a rehearsal that needs to open
    /// a `Primary` offer names its own seller here. The list is public input:
    /// it enters the genesis hash like every other field.
    pub bns_primary_sellers: Vec<Address>,
    /// The work-lane member records, in any order.
    pub work_members: Vec<WorkMemberRecord>,
    /// The authorities of the `PoA` echo domain and the validators of the
    /// BFT echo domain, with their public keys.
    pub echo_domains: DomainQuorumRecord,
    /// The address of the heir's anchor log contract, hex (20 bytes). A
    /// testnet or mainnet genesis needs one; the template names the heir's
    /// domain order and ledger chain.
    pub heir_ledger_address: Option<String>,
    /// Where the heir's light client starts: a sync-committee period of the
    /// heir's beacon chain and the SSZ root of its committee, hex. A testnet
    /// or mainnet genesis needs it.
    pub heir_checkpoint: Option<(u64, String)>,
}

/// A published testnet/mainnet ceremony needs eight full validators.
/// The chain-level floor in `genesis.rs` stays 3f+1 = four; the devnet
/// rehearsal keeps that smaller form.
const MIN_CEREMONY_VALIDATORS: usize = 8;

/// The single `u128` supply audit of a ceremony genesis. Every source is
/// named exactly once: the five distribution
/// categories, extra allocations, validator stakes and the pre-funded
/// validation pool. With a tokenomics distribution the stakes and the pool
/// are drawn from the ecosystem category, so they are reported as deductions
/// from that category, never added to the total a second time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyAudit {
    pub categories: u128,
    pub extra_allocations: u128,
    pub validator_stake: u128,
    pub validation_pool: u128,
    pub total: u128,
    pub fixed_supply: u128,
}

/// Audit the genesis the ceremony is about to publish.
///
/// # Errors
///
/// Names the total when it exceeds the fixed supply, the ecosystem category
/// when the stakes and pool do not fit inside it, or an unknown chain id.
pub fn supply_audit(genesis: &GenesisConfig) -> Result<SupplyAudit, String> {
    let network = Network::from_chain_id(genesis.chain_id)
        .ok_or_else(|| format!("unknown chain id {}", genesis.chain_id))?;
    let params = genesis.bud_tokenomics.as_ref();
    let categories =
        u128::from(params.map_or(0, super::super::tokenomics::TokenomicsParams::total));
    let extra_allocations: u128 = genesis
        .allocations
        .iter()
        .map(|(_, amount)| u128::from(*amount))
        .sum();
    // Fold rather than cast a `usize` count into `u128`: the sum stays
    // independent of the host word size.
    // The work-lane bonds are stake as well, drawn from the same share.
    let validator_stake = genesis
        .validators
        .iter()
        .fold(0u128, |sum, _| {
            sum.saturating_add(u128::from(network.min_stake()))
        })
        .saturating_add(u128::from(genesis.genesis_work_bonds()));
    let validation_pool = u128::from(
        network
            .reward_pool()
            .map_or(0, |schedule| schedule.validation_reward_pool),
    );
    let total = match params {
        Some(p) => {
            let ecosystem = u128::from(p.ecosystem);
            // The canary escrow is drawn from the same category.
            let canary_escrow = u128::from(genesis.canary_bounty_atoms)
                .saturating_mul(crate::security::quantum_canary::CanaryId::ALL.len() as u128);
            if validator_stake
                .saturating_add(validation_pool)
                .saturating_add(canary_escrow)
                > ecosystem
            {
                return Err(format!(
                    "genesis stakes {validator_stake}, pool {validation_pool} and canary escrow {canary_escrow} exceed the ecosystem category {ecosystem}"
                ));
            }
            categories.saturating_add(extra_allocations)
        }
        None => categories
            .saturating_add(extra_allocations)
            .saturating_add(validator_stake),
    };
    let fixed_supply = u128::from(crate::tokenomics::BUD_TOTAL_SUPPLY);
    if total > fixed_supply {
        return Err(format!(
            "genesis supply audit totals {total} atoms, above the fixed supply {fixed_supply}"
        ));
    }
    Ok(SupplyAudit {
        categories,
        extra_allocations,
        validator_stake,
        validation_pool,
        total,
        fixed_supply,
    })
}

/// Assemble and check the genesis of `network` from the ceremony inputs.
///
/// The validators are sorted by address, so the result, and its hash, do
/// not depend on the order the records were collected in. The tool also
/// produces the single `u128` supply audit report.
///
/// # Errors
///
/// A duplicate validator, fewer than eight full validators on a published
/// network, a supply audit that does not hold the fixed supply, or any
/// refusal of `validate_consensus_ceremony`: a record whose keys or proof of
/// possession do not verify for this chain and address, or a distribution
/// that does not hold the fixed supply.
pub fn assemble(network: Network, inputs: CeremonyInputs) -> Result<GenesisConfig, String> {
    let mut operators = inputs.operators;
    operators.sort_by_key(|record| record.validator);
    if operators
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if a.validator == b.validator))
    {
        return Err("two operator records name the same validator".into());
    }
    if matches!(network, Network::Mainnet | Network::Testnet)
        && operators.len() < MIN_CEREMONY_VALIDATORS
    {
        return Err(format!(
            "{network} ceremony requires at least eight full validators, got {}",
            operators.len()
        ));
    }
    let mut genesis = GenesisConfig::for_network(network);
    genesis.validators = operators.iter().map(|record| record.validator).collect();
    genesis.validator_consensus_keys = operators
        .into_iter()
        .map(|record| crate::chain::genesis::GenesisConsensusKeys {
            validator: record.validator,
            registration: record.registration,
            peer_key: record.peer_key,
            lane_standby_key: record.lane_standby_key,
        })
        .collect();
    genesis.tokenomics_addresses = Some(inputs.tokenomics_addresses);
    genesis.allocations.extend(inputs.allocations);
    if !inputs.bns_primary_sellers.is_empty() {
        genesis.bns_primary_sellers = inputs.bns_primary_sellers;
    }
    if let Some(timestamp) = inputs.timestamp_ms {
        genesis.timestamp = timestamp;
    }
    // The Ed25519 cutoffs fall on the dates `heir` fixes, counted from this
    // chain's own start.
    if genesis.protocol_cutoffs.is_some() {
        genesis.protocol_cutoffs = Some(crate::consensus::ldf::heir::ProtocolCutoffs::latest(
            genesis.timestamp,
            genesis.ldf_params().slot_secs,
        ));
    }
    if let (Some(heir), Some(address)) = (genesis.heir.as_mut(), inputs.heir_ledger_address) {
        heir.ledger_address = address;
    }
    if let (Some(checkpoint), Some((period, root))) = (
        genesis.heir.as_mut().and_then(|h| h.checkpoint.as_mut()),
        inputs.heir_checkpoint,
    ) {
        checkpoint.period = period;
        checkpoint.sync_committee_root = root;
    }
    let mut work = inputs.work_members;
    work.sort_by_key(|record| record.address);
    if work
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if a.address == b.address))
    {
        return Err("two work-member records name the same account".into());
    }
    genesis.work_lane = work.iter().map(WorkMemberRecord::genesis_member).collect();
    seat_echo_domains(&mut genesis, inputs.echo_domains)?;
    supply_audit(&genesis)?;
    genesis.validate_consensus_ceremony(network)?;
    Ok(genesis)
}

/// Name the `PoA` authorities and the BFT validators of the echo domains,
/// sorted by address, each with the key its domain's proofs are checked
/// against.
fn seat_echo_domains(
    genesis: &mut GenesisConfig,
    echo_domains: DomainQuorumRecord,
) -> Result<(), String> {
    let poa = poa_authority_keys(&echo_domains.poa_authority_keys)?;
    let mut bft = echo_domains.bft_validators;
    bft.sort_by_key(|record| record.address);
    if bft
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if a.address == b.address))
    {
        return Err("two BFT validator records name the same validator".into());
    }
    if !bft.is_empty() && echo_domains.chain_id != genesis.chain_id {
        return Err(format!(
            "the BFT validator records are for chain {}, this genesis is chain {}",
            echo_domains.chain_id, genesis.chain_id
        ));
    }
    for domain in &mut genesis.bootstrap_domains {
        match domain.kind.as_str() {
            "poa" if !poa.is_empty() => {
                domain.poa_authorities = poa.iter().map(|key| key.authority.to_hex()).collect();
                domain.poa_authority_keys =
                    poa.iter().map(|key| hex::encode(&key.public_key)).collect();
            }
            "bft" if !bft.is_empty() => {
                domain.bft_validators = bft.iter().map(|record| record.address.to_hex()).collect();
                domain.bft_validator_keys.clone_from(&bft);
            }
            _ => {}
        }
    }
    Ok(())
}

/// The hash of the genesis block `genesis` builds: what every operator
/// compares before starting its node.
#[must_use]
pub fn genesis_hash(genesis: &GenesisConfig) -> String {
    genesis.build_genesis_block().hash
}

/// Ceremony inputs for tests: eight work members and the echo-domain sets.
#[cfg(test)]
pub mod fixtures {
    use super::WorkMemberRecord;
    use crate::core::address::Address;

    /// The heir's anchor log every test ceremony names.
    pub const HEIR_LEDGER: &str = "0x00000000000000000000000000000000000b0d1e";

    /// The heir's light client start every test ceremony names.
    #[must_use]
    pub fn heir_checkpoint() -> (u64, String) {
        (1_300, format!("0x{}", "cd".repeat(32)))
    }

    /// A production-shaped LMS W8 H20 key (lane B's row, lane A's standby)
    /// whose root is a stand-in: nothing in a ceremony signs with it.
    #[must_use]
    pub fn lms_stand_in(seed: u8) -> String {
        use budlum_budl::lms::{LmotsType, LmsHeight, LmsPublicKey};
        hex::encode(
            crate::consensus::ldf::sig::LaneKey::Lms {
                public_key: LmsPublicKey {
                    height: LmsHeight::H20,
                    ots: LmotsType::W8,
                    identifier: [seed; 16],
                    root: [seed; 32],
                }
                .to_bytes()
                .to_vec(),
                era_start: 0,
            }
            .to_bytes(),
        )
    }

    /// [`lms_stand_in`] bound to an account: a validator's lane A standby.
    #[must_use]
    pub fn lms_stand_in_for(account: &[u8; 32]) -> String {
        use budlum_budl::lms::{LmotsType, LmsHeight, LmsPublicKey};
        let mut identifier = [0u8; 16];
        identifier.copy_from_slice(&account[..16]);
        hex::encode(
            crate::consensus::ldf::sig::LaneKey::Lms {
                public_key: LmsPublicKey {
                    height: LmsHeight::H20,
                    ots: LmotsType::W8,
                    identifier,
                    root: *account,
                }
                .to_bytes()
                .to_vec(),
                era_start: 0,
            }
            .to_bytes(),
        )
    }

    /// A production-shaped BUDL-2 L5 W8 key (lane A's row, lane B's
    /// standby) whose root is a stand-in.
    #[must_use]
    pub fn budl_stand_in(seed: u8) -> String {
        hex::encode(
            crate::consensus::ldf::sig::LaneKey::Budl {
                row: crate::consensus::ldf::sig::BudlRow::L5W8,
                param: [seed; 16],
                root: [seed; 32],
                window: 1,
                era_start: 0,
            }
            .to_bytes(),
        )
    }

    /// The eight work members every test ceremony seats: production-shaped
    /// LMS keys with BUDL-2 standbys (stand-ins, nothing here signs).
    pub fn work_members() -> Vec<WorkMemberRecord> {
        use crate::consensus::ldf::lanes::WorkHcleChain;
        use crate::consensus::ldf::work_key::hcle_seed;
        static MEMBERS: std::sync::OnceLock<Vec<WorkMemberRecord>> = std::sync::OnceLock::new();
        MEMBERS
            .get_or_init(|| {
                (0u8..8)
                    .map(|i| {
                        let seed = [0xC0 + i; 32];
                        let address = Address::from([0xE0 + i; 32]);
                        let head = WorkHcleChain::new(address.0, hcle_seed(&seed), 4).commitment();
                        WorkMemberRecord {
                            address,
                            lane_key: lms_stand_in(0xC0 + i),
                            standby_key: Some(budl_stand_in(0xD0 + i)),
                            hcle_commitment: hex::encode(head),
                            moniker: String::new(),
                        }
                    })
                    .collect()
            })
            .clone()
    }

    /// The ceremony's own echo domain step on `genesis`.
    ///
    /// # Errors
    ///
    /// The refusal of that step.
    pub fn seat_echo_domains(
        genesis: &mut crate::chain::genesis::GenesisConfig,
        record: crate::domain::quorum_keys::DomainQuorumRecord,
    ) -> Result<(), String> {
        super::seat_echo_domains(genesis, record)
    }

    /// Four `PoA` authorities and four BFT validators, as the ceremony of
    /// the chain with `chain_id` takes them. The lane keys sit on the
    /// production row; their roots are stand-ins, since nothing here signs.
    #[must_use]
    pub fn echo_domains(chain_id: u64) -> crate::domain::quorum_keys::DomainQuorumRecord {
        use crate::consensus::ldf::sig::{BudlRow, LaneKey};
        use crate::crypto::authority::AuthorityKeypair;
        use crate::crypto::primitives::BlsKeypair;
        use crate::domain::quorum_keys::{
            DomainQuorumRecord, DomainValidatorRecord, DOMAIN_LANE_WINDOW,
        };
        DomainQuorumRecord {
            chain_id,
            poa_authority_keys: (0x61u8..0x65)
                .map(|b| {
                    let pair =
                        AuthorityKeypair::from_seeds(&[b; 32], &[b; 32]).expect("an authority key");
                    hex::encode(pair.public_key().encode())
                })
                .collect(),
            bft_validators: (0x71u8..0x75)
                .map(|b| {
                    let address = Address::from([b; 32]);
                    let bls = BlsKeypair::from_seed(&[b; 64]).expect("a BLS key");
                    DomainValidatorRecord {
                        address,
                        bls_public_key: hex::encode(&bls.public_key),
                        pop_signature: hex::encode(bls.generate_pop(chain_id, &address)),
                        lane_key: hex::encode(
                            LaneKey::Budl {
                                row: BudlRow::L5W8,
                                param: [b; 16],
                                root: [b; 32],
                                window: DOMAIN_LANE_WINDOW,
                                era_start: 0,
                            }
                            .to_bytes(),
                        ),
                    }
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::primitives::ValidatorKeys;

    const TESTNET: u64 = 45261;

    fn record(keys: &ValidatorKeys) -> OperatorRecord {
        OperatorRecord {
            validator: keys.address(),
            registration: keys
                .test_consensus_key_registration(TESTNET)
                .expect("a full key set registers"),
            moniker: String::new(),
            peer_key: None,
            lane_standby_key: Some(fixtures::lms_stand_in_for(&keys.address().0)),
        }
    }

    fn destinations() -> TokenomicsAddresses {
        TokenomicsAddresses {
            community: Address::from([0x51; 32]),
            liquidity: Address::from([0x52; 32]),
            ecosystem: Address::from([0x53; 32]),
            team: Address::from([0x54; 32]),
            burn_reserve: Address::from([0x55; 32]),
        }
    }

    fn inputs(operators: Vec<OperatorRecord>) -> CeremonyInputs {
        CeremonyInputs {
            operators,
            tokenomics_addresses: destinations(),
            timestamp_ms: Some(1_800_000_000_000),
            allocations: Vec::new(),
            bns_primary_sellers: Vec::new(),
            work_members: fixtures::work_members(),
            echo_domains: fixtures::echo_domains(TESTNET),
            heir_ledger_address: Some(fixtures::HEIR_LEDGER.into()),
            heir_checkpoint: Some(fixtures::heir_checkpoint()),
        }
    }

    /// Eight operator records of fresh key sets, generated once per test
    /// process and in parallel: a testnet lane A key is a full BUDL tree,
    /// and every test here draws from the same eight.
    fn eight_records() -> &'static [OperatorRecord] {
        static RECORDS: std::sync::OnceLock<Vec<OperatorRecord>> = std::sync::OnceLock::new();
        RECORDS.get_or_init(|| {
            std::thread::scope(|scope| {
                let handles: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| record(&ValidatorKeys::generate().expect("keys generate")))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("a key set generates"))
                    .collect()
            })
        })
    }

    fn operators(n: usize) -> Vec<OperatorRecord> {
        eight_records()[..n].to_vec()
    }

    #[test]
    fn eight_operators_assemble_a_testnet_genesis_with_active_validators() {
        let records = operators(8);
        let genesis = assemble(Network::Testnet, inputs(records.clone())).expect("assembles");
        let state = genesis.build_state();
        let stake = Network::Testnet.min_stake();
        for record in &records {
            let entry = state
                .validators
                .get(&record.validator)
                .expect("a genesis validator");
            assert!(entry.active, "complete keys make the validator active");
            assert_eq!(entry.stake, stake);
        }
        // The stake and the reward pool come out of the ecosystem share: the
        // genesis holds the fixed supply and no more.
        let ecosystem = genesis
            .bud_tokenomics
            .expect("testnet tokenomics")
            .ecosystem;
        let pool = Network::Testnet
            .reward_pool()
            .expect("the testnet pays from a pool")
            .validation_reward_pool;
        // Eight validators and eight work members, each bonded with the
        // genesis stake. The PoA authorities produce the PoA domain's
        // blocks and hold no hub stake.
        assert_eq!(
            state.get_balance(&destinations().ecosystem),
            ecosystem - 16 * stake - pool
        );
        // Committed supply counts the work-lane bonds as it counts stake, so
        // the chain opens at the fixed cap with nothing left to mint. Leaving
        // the bonds out opened eight stakes of mint headroom at block zero.
        assert_eq!(
            state.total_bud_committed(),
            u128::from(crate::tokenomics::BUD_TOTAL_SUPPLY)
        );
        assert_eq!(state.supply_capacity_remaining(), 0);
        let authorities =
            poa_authority_keys(&fixtures::echo_domains(TESTNET).poa_authority_keys).expect("keys");
        assert_eq!(authorities.len(), 4);
        for key in authorities {
            assert!(!state.validators.contains_key(&key.authority));
        }
        // Both lanes are seated from genesis: the first block is locked.
        let ldf = &state.settlement.ldf;
        assert_eq!(ldf.lane_a.len(), 8);
        assert!(ldf.locks_active());
        assert_eq!(state.settlement.work_lane.members.len(), 8);
        assert_eq!(
            state.get_balance(&crate::tokenomics::reward_pool::reward_pool_account()),
            pool
        );
    }

    #[test]
    fn a_testnet_genesis_without_a_bud_set_is_refused() {
        let mut genesis = assemble(Network::Testnet, inputs(operators(8))).expect("assembles");
        assert_eq!(
            genesis.bud.map(|b| b.epoch_secs),
            Some(crate::bud::params::TESTNET_EPOCH_SECS),
            "the assembled file carries the storage set on the testnet epoch"
        );
        genesis.bud = None;
        let refused = genesis
            .validate_consensus_ceremony(Network::Testnet)
            .expect_err("a public genesis without a storage set is refused");
        assert!(refused.contains("`bud`"), "{refused}");
    }

    #[test]
    fn the_shipped_genesis_files_carry_the_storage_set() {
        for path in [
            "config/testnet-genesis.json",
            "config/mainnet-genesis.json",
            "config/devnet-genesis.json",
            "config/ceremony-rehearsal-genesis.json",
        ] {
            let text = std::fs::read_to_string(path).expect("the file is shipped");
            let genesis: GenesisConfig = serde_json::from_str(&text).expect("the file parses");
            let bud = genesis
                .bud
                .expect("every shipped genesis names its storage set");
            assert_eq!(
                bud,
                genesis.bud_params(),
                "{path}: the set is on the chain's own epoch"
            );
            bud.validate().expect("the shipped set validates");
        }
    }

    #[test]
    fn the_hash_does_not_depend_on_the_order_of_the_records() {
        let records = operators(8);
        let mut reversed = records.clone();
        reversed.reverse();
        let a = assemble(Network::Testnet, inputs(records)).expect("assembles");
        let b = assemble(Network::Testnet, inputs(reversed)).expect("assembles");
        assert_eq!(genesis_hash(&a), genesis_hash(&b));
    }

    #[test]
    fn a_ceremony_peer_key_seats_the_validator_where_custody_finds_its_node() {
        let mut records = operators(8);
        records[0].peer_key = Some([0x42; 32]);
        let genesis = assemble(Network::Testnet, inputs(records.clone())).expect("assembles");
        let state = genesis.build_state();
        let seated = state
            .validator_directory
            .get(&records[0].validator)
            .expect("a validator that named its node is in the directory");
        assert_eq!(seated.peer_id, [0x42; 32]);
        assert_eq!(seated.class, crate::validators::ValidatorClass::Full);
        assert_eq!(
            seated.stake, 0,
            "a Full validator's stake is in the consensus set"
        );
        assert_eq!(seated.bls_key, records[0].registration.bls_public_key);
        assert!(
            state
                .validator_directory
                .get(&records[1].validator)
                .is_none(),
            "a validator that named no node is not seated"
        );
        // The same node named for two validators is refused.
        let mut twice = operators(8);
        twice[0].peer_key = Some([0x42; 32]);
        twice[1].peer_key = Some([0x42; 32]);
        let err = assemble(Network::Testnet, inputs(twice)).unwrap_err();
        assert!(err.contains("peer key"), "{err}");
    }

    #[test]
    fn genesis_requires_heir_on_non_dev_networks() {
        let genesis = assemble(Network::Testnet, inputs(operators(8))).expect("assembles");
        let heir = genesis
            .heir
            .clone()
            .expect("the testnet genesis names its heir");
        assert_eq!(heir.heir_order, vec![1]);
        assert_eq!(
            heir.heir_chain_id,
            crate::consensus::ldf::heir::ETHEREUM_SEPOLIA_CHAIN_ID
        );
        let cutoffs = genesis.protocol_cutoffs.expect("and its Ed25519 cutoffs");
        assert_eq!(
            cutoffs,
            crate::consensus::ldf::heir::ProtocolCutoffs::latest(genesis.timestamp, 3)
        );

        // No heir, no ledger address, a domain the genesis does not seed, a
        // missing cutoff: each is refused.
        let mut no_heir = genesis.clone();
        no_heir.heir = None;
        let refusal = no_heir
            .validate_consensus_ceremony(Network::Testnet)
            .unwrap_err();
        assert!(refusal.contains("names no heir"), "{refusal}");
        let mut no_ledger = inputs(operators(8));
        no_ledger.heir_ledger_address = None;
        let refusal = assemble(Network::Testnet, no_ledger).unwrap_err();
        assert!(refusal.contains("heir"), "{refusal}");
        let mut no_client = inputs(operators(8));
        no_client.heir_checkpoint = None;
        let refusal = assemble(Network::Testnet, no_client).unwrap_err();
        assert!(refusal.contains("sync committee root"), "{refusal}");
        let mut unseeded = genesis.clone();
        unseeded.bootstrap_domains.retain(|d| d.id != 1);
        assert!(unseeded
            .validate_consensus_ceremony(Network::Testnet)
            .is_err());
        let mut no_cutoffs = genesis.clone();
        no_cutoffs.protocol_cutoffs = None;
        let refusal = no_cutoffs
            .validate_consensus_ceremony(Network::Testnet)
            .unwrap_err();
        assert!(refusal.contains("cutoff"), "{refusal}");
        let mut late = genesis;
        late.protocol_cutoffs = Some(crate::consensus::ldf::heir::ProtocolCutoffs {
            ed25519_deprecated_height: cutoffs.ed25519_deprecated_height + 1,
            ..cutoffs
        });
        assert!(late.validate_consensus_ceremony(Network::Testnet).is_err());

        // A development chain names none and runs its leak unwitnessed.
        let devnet = crate::chain::genesis::devnet_genesis();
        assert!(devnet.heir.is_none() && devnet.protocol_cutoffs.is_none());
        assert!(
            !crate::consensus::ldf::params::LdfParams::profile(devnet.chain_id)
                .leak_requires_witness
        );
    }

    #[test]
    fn genesis_requires_standby_keys() {
        let genesis = assemble(Network::Testnet, inputs(operators(8))).expect("assembles");
        // Genesis seats every standby: lane A's in the LDF state, lane B's
        // on the work members.
        let state = genesis.build_state();
        assert_eq!(state.settlement.ldf.lane_a_standby.len(), 8);
        assert!(state
            .settlement
            .work_lane
            .members
            .values()
            .all(|m| m.standby.is_some()));
        assert!(state
            .settlement
            .ldf
            .lane_a
            .members
            .values()
            .all(|m| m.standby.is_some()));

        let mut validator_without = genesis.clone();
        validator_without.validator_consensus_keys[0].lane_standby_key = None;
        let refusal = validator_without
            .validate_consensus_ceremony(Network::Testnet)
            .unwrap_err();
        assert!(refusal.contains("standby"), "{refusal}");

        let mut member_without = genesis.clone();
        member_without.work_lane[0].standby_key = None;
        let refusal = member_without
            .validate_consensus_ceremony(Network::Testnet)
            .unwrap_err();
        assert!(refusal.contains("standby"), "{refusal}");

        // A standby of the lane's own family is no standby.
        let mut same_family = genesis.clone();
        same_family.validator_consensus_keys[0].lane_standby_key =
            Some(fixtures::budl_stand_in(0x99));
        assert!(same_family
            .validate_consensus_ceremony(Network::Testnet)
            .is_err());
        // A test-height standby is refused at the launch.
        let mut test_height = genesis.clone();
        test_height.work_lane[0].standby_key = Some(hex::encode(
            crate::consensus::ldf::sig::LaneKey::Budl {
                row: crate::consensus::ldf::sig::BudlRow::TestFast,
                param: [0x98; 16],
                root: [0x98; 32],
                window: 1,
                era_start: 0,
            }
            .to_bytes(),
        ));
        assert!(test_height
            .validate_consensus_ceremony(Network::Testnet)
            .is_err());
        // A standby that is another member's key breaks the disjointness.
        let mut shared = genesis;
        shared.validator_consensus_keys[0].lane_standby_key =
            Some(shared.work_lane[0].lane_key.clone());
        assert!(shared
            .validate_consensus_ceremony(Network::Testnet)
            .is_err());
    }

    #[test]
    fn the_published_network_ceremony_floor_is_eight() {
        let err = assemble(Network::Testnet, inputs(operators(7))).unwrap_err();
        assert!(err.contains("at least eight"), "{err}");
    }

    #[test]
    fn a_record_for_another_chain_is_refused() {
        // Seven good records plus one wrong-chain record: the ceremony floor
        // is met, so the refusal still comes from the proof of possession.
        let mut records = operators(7);
        let keys = ValidatorKeys::generate().expect("keys generate");
        records.push(OperatorRecord {
            validator: keys.address(),
            // The proof of possession is bound to the devnet chain id.
            registration: keys
                .test_consensus_key_registration(45262)
                .expect("registers"),
            moniker: String::new(),
            peer_key: None,
            lane_standby_key: Some(fixtures::lms_stand_in_for(&keys.address().0)),
        });
        assert!(assemble(Network::Testnet, inputs(records)).is_err());
    }

    /// The ceremony floor is eight even though the chain-level 3f+1 floor is four.
    #[test]
    fn ceremony_refuses_fewer_than_eight_full_validators() {
        let err = assemble(Network::Testnet, inputs(operators(7))).unwrap_err();
        assert!(err.contains("at least eight"), "{err}");
        let genesis = assemble(Network::Testnet, inputs(operators(8))).expect("assembles");
        assert_eq!(genesis.validators.len(), 8);
    }

    /// One `u128` audit names every source and refuses excess allocation.
    #[test]
    fn genesis_supply_audit_counts_every_source() {
        let genesis = assemble(Network::Testnet, inputs(operators(8))).expect("assembles");
        let audit = supply_audit(&genesis).expect("audits");
        let fixed = u128::from(crate::tokenomics::BUD_TOTAL_SUPPLY);
        assert_eq!(audit.fixed_supply, fixed);
        assert_eq!(audit.categories, fixed);
        assert_eq!(audit.total, fixed);
        assert_eq!(audit.extra_allocations, 0);
        assert_eq!(
            audit.validator_stake,
            u128::from(Network::Testnet.min_stake()) * 16
        );
        assert!(audit.validation_pool > 0);
        // Stakes and the pool are drawn from the ecosystem category; they
        // are not minted on top of the distribution.
        let ecosystem = u128::from(
            genesis
                .bud_tokenomics
                .as_ref()
                .expect("testnet tokenomics")
                .ecosystem,
        );
        assert!(audit.validator_stake + audit.validation_pool < ecosystem);
        // An extra allocation is counted in the same `u128` total and
        // refused instead of silently minting past the fixed supply.
        let mut inflated = genesis;
        inflated.allocations.push((Address::from([0x77; 32]), 1));
        let err = supply_audit(&inflated).unwrap_err();
        assert!(err.contains("fixed supply"), "{err}");
    }

    /// Two members never answer with one key: not as a spare, not under
    /// another era and not in an echo domain.
    #[test]
    fn one_signing_key_under_two_members_is_refused() {
        use crate::consensus::ldf::sig::LaneKey;
        let decode = |text: &str| LaneKey::from_bytes(&hex::decode(text).unwrap()).unwrap();
        let later = |mut key: LaneKey| {
            match &mut key {
                LaneKey::Budl { era_start, .. } | LaneKey::Lms { era_start, .. } => {
                    *era_start += 1;
                }
            }
            hex::encode(key.to_bytes())
        };
        let base = || inputs(operators(8));

        let mut spares = base();
        spares.operators[1].lane_standby_key = spares.operators[0].lane_standby_key.clone();
        let mut eras = base();
        let spare = eras.work_members[0].standby_key.clone().unwrap();
        eras.work_members[1].standby_key = Some(later(decode(&spare)));
        let mut echoes = base();
        let first = decode(&echoes.echo_domains.bft_validators[0].lane_key);
        echoes.echo_domains.bft_validators[1].lane_key = later(first);
        for (case, shared) in [("spare", spares), ("era", eras), ("echo", echoes)] {
            let refusal = assemble(Network::Testnet, shared).unwrap_err();
            assert!(
                refusal.contains("name one signing key"),
                "{case}: {refusal}"
            );
        }
        assemble(Network::Testnet, base()).unwrap();
    }

    #[test]
    fn a_duplicate_validator_is_refused() {
        let mut records = operators(8);
        records.push(records[0].clone());
        let err = assemble(Network::Testnet, inputs(records)).unwrap_err();
        assert!(err.contains("same validator"), "{err}");
    }

    #[test]
    fn an_allocation_beyond_the_fixed_supply_is_refused() {
        let mut ceremony = inputs(operators(8));
        ceremony.allocations = vec![(Address::from([0x77; 32]), 1)];
        assert!(assemble(Network::Testnet, ceremony).is_err());
    }

    #[test]
    fn fewer_than_eight_work_members_are_refused() {
        let mut ceremony = inputs(operators(8));
        ceremony.work_members.truncate(7);
        let err = assemble(Network::Testnet, ceremony).unwrap_err();
        assert!(err.contains("lane B"), "{err}");
    }

    #[test]
    fn a_work_member_that_is_also_a_validator_is_refused() {
        let records = operators(8);
        let mut ceremony = inputs(records.clone());
        ceremony.work_members[0].address = records[0].validator;
        let err = assemble(Network::Testnet, ceremony).unwrap_err();
        assert!(err.contains("disjoint"), "{err}");
    }

    #[test]
    fn the_echo_domains_need_four_authorities_and_four_validators() {
        let mut short_poa = inputs(operators(8));
        short_poa.echo_domains.poa_authority_keys.truncate(3);
        let err = assemble(Network::Testnet, short_poa).unwrap_err();
        assert!(err.contains("authorities"), "{err}");
        let mut short_bft = inputs(operators(8));
        short_bft.echo_domains.bft_validators.truncate(3);
        let err = assemble(Network::Testnet, short_bft).unwrap_err();
        assert!(err.contains("BFT domain"), "{err}");
    }

    #[test]
    fn the_testnet_genesis_registers_the_echo_domains_with_their_sets() {
        let genesis = assemble(Network::Testnet, inputs(operators(8))).expect("assembles");
        let state = genesis.build_state();
        for (id, kind) in [
            (1, crate::domain::ConsensusKind::PoW),
            (3, crate::domain::ConsensusKind::Bft),
            (4, crate::domain::ConsensusKind::PoA),
        ] {
            let domain = state.settlement.domains.get(id).expect("registered");
            assert_eq!(domain.kind, kind);
            assert!(domain.is_active(), "domain {id} is active at genesis");
        }
        // The registered hashes are the ones the domains' proofs are checked
        // against: they cover the keys, not the addresses alone.
        let poa = state.settlement.domains.get(4).expect("registered");
        let echo = fixtures::echo_domains(TESTNET);
        let keys = poa_authority_keys(&echo.poa_authority_keys).expect("keys");
        assert_eq!(
            Ok(poa.validator_set_hash),
            crate::domain::finality_adapter::poa_pq_authority_set_hash(poa, &keys)
                .map_err(|e| e.to_string())
        );
        let bft = state.settlement.domains.get(3).expect("registered");
        let entries: Vec<_> = echo
            .bft_validators
            .iter()
            .map(|record| record.entry().expect("hex"))
            .collect();
        assert_eq!(
            Ok(bft.validator_set_hash),
            crate::domain::quorum_keys::bft_validator_set_hash(&entries)
        );
    }
}
