//! The evidence files of the external-domain steps of the local rehearsal
//! (`tests/vectors/external`), and the life of a domain with them.
//!
//! Bitcoin's are the first blocks of its main network. The Tendermint chain is
//! made up: four validators with the keys below, one of which holds less than
//! a third, so that three can sign two blocks of one height.
//!
//! With `BUD_WRITE_EXTERNAL_VECTORS` set the files are written; without it the
//! committed ones must be what the writers here make.

use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use serde::{de::DeserializeOwned, Serialize};

use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::chain_config::Network;
use crate::core::transaction::TransactionType;
use crate::cross_domain::external::bitcoin_spv::{
    sha256d, spv_evidence, BitcoinSpvAdapter, PinnedBitcoinAnchor, HEADER_LEN,
};
use crate::cross_domain::external::external_tx::{
    execute_external_domain_tx, ExternalDomainTx, ExternalDomainTxContext,
};
use crate::cross_domain::external::intake::{AdapterSpec, IntakeState, RegistrationRequest};
use crate::cross_domain::external::quorum::QuorumPolicy;
use crate::cross_domain::external::spec::{RawConsensusEvidence, VerificationPolicy};
use crate::cross_domain::external::tendermint::{
    self, validator_address_of, validator_set_commitment, vote_sign_bytes,
    TendermintCommitEvidence, TendermintSignature, TendermintValidator,
};
use crate::cross_domain::external::versioning::VersionPolicy;
use crate::cross_domain::external::{DomainKey, DomainState};
use crate::tests::bitcoin_spv::headers;

const CHAIN: &str = "rehearsal-1";
const COMMIT_TIME: i64 = 1_760_000_000;

/// The committed file `name`, which has to hold `made`.
fn vector<T: Serialize + DeserializeOwned>(name: &str, made: &T) -> T {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/external")
        .join(name);
    let text = format!("{}\n", serde_json::to_string(made).expect("json"));
    if std::env::var_os("BUD_WRITE_EXTERNAL_VECTORS").is_some() {
        std::fs::write(&path, &text).expect("written");
    }
    let read = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(read, text, "{name} is not what its writer makes");
    serde_json::from_str(&read).expect("the form the client reads")
}

fn keys() -> Vec<SigningKey> {
    (0x71..0x75u8)
        .map(|seed| SigningKey::from_bytes(&[seed; 32]))
        .collect()
}

fn validators() -> Vec<TendermintValidator> {
    keys()
        .iter()
        .map(|key| {
            let public_key = key.verifying_key().to_bytes();
            TendermintValidator {
                address: validator_address_of(&public_key),
                public_key,
                voting_power: 25,
            }
        })
        .collect()
}

/// The commit of block `height` with the application state `app`, signed by
/// all four validators but the last.
fn commit(height: u64, app: u8) -> RawConsensusEvidence {
    let validators = validators();
    let set = validator_set_commitment(&validators);
    let parts_hash = [0x3c; 32];
    let mut commit = TendermintCommitEvidence {
        chain_id: CHAIN.into(),
        height,
        round: 0,
        block_hash: [0; 32],
        parts_total: 1,
        parts_hash,
        version_block: 11,
        last_block_hash: [0x11; 32],
        last_parts_total: 1,
        last_parts_hash: [0x22; 32],
        last_commit_hash: [0x33; 32],
        data_hash: [0x44; 32],
        validators_hash: set,
        next_validators_hash: set,
        consensus_hash: [0x55; 32],
        app_hash: [app; 32],
        last_results_hash: [0x66; 32],
        evidence_hash: [0x77; 32],
        proposer_address: validators[0].address,
        commit_time: COMMIT_TIME.unsigned_abs() + height,
        commit_time_nanos: 0,
        validators,
        signatures: Vec::new(),
    };
    commit.block_hash = commit.header_hash();
    let time = (COMMIT_TIME + i64::try_from(height).expect("small"), 0);
    let signed = vote_sign_bytes(CHAIN, height, 0, &commit.block_hash, 1, &parts_hash, time);
    commit.signatures = keys()
        .iter()
        .take(3)
        .map(|key| TendermintSignature {
            address: validator_address_of(&key.verifying_key().to_bytes()),
            timestamp_seconds: time.0,
            timestamp_nanos: 0,
            signature: key.sign(&signed).to_bytes().to_vec(),
        })
        .collect();
    RawConsensusEvidence {
        adapter: tendermint_spec().build(None, None).descriptor().id,
        evidence_version: tendermint::EVIDENCE_VERSION,
        network: CHAIN.into(),
        payload: bincode::serialize(&commit).expect("bincode"),
        declared_height: height,
        declared_root: [app; 32],
        submitter: Address::zero(),
    }
}

fn tendermint_spec() -> AdapterSpec {
    AdapterSpec::TendermintCommit {
        network: CHAIN.into(),
        chain_id: CHAIN.into(),
        validator_set_hash: Some(validator_set_commitment(&validators())),
    }
}

/// A registration of the external `ZkVm` family, whose golden sample never
/// gets read: the family is closed.
fn zkvm_spec() -> AdapterSpec {
    AdapterSpec::ZkVm {
        network: "a-rollup".into(),
        program_hash: Some([7; 32]),
        chain_id: Some(7),
    }
}

fn registration(spec: AdapterSpec, golden: RawConsensusEvidence, by: Address) -> ExternalDomainTx {
    let economics = IntakeState::conservative_economics(20_000_000);
    let policy = match spec {
        AdapterSpec::ZkVm { .. } => VerificationPolicy::proven(1),
        _ => VerificationPolicy::strict(1_800_000_000),
    };
    ExternalDomainTx::Register(Box::new(RegistrationRequest {
        versions: VersionPolicy::single(golden.adapter, golden.evidence_version, 100),
        economics,
        policy,
        bond_atoms: economics.required_bond_atoms(),
        poster: by,
        spec,
        golden,
    }))
}

struct Hub(AccountState);

impl Hub {
    fn send(&mut self, by: Address, tx: &ExternalDomainTx) -> Result<(), String> {
        let ctx = ExternalDomainTxContext {
            sender: by,
            chain_id: Network::Testnet.chain_id().value(),
            fee: 10,
            bls: IntakeState::production_bls,
        };
        execute_external_domain_tx(&mut self.0, &ctx, tx).map_err(|e| e.to_string())
    }

    fn carry(&mut self, by: Address, evidence: &RawConsensusEvidence) -> Result<(), String> {
        self.send(
            by,
            &ExternalDomainTx::SubmitEvidence(Box::new(from(evidence, by))),
        )
    }

    fn accepted(&self, key: &DomainKey, height: u64) -> bool {
        let registry = &self.0.settlement.external_intake.registry;
        registry
            .domain(key)
            .is_some_and(|domain| domain.attestations.keys().any(|slot| slot.0 == height))
    }

    fn decided(&self, key: &DomainKey, height: u64) -> bool {
        let registry = &self.0.settlement.external_intake.registry;
        registry.domain(key).is_some_and(|domain| {
            domain
                .attestations
                .values()
                .filter(|a| a.height == height)
                .any(|a| domain.is_quorum_decided(height, a.evidence_version, &a.state_root))
        })
    }

    fn state(&self, key: &DomainKey) -> DomainState {
        let registry = &self.0.settlement.external_intake.registry;
        registry.domain(key).expect("registered").record.state
    }
}

fn from(evidence: &RawConsensusEvidence, by: Address) -> RawConsensusEvidence {
    RawConsensusEvidence {
        submitter: by,
        ..evidence.clone()
    }
}

/// What the rehearsal does with the files, in its order: pin, register, a
/// second prover, a quorum of two, a contradiction, the slash and the freeze,
/// the resolution period, the way back, the exits.
#[test]
fn a_tendermint_domain_lives_its_whole_life_on_the_committed_files() {
    let spec = vector("tendermint-spec.json", &tendermint_spec());
    let [golden, second, third, other, fourth] = [
        ("tendermint-100.json", commit(100, 0xa0)),
        ("tendermint-101.json", commit(101, 0xa1)),
        ("tendermint-102.json", commit(102, 0xa2)),
        ("tendermint-102-other.json", commit(102, 0xb2)),
        ("tendermint-103.json", commit(103, 0xa3)),
    ]
    .map(|(name, made)| vector(name, &made));
    let [registrar, partner, watcher] = [1, 2, 3].map(|n| Address::from([n; 32]));
    let mut hub = Hub(AccountState::new());
    for account in [registrar, partner, watcher] {
        hub.0.add_balance(&account, 100_000_000);
    }
    let register = registration(spec.clone(), golden.clone(), registrar);
    let err = hub.send(registrar, &register).expect_err("nothing pinned");
    assert!(err.contains("governance pinned no trust anchor"), "{err}");
    for anchor in spec.governance_anchors().expect("an anchor") {
        anchor.validate().expect("what a vote may pin");
        let intake = &mut hub.0.settlement.external_intake;
        intake.install_pinned_anchor(spec.network(), anchor);
    }
    hub.send(registrar, &register).expect("registered");
    let key = DomainKey::from_parts(&golden.adapter, &golden.network);
    hub.carry(registrar, &second).expect("carried");
    assert!(hub.accepted(&key, 101));

    let bond = IntakeState::conservative_economics(20_000_000).required_bond_atoms();
    assert_eq!(bond, 2_000_000, "a tenth of the ceiling");
    let join = ExternalDomainTx::BondProver {
        domain: key,
        bond_atoms: bond,
    };
    hub.send(partner, &join).expect("a second prover");
    let two = ExternalDomainTx::SetQuorumPolicy {
        domain: key,
        policy: QuorumPolicy::strict(2, 3),
    };
    let err = hub.send(partner, &two).expect_err("not the registrant");
    assert!(err.contains("only the registrant"), "{err}");
    hub.send(registrar, &two).expect("the registrant's rule");
    assert!(
        hub.accepted(&key, 101),
        "its carrier goes on answering for it"
    );
    assert!(!hub.decided(&key, 101), "and it is one prover's word");
    hub.carry(registrar, &third).expect("a first answer");
    assert!(!hub.accepted(&key, 102), "one answer decides nothing");
    hub.carry(partner, &third).expect("a second answer");
    assert!(hub.accepted(&key, 102) && hub.decided(&key, 102));

    let challenge = |by| ExternalDomainTx::ChallengeContradiction(Box::new(from(&other, by)));
    let err = hub
        .send(registrar, &challenge(registrar))
        .expect_err("its own");
    assert!(err.contains("cannot challenge its own"), "{err}");
    let before = hub.0.get_balance(&watcher);
    hub.send(watcher, &challenge(watcher)).expect("proven");
    let reward = hub.0.get_balance(&watcher) - before;
    assert_eq!(reward, 100_000, "a twentieth of the bond");
    assert_eq!(hub.state(&key), DomainState::Faulted);
    let err = hub.carry(partner, &fourth).expect_err("frozen");
    assert!(err.contains("until block 360"), "{err}");
    let back = ExternalDomainTx::Readmit {
        domain: key,
        reason: "the validators of the chain were changed".into(),
    };
    let err = hub.send(registrar, &back).expect_err("too early");
    assert!(err.contains("readmission opens at block 360"), "{err}");

    hub.0.settlement.external_intake.on_block_committed(360);
    hub.send(registrar, &back).expect("the period is over");
    assert_eq!(hub.state(&key), DomainState::Admitted);
    hub.carry(partner, &fourth).expect("answers again");
    // The slashed registrant's bond is gone; another prover makes the two.
    hub.carry(registrar, &fourth)
        .expect_err("no bond, no answer");
    hub.send(watcher, &join).expect("a third prover");
    hub.carry(watcher, &fourth).expect("the second answer");
    assert!(hub.accepted(&key, 103));

    let leave = ExternalDomainTx::Unbond { domain: key };
    hub.send(partner, &leave).expect("the domain lets go");
    let take = ExternalDomainTx::Withdraw { domain: key };
    let err = hub.send(partner, &take).expect_err("the window is open");
    assert!(err.contains("stays slashable until epoch"), "{err}");
    let retire = ExternalDomainTx::Retire {
        domain: key,
        reason: "the chain was shut down".into(),
    };
    hub.send(registrar, &retire)
        .expect("the registrant ends it");
    assert_eq!(hub.state(&key), DomainState::Retired);
    hub.carry(watcher, &fourth).expect_err("retired for good");
    let window = hub.0.registry.params().unbonding_epochs;
    hub.0.epoch_index += window;
    for account in [partner, watcher] {
        let held = hub.0.get_balance(&account);
        hub.send(account, &take).expect("the bond comes back");
        assert_eq!(u128::from(hub.0.get_balance(&account) - held), bond);
    }
}

/// Blocks 7 and 8 of Bitcoin's main network.
const LATER_HEADERS: [&str; 2] = [
    "010000008d778fdc15a2d3fb76b7122a3b5582bea4f21f5a0c693537e7a03130000000003f674005103b42f984169c7d008370967e91920a6a5d64fd51282f75bc73a68af1c66649ffff001d39a59c86",
    "010000004494c8cf4154bdcc0720cd4a59d9c9b285e4b146d45f061d2b6c967100000000e3855ed886605b6d4a99d5fa2ef2e9b0b164e63df3c4136bebf2d0dac0f1f7a667c86649ffff001d1c4b5666",
];

/// Block 1, which governance pins: a checkpoint at height 0 is refused.
fn checkpoint() -> PinnedBitcoinAnchor {
    PinnedBitcoinAnchor {
        height: 1,
        block_hash: sha256d(headers()[1].as_slice()),
        bits: 0x1d00_ffff,
    }
}

/// The headers of Bitcoin's main network from the checkpoint to height `tip`.
fn bitcoin(tip: usize) -> RawConsensusEvidence {
    let mut headers = headers();
    for later in LATER_HEADERS {
        let raw = hex::decode(later).expect("hex");
        headers.push(raw.try_into().expect("a header"));
    }
    let above: Vec<&[u8; HEADER_LEN]> = headers.iter().take(tip + 1).skip(2).collect();
    let adapter = BitcoinSpvAdapter::new("mainnet", Some(checkpoint()));
    spv_evidence(&adapter, "mainnet", &above, Address::zero())
}

#[test]
fn a_bitcoin_domain_reads_the_committed_headers() {
    let spec = AdapterSpec::BitcoinSpv {
        network: "mainnet".into(),
        anchor: Some(checkpoint()),
    };
    let spec = vector("bitcoin-spec.json", &spec);
    let golden = vector("bitcoin-7.json", &bitcoin(7));
    let next = vector("bitcoin-8.json", &bitcoin(8));
    let by = Address::from([1; 32]);
    let mut hub = Hub(AccountState::new());
    hub.0.add_balance(&by, 100_000_000);
    for anchor in spec.governance_anchors().expect("an anchor") {
        anchor.validate().expect("what a vote may pin");
        let intake = &mut hub.0.settlement.external_intake;
        intake.install_pinned_anchor(spec.network(), anchor);
    }
    hub.send(by, &registration(spec, golden.clone(), by))
        .expect("registered");
    let key = DomainKey::from_parts(&golden.adapter, &golden.network);
    hub.carry(by, &next).expect("carried");
    assert!(hub.accepted(&key, 8));
}

#[test]
fn the_external_zkvm_family_takes_no_registration() {
    let spec = zkvm_spec();
    let golden = RawConsensusEvidence {
        adapter: spec.build(None, None).descriptor().id,
        evidence_version: 1,
        network: spec.network().into(),
        payload: vec![1; 64],
        declared_height: 1,
        declared_root: [1; 32],
        submitter: Address::zero(),
    };
    let by = Address::zero();
    let register = registration(spec, golden, by);
    // The rehearsal hands it in as a raw transaction type: the client's own
    // command would run the self-test first and never ask the chain.
    let raw = TransactionType::ExternalDomain(register.clone());
    vector("zkvm-register.json", &raw);
    let mut hub = Hub(AccountState::new());
    hub.0.add_balance(&by, 100_000_000);
    let err = hub.send(by, &register).expect_err("closed");
    assert!(err.contains("does not bind the chain"), "{err}");
}
