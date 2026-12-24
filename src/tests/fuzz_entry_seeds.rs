//! The seed corpora of the consensus-decoder fuzz targets, and a stable
//! replay of them.
//!
//! Each seed is a well-formed input made by the writer its target reads.
//! With `BUD_WRITE_FUZZ_SEEDS` set the seeds are written; without it the
//! committed seeds must still read back. Every seed then runs through the
//! target's body (`crate::security::fuzz_entry`) together with a fixed set of
//! byte mutations of it, so the properties the targets check hold on every
//! test run, not only when libFuzzer runs on a schedule.

use std::path::{Path, PathBuf};

use crate::core::address::Address;
use crate::core::transaction::TransactionType;
use crate::cross_domain::external::intake::variant_table::every_variant_unpinned;
use crate::cross_domain::external::intake::{AdapterSpec, IntakeState, RegistrationRequest};
use crate::cross_domain::external::spec::{RawConsensusEvidence, VerificationPolicy};
use crate::cross_domain::external::versioning::VersionPolicy;
use crate::cross_domain::external::ExternalDomainTx;
use crate::domain::finality_adapter::FinalityProof;
use crate::domain::types::{ConsensusKind, DomainCommitment};
use crate::network::protocol::NetworkMessage;
use crate::network::witness_protocol::{WitnessRequest, WitnessResponse};
use crate::security::fuzz_entry;
use crate::settlement::domains::SettlementTx;

fn corpus(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/corpus")
        .join(target)
}

/// Write `bytes` as the seed when asked to, then read the committed seed.
fn seed(target: &str, name: &str, bytes: &[u8]) -> Vec<u8> {
    let path = corpus(target).join(name);
    if std::env::var_os("BUD_WRITE_FUZZ_SEEDS").is_some() {
        std::fs::create_dir_all(corpus(target)).unwrap();
        std::fs::write(&path, bytes).unwrap();
    }
    let read = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(
        read,
        bytes,
        "{} is not what the writer makes",
        path.display()
    );
    read
}

/// `header` framed the way the targets read it: a little-endian `u32`
/// length, the header, then the raw tail.
fn framed(header: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(header.len()).unwrap().to_le_bytes().to_vec();
    out.extend_from_slice(header);
    out.extend_from_slice(tail);
    out
}

/// Run `entry` on `input` and on a fixed set of mutations of it: single
/// byte flips spread over the input, truncations, and a duplicated byte.
fn replay(entry: fn(&[u8]), input: &[u8], mutations: usize) {
    entry(input);
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15 ^ input.len() as u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for i in 0..mutations {
        let mut m = input.to_vec();
        if m.is_empty() {
            break;
        }
        let at = (next() as usize) % m.len();
        match i % 4 {
            0 | 1 => m[at] ^= 1u8 << (next() % 8),
            2 => m.truncate(at),
            _ => m.insert(at, m[at]),
        }
        entry(&m);
    }
}

#[test]
fn every_external_adapter_family_has_a_seed_and_the_goldens_verify() {
    let target = "external_adapter_verify";
    let submitter = Address::from([0x11u8; 32]);
    let specs = every_variant_unpinned();
    assert_eq!(specs.len(), 31, "one seed per adapter family");
    for spec in &specs {
        let adapter = spec.build(None, None);
        let descriptor = adapter.descriptor();
        let evidence = RawConsensusEvidence {
            adapter: descriptor.id,
            evidence_version: 1,
            network: spec.network().to_string(),
            payload: Vec::new(),
            declared_height: 1,
            declared_root: [0u8; 32],
            submitter,
        };
        let header =
            bincode::serialize(&(spec, VerificationPolicy::strict(100), evidence)).unwrap();
        let name = crate::cross_domain::external::intake::variant_table::variant_name(spec);
        let bytes = seed(target, name, &framed(&header, &[0u8; 64]));
        replay(fuzz_entry::external_adapter_verify, &bytes, 64);
    }

    // Every family whose evidence fits a fuzz input also starts from an
    // accepted one: the registration, policy and golden of its adapter card.
    for card in crate::tests::external_adapter_cards::cards() {
        let name = crate::cross_domain::external::intake::variant_table::variant_name(&card.spec);
        let adapter = card.spec.build(None, None);
        adapter
            .verify(&card.golden, &card.policy)
            .unwrap_or_else(|e| panic!("{name}: the golden sample must verify: {e:?}"));
        // The payload travels as the tail, so a mutation lands in it as often
        // as in the envelope that declares what it proves.
        let mut envelope = card.golden.clone();
        let payload = std::mem::take(&mut envelope.payload);
        let header = bincode::serialize(&(&card.spec, &card.policy, &envelope)).unwrap();
        let bytes = seed(
            target,
            &format!("golden-{name}"),
            &framed(&header, &payload),
        );
        replay(fuzz_entry::external_adapter_verify, &bytes, 256);
    }
}

#[test]
fn every_in_tree_adapter_has_a_finality_seed() {
    use crate::chain::finality::{FinalityCert, ValidatorEntry, ValidatorSetSnapshot};
    let target = "finality_proof_verify";
    let cert = FinalityCert {
        epoch: 1,
        checkpoint_height: 2,
        checkpoint_hash: hex::encode([1u8; 32]),
        chain_id: 4000,
        agg_sig_bls: Vec::new(),
        bitmap: vec![1],
        set_hash: hex::encode([2u8; 32]),
        seat_table_version: 0,
    };
    let snapshot = ValidatorSetSnapshot {
        epoch: 1,
        validators: vec![ValidatorEntry {
            address: Address::from([3u8; 32]),
            stake: 1,
            bls_public_key: Vec::new(),
            pop_signature: Vec::new(),
            lane_key: Vec::new(),
        }],
        set_hash: hex::encode([2u8; 32]),
        total_stake: 1,
    };
    let who = vec![Address::from([3u8; 32])];
    let commitment = |kind: ConsensusKind| DomainCommitment {
        domain_id: 40,
        domain_height: 2,
        domain_block_hash: [1u8; 32],
        parent_domain_block_hash: [4u8; 32],
        state_root: [5u8; 32],
        tx_root: [6u8; 32],
        event_root: [7u8; 32],
        finality_proof_hash: [0u8; 32],
        consensus_kind: kind,
        validator_set_hash: [2u8; 32],
        timestamp_ms: 1,
        sequence: 2,
        producer: None,
        state_updates: std::collections::BTreeMap::new(),
        hub_echo: None,
        echo_opening: None,
        delivered: Vec::new(),
    };
    let cases: Vec<(&str, ConsensusKind, bool, FinalityProof)> = vec![
        (
            "pos",
            ConsensusKind::PoS,
            false,
            FinalityProof::PoS {
                cert: cert.clone(),
                validator_snapshot: snapshot.clone(),
            },
        ),
        (
            "bft",
            ConsensusKind::Bft,
            false,
            FinalityProof::Bft {
                round: 1,
                commit_hash: [1u8; 32],
                cert,
                validator_snapshot: snapshot,
            },
        ),
        (
            "poa",
            ConsensusKind::PoA,
            false,
            FinalityProof::PoA {
                authorities: who.clone(),
                signatures: Vec::new(),
            },
        ),
        (
            "ai",
            ConsensusKind::AiInference,
            false,
            FinalityProof::PoA {
                authorities: who.clone(),
                signatures: Vec::new(),
            },
        ),
        (
            "zk",
            ConsensusKind::Zk,
            false,
            FinalityProof::Zk {
                domain_id: 40,
                target_height: 2,
                final_state_root: [5u8; 32],
            },
        ),
        (
            "dag",
            ConsensusKind::Dag,
            false,
            FinalityProof::Dag {
                round: 1,
                anchor: [1u8; 32],
                parent_anchor: [4u8; 32],
                authorities: who.clone(),
                signatures: Vec::new(),
            },
        ),
        (
            "poh",
            ConsensusKind::Poh,
            false,
            FinalityProof::Poh {
                chain: vec![[4u8; 32], [1u8; 32]],
                authorities: who.clone(),
                signatures: Vec::new(),
            },
        ),
        (
            "pospace",
            ConsensusKind::Pospace,
            false,
            FinalityProof::Pospace {
                prover: Address::from([3u8; 32]),
                plot_id: [8u8; 32],
                quality_bits: 1,
                prover_signature: Vec::new(),
                authorities: who,
                signatures: Vec::new(),
            },
        ),
        (
            "pow",
            ConsensusKind::PoW,
            false,
            FinalityProof::PoWHeaderChain {
                headers: Vec::new(),
            },
        ),
        (
            "bitcoin-spv",
            ConsensusKind::PoW,
            true,
            FinalityProof::BitcoinSpv {
                headers: Vec::new(),
            },
        ),
        (
            "raw",
            ConsensusKind::Dag,
            false,
            FinalityProof::Raw(vec![1, 2, 3]),
        ),
    ];
    for (name, kind, spv, proof) in cases {
        let header =
            bincode::serialize(&(&kind, spv, 4000u64, commitment(kind.clone()), &proof)).unwrap();
        let bytes = seed(target, name, &framed(&header, &[]));
        replay(fuzz_entry::finality_proof_verify, &bytes, 128);
    }
}

#[test]
fn both_transaction_doors_have_seeds_and_refusals_write_nothing() {
    let target = "settlement_door_execute";
    let sender = Address::from([0x5au8; 32]);
    let mut domain =
        crate::domain::plugin::default_domain(4242, ConsensusKind::Dag, 4242, "dag-tip-vote-v1", 1);
    domain.operator = Some(sender);
    let register_domain =
        TransactionType::Settlement(SettlementTx::RegisterDomain(Box::new(domain)));

    let golden = crate::cross_domain::external::babylon_eots::test_support::golden_evidence();
    let mut policy = VerificationPolicy::strict(0);
    policy.require_slashable = false;
    let economics = IntakeState::conservative_economics(1_000);
    let register_external = TransactionType::ExternalDomain(ExternalDomainTx::Register(Box::new(
        RegistrationRequest {
            versions: VersionPolicy::single(golden.adapter, golden.evidence_version, 0),
            spec: AdapterSpec::BabylonEots {
                network: crate::cross_domain::external::babylon_eots::test_support::NETWORK
                    .to_string(),
                pinned: Some(crate::cross_domain::external::babylon_eots::test_support::pinned()),
            },
            policy,
            economics,
            bond_atoms: economics.required_bond_atoms(),
            poster: sender,
            golden: golden.clone(),
        },
    )));
    let submit_evidence =
        TransactionType::ExternalDomain(ExternalDomainTx::SubmitEvidence(Box::new(golden)));
    // A commitment that delivers no hub message: the shape the fuzzer found
    // re-encoding shorter than it decodes while the empty list was skipped.
    let submit_commitment = TransactionType::Settlement(SettlementTx::SubmitCommitment(Box::new(
        crate::domain::types::VerifiedDomainCommitment {
            commitment: DomainCommitment {
                domain_id: 4242,
                domain_height: 7,
                domain_block_hash: [1; 32],
                parent_domain_block_hash: [2; 32],
                state_root: [3; 32],
                tx_root: [4; 32],
                event_root: [5; 32],
                finality_proof_hash: [6; 32],
                consensus_kind: ConsensusKind::Dag,
                validator_set_hash: [7; 32],
                timestamp_ms: 1,
                sequence: 1,
                producer: Some(sender),
                state_updates: std::collections::BTreeMap::new(),
                hub_echo: None,
                echo_opening: None,
                delivered: Vec::new(),
            },
            proof: FinalityProof::Raw(vec![0; 4]),
        },
    )));

    for (name, tx_type) in [
        ("register-domain", register_domain),
        ("register-external", register_external),
        ("submit-evidence", submit_evidence),
        ("submit-commitment-no-deliveries", submit_commitment),
    ] {
        let bytes = seed(target, name, &bincode::serialize(&tx_type).unwrap());
        replay(fuzz_entry::settlement_door_execute, &bytes, 128);
    }
}

#[test]
fn the_network_codecs_have_seeds_and_accept_only_their_own_encoding() {
    let target = "network_message_decode";
    let gossip = |message: NetworkMessage| {
        let mut out = vec![0u8];
        out.extend(message.to_bytes());
        out
    };
    let handshake = gossip(NetworkMessage::Handshake {
        version_major: 1,
        version_minor: 0,
        chain_id: 4000,
        best_height: 7,
        validator_set_hash: hex::encode([2u8; 32]),
        supported_schemes: vec!["ed25519".to_string()],
    });
    let new_tip = gossip(NetworkMessage::NewTip {
        height: 7,
        hash: hex::encode([9u8; 32]),
    });
    let snapshot = gossip(NetworkMessage::GetStateSnapshot { height: 7 });
    let mut witness_request = vec![1u8];
    witness_request.extend(
        WitnessRequest {
            block_height: 7,
            tx_ids: vec![[1u8; 32], [2u8; 32]],
        }
        .encode(),
    );
    let mut witness_response = vec![2u8];
    witness_response.extend(WitnessResponse::Witnesses(vec![vec![1, 2, 3], Vec::new()]).encode());

    let mut accepted = 0;
    for (name, input) in [
        ("handshake", handshake),
        ("new-tip", new_tip),
        ("get-snapshot", snapshot),
        ("witness-request", witness_request),
        ("witness-response", witness_response),
    ] {
        let bytes = seed(target, name, &input);
        if bytes[0] == 0 && NetworkMessage::from_bytes_validated(&bytes[1..]).is_ok() {
            accepted += 1;
        }
        replay(fuzz_entry::network_message_decode, &bytes, 256);
    }
    assert!(accepted > 0, "no gossip seed reaches the accepting branch");
}

#[test]
fn every_record_reader_has_a_seed_it_reads_and_one_encoding() {
    use crate::bud::grants::{Capsule, GrantPolicy, GrantRow};
    use crate::consensus::ldf::certificate::tests::{certify, lanes, subject};
    use crate::crypto::auth_policy::{DeviceSignature, Mode, PolicyWitness};
    use crate::execution::coordinator::stateful_contract::StatefulContractEnvelope;
    use crate::execution::coordinator::{UelAction, UelTx, UelTxAuth};
    use budlum_uel_abi::EeId;

    let target = "record_decode";
    let sender = Address::from([0x21; 32]);
    let uel = |action| {
        UelTx {
            tx_hash: [1; 32],
            sender,
            nonce: 0,
            ee: EeId::BUDZERO,
            action,
            value_attos: 7,
            gas_limit_bgu: 9,
            max_fee_per_bgu_attos: 3,
            max_priority_fee_per_bgu_attos: 1,
            auth: UelTxAuth::default(),
        }
        .signed_with_seed(4000, &[7; 32])
        .unwrap()
    };
    let call = uel(UelAction::Call {
        target: vec![2; 32],
        input: vec![3; 5],
    });
    let deploy = uel(UelAction::Deploy {
        code: vec![4; 16],
        salt: [5; 32],
    });
    let witness = PolicyWitness {
        mode: Mode::Full,
        classical: Some([6; 64]),
        lattice: Some(vec![7; 48]),
        lattice_key: Some(vec![8; 16]),
        devices: [0, 3]
            .map(|tag| DeviceSignature {
                tag,
                signature: vec![9; 24],
            })
            .to_vec(),
    };
    let mut held = lanes(1);
    let first = held.sa[0].0;
    let member = held.a.get(&first).unwrap();
    let key = member.keys().next().unwrap().to_bytes();
    let at = subject(&held, 10, 1);
    let certificate = certify(&mut held, at, 1, 1);
    let grant = GrantRow {
        grant_tag: [1; 32],
        revoke_lock: [2; 32],
        capsule: [3; 32],
        expires_at_epoch: 4,
        policy: GrantPolicy(1),
        reserved: 0,
    };
    let capsule = Capsule::Direct {
        key_package: [
            vec![0x64, 0x7a, 0, 1, 0, 3],
            vec![5; crate::crypto::hpke::HPKE_ENCAPPED_KEY_LEN + 64 + 16],
        ]
        .concat(),
    };
    let stateful = StatefulContractEnvelope::Call {
        contract: sender,
        declared_slots: vec![1, 2],
        call_inputs: vec![(1, 3)],
        gas_limit: 4,
    };
    let records = [
        ("opening", 0, call.auth.policy_keys.clone()),
        ("witness", 1, witness.encode()),
        ("lane-key", 2, key),
        ("certificate", 3, certificate.to_wire().unwrap()),
        ("grant", 4, grant.to_bytes().to_vec()),
        ("capsule", 5, capsule.to_bytes()),
        ("uel-call", 6, fuzz_entry::uel_encoding(&call)),
        ("uel-deploy", 6, fuzz_entry::uel_encoding(&deploy)),
        ("stateful-call", 7, stateful.encode()),
    ];
    for (name, selector, record) in records {
        let mut input = vec![selector];
        input.extend(record);
        let bytes = seed(target, name, &input);
        assert_eq!(
            fuzz_entry::record_encoding(selector, &bytes[1..]).as_deref(),
            Some(&bytes[1..]),
            "{name}"
        );
        replay(fuzz_entry::record_decode, &bytes, 2_000);
    }
    let pay = format!(
        "budlum:pay/v1?amount=5&asset={0}&deadline=9&domain=1&invoice={0}&recipient={0}",
        "ab".repeat(32)
    );
    for (name, text) in [
        ("pay-request", pay.as_str()),
        (
            "account-id",
            "eip155:1:0x00112233445566778899aabbccddeeff00112233",
        ),
        ("content-uri", "BNS://Shop.Alice.bud/a/b.html"),
        ("host", "shop.alice.budlum.site:443"),
        ("site", r#"{"version":1,"routes":[]}"#),
    ] {
        let mut input = vec![0xff];
        input.extend(text.as_bytes());
        let bytes = seed(target, name, &input);
        replay(fuzz_entry::record_decode, &bytes, 4_000);
    }
}

/// Both lane verifiers start from signatures they accept.
#[test]
fn the_lane_verifiers_have_seeds_they_accept() {
    use budlum_budl::lms::{LmotsType, LmsHeight, LmsSigner};
    use budlum_budl::params::{ParamsTestFastL3W8, ParamsTestFastW8};
    use budlum_budl::sign::BudlSigner;
    use budlum_budl::{BudlParams, Shake256Hash};

    /// The input of the target for role 1 of slot 5 in the era from slot 3.
    fn budl_input<P: BudlParams>(row: u8) -> Vec<u8> {
        let (era, slot, role) = (3u8, 5u64, 1u8);
        let mut signer =
            BudlSigner::<P, Shake256Hash>::lane_key([9; 32], u64::from(era), None).unwrap();
        let signature = signer.sign_role(slot, u64::from(role), b"fuzz").unwrap();
        let mut input = vec![row];
        input.extend(signer.public().to_bytes());
        input.extend([era, role]);
        input.extend(slot.to_le_bytes());
        input.extend(signature.to_bytes());
        input
    }
    for (name, input) in [
        ("lane-w8", budl_input::<ParamsTestFastW8>(0)),
        ("device-w8", budl_input::<ParamsTestFastL3W8>(1)),
    ] {
        let bytes = seed("fuzz_budl_verify", name, &input);
        assert!(fuzz_entry::budl_verify(&bytes), "{name}");
        replay(|data| _ = fuzz_entry::budl_verify(data), &bytes, 256);
    }
    for (name, ots) in [("lms-w8", LmotsType::W8), ("lms-w4", LmotsType::W4)] {
        let mut signer = LmsSigner::new_with(ots, LmsHeight::H5, [9; 32], [7; 16]);
        let message = [0x5a; 64];
        let mut input = signer.public().to_bytes().to_vec();
        input.extend(message);
        input.extend(signer.sign_leaf(11, 2, &message).unwrap());
        let bytes = seed("fuzz_lms_verify", name, &input);
        assert!(fuzz_entry::lms_verify(&bytes), "{name}");
        replay(|data| _ = fuzz_entry::lms_verify(data), &bytes, 256);
    }
}
