//! Integration tests for the Avalanche Snowman / Warp Messaging (ICM / ACP-77)
//! external finality, P-Chain validator rotation, and contradiction adapter.
//!
//! The vectors are built here from the family model; none is a recorded
//! mainnet Warp message.

use crate::chain::finality::sign_bls;
use crate::core::address::Address;
use crate::cross_domain::external::avalanche_warp::{
    adjudicate_avalanche_warp_contradiction, advance_avalanche_pchain_set,
    avalanche_warp_sign_bytes, compute_avalanche_pchain_set_hash,
    compute_avalanche_warp_block_hash, encode_avalanche_warp_evidence, AvalancheSubnetValidator,
    AvalancheWarpAdapter, AvalancheWarpContradictionProof, AvalancheWarpHeader,
    AvalancheWarpSignature, PinnedAvalancheSubnet, EVIDENCE_VERSION,
};
use crate::cross_domain::external::external_tx::ObjectiveFaultProof;
use crate::cross_domain::external::selftest::admit;
use crate::cross_domain::external::spec::{
    AdapterError, ExternalFinalityAdapter, RawConsensusEvidence, SecurityBacking, TimeUnit,
    VerificationPolicy,
};
use crate::crypto::facts::{CryptoObserver, ObservedScheme};
use crate::crypto::primitives::BlsKeypair;
use crate::crypto::scheme::SchemeId;

const NET: &str = "avalanche:43114";
const NETWORK_ID: u32 = 1;
const SUBNET_ID: [u8; 32] = [0xA1; 32];
const CHAIN_ID: [u8; 32] = [0xC1; 32];

struct WarpVoter {
    node_id: [u8; 20],
    bls: BlsKeypair,
    weight: u64,
}

impl WarpVoter {
    fn classical(seed: u8, weight: u64) -> Self {
        Self {
            node_id: [seed; 20],
            bls: BlsKeypair::from_seed(&[seed; 64]).unwrap_or_else(|e| panic!("BLS keygen: {e}")),
            weight,
        }
    }

    fn to_validator(&self) -> AvalancheSubnetValidator {
        AvalancheSubnetValidator {
            node_id: self.node_id,
            bls_pubkey: self.bls.public_key.clone(),
            weight: self.weight,
        }
    }

    fn sign_header(&self, network: &str, hdr: &AvalancheWarpHeader) -> AvalancheWarpSignature {
        let msg = avalanche_warp_sign_bytes(
            network,
            NETWORK_ID,
            &SUBNET_ID,
            &CHAIN_ID,
            hdr.p_chain_height,
            hdr.height,
            &hdr.block_hash,
        );
        let bls_sig = sign_bls(&self.bls.secret_key, &msg);
        AvalancheWarpSignature {
            node_id: self.node_id,
            bls_sig,
        }
    }
}

fn make_header(
    p_chain_height: u64,
    height: u64,
    parent_hash: [u8; 32],
    [state_tag, tx_tag, outbox_tag]: [u8; 3],
    timestamp_secs: u64,
    next_validator_set_hash: Option<(u64, [u8; 32])>,
) -> AvalancheWarpHeader {
    let mut hdr = AvalancheWarpHeader {
        p_chain_height,
        height,
        parent_hash,
        state_root: [state_tag; 32],
        tx_root: [tx_tag; 32],
        warp_outbox_root: [outbox_tag; 32],
        timestamp_secs,
        next_validator_set_hash,
        block_hash: [0u8; 32],
    };
    hdr.block_hash =
        compute_avalanche_warp_block_hash(NET, NETWORK_ID, &SUBNET_ID, &CHAIN_ID, &hdr);
    hdr
}

#[derive(Default)]
struct Obs {
    seen: Vec<ObservedScheme>,
}

impl CryptoObserver for Obs {
    fn observe(&mut self, scheme: ObservedScheme) {
        self.seen.push(scheme);
    }
}

/// The family's row of the shared adapter card.
pub(crate) fn card() -> crate::tests::external_adapter_cards::Card {
    let (pinned, _, golden) = quorum_fixture();
    crate::tests::external_adapter_cards::Card {
        spec: crate::cross_domain::external::intake::AdapterSpec::AvalancheWarp {
            network: NET.to_string(),
            pinned: Some(pinned),
        },
        policy: VerificationPolicy::strict(1_750_000_000),
        golden,
    }
}

/// Three validators of one subnet, two of whom sign one header.
fn quorum_fixture() -> (
    PinnedAvalancheSubnet,
    AvalancheWarpHeader,
    RawConsensusEvidence,
) {
    let voters = [
        WarpVoter::classical(1, 35),
        WarpVoter::classical(2, 35),
        WarpVoter::classical(3, 30),
    ];
    let pinned = PinnedAvalancheSubnet {
        network_id: NETWORK_ID,
        subnet_id: SUBNET_ID,
        blockchain_id: CHAIN_ID,
        p_chain_height: 500,
        quorum_numerator: 67,
        quorum_denominator: 100,
        validators: voters.iter().map(WarpVoter::to_validator).collect(),
    };

    let hdr = make_header(
        500,
        1_200,
        [0x44; 32],
        [0x55, 0x66, 0x77],
        1_750_000_000,
        None,
    );
    let sigs = vec![
        voters[0].sign_header(NET, &hdr),
        voters[1].sign_header(NET, &hdr),
    ];
    let payload = encode_avalanche_warp_evidence(hdr.clone(), sigs).expect("encodes");

    let golden = RawConsensusEvidence {
        adapter: AvalancheWarpAdapter::new(NET, None).descriptor().id,
        evidence_version: EVIDENCE_VERSION,
        network: NET.to_string(),
        payload,
        declared_height: 1_200,
        declared_root: hdr.state_root,
        submitter: Address::from([0x12; 32]),
    };
    (pinned, hdr, golden)
}

#[test]
fn avalanche_warp_verifies_pchain_weighted_bls_quorum_discloses_unslashable_and_passes_selftest() {
    let (pinned, hdr, golden) = quorum_fixture();
    let base = AvalancheWarpAdapter::new(NET, Some(pinned));
    let adapter = base.with_golden(golden.clone());

    let att = adapter
        .verify(&golden, &VerificationPolicy::strict(1_750_000_000))
        .expect("70/100 weight satisfies >2/3 and 67/100 P-Chain Warp quorum");
    assert_eq!(att.height, 1_200);
    assert_eq!(att.state_root, hdr.state_root);
    assert_eq!(att.time_unit, TimeUnit::UnixSeconds);
    assert_eq!(att.attested_block_hash, Some(hdr.block_hash));
    assert_eq!(att.attested_tx_root, Some(hdr.tx_root));
    assert_eq!(att.attested_event_root, Some(hdr.warp_outbox_root));
    assert_eq!(adapter.attested_parent(&golden), Some(hdr.parent_hash));
    // P-Chain staking withholds rewards and never slashes principal.
    assert_eq!(
        att.security,
        SecurityBacking::SignatureSet {
            scheme: ObservedScheme::Scheme(SchemeId::BLS12381_MINSIG),
            signers: 70,
            required: 67,
            total_weight: 100,
            slashable: false,
        }
    );

    // Caller requiring protocol-slashable backing must be refused automatically.
    let mut slash_pol = VerificationPolicy::strict(1_750_000_000);
    slash_pol.require_slashable = true;
    assert_eq!(
        adapter.verify(&golden, &slash_pol),
        Err(AdapterError::UnslashableBacking)
    );

    let report = admit(&adapter, &VerificationPolicy::strict(1_750_000_000));
    assert!(report.golden_verified);
    let failed: Vec<&String> = report
        .probes
        .iter()
        .filter(|(_, o)| !o.passed())
        .map(|(n, _)| n)
        .collect();
    assert!(failed.is_empty(), "failed probes: {failed:?}");
    assert!(report.admitted);
}

#[test]
fn avalanche_warp_refuses_a_two_thirds_quorum_and_a_forged_signature_and_observes_only_bls() {
    let voters = [
        WarpVoter::classical(11, 45),
        WarpVoter::classical(12, 35),
        WarpVoter::classical(13, 20),
    ];
    // A pin whose quorum does not strictly exceed two thirds is refused, even
    // when the signers would clear it.
    let weak_pinned = PinnedAvalancheSubnet {
        network_id: NETWORK_ID,
        subnet_id: SUBNET_ID,
        blockchain_id: CHAIN_ID,
        p_chain_height: 500,
        quorum_numerator: 2,
        quorum_denominator: 3,
        validators: voters.iter().map(WarpVoter::to_validator).collect(),
    };
    assert!(weak_pinned.validate().is_err());
    let hdr = make_header(500, 10, [0x11; 32], [0x22, 0x33, 0x44], 1_750_000_100, None);
    let payload_ok = encode_avalanche_warp_evidence(
        hdr.clone(),
        vec![
            voters[0].sign_header(NET, &hdr),
            voters[1].sign_header(NET, &hdr),
        ],
    )
    .expect("encodes");
    let weak_adapter = AvalancheWarpAdapter::new(NET, Some(weak_pinned));
    let ev = RawConsensusEvidence {
        adapter: weak_adapter.descriptor().id,
        evidence_version: EVIDENCE_VERSION,
        network: NET.to_string(),
        payload: payload_ok,
        declared_height: 10,
        declared_root: hdr.state_root,
        submitter: Address::from([0x21; 32]),
    };
    let err = weak_adapter
        .verify(&ev, &VerificationPolicy::strict(1_750_000_100))
        .expect_err("a two-thirds quorum pin must fail closed");
    assert!(matches!(err, AdapterError::ConsensusRule { .. }), "{err:?}");

    // A 75/100 quorum clears with 80/100 and the observer sees BLS only.
    let strong_pinned = PinnedAvalancheSubnet {
        network_id: NETWORK_ID,
        subnet_id: SUBNET_ID,
        blockchain_id: CHAIN_ID,
        p_chain_height: 500,
        quorum_numerator: 75,
        quorum_denominator: 100,
        validators: voters.iter().map(WarpVoter::to_validator).collect(),
    };
    assert!(strong_pinned.validate().is_ok());
    let strong_adapter = AvalancheWarpAdapter::new(NET, Some(strong_pinned));
    let mut obs = Obs::default();
    let att = strong_adapter
        .verify_observed(&ev, &VerificationPolicy::strict(1_750_000_100), &mut obs)
        .expect("80/100 satisfies a 75% quorum");
    assert_eq!(
        att.security,
        SecurityBacking::SignatureSet {
            scheme: ObservedScheme::Scheme(SchemeId::BLS12381_MINSIG),
            signers: 80,
            required: 75,
            total_weight: 100,
            slashable: false,
        }
    );
    assert_eq!(
        obs.seen,
        vec![ObservedScheme::Scheme(SchemeId::BLS12381_MINSIG)]
    );

    // 45 alone is below the quorum.
    let thin = encode_avalanche_warp_evidence(hdr.clone(), vec![voters[0].sign_header(NET, &hdr)])
        .expect("encodes");
    let err = strong_adapter
        .verify(
            &RawConsensusEvidence {
                payload: thin,
                ..ev.clone()
            },
            &VerificationPolicy::strict(1_750_000_100),
        )
        .expect_err("45/100 is below a 75% quorum");
    assert!(matches!(err, AdapterError::ConsensusRule { .. }), "{err:?}");

    // A signature by one validator presented under another's NodeID fails.
    let mut forged = voters[2].sign_header(NET, &hdr);
    forged.node_id = voters[1].node_id;
    let bad_payload =
        encode_avalanche_warp_evidence(hdr.clone(), vec![voters[0].sign_header(NET, &hdr), forged])
            .expect("encodes");
    let err = strong_adapter
        .verify(
            &RawConsensusEvidence {
                payload: bad_payload,
                ..ev.clone()
            },
            &VerificationPolicy::strict(1_750_000_100),
        )
        .expect_err("a signature under the wrong key must fail closed");
    assert!(matches!(err, AdapterError::Crypto { .. }), "{err:?}");

    // The same Warp signature replayed on another network fails.
    let other_net = "avalanche:43113";
    let replay_adapter = AvalancheWarpAdapter::new(
        other_net,
        Some(PinnedAvalancheSubnet {
            network_id: NETWORK_ID,
            subnet_id: SUBNET_ID,
            blockchain_id: CHAIN_ID,
            p_chain_height: 500,
            quorum_numerator: 75,
            quorum_denominator: 100,
            validators: voters.iter().map(WarpVoter::to_validator).collect(),
        }),
    );
    let err = replay_adapter
        .verify(
            &RawConsensusEvidence {
                network: other_net.to_string(),
                ..ev
            },
            &VerificationPolicy::strict(1_750_000_100),
        )
        .expect_err("a header hashed for another network must fail closed");
    assert!(matches!(err, AdapterError::ConsensusRule { .. }), "{err:?}");
}

#[test]
fn avalanche_warp_rotates_pchain_validators_and_adjudicates_contradiction() {
    let v_cur = [
        WarpVoter::classical(21, 50),
        WarpVoter::classical(22, 30),
        WarpVoter::classical(23, 20),
    ];
    let pinned_cur = PinnedAvalancheSubnet {
        network_id: NETWORK_ID,
        subnet_id: SUBNET_ID,
        blockchain_id: CHAIN_ID,
        p_chain_height: 1_000,
        quorum_numerator: 67,
        quorum_denominator: 100,
        validators: v_cur.iter().map(WarpVoter::to_validator).collect(),
    };

    let v_next = [WarpVoter::classical(31, 60), WarpVoter::classical(32, 40)];
    let next_vals: Vec<AvalancheSubnetValidator> =
        v_next.iter().map(WarpVoter::to_validator).collect();
    let next_hash =
        compute_avalanche_pchain_set_hash(1_050, &next_vals).expect("next P-Chain set hash");

    let rot_hdr = make_header(
        1_000,
        55,
        [0x88; 32],
        [0x91, 0x92, 0x93],
        1_750_000_500,
        Some((1_050, next_hash)),
    );
    let rot_payload = encode_avalanche_warp_evidence(
        rot_hdr.clone(),
        vec![
            v_cur[0].sign_header(NET, &rot_hdr),
            v_cur[1].sign_header(NET, &rot_hdr),
        ],
    )
    .expect("encodes");

    let rotated = advance_avalanche_pchain_set(NET, &pinned_cur, &rot_payload, 1_050, next_vals)
        .expect("verified Warp handoff advances P-Chain validator set");
    assert_eq!(rotated.p_chain_height, 1_050);

    // Conflicting double-signed Warp headers at identical height=56 by v_next[0] are adjudicated.
    let h_a = make_header(
        1_050,
        56,
        rot_hdr.block_hash,
        [0xA1, 0xA2, 0xA3],
        1_750_000_600,
        None,
    );
    let h_b = make_header(
        1_050,
        56,
        rot_hdr.block_hash,
        [0xB1, 0xB2, 0xB3],
        1_750_000_600,
        None,
    );
    let contra = AvalancheWarpContradictionProof {
        height: 56,
        first_block_hash: h_a.block_hash,
        first_sig: v_next[0].sign_header(NET, &h_a),
        second_block_hash: h_b.block_hash,
        second_sig: v_next[0].sign_header(NET, &h_b),
    };
    let offender = adjudicate_avalanche_warp_contradiction(NET, &rotated, &contra)
        .expect("conflicting Warp signatures at same height must be proven");
    assert_eq!(offender.node_id, v_next[0].node_id);
    assert_eq!(offender.offending_weight, 60);
}

#[test]
fn avalanche_warp_intake_lifecycle_pins_rotates_and_faults_on_contradiction() {
    use crate::cross_domain::external::intake::{
        AdapterSpec, AnchorFamily, IntakeError, IntakeState, PinnedExternalAnchor,
        RegistrationRequest,
    };
    use crate::cross_domain::external::profile::DomainState;
    use crate::cross_domain::external::spec::DomainKey;
    use crate::cross_domain::external::versioning::VersionPolicy;

    let voters = [
        WarpVoter::classical(41, 45),
        WarpVoter::classical(42, 35),
        WarpVoter::classical(43, 20),
    ];
    let pinned = PinnedAvalancheSubnet {
        network_id: NETWORK_ID,
        subnet_id: SUBNET_ID,
        blockchain_id: CHAIN_ID,
        p_chain_height: 700,
        quorum_numerator: 67,
        quorum_denominator: 100,
        validators: voters.iter().map(WarpVoter::to_validator).collect(),
    };

    let h1 = make_header(700, 10, [0x01; 32], [0x11, 0x22, 0x33], 1_750_010_000, None);
    let prover = Address::from([0x66; 32]);
    let adapter_id = AvalancheWarpAdapter::new(NET, None).descriptor().id;
    let golden = RawConsensusEvidence {
        adapter: adapter_id,
        evidence_version: EVIDENCE_VERSION,
        network: NET.to_string(),
        payload: encode_avalanche_warp_evidence(
            h1.clone(),
            vec![
                voters[0].sign_header(NET, &h1),
                voters[1].sign_header(NET, &h1),
            ],
        )
        .expect("encodes"),
        declared_height: 10,
        declared_root: h1.state_root,
        submitter: prover,
    };
    let request = |subnet: PinnedAvalancheSubnet| {
        let economics = IntakeState::conservative_economics(1_000_000);
        RegistrationRequest {
            spec: AdapterSpec::AvalancheWarp {
                network: NET.to_string(),
                pinned: Some(subnet),
            },
            policy: VerificationPolicy::strict(1),
            economics,
            versions: VersionPolicy::single(adapter_id, EVIDENCE_VERSION, 0),
            bond_atoms: economics.required_bond_atoms(),
            poster: prover,
            golden: golden.clone(),
        }
    };

    // A registrant may not bring its own validator table: nothing is installed.
    let mut intake = IntakeState::new();
    assert_eq!(
        intake.register_domain(request(pinned.clone()), None),
        Err(IntakeError::CommitteeNotPinned)
    );
    // A malformed governance pin is not installed.
    let mut weak = pinned.clone();
    weak.quorum_numerator = 66;
    intake.install_pinned_anchor(NET, PinnedExternalAnchor::AvalancheSubnet(weak));
    assert_eq!(
        intake.pinned_anchor(AnchorFamily::AvalancheSubnet, NET),
        None
    );
    // Governance installs the table; a different table is still refused.
    intake.install_pinned_anchor(NET, PinnedExternalAnchor::AvalancheSubnet(pinned.clone()));
    let mut foreign = pinned.clone();
    foreign.validators[2].weight = 21;
    assert_eq!(
        intake.register_domain(request(foreign), None),
        Err(IntakeError::CommitteeNotPinned)
    );
    let key = intake
        .register_domain(request(pinned.clone()), None)
        .expect("the installed table registers");
    assert_eq!(key, DomainKey::from_parts(&adapter_id, NET));

    // A Warp header by the pinned table commits to the next P-Chain set.
    let next_voters = [WarpVoter::classical(51, 60), WarpVoter::classical(52, 40)];
    let next_validators: Vec<AvalancheSubnetValidator> =
        next_voters.iter().map(WarpVoter::to_validator).collect();
    let next_hash =
        compute_avalanche_pchain_set_hash(750, &next_validators).expect("next set hash");
    let h2 = make_header(
        700,
        11,
        h1.block_hash,
        [0x12, 0x23, 0x34],
        1_750_010_010,
        Some((750, next_hash)),
    );
    let handoff = encode_avalanche_warp_evidence(
        h2.clone(),
        vec![
            voters[0].sign_header(NET, &h2),
            voters[1].sign_header(NET, &h2),
        ],
    )
    .expect("encodes");
    let h3 = make_header(
        750,
        12,
        h2.block_hash,
        [0x13, 0x24, 0x35],
        1_750_010_020,
        None,
    );
    let next_golden = RawConsensusEvidence {
        payload: encode_avalanche_warp_evidence(
            h3.clone(),
            vec![
                next_voters[0].sign_header(NET, &h3),
                next_voters[1].sign_header(NET, &h3),
            ],
        )
        .expect("encodes"),
        declared_height: 12,
        declared_root: h3.state_root,
        ..golden.clone()
    };
    // A golden the new table did not sign is refused and nothing moves.
    assert!(intake
        .rotate_avalanche_subnet(NET, &handoff, 750, next_validators.clone(), &golden)
        .is_err());
    assert_eq!(
        intake.pinned_anchor(AnchorFamily::AvalancheSubnet, NET),
        Some(PinnedExternalAnchor::AvalancheSubnet(pinned))
    );
    // A table that is not the committed one is refused.
    let mut wrong = next_validators.clone();
    wrong[1].weight = 41;
    assert!(intake
        .rotate_avalanche_subnet(NET, &handoff, 750, wrong, &next_golden)
        .is_err());
    let rotated = intake
        .rotate_avalanche_subnet(NET, &handoff, 750, next_validators.clone(), &next_golden)
        .expect("a committed P-Chain handoff rotates the table");
    assert_eq!(rotated.p_chain_height, 750);
    assert_eq!(rotated.quorum_numerator, 67, "the quorum is inherited");
    assert_eq!(
        intake.entries.get(&key).expect("entry").spec,
        AdapterSpec::AvalancheWarp {
            network: NET.to_string(),
            pinned: Some(rotated),
        }
    );
    // The same handoff cannot rotate twice: the P-Chain height has moved on.
    assert!(intake
        .rotate_avalanche_subnet(NET, &handoff, 750, next_validators, &next_golden)
        .is_err());

    // A contradiction under the retired table is not one against this domain.
    let fork_a = make_header(
        750,
        13,
        h3.block_hash,
        [0x41, 0x42, 0x43],
        1_750_010_030,
        None,
    );
    let fork_b = make_header(
        750,
        13,
        h3.block_hash,
        [0x51, 0x52, 0x53],
        1_750_010_030,
        None,
    );
    let old_contra = AvalancheWarpContradictionProof {
        height: 13,
        first_block_hash: fork_a.block_hash,
        first_sig: voters[0].sign_header(NET, &fork_a),
        second_block_hash: fork_b.block_hash,
        second_sig: voters[0].sign_header(NET, &fork_b),
    };
    assert!(intake
        .adjudicate_avalanche_warp_contradiction(&key, &old_contra)
        .is_err());
    let contra = AvalancheWarpContradictionProof {
        height: 13,
        first_block_hash: fork_a.block_hash,
        first_sig: next_voters[0].sign_header(NET, &fork_a),
        second_block_hash: fork_b.block_hash,
        second_sig: next_voters[0].sign_header(NET, &fork_b),
    };
    crate::tests::external_adapter_cards::fault_exam(
        &intake,
        &key,
        &ObjectiveFaultProof::AvalancheWarpContradiction(Box::new(contra.clone())),
        0,
    );
    let offender = intake
        .adjudicate_avalanche_warp_contradiction(&key, &contra)
        .expect("a verified Warp contradiction faults the domain");
    assert_eq!(offender.offending_weight, 60);
    assert_eq!(
        intake.registry.domain(&key).expect("domain").record.state,
        DomainState::Faulted
    );

    // A faulted domain serves no further attestation.
    let ev = RawConsensusEvidence {
        payload: encode_avalanche_warp_evidence(
            fork_a.clone(),
            vec![
                next_voters[0].sign_header(NET, &fork_a),
                next_voters[1].sign_header(NET, &fork_a),
            ],
        )
        .expect("encodes"),
        declared_height: 13,
        declared_root: fork_a.state_root,
        ..golden
    };
    assert!(intake.submit_evidence(&ev, None).is_err());
}
