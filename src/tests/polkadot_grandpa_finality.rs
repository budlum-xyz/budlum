//! Integration tests for the Polkadot / Substrate GRANDPA prefix-finality
//! justification, scheduled authority-set rotation, and equivocation adapter.

use crate::core::address::Address;
use crate::cross_domain::external::external_tx::ObjectiveFaultProof;
use crate::cross_domain::external::polkadot_grandpa::{
    adjudicate_grandpa_equivocation, advance_grandpa_authority_set,
    compute_grandpa_authority_set_hash, compute_grandpa_header_hash,
    encode_grandpa_justification_evidence, grandpa_precommit_sign_bytes, GrandpaAuthority,
    GrandpaEquivocationProof, GrandpaHeader, GrandpaScheduledChange, GrandpaSignedPrecommit,
    PinnedGrandpaSet, PolkadotGrandpaAdapter, EVIDENCE_VERSION,
};
use crate::cross_domain::external::selftest::admit;
use crate::cross_domain::external::spec::{
    AdapterError, ExternalFinalityAdapter, RawConsensusEvidence, SecurityBacking, TimeUnit,
    VerificationPolicy,
};
use crate::crypto::facts::{CryptoObserver, ObservedScheme};
use crate::crypto::primitives::KeyPair;
use crate::crypto::scheme::SchemeId;

const NET: &str = "polkadot:91b171bb158e2d3848fa23a9f1c25182";

struct VoterKeys {
    ed: KeyPair,
    weight: u64,
}

impl VoterKeys {
    fn classical(weight: u64) -> Self {
        Self::of_key(
            KeyPair::generate().unwrap_or_else(|e| panic!("Ed25519 keygen: {e}")),
            weight,
        )
    }

    fn of_key(ed: KeyPair, weight: u64) -> Self {
        Self { ed, weight }
    }

    fn to_authority(&self, idx: usize) -> GrandpaAuthority {
        GrandpaAuthority {
            authority_id: format!("polkadot-val-{idx}"),
            ed25519_pubkey: self.ed.public_key_bytes(),
            weight: self.weight,
        }
    }

    fn sign_precommit(
        &self,
        network: &str,
        set_id: u64,
        round: u64,
        target_hash: [u8; 32],
        target_number: u64,
    ) -> GrandpaSignedPrecommit {
        let msg = grandpa_precommit_sign_bytes(network, set_id, round, &target_hash, target_number);
        let ed25519_sig = self.ed.sign(&msg).to_vec();
        GrandpaSignedPrecommit {
            target_hash,
            target_number,
            authority_pubkey: self.ed.public_key_bytes(),
            ed25519_sig,
        }
    }
}

fn build_header(
    number: u64,
    parent_hash: [u8; 32],
    state_tag: u8,
    tx_tag: u8,
    timestamp_ms: u64,
    scheduled_change: Option<GrandpaScheduledChange>,
) -> GrandpaHeader {
    let state_root = [state_tag; 32];
    let extrinsics_root = [tx_tag; 32];
    let block_hash = compute_grandpa_header_hash(
        NET,
        number,
        &parent_hash,
        &state_root,
        &extrinsics_root,
        timestamp_ms,
        scheduled_change.as_ref(),
    );
    GrandpaHeader {
        number,
        parent_hash,
        state_root,
        extrinsics_root,
        timestamp_ms,
        scheduled_change,
        block_hash,
    }
}

#[derive(Default)]
struct RecordingObserver {
    schemes: Vec<ObservedScheme>,
}

impl CryptoObserver for RecordingObserver {
    fn observe(&mut self, scheme: ObservedScheme) {
        self.schemes.push(scheme);
    }
}

/// The family's row of the shared adapter card.
pub(crate) fn card() -> crate::tests::external_adapter_cards::Card {
    let (pinned, _, golden) = prefix_fixture();
    crate::tests::external_adapter_cards::Card {
        spec: crate::cross_domain::external::intake::AdapterSpec::PolkadotGrandpa {
            network: NET.to_string(),
            pinned: Some(pinned),
        },
        policy: VerificationPolicy::strict(FIXTURE_ROUND),
        golden,
    }
}

const FIXTURE_ROUND: u64 = 42;

/// Four authorities, three of whom precommit three blocks of one branch: the
/// prefix they share is final.
fn prefix_fixture() -> (PinnedGrandpaSet, GrandpaHeader, RawConsensusEvidence) {
    let seeded = |seed: u8, weight| {
        VoterKeys::of_key(
            KeyPair::from_seed(&[seed; 32]).unwrap_or_else(|e| panic!("Ed25519 key: {e}")),
            weight,
        )
    };
    let voters = [
        seeded(97, 30),
        seeded(98, 25),
        seeded(99, 25),
        seeded(100, 20),
    ];
    let pinned = PinnedGrandpaSet {
        set_id: 7,
        authorities: voters
            .iter()
            .enumerate()
            .map(|(i, v)| v.to_authority(i))
            .collect(),
        has_slashable_bond_escrow: true,
    };

    let b100 = build_header(100, [0x99; 32], 0xA0, 0xB0, 1_700_000_000_000, None);
    let b101 = build_header(101, b100.block_hash, 0xA1, 0xB1, 1_700_000_006_000, None);
    let b102 = build_header(102, b101.block_hash, 0xA2, 0xB2, 1_700_000_012_000, None);

    let round = FIXTURE_ROUND;
    let precommits = vec![
        voters[0].sign_precommit(NET, 7, round, b100.block_hash, 100),
        voters[1].sign_precommit(NET, 7, round, b101.block_hash, 101),
        voters[2].sign_precommit(NET, 7, round, b102.block_hash, 102),
    ];
    let payload =
        encode_grandpa_justification_evidence(7, round, b100.clone(), vec![b101, b102], precommits)
            .expect("canonical GRANDPA justification encodes");

    let golden = RawConsensusEvidence {
        adapter: PolkadotGrandpaAdapter::new(NET, None).descriptor().id,
        evidence_version: EVIDENCE_VERSION,
        network: NET.to_string(),
        payload,
        declared_height: 100,
        declared_root: b100.state_root,
        submitter: Address::from([0x11; 32]),
    };
    (pinned, b100, golden)
}

#[test]
fn grandpa_prefix_finality_accumulates_descendant_precommits_and_passes_selftest() {
    let round = FIXTURE_ROUND;
    let (pinned, b100, golden) = prefix_fixture();
    let base_adapter = PolkadotGrandpaAdapter::new(NET, Some(pinned));
    let adapter = base_adapter.with_golden(golden.clone());

    let mut policy = VerificationPolicy::strict(round);
    policy.require_slashable = true;
    let att = adapter
        .verify(&golden, &policy)
        .expect("prefix justification with >2/3 descendant weight must finalize B_100");
    assert_eq!(att.height, 100);
    assert_eq!(att.state_root, b100.state_root);
    assert_eq!(att.finalized_at, round);
    assert_eq!(att.time_unit, TimeUnit::Round);
    assert_eq!(att.attested_block_hash, Some(b100.block_hash));
    assert_eq!(att.attested_tx_root, Some(b100.extrinsics_root));
    assert_eq!(adapter.attested_parent(&golden), Some(b100.parent_hash));
    assert_eq!(
        att.security,
        SecurityBacking::SignatureSet {
            scheme: ObservedScheme::Scheme(SchemeId::ED25519),
            signers: 80,
            required: 67,
            total_weight: 100,
            slashable: true,
        }
    );

    let report = admit(&adapter, &VerificationPolicy::strict(round));
    assert!(report.golden_verified, "golden sample must verify");
    let failed: Vec<&String> = report
        .probes
        .iter()
        .filter(|(_, o)| !o.passed())
        .map(|(n, _)| n)
        .collect();
    assert!(
        failed.is_empty(),
        "all fault probes must refuse corrupted evidence: {failed:?}"
    );
    assert!(report.admitted);
}

/// Depth is what the authorities voted for. A header the submitter appends is
/// refused, and one small authority voting far ahead deepens nothing.
#[test]
fn grandpa_depth_comes_from_votes_and_not_from_the_submitter() {
    let voters: Vec<VoterKeys> = [40, 40, 20].map(VoterKeys::classical).into();
    let pinned = PinnedGrandpaSet {
        set_id: 4,
        authorities: voters
            .iter()
            .enumerate()
            .map(|(i, v)| v.to_authority(i))
            .collect(),
        has_slashable_bond_escrow: true,
    };
    let b10 = build_header(10, [0x09; 32], 0xA0, 0xB0, 1_000, None);
    let b11 = build_header(11, b10.block_hash, 0xA1, 0xB1, 2_000, None);
    let b12 = build_header(12, b11.block_hash, 0xA2, 0xB2, 3_000, None);
    let adapter = PolkadotGrandpaAdapter::new(NET, Some(pinned));
    let verify = |ancestry: Vec<GrandpaHeader>, heads: [&GrandpaHeader; 3], min_depth: u64| {
        let precommits = voters
            .iter()
            .zip(heads)
            .map(|(v, head)| v.sign_precommit(NET, 4, 6, head.block_hash, head.number))
            .collect();
        let evidence = RawConsensusEvidence {
            adapter: adapter.descriptor().id,
            evidence_version: EVIDENCE_VERSION,
            network: NET.to_string(),
            payload: encode_grandpa_justification_evidence(4, 6, b10.clone(), ancestry, precommits)
                .expect("encodes"),
            declared_height: 10,
            declared_root: b10.state_root,
            submitter: Address::from([0x11; 32]),
        };
        let mut policy = VerificationPolicy::strict(6);
        policy.min_depth = min_depth;
        adapter.verify(&evidence, &policy)
    };

    let padded = verify(vec![b11.clone(), b12.clone()], [&b10, &b10, &b10], 1);
    assert!(
        matches!(&padded, Err(AdapterError::ConsensusRule { rule }) if rule.contains("no precommit")),
        "{padded:?}"
    );
    let lone = vec![b11.clone(), b12.clone()];
    assert!(verify(lone.clone(), [&b10, &b10, &b12], 1).is_ok());
    assert_eq!(
        verify(lone.clone(), [&b10, &b10, &b12], 2),
        Err(AdapterError::InsufficientDepth {
            observed: 1,
            required: 2
        })
    );
    // 60 of 100 stand at height 11 or above: that depth is theirs.
    assert!(verify(lone.clone(), [&b10, &b11, &b12], 2).is_ok());
    assert!(verify(lone, [&b10, &b11, &b12], 3).is_err());
}

#[test]
fn grandpa_refuses_precommit_on_unconnected_fork_branch() {
    let voters = [
        VoterKeys::classical(30),
        VoterKeys::classical(25),
        VoterKeys::classical(25),
        VoterKeys::classical(20),
    ];
    let pinned = PinnedGrandpaSet {
        set_id: 7,
        authorities: voters
            .iter()
            .enumerate()
            .map(|(i, v)| v.to_authority(i))
            .collect(),
        has_slashable_bond_escrow: true,
    };

    let b100 = build_header(100, [0x99; 32], 0xA0, 0xB0, 1_700_000_000_000, None);
    let b101 = build_header(101, b100.block_hash, 0xA1, 0xB1, 1_700_000_006_000, None);
    let fork_101 = build_header(101, [0xEE; 32], 0xF1, 0xF2, 1_700_000_006_000, None);

    let round = 42;
    let precommits = vec![
        voters[0].sign_precommit(NET, 7, round, b100.block_hash, 100),
        voters[1].sign_precommit(NET, 7, round, b101.block_hash, 101),
        voters[2].sign_precommit(NET, 7, round, fork_101.block_hash, 101),
    ];
    let payload = encode_grandpa_justification_evidence(
        7,
        round,
        b100.clone(),
        vec![b101, fork_101],
        precommits,
    )
    .expect("payload encodes");

    let adapter = PolkadotGrandpaAdapter::new(NET, Some(pinned));
    let ev = RawConsensusEvidence {
        adapter: adapter.descriptor().id,
        evidence_version: EVIDENCE_VERSION,
        network: NET.to_string(),
        payload,
        declared_height: 100,
        declared_root: b100.state_root,
        submitter: Address::from([0x11; 32]),
    };

    let err = adapter
        .verify(&ev, &VerificationPolicy::strict(round))
        .expect_err("precommit on sibling fork must not count toward target prefix");
    assert!(matches!(err, AdapterError::ConsensusRule { .. }), "{err:?}");
}

#[test]
fn grandpa_refuses_exact_two_thirds_boundary_and_duplicate_signers() {
    let voters = [
        VoterKeys::classical(30),
        VoterKeys::classical(30),
        VoterKeys::classical(30),
    ];
    let pinned = PinnedGrandpaSet {
        set_id: 1,
        authorities: voters
            .iter()
            .enumerate()
            .map(|(i, v)| v.to_authority(i))
            .collect(),
        has_slashable_bond_escrow: false,
    };
    let b50 = build_header(50, [0x11; 32], 0xC0, 0xD0, 1_700_000_000_000, None);
    let adapter = PolkadotGrandpaAdapter::new(NET, Some(pinned));

    let two_thirds_payload = encode_grandpa_justification_evidence(
        1,
        10,
        b50.clone(),
        Vec::new(),
        vec![
            voters[0].sign_precommit(NET, 1, 10, b50.block_hash, 50),
            voters[1].sign_precommit(NET, 1, 10, b50.block_hash, 50),
        ],
    )
    .expect("encodes");
    let ev_boundary = RawConsensusEvidence {
        adapter: adapter.descriptor().id,
        evidence_version: EVIDENCE_VERSION,
        network: NET.to_string(),
        payload: two_thirds_payload,
        declared_height: 50,
        declared_root: b50.state_root,
        submitter: Address::from([0x22; 32]),
    };
    let err = adapter
        .verify(&ev_boundary, &VerificationPolicy::strict(10))
        .expect_err("exact 2/3 weight (60/90) must be refused");
    assert!(matches!(err, AdapterError::ConsensusRule { .. }), "{err:?}");

    let dup_payload = encode_grandpa_justification_evidence(
        1,
        10,
        b50.clone(),
        Vec::new(),
        vec![
            voters[0].sign_precommit(NET, 1, 10, b50.block_hash, 50),
            voters[0].sign_precommit(NET, 1, 10, b50.block_hash, 50),
            voters[1].sign_precommit(NET, 1, 10, b50.block_hash, 50),
        ],
    )
    .expect("encodes");
    let ev_dup = RawConsensusEvidence {
        payload: dup_payload,
        ..ev_boundary
    };
    let err = adapter
        .verify(&ev_dup, &VerificationPolicy::strict(10))
        .expect_err("duplicate authority precommit must be refused");
    assert!(matches!(err, AdapterError::ConsensusRule { .. }), "{err:?}");
}

#[test]
fn grandpa_observes_only_ed25519_and_refuses_a_forged_precommit_signature() {
    let voters = [
        VoterKeys::classical(40),
        VoterKeys::classical(35),
        VoterKeys::classical(25),
    ];
    let pinned = PinnedGrandpaSet {
        set_id: 3,
        authorities: voters
            .iter()
            .enumerate()
            .map(|(i, v)| v.to_authority(i))
            .collect(),
        has_slashable_bond_escrow: true,
    };
    let b10 = build_header(10, [0x44; 32], 0x55, 0x66, 1_700_000_000_000, None);
    let adapter = PolkadotGrandpaAdapter::new(NET, Some(pinned));

    let p0 = voters[0].sign_precommit(NET, 3, 5, b10.block_hash, 10);
    let p1 = voters[1].sign_precommit(NET, 3, 5, b10.block_hash, 10);
    let valid_payload = encode_grandpa_justification_evidence(
        3,
        5,
        b10.clone(),
        Vec::new(),
        vec![p0.clone(), p1.clone()],
    )
    .expect("encodes");
    let ev_ok = RawConsensusEvidence {
        adapter: adapter.descriptor().id,
        evidence_version: EVIDENCE_VERSION,
        network: NET.to_string(),
        payload: valid_payload,
        declared_height: 10,
        declared_root: b10.state_root,
        submitter: Address::from([0x33; 32]),
    };

    let mut obs = RecordingObserver::default();
    let att = adapter
        .verify_observed(&ev_ok, &VerificationPolicy::strict(5), &mut obs)
        .expect("Ed25519 GRANDPA precommits verify");
    assert_eq!(
        att.security,
        SecurityBacking::SignatureSet {
            scheme: ObservedScheme::Scheme(SchemeId::ED25519),
            signers: 75,
            required: 67,
            total_weight: 100,
            slashable: true,
        }
    );
    assert_eq!(obs.schemes, vec![ObservedScheme::Scheme(SchemeId::ED25519)]);

    // A precommit carrying another round's signature is refused.
    let mut forged = p1;
    forged.ed25519_sig = voters[1]
        .sign_precommit(NET, 3, 6, b10.block_hash, 10)
        .ed25519_sig;
    let bad_payload =
        encode_grandpa_justification_evidence(3, 5, b10, Vec::new(), vec![p0, forged])
            .expect("encodes");
    let ev_forged = RawConsensusEvidence {
        payload: bad_payload,
        ..ev_ok
    };
    let err = adapter
        .verify(&ev_forged, &VerificationPolicy::strict(5))
        .expect_err("a signature over another round must fail closed");
    assert!(matches!(err, AdapterError::Crypto { .. }), "{err:?}");
}

#[test]
fn grandpa_refuses_unanchored_unslashable_and_stale_evidence() {
    let voters = [VoterKeys::classical(60), VoterKeys::classical(40)];
    let unanchored = PolkadotGrandpaAdapter::new(NET, None);
    assert!(!unanchored.has_pinned_trust_anchor());

    let b1 = build_header(1, [0x01; 32], 0x11, 0x22, 1_700_000_000_000, None);
    let payload = encode_grandpa_justification_evidence(
        0,
        10,
        b1.clone(),
        Vec::new(),
        vec![
            voters[0].sign_precommit(NET, 0, 10, b1.block_hash, 1),
            voters[1].sign_precommit(NET, 0, 10, b1.block_hash, 1),
        ],
    )
    .expect("encodes");
    let ev = RawConsensusEvidence {
        adapter: unanchored.descriptor().id,
        evidence_version: EVIDENCE_VERSION,
        network: NET.to_string(),
        payload,
        declared_height: 1,
        declared_root: b1.state_root,
        submitter: Address::from([0x44; 32]),
    };

    let err = unanchored
        .verify(&ev, &VerificationPolicy::strict(10))
        .expect_err("unanchored adapter must fail closed");
    assert!(matches!(err, AdapterError::Unavailable { .. }), "{err:?}");

    let pinned = PinnedGrandpaSet {
        set_id: 0,
        authorities: voters
            .iter()
            .enumerate()
            .map(|(i, v)| v.to_authority(i))
            .collect(),
        has_slashable_bond_escrow: false,
    };
    let anchored = PolkadotGrandpaAdapter::new(NET, Some(pinned));
    assert!(anchored.has_pinned_trust_anchor());

    let mut slash_req = VerificationPolicy::strict(10);
    slash_req.require_slashable = true;
    let err = anchored
        .verify(&ev, &slash_req)
        .expect_err("unslashable authority set must refuse require_slashable=true");
    assert_eq!(err, AdapterError::UnslashableBacking);

    let mut stale_pol = VerificationPolicy::strict(20);
    stale_pol.max_age = 5;
    let err = anchored
        .verify(&ev, &stale_pol)
        .expect_err("round older than max_age must refuse as Stale");
    assert_eq!(
        err,
        AdapterError::Stale {
            age: 10,
            max_age: 5
        }
    );
}

#[test]
fn grandpa_rotates_authority_set_via_scheduled_change_and_slashes_equivocation() {
    let set7_voters = [
        VoterKeys::classical(40),
        VoterKeys::classical(40),
        VoterKeys::classical(20),
    ];
    let pinned7 = PinnedGrandpaSet {
        set_id: 7,
        authorities: set7_voters
            .iter()
            .enumerate()
            .map(|(i, v)| v.to_authority(i))
            .collect(),
        has_slashable_bond_escrow: true,
    };

    let set8_voters = [
        VoterKeys::classical(50),
        VoterKeys::classical(30),
        VoterKeys::classical(20),
    ];
    let next_authorities: Vec<GrandpaAuthority> = set8_voters
        .iter()
        .enumerate()
        .map(|(i, v)| v.to_authority(i))
        .collect();
    let next_hash = compute_grandpa_authority_set_hash(8, &next_authorities)
        .expect("valid next authority set hashes");

    let change = GrandpaScheduledChange {
        next_set_id: 8,
        next_authorities_hash: next_hash,
    };
    let handoff_hdr = build_header(200, [0x77; 32], 0x88, 0x99, 1_700_000_100_000, Some(change));
    let payload = encode_grandpa_justification_evidence(
        7,
        19,
        handoff_hdr.clone(),
        Vec::new(),
        vec![
            set7_voters[0].sign_precommit(NET, 7, 19, handoff_hdr.block_hash, 200),
            set7_voters[1].sign_precommit(NET, 7, 19, handoff_hdr.block_hash, 200),
        ],
    )
    .expect("encodes");

    let mut tampered = next_authorities.clone();
    tampered[0].weight = 51;
    let err = advance_grandpa_authority_set(NET, &pinned7, &payload, tampered, true)
        .expect_err("tampered authority weight must mismatch scheduled_change hash");
    assert!(matches!(err, AdapterError::ConsensusRule { .. }), "{err:?}");

    let pinned8 = advance_grandpa_authority_set(NET, &pinned7, &payload, next_authorities, true)
        .expect("valid scheduled change rotates authority set to set_id 8");
    assert_eq!(pinned8.set_id, 8);
    assert_eq!(pinned8.authorities.len(), 3);

    let eq_valid = GrandpaEquivocationProof {
        set_id: 8,
        round: 1,
        first: set8_voters[0].sign_precommit(NET, 8, 1, [0xAA; 32], 201),
        second: set8_voters[0].sign_precommit(NET, 8, 1, [0xBB; 32], 201),
    };
    let slashed = adjudicate_grandpa_equivocation(NET, &pinned8, &eq_valid)
        .expect("conflicting precommits in identical (set_id, round) must be adjudicated");
    assert_eq!(
        slashed.authority_pubkey,
        set8_voters[0].ed.public_key_bytes()
    );
    assert_eq!(slashed.slashed_weight, 50);

    let eq_same = GrandpaEquivocationProof {
        set_id: 8,
        round: 1,
        first: eq_valid.first.clone(),
        second: eq_valid.first,
    };
    let err = adjudicate_grandpa_equivocation(NET, &pinned8, &eq_same)
        .expect_err("identical precommits are not an equivocation");
    assert!(matches!(err, AdapterError::ConsensusRule { .. }), "{err:?}");
}

fn justification_by(
    voters: &[VoterKeys],
    set_id: u64,
    round: u64,
    header: &GrandpaHeader,
) -> Vec<u8> {
    encode_grandpa_justification_evidence(
        set_id,
        round,
        header.clone(),
        Vec::new(),
        voters
            .iter()
            .map(|v| v.sign_precommit(NET, set_id, round, header.block_hash, header.number))
            .collect(),
    )
    .unwrap_or_else(|e| panic!("encodes: {e}"))
}

#[test]
fn grandpa_intake_lifecycle_pins_rotates_and_faults_on_equivocation() {
    use crate::cross_domain::external::intake::{
        AdapterSpec, IntakeError, IntakeState, PinnedExternalAnchor, RegistrationRequest,
    };
    use crate::cross_domain::external::profile::DomainState;
    use crate::cross_domain::external::spec::DomainKey;
    use crate::cross_domain::external::versioning::VersionPolicy;

    let voters = [
        VoterKeys::classical(40),
        VoterKeys::classical(35),
        VoterKeys::classical(25),
    ];
    let pinned = PinnedGrandpaSet {
        set_id: 5,
        authorities: voters
            .iter()
            .enumerate()
            .map(|(i, v)| v.to_authority(i))
            .collect(),
        has_slashable_bond_escrow: true,
    };

    let b10 = build_header(10, [0x10; 32], 0x20, 0x30, 1_700_000_000_000, None);
    let prover = Address::from([0x7A; 32]);
    let adapter_id = PolkadotGrandpaAdapter::new(NET, None).descriptor().id;
    let golden = RawConsensusEvidence {
        adapter: adapter_id,
        evidence_version: EVIDENCE_VERSION,
        network: NET.to_string(),
        payload: justification_by(&voters[..2], 5, 1, &b10),
        declared_height: 10,
        declared_root: b10.state_root,
        submitter: prover,
    };
    let request = |set: PinnedGrandpaSet| {
        let economics = IntakeState::conservative_economics(1_000_000);
        RegistrationRequest {
            spec: AdapterSpec::PolkadotGrandpa {
                network: NET.to_string(),
                pinned: Some(set),
            },
            policy: VerificationPolicy::strict(1),
            economics,
            versions: VersionPolicy::single(adapter_id, EVIDENCE_VERSION, 0),
            bond_atoms: economics.required_bond_atoms(),
            poster: prover,
            golden: golden.clone(),
        }
    };

    // A registrant may not bring its own authority set: nothing is installed.
    let mut intake = IntakeState::new();
    assert_eq!(
        intake.register_domain(request(pinned.clone()), None),
        Err(IntakeError::CommitteeNotPinned)
    );
    // Governance installs the set; a different set is still refused.
    intake.install_pinned_anchor(NET, PinnedExternalAnchor::Grandpa(pinned.clone()));
    let mut foreign = pinned.clone();
    foreign.authorities[2].weight = 26;
    assert_eq!(
        intake.register_domain(request(foreign), None),
        Err(IntakeError::CommitteeNotPinned)
    );
    let key = intake
        .register_domain(request(pinned.clone()), None)
        .expect("the installed set registers");
    assert_eq!(key, DomainKey::from_parts(&adapter_id, NET));

    // A scheduled change, finalized by the pinned set, rotates to set 6.
    let next_voters = [
        VoterKeys::classical(50),
        VoterKeys::classical(30),
        VoterKeys::classical(20),
    ];
    let next_authorities: Vec<GrandpaAuthority> = next_voters
        .iter()
        .enumerate()
        .map(|(i, v)| v.to_authority(i))
        .collect();
    let change = GrandpaScheduledChange {
        next_set_id: 6,
        next_authorities_hash: compute_grandpa_authority_set_hash(6, &next_authorities)
            .expect("hashes"),
    };
    let b20 = build_header(20, [0x19; 32], 0x21, 0x31, 1_700_000_060_000, Some(change));
    let handoff = justification_by(&voters[..2], 5, 2, &b20);
    let b21 = build_header(21, b20.block_hash, 0x22, 0x32, 1_700_000_066_000, None);
    let next_golden = RawConsensusEvidence {
        payload: justification_by(&next_voters[..2], 6, 1, &b21),
        declared_height: 21,
        declared_root: b21.state_root,
        ..golden.clone()
    };
    // A golden the new set did not sign is refused and nothing moves.
    let stale_golden = RawConsensusEvidence {
        payload: justification_by(&voters[..2], 5, 3, &b21),
        ..next_golden.clone()
    };
    assert!(intake
        .rotate_grandpa_authority_set(NET, &handoff, next_authorities.clone(), &stale_golden)
        .is_err());
    assert_eq!(
        intake.pinned_anchor(
            crate::cross_domain::external::intake::AnchorFamily::Grandpa,
            NET
        ),
        Some(PinnedExternalAnchor::Grandpa(pinned))
    );
    let rotated = intake
        .rotate_grandpa_authority_set(NET, &handoff, next_authorities, &next_golden)
        .expect("a finalized scheduled change rotates the set");
    assert_eq!(rotated.set_id, 6);
    assert!(
        rotated.has_slashable_bond_escrow,
        "the escrow flag is inherited"
    );
    assert_eq!(
        intake.entries.get(&key).expect("entry").spec,
        AdapterSpec::PolkadotGrandpa {
            network: NET.to_string(),
            pinned: Some(rotated),
        }
    );
    // The same handoff cannot rotate twice: the set id has moved on.
    assert!(intake
        .rotate_grandpa_authority_set(NET, &handoff, Vec::new(), &next_golden)
        .is_err());

    // An equivocation by the new set freezes the domain.
    let eq = GrandpaEquivocationProof {
        set_id: 6,
        round: 4,
        first: next_voters[0].sign_precommit(NET, 6, 4, [0xD1; 32], 22),
        second: next_voters[0].sign_precommit(NET, 6, 4, [0xD2; 32], 22),
    };
    // An equivocation under the retired set is not one against this domain.
    let old_eq = GrandpaEquivocationProof {
        set_id: 5,
        round: 4,
        first: voters[0].sign_precommit(NET, 5, 4, [0xD1; 32], 22),
        second: voters[0].sign_precommit(NET, 5, 4, [0xD2; 32], 22),
    };
    assert!(intake
        .adjudicate_grandpa_equivocation(&key, &old_eq)
        .is_err());
    crate::tests::external_adapter_cards::fault_exam(
        &intake,
        &key,
        &ObjectiveFaultProof::GrandpaEquivocation(Box::new(eq.clone())),
        0,
    );
    let slashed = intake
        .adjudicate_grandpa_equivocation(&key, &eq)
        .expect("a verified GRANDPA equivocation faults the domain");
    assert_eq!(slashed.slashed_weight, 50);
    assert_eq!(
        intake.registry.domain(&key).expect("domain").record.state,
        DomainState::Faulted
    );

    // A faulted domain serves no further attestation.
    let b22 = build_header(22, b21.block_hash, 0x23, 0x33, 1_700_000_072_000, None);
    let ev22 = RawConsensusEvidence {
        payload: justification_by(&next_voters[..2], 6, 5, &b22),
        declared_height: 22,
        declared_root: b22.state_root,
        ..golden
    };
    assert!(intake.submit_evidence(&ev22, None).is_err());
}
