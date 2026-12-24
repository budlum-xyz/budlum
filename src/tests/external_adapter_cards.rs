//! One exam for every external adapter family.
//!
//! Each family's own tests hold the rules only that family has (its
//! thresholds, its fault proofs, its rotations). The questions here are the
//! ones every family owes an answer to, asked of all of them by one body, so
//! a new family cannot be added without sitting the exam and an old one
//! cannot quietly stop passing it.

use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::chain_config::Network;
use crate::cross_domain::external::external_tx::{
    execute_external_domain_tx, ExternalDomainTx, ExternalDomainTxContext, ObjectiveFaultProof,
};
use crate::cross_domain::external::intake::variant_table::{
    every_variant_unpinned, variant_name, VARIANT_NAMES,
};
use crate::cross_domain::external::intake::{AdapterSpec, IntakeState, RegistrationRequest};
use crate::cross_domain::external::selftest::{admit_observed, ProbeOutcome};
use crate::cross_domain::external::spec::{
    AdapterError, DomainKey, ExternalFinalityAdapter, FinalityAttestation, RawConsensusEvidence,
    SecurityBacking, VerificationPolicy,
};
use crate::cross_domain::external::versioning::VersionPolicy;
use crate::cross_domain::external::DomainState;
use crate::cross_domain::external::{
    aptos_jolteon_bft, auxpow_pop, babylon_eots, based_preconf, bitcoin_spv, bitvm_covenant,
    casper_ffg, chain_key_ni_dkg, da_sampling, dag_bft, ghostdag, heterogeneous_multiprover,
    hotstuff, mina_recursive, mysticeti_dag, near_doomslug, nipopow, ouroboros_mithril,
    pospace_vdf, restaking_avs, simplex_bft, solana_tower_bft, stark_validity_rollup, stellar_fba,
    tendermint, ton_catchain,
};
use crate::crypto::facts::{CryptoFacts, QuantumClass};
use crate::network::bounded_bincode::decode_bounded_bincode;
use crate::network::protocol::MAX_TX_SIZE;
use crate::security::alarm_effects::sweep_while_isolated;
use crate::security::quantum_canary::{CanaryClaim, CanaryId};
use crate::tests::{avalanche_warp_finality, polkadot_grandpa_finality};

/// What a family brings to the exam: a registration with its anchor pinned, a
/// policy it is read under, and evidence that verifies under both.
pub(crate) struct Card {
    pub(crate) spec: AdapterSpec,
    pub(crate) policy: VerificationPolicy,
    pub(crate) golden: RawConsensusEvidence,
}

/// The families whose evidence carries a validity proof: one verification
/// costs more than a whole sweep of any other family.
const PROOF_FAMILIES: [&str; 3] = [
    "HeterogeneousMultiProver",
    "StarkValidityRollup",
    "MinaSuccinctRecursive",
];

/// Bytes of a golden payload whose change still verifies, and why that is
/// right. Everything else in every payload is bound.
///
/// Both rows are the last proof-of-work header of a sample mined at a target
/// every second hash meets: a changed header is another mined header. A real
/// target makes that the cost the attestation reports.
const REMINED: [(&str, std::ops::Range<usize>); 2] =
    [("BitVmCovenant", 416..496), ("AuxPowPop", 612..692)];

/// The families whose evidence rests on hashes alone.
const HASH_FAMILIES: [&str; 5] = [
    "BitcoinSpv",
    "PoSpaceVdf",
    "NipopowSuperblock",
    "Ghostdag",
    "StarkValidityRollup",
];

/// The families whose one block holds several claims, of which the carrier
/// picks one: only another block contradicts.
const MANY_CLAIMS_A_BLOCK: [&str; 3] = ["DataAvailability", "BitVmCovenant", "TonCatchainBft"];

/// The families no production build admits.
const CLOSED_FAMILIES: [&str; 3] = ["EthereumSync", "ZkVm", "HoneyBadgerBft"];

pub(crate) fn cards() -> Vec<Card> {
    vec![
        bitcoin_spv::tests::card(),
        tendermint::tests::card(),
        da_sampling::tests::card(),
        hotstuff::tests::card(),
        dag_bft::tests::card(),
        casper_ffg::tests::card(),
        mysticeti_dag::tests::card(),
        bitvm_covenant::tests::card(),
        solana_tower_bft::tests::card(),
        pospace_vdf::tests::card(),
        aptos_jolteon_bft::tests::card(),
        near_doomslug::tests::card(),
        chain_key_ni_dkg::tests::card(),
        babylon_eots::tests::card(),
        nipopow::tests::card(),
        ghostdag::tests::card(),
        auxpow_pop::tests::card(),
        based_preconf::tests::card(),
        ouroboros_mithril::tests::card(),
        restaking_avs::tests::card(),
        simplex_bft::tests::card(),
        stellar_fba::tests::card(),
        ton_catchain::tests::card(),
        polkadot_grandpa_finality::card(),
        avalanche_warp_finality::card(),
    ]
}

fn proof_cards() -> Vec<Card> {
    vec![
        heterogeneous_multiprover::tests::card(),
        stark_validity_rollup::tests::card(),
        mina_recursive::tests::card(),
    ]
}

/// The same registration on `network`, with or without its anchor.
fn spec_on(spec: &AdapterSpec, network: &str) -> AdapterSpec {
    let mut bytes = bincode::serialize(spec).expect("a spec encodes");
    // Every variant is its tag, then its network as a length-prefixed string.
    let old = spec.network().len();
    let rest = bytes.split_off(4 + 8 + old);
    bytes.truncate(4);
    bytes.extend_from_slice(&(network.len() as u64).to_le_bytes());
    bytes.extend_from_slice(network.as_bytes());
    bytes.extend_from_slice(&rest);
    let moved: AdapterSpec = bincode::deserialize(&bytes).expect("the moved spec decodes");
    assert_eq!(moved.network(), network);
    assert_eq!(variant_name(&moved), variant_name(spec));
    moved
}

/// What the chain would commit to: everything an attestation says except the
/// digest of the bytes that carried it.
fn claim(att: &FinalityAttestation) -> FinalityAttestation {
    let mut claim = att.clone();
    claim.evidence_digest = [0u8; 32];
    claim
}

/// At most `most` positions spread over `len`, the last one included.
fn spread(len: usize, most: usize) -> Vec<usize> {
    if len <= most {
        return (0..len).collect();
    }
    (0..most).map(|i| i * (len - 1) / (most - 1)).collect()
}

struct Exam {
    name: &'static str,
    findings: Vec<String>,
}

impl Exam {
    fn owes(&mut self, holds: bool, what: impl FnOnce() -> String) {
        if !holds {
            self.findings.push(format!("{}: {}", self.name, what()));
        }
    }
}

/// Every question but the byte sweep.
fn sit(card: &Card) -> Vec<String> {
    let Card {
        spec,
        policy,
        golden,
    } = card;
    let mut exam = Exam {
        name: variant_name(spec),
        findings: Vec::new(),
    };
    let adapter = spec.build(None, Some(golden.clone()));
    let descriptor = adapter.descriptor();
    let att = match adapter.verify(golden, policy) {
        Ok(att) => att,
        Err(e) => {
            exam.owes(false, || format!("the golden does not verify: {e:?}"));
            return exam.findings;
        }
    };

    // The attestation says what the evidence said, and where it came from.
    exam.owes(att.height == golden.declared_height, || "height".into());
    exam.owes(att.state_root == golden.declared_root, || "root".into());
    exam.owes(att.adapter == descriptor.id, || "adapter id".into());
    exam.owes(
        att.domain == DomainKey::from_parts(&descriptor.id, &golden.network),
        || "domain key".into(),
    );
    exam.owes(att.evidence_digest == golden.digest(), || {
        "evidence digest".into()
    });
    exam.owes(att.evidence_version == golden.evidence_version, || {
        "evidence version".into()
    });
    exam.owes(att.adapter_version == descriptor.adapter_version, || {
        "adapter version".into()
    });
    exam.owes(att.time_unit == descriptor.time_unit, || "time unit".into());
    exam.owes(
        ![
            att.attested_block_hash,
            att.attested_event_root,
            att.attested_tx_root,
        ]
        .contains(&Some([0u8; 32])),
        || "attests a zero root".into(),
    );
    exam.owes(
        crate::domain::finality_proof_model::FinalityProofShape::from_external_attestation(
            &descriptor,
            &att,
        )
        .is_ok(),
        || "no canonical proof shape".into(),
    );
    if let SecurityBacking::SignatureSet {
        signers,
        required,
        total_weight,
        ..
    } = att.security
    {
        exam.owes(
            0 < required && required <= signers && total_weight > 0,
            || format!("accepted with {signers} of {required}, set of {total_weight}"),
        );
    }
    exam.owes(adapter.has_pinned_trust_anchor(), || {
        "a pinned registration reports no anchor".into()
    });

    // The same answer twice, observed or not, and from a restored registration.
    exam.owes(adapter.verify(golden, policy).as_ref() == Ok(&att), || {
        "a second look differs".into()
    });
    let mut facts = CryptoFacts::new();
    exam.owes(
        adapter.verify_observed(golden, policy, &mut facts).as_ref() == Ok(&att),
        || "the observed verification differs".into(),
    );
    let bytes = bincode::serialize(spec).expect("a spec encodes");
    let restored: AdapterSpec = bincode::deserialize(&bytes).expect("a spec decodes");
    let rebuilt = restored.build(None, None);
    exam.owes(restored == *spec, || "the spec does not round-trip".into());
    exam.owes(
        restored.build(None, Some(golden.clone())).descriptor() == descriptor,
        || "a restored registration describes itself otherwise".into(),
    );
    exam.owes(rebuilt.verify(golden, policy).as_ref() == Ok(&att), || {
        "a restored registration answers otherwise".into()
    });

    // What it checked is what it reports, and the backing names one of them.
    exam.owes(facts.quantum_class().is_some(), || {
        "no scheme observed".into()
    });
    if let Some(scheme) = att.security.observed_scheme() {
        exam.owes(facts.count(scheme) > 0, || {
            format!("the backing names {scheme:?}, never observed")
        });
    }

    // Admission: the golden and every probe, and never without the golden.
    let (report, _) = admit_observed(adapter.as_ref(), policy);
    exam.owes(report.admitted, || format!("not admitted: {report:?}"));
    exam.owes(
        report
            .probes
            .iter()
            .all(|(_, o)| matches!(o, ProbeOutcome::Refused { .. })),
        || "a probe was not refused".into(),
    );
    exam.owes(!admit_observed(rebuilt.as_ref(), policy).0.admitted, || {
        "admitted without a golden sample".into()
    });

    envelope_questions(&mut exam, card, adapter.as_ref());
    policy_questions(&mut exam, card, adapter.as_ref(), &att);
    exam.findings
}

/// The envelope is compared with the payload, never believed.
fn envelope_questions(exam: &mut Exam, card: &Card, adapter: &dyn ExternalFinalityAdapter) {
    let Card {
        spec,
        policy,
        golden,
    } = card;
    let edited = |edit: &dyn Fn(&mut RawConsensusEvidence)| {
        let mut copy = golden.clone();
        edit(&mut copy);
        copy
    };
    for (what, wrong) in [
        ("height + 1", edited(&|e| e.declared_height += 1)),
        ("height 0", edited(&|e| e.declared_height = 0)),
        ("height max", edited(&|e| e.declared_height = u64::MAX)),
        ("root", edited(&|e| e.declared_root[31] ^= 1)),
        ("zero root", edited(&|e| e.declared_root = [0u8; 32])),
    ] {
        let got = adapter.verify(&wrong, policy);
        exam.owes(
            matches!(got, Err(AdapterError::DeclarationMismatch { .. })),
            || format!("declared {what}: {got:?}"),
        );
    }
    let accepted = adapter.descriptor().accepted_evidence_versions;
    for version in [0, golden.evidence_version + 1, 0xFFFF, u32::MAX] {
        if accepted.contains(&version) {
            continue;
        }
        let got = adapter.verify(&edited(&|e| e.evidence_version = version), policy);
        exam.owes(
            matches!(got, Err(AdapterError::UnsupportedEvidenceVersion { .. })),
            || format!("version {version}: {got:?}"),
        );
    }
    let foreign = crate::cross_domain::external::spec::AdapterId::from_name("another-adapter");
    let got = adapter.verify(&edited(&|e| e.adapter = foreign), policy);
    exam.owes(
        matches!(got, Err(AdapterError::WrongAdapter { .. })),
        || format!("another adapter's evidence: {got:?}"),
    );
    let got = adapter.verify(&edited(&|e| e.network.push('x')), policy);
    exam.owes(got.is_err(), || "another network's envelope".into());

    // No anchor, no answer: the evidence cannot vouch for itself.
    let unpinned = every_variant_unpinned()
        .into_iter()
        .find(|u| variant_name(u) == exam.name)
        .map(|u| spec_on(&u, spec.network()))
        .expect("every variant has an unpinned row");
    let open = unpinned.build(None, None);
    exam.owes(!open.has_pinned_trust_anchor(), || {
        "an unpinned registration reports an anchor".into()
    });
    let got = open.verify(golden, policy);
    exam.owes(
        matches!(
            got,
            Err(AdapterError::ConsensusRule { .. } | AdapterError::Unavailable { .. })
        ),
        || format!("an unpinned registration answered {got:?}"),
    );
    exam.owes(open.attested_parent(golden).is_none(), || {
        "an unpinned registration names a parent".into()
    });

    // The same anchor registered for a second network: evidence relabelled to
    // it must not verify there, unless the anchor itself is the network.
    let twin = spec_on(spec, &format!("{}x", spec.network())).build(None, None);
    let relabelled = edited(&|e| e.network.push('x'));
    let got = twin.verify(&relabelled, policy);
    exam.owes(got.is_err(), || {
        "evidence of one network verifies on its twin".into()
    });
}

/// What the caller asks for beyond the family's own rules.
fn policy_questions(
    exam: &mut Exam,
    card: &Card,
    adapter: &dyn ExternalFinalityAdapter,
    att: &FinalityAttestation,
) {
    let Card { policy, golden, .. } = card;
    let bonded = matches!(
        att.security,
        SecurityBacking::SignatureSet {
            slashable: true,
            ..
        }
    );
    let mut wants_bond = policy.clone();
    wants_bond.require_slashable = true;
    let got = adapter.verify(golden, &wants_bond);
    exam.owes(got.is_ok() == bonded, || {
        format!("slashable {bonded}, asked for a bond: {got:?}")
    });

    let mut deep = policy.clone();
    deep.min_depth = u64::MAX;
    let got = adapter.verify(golden, &deep);
    exam.owes(got.is_err(), || "a depth nobody has".into());

    let mut late = policy.clone();
    late.max_age = 1;
    late.now = u64::MAX;
    let got = adapter.verify(golden, &late);
    exam.owes(matches!(got, Err(AdapterError::Stale { .. })), || {
        format!("evidence as old as time: {got:?}")
    });

    let mut carried = golden.clone();
    carried.submitter = Address::from([0xEE; 32]);
    let got = adapter.verify(&carried, policy);
    exam.owes(got.as_ref().map(claim) == Ok(claim(att)), || {
        format!("the carrier changes the claim: {got:?}")
    });
}

/// What an adapter asks of evidence apart from its declaration, its depth and
/// its age.
fn structure_only() -> VerificationPolicy {
    VerificationPolicy {
        now: u64::MAX,
        ..VerificationPolicy::reverification()
    }
}

/// The payload, one change at a time: a changed byte, a run of ones where a
/// length may stand, every kind of cut, a tail. Each is refused or proves the
/// very same claim, and evidence that is refused names no parent.
fn sweep(card: &Card, positions: usize) -> Vec<String> {
    let Card {
        spec,
        policy,
        golden,
    } = card;
    let name = variant_name(spec);
    let adapter = spec.build(None, None);
    let truth = claim(&adapter.verify(golden, policy).expect("the golden verifies"));
    let binds_a_parent = adapter.attested_parent(golden).is_some();
    let remined = REMINED
        .iter()
        .find(|(family, _)| *family == name)
        .map_or(0..0, |(_, header)| header.clone());
    let mut findings = Vec::new();
    let mut loose = 0usize;
    let mut ask = |what: &str, at: usize, payload: Vec<u8>| {
        let mut changed = golden.clone();
        changed.payload = payload;
        let may_verify = remined.contains(&at);
        match adapter.verify(&changed, policy) {
            Err(_) => {
                if binds_a_parent
                    && at.is_multiple_of(16)
                    && adapter.verify(&changed, &structure_only()).is_err()
                    && adapter.attested_parent(&changed).is_some()
                {
                    findings.push(format!("{name}: {what} at {at} names a parent"));
                }
            }
            Ok(_) if !may_verify => findings.push(format!("{name}: {what} at {at} verifies")),
            Ok(att) => {
                loose += 1;
                // The time a header was mined is the one thing a header
                // mined again says for itself.
                let mut same = claim(&att);
                same.finalized_at = truth.finalized_at;
                if same != truth {
                    findings.push(format!("{name}: {what} at {at} proves another claim"));
                }
            }
        }
    };
    let payload = &golden.payload;
    for at in spread(payload.len(), positions) {
        for bit in [0x01u8, 0x80] {
            let mut flipped = payload.clone();
            flipped[at] ^= bit;
            ask("a flipped bit", at, flipped);
        }
        let mut ones = payload.clone();
        let end = (at + 8).min(ones.len());
        ones[at..end].fill(0xFF);
        if ones != *payload {
            ask("a run of ones", at, ones);
        }
        ask("a cut", usize::MAX - at, payload[..at].to_vec());
    }
    for tail in [vec![0u8], vec![0u8; 64], vec![0xFF; 9]] {
        let mut long = payload.clone();
        long.extend_from_slice(&tail);
        ask("a tail", usize::MAX, long);
    }
    for noise in [vec![], vec![0u8; 4096], vec![0xFF; 4096], vec![1u8; 4096]] {
        ask("noise", usize::MAX, noise);
    }
    if loose == 0 && !remined.is_empty() {
        findings.push(format!(
            "{name}: the re-mined header is bound; drop its row"
        ));
    }
    findings
}

#[test]
fn the_exam_covers_every_family() {
    let mut names: Vec<&str> = cards().iter().map(|c| variant_name(&c.spec)).collect();
    names.extend(PROOF_FAMILIES);
    names.extend(CLOSED_FAMILIES);
    names.sort_unstable();
    let mut all = VARIANT_NAMES.to_vec();
    all.sort_unstable();
    assert_eq!(names, all);
}

#[test]
fn every_family_passes_the_shared_exam() {
    let findings: Vec<String> = cards().iter().flat_map(sit).collect();
    assert!(findings.is_empty(), "{findings:#?}");
}

#[test]
fn no_byte_of_any_evidence_is_loose() {
    let findings: Vec<String> = cards().iter().flat_map(|card| sweep(card, 1_200)).collect();
    assert!(findings.is_empty(), "{findings:#?}");
}

#[test]
fn the_proof_families_pass_the_shared_exam() {
    let findings: Vec<String> = proof_cards()
        .iter()
        .flat_map(|card| {
            let mut found = sit(card);
            found.extend(sweep(card, 48));
            found
        })
        .collect();
    assert!(findings.is_empty(), "{findings:#?}");
}

/// Governance pins the anchor, a transaction registers the family, and its
/// evidence lands in the book: the whole road, for every family that is open.
#[test]
fn every_family_takes_its_seat_and_attests_by_transaction() {
    for card in cards().into_iter().chain(proof_cards()) {
        let name = variant_name(&card.spec);
        let (mut state, key) = seat(&card);
        let mut evidence = card.golden.clone();
        evidence.submitter = POSTER;
        let submit = ExternalDomainTx::SubmitEvidence(Box::new(evidence.clone()));
        execute_external_domain_tx(&mut state, &door(POSTER), &submit)
            .unwrap_or_else(|e| panic!("{name}: honest evidence is refused: {e}"));
        let book = &state
            .settlement
            .external_intake
            .registry
            .domain(&key)
            .expect("registered")
            .attestations;
        let truth = card
            .spec
            .build(None, None)
            .verify(&evidence, &card.policy)
            .expect("the golden verifies");
        assert!(
            book.values().any(|att| claim(att) == claim(&truth)),
            "{name}: the book holds {book:?}"
        );
    }
}

/// Two roots at one height: whoever carried the false one pays, and the
/// domain stops. The book here holds a claim with another root, and the
/// family's genuine evidence is the challenge, so what is asked of each
/// family is that its own evidence can refute. Evidence that agrees refutes
/// nothing, and a chain of equal work is that chain's own fork, for which
/// nobody pays.
#[test]
fn every_family_catches_a_second_root_at_the_same_height() {
    let challenger = Address([0xC4; 32]);
    for card in cards().into_iter().chain(proof_cards()) {
        let name = variant_name(&card.spec);
        let (mut state, key) = seat(&card);
        state.add_balance(&challenger, 1_000_000);
        let mut evidence = card.golden.clone();
        evidence.submitter = POSTER;
        let submit = ExternalDomainTx::SubmitEvidence(Box::new(evidence.clone()));
        execute_external_domain_tx(&mut state, &door(POSTER), &submit)
            .unwrap_or_else(|e| panic!("{name}: honest evidence is refused: {e}"));
        evidence.submitter = challenger;
        let challenge = ExternalDomainTx::ChallengeContradiction(Box::new(evidence));
        let refused = |state: &AccountState, why: &str| {
            let mut state = state.clone();
            let before = state.settlement.root();
            execute_external_domain_tx(&mut state, &door(challenger), &challenge)
                .expect_err(&format!("{name}: {why}"));
            assert_eq!(state.settlement.root(), before, "{name}: {why}");
        };
        refused(&state, "evidence that agrees is no contradiction");

        let slot = (card.golden.declared_height, card.golden.evidence_version);
        let held = |state: &mut AccountState, change: &dyn Fn(&mut FinalityAttestation)| {
            let registry = &mut state.settlement.external_intake.registry;
            let book = &mut registry.domain_mut(&key).expect("seated").attestations;
            change(book.get_mut(&slot).expect("the golden's slot"));
        };
        held(&mut state, &|att| att.state_root = [0xFA; 32]);
        if MANY_CLAIMS_A_BLOCK.contains(&name) {
            refused(&state, "one block holds both claims");
            held(&mut state, &|att| {
                att.attested_block_hash = Some([0xFB; 32])
            });
        }
        if let SecurityBacking::Work { difficulty_bits } = card
            .spec
            .build(None, None)
            .verify(&card.golden, &card.policy)
            .expect("the golden verifies")
            .security
        {
            refused(&state, "a fork of equal work proves nobody false");
            held(&mut state, &|att| {
                att.security = SecurityBacking::Work {
                    difficulty_bits: difficulty_bits - 1,
                }
            });
        }

        let bond = state.external_bond_escrow[&POSTER];
        let paid = state.get_balance(&challenger);
        execute_external_domain_tx(&mut state, &door(challenger), &challenge)
            .unwrap_or_else(|e| panic!("{name}: the contradiction is not heard: {e}"));
        let slashed = bond
            - state
                .external_bond_escrow
                .get(&POSTER)
                .copied()
                .unwrap_or(0);
        let reward = state.get_balance(&challenger) - paid;
        assert!(slashed > 0 && reward > 0 && reward <= slashed, "{name}");
        let registry = &state.settlement.external_intake.registry;
        let domain = registry.domain(&key).expect("seated");
        assert_eq!(domain.record.state, DomainState::Faulted, "{name}");
        assert!(!domain.attestations.contains_key(&slot), "{name}");
    }
}

/// What the quantum alarm does with each family follows from the schemes its
/// evidence shows: one that shows hashes alone stays, every other leaves the
/// moment the alarm stands and is neither registered, heard nor readmitted
/// under it.
#[test]
fn the_alarm_stops_every_family_that_shows_more_than_hashes() {
    let raise = |state: &mut AccountState| {
        let claim = CanaryClaim {
            commit_height: 1,
            claimer: Address([0x4D; 32]),
            accepted_height: 2,
        };
        state
            .settlement
            .quantum
            .force_solved(CanaryId::EccK1, claim);
    };
    let mut stay = Vec::new();
    for card in cards().into_iter().chain(proof_cards()) {
        let name = variant_name(&card.spec);
        let (mut state, key) = seat(&card);
        let shown = |state: &AccountState| {
            let registry = &state.settlement.external_intake.registry;
            let record = &registry.domain(&key).expect("seated").record;
            (record.state, record.crypto_facts.quantum_class())
        };
        let (_, class) = shown(&state);
        assert!(class.is_some(), "{name}: the seat shows no scheme");
        let hashes_only = class == Some(QuantumClass::Hash);

        let mut fresh = AccountState::new();
        fresh.current_block_unix_secs = card.policy.now;
        fresh.add_balance(&POSTER, 100_000_000);
        for anchor in card.spec.governance_anchors().expect("a pinned spec") {
            let intake = &mut fresh.settlement.external_intake;
            intake.install_pinned_anchor(card.spec.network(), anchor);
        }
        raise(&mut fresh);
        let register = ExternalDomainTx::Register(Box::new(request_for(&card)));
        let answer = execute_external_domain_tx(&mut fresh, &door(POSTER), &register);
        assert_eq!(answer.is_ok(), hashes_only, "{name}: {answer:?}");

        raise(&mut state);
        sweep_while_isolated(&mut state);
        let mut evidence = card.golden.clone();
        evidence.submitter = POSTER;
        let submit = ExternalDomainTx::SubmitEvidence(Box::new(evidence));
        // A refusal is an accepted transaction that writes no attestation.
        let _ = execute_external_domain_tx(&mut state, &door(POSTER), &submit);
        let registry = &state.settlement.external_intake.registry;
        let heard = !registry
            .domain(&key)
            .expect("seated")
            .attestations
            .is_empty();
        assert_eq!(heard, hashes_only, "{name}: evidence under the alarm");
        if hashes_only {
            stay.push(name);
            continue;
        }
        assert_eq!(shown(&state).0, DomainState::QuantumIsolated, "{name}");
        let readmit = ExternalDomainTx::Readmit {
            domain: key,
            reason: "the operator looked".into(),
        };
        execute_external_domain_tx(&mut state, &door(POSTER), &readmit)
            .expect_err("no way back while the alarm stands");
    }
    assert_eq!(stay, HASH_FAMILIES);
}

/// A registration that cannot stand is refused before its evidence is read:
/// the exam costs a verification per probe, and a refused transaction pays
/// nothing.
#[test]
fn a_registration_without_a_seat_never_reaches_the_exam() {
    let card = simplex_bft::tests::card();
    let (mut state, _) = seat(&card);
    let mut request = request_for(&card);
    // A sample the exam would refuse, under a name that is taken, then with
    // a bond too small, then with an anchor governance did not pin.
    request.golden.payload.clear();
    let mut answer = |request: &RegistrationRequest| {
        let register = ExternalDomainTx::Register(Box::new(request.clone()));
        execute_external_domain_tx(&mut state, &door(POSTER), &register)
            .expect_err("no seat")
            .to_string()
    };
    let taken = answer(&request);
    assert!(taken.contains("already registered"), "{taken}");
    request.bond_atoms = 1;
    let small = answer(&request);
    assert!(small.contains("bond"), "{small}");
    request.spec = spec_on(&request.spec, "another");
    let unpinned = answer(&request);
    assert!(unpinned.contains("pinned"), "{unpinned}");
}

/// A registration travels in one transaction with its golden sample inside.
/// The families whose evidence is a validity proof do not fit one, so no
/// public network can seat them until evidence travels in parts.
#[test]
fn only_a_validity_proof_is_too_large_for_the_doors() {
    let fits = |card: &Card| {
        let evidence = ExternalDomainTx::SubmitEvidence(Box::new(card.golden.clone()));
        let spec = bincode::serialized_size(&card.spec).expect("a spec encodes");
        let whole = bincode::serialized_size(&evidence).expect("evidence encodes") + spec;
        whole < MAX_TX_SIZE as u64
    };
    for card in cards() {
        assert!(fits(&card), "{}", variant_name(&card.spec));
    }
    for card in proof_cards() {
        assert!(!fits(&card), "{}", variant_name(&card.spec));
    }
}

/// Two thirds and one third are worked out in `consensus::quorum_math`, whose
/// boundaries are proved for every input, and nowhere in a family. The rows
/// are the places that mean something else by a three.
#[test]
fn no_family_does_its_own_quorum_arithmetic() {
    const OTHER_THREES: [(&str, usize); 5] = [
        // The sync-committee rule of the Ethereum spec, at least two thirds
        // of a constant 512.
        ("ethereum.rs", 1),
        // Reports whether a third of the committee was slashed.
        ("da_sampling.rs", 1),
        ("dag_bft.rs", 1),
        // The trusting period, two thirds of the unbonding time.
        ("tendermint.rs", 1),
        // Where the probes cut a payload.
        ("spec.rs", 1),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/cross_domain/external");
    let mut found = std::collections::BTreeMap::new();
    for file in std::fs::read_dir(dir).expect("the adapter folder") {
        let path = file.expect("a folder entry").path();
        let name = path
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        if !path.extension().is_some_and(|e| e == "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("a source file");
        let live = text
            .split("#[cfg(test)]\nmod ")
            .next()
            .expect("the live half")
            .split("#[cfg(test)]\npub(crate) mod ")
            .next()
            .expect("the live half");
        let count = live
            .lines()
            .map(|line| line.split("//").next().unwrap_or(line))
            .filter(|line| {
                ["_mul(3)", "/ 3", "_div(3)", "* 3"].iter().any(|three| {
                    // `* 32` counts hash bytes.
                    line.match_indices(three)
                        .any(|(at, _)| !line[at + three.len()..].starts_with('2'))
                })
            })
            .count();
        if count > 0 {
            found.insert(name, count);
        }
    }
    let expected = OTHER_THREES
        .iter()
        .map(|(name, count)| ((*name).to_string(), *count))
        .collect();
    assert_eq!(found, expected);
}

/// A closed family answers nothing in a production build: not with a pin, not
/// without one, not to noise.
#[test]
fn a_closed_family_attests_nothing() {
    for spec in every_variant_unpinned() {
        let name = variant_name(&spec);
        if !CLOSED_FAMILIES.contains(&name) {
            continue;
        }
        let adapter = spec.build(Some(IntakeState::production_bls()), None);
        let descriptor = adapter.descriptor();
        for payload in [vec![], vec![0u8; 512], vec![0xFF; 512]] {
            for version in descriptor.accepted_evidence_versions.iter().copied() {
                let evidence = RawConsensusEvidence {
                    adapter: descriptor.id,
                    evidence_version: version,
                    network: spec.network().to_string(),
                    payload: payload.clone(),
                    declared_height: 1,
                    declared_root: [1u8; 32],
                    submitter: Address::from([0x11; 32]),
                };
                let policy = VerificationPolicy::strict(1);
                assert!(adapter.verify(&evidence, &policy).is_err(), "{name}");
                assert_eq!(adapter.attested_parent(&evidence), None, "{name}");
            }
        }
        assert!(
            !admit_observed(adapter.as_ref(), &VerificationPolicy::strict(1))
                .0
                .admitted
        );
    }
}

/// The bonded registrant of every seated card.
const POSTER: Address = Address([0xA7; 32]);

fn request_for(card: &Card) -> RegistrationRequest {
    let economics = IntakeState::conservative_economics(1_000);
    let mut golden = card.golden.clone();
    golden.submitter = POSTER;
    RegistrationRequest {
        spec: card.spec.clone(),
        policy: card.policy.clone(),
        economics,
        versions: VersionPolicy::single(golden.adapter, golden.evidence_version, 0),
        golden,
        bond_atoms: economics.required_bond_atoms(),
        poster: POSTER,
    }
}

/// The family of `card`, registered by its poster's transaction under an
/// anchor governance pinned. Returns the hub state and the domain's key.
pub(crate) fn seat(card: &Card) -> (AccountState, DomainKey) {
    let name = variant_name(&card.spec);
    let mut state = AccountState::new();
    state.current_block_unix_secs = card.policy.now;
    state.add_balance(&POSTER, 100_000_000);
    let key = DomainKey::from_parts(&card.golden.adapter, card.spec.network());
    let ctx = door(POSTER);
    let register = ExternalDomainTx::Register(Box::new(request_for(card)));
    let unpinned = execute_external_domain_tx(&mut state, &ctx, &register);
    assert!(
        unpinned.is_err(),
        "{name}: the registrant chose its own trust anchor"
    );
    for anchor in card.spec.governance_anchors().expect("a pinned spec") {
        state
            .settlement
            .external_intake
            .install_pinned_anchor(card.spec.network(), anchor);
    }
    execute_external_domain_tx(&mut state, &ctx, &register)
        .unwrap_or_else(|e| panic!("{name}: the registration is refused: {e}"));
    let record = &state
        .settlement
        .external_intake
        .registry
        .domain(&key)
        .unwrap_or_else(|| panic!("{name}: registered under another key"))
        .record;
    assert_eq!(record.state, DomainState::Admitted, "{name}");
    (state, key)
}

fn door(sender: Address) -> ExternalDomainTxContext {
    ExternalDomainTxContext {
        sender,
        chain_id: Network::Testnet.chain_id().value(),
        fee: 10,
        bls: IntakeState::production_bls,
    }
}

/// What a fault proof does to the domain under `key`: the offence the
/// registry writes down, or the refusal.
fn judged(
    intake: &IntakeState,
    key: &DomainKey,
    proof: ObjectiveFaultProof,
    now_secs: u64,
) -> Result<String, String> {
    let challenger = Address::from([0xC7u8; 32]);
    let mut state = AccountState::new();
    state.settlement.external_intake = intake.clone();
    state.current_block_unix_secs = now_secs;
    state.add_balance(&challenger, 1_000_000);
    let ctx = door(challenger);
    let tx = ExternalDomainTx::SubmitFaultProof {
        domain: *key,
        proof,
    };
    execute_external_domain_tx(&mut state, &ctx, &tx).map_err(|e| e.to_string())?;
    let record = &state
        .settlement
        .external_intake
        .registry
        .domain(key)
        .expect("a judged domain stays registered")
        .record;
    assert_eq!(record.state, DomainState::Faulted);
    Ok(record
        .history
        .last()
        .expect("a fault is written")
        .reason
        .clone())
}

/// A genuine fault proof against a serving domain convicts one offender of
/// one offence on one network: the same proof says nothing about the domain
/// on its twin network, and a changed byte is refused or convicts the same
/// offender of the same offence, so whoever carries a proof cannot choose
/// whom it blames and cannot spend one offence twice.
pub(crate) fn fault_exam(
    intake: &IntakeState,
    key: &DomainKey,
    proof: &ObjectiveFaultProof,
    now_secs: u64,
) {
    let offence = judged(intake, key, proof.clone(), now_secs).expect("the genuine proof convicts");

    let mut twin = intake.clone();
    let entry = twin.entries.get_mut(key).expect("the domain is registered");
    let name = variant_name(&entry.spec);
    entry.spec = spec_on(&entry.spec, &format!("{}-twin", entry.spec.network()));
    // A CometBFT chain is named by its chain id, whatever label the hub uses.
    if let AdapterSpec::TendermintCommit { chain_id, .. } = &mut entry.spec {
        chain_id.push_str("-twin");
    }
    let elsewhere = judged(&twin, key, proof.clone(), now_secs);
    assert!(
        elsewhere.is_err(),
        "{name}: a fault of one network convicts its twin: {elsewhere:?}"
    );

    let bytes = bincode::serialize(proof).expect("a proof encodes");
    let mut findings = Vec::new();
    for at in spread(bytes.len(), 1_200) {
        for bit in [0x01u8, 0x80] {
            let mut changed = bytes.clone();
            changed[at] ^= bit;
            let Ok(changed) = decode_bounded_bincode::<ObjectiveFaultProof>(&changed, MAX_TX_SIZE)
            else {
                continue;
            };
            match judged(intake, key, changed, now_secs) {
                Err(_) => {}
                // The amount behind the parenthesis is what this copy of the
                // proof shows; the offence is what is judged once.
                Ok(same) if same.split(" (").next() == offence.split(" (").next() => {}
                Ok(other) => findings.push(format!("byte {at}: {other}")),
            }
        }
    }
    assert!(
        findings.is_empty(),
        "{name}: {offence} became {findings:#?}"
    );
}
