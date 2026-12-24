//! One exam for every external adapter family.
//!
//! Each family's own tests hold the rules only that family has (its
//! thresholds, its fault proofs, its rotations). The questions here are the
//! ones every family owes an answer to, asked of all of them by one body, so
//! a new family cannot be added without sitting the exam and an old one
//! cannot quietly stop passing it.

use crate::core::address::Address;
use crate::cross_domain::external::intake::variant_table::{
    every_variant_unpinned, variant_name, VARIANT_NAMES,
};
use crate::cross_domain::external::intake::{AdapterSpec, IntakeState};
use crate::cross_domain::external::selftest::{admit_observed, ProbeOutcome};
use crate::cross_domain::external::spec::{
    AdapterError, DomainKey, ExternalFinalityAdapter, FinalityAttestation, RawConsensusEvidence,
    SecurityBacking, VerificationPolicy,
};
use crate::cross_domain::external::{
    aptos_jolteon_bft, auxpow_pop, babylon_eots, based_preconf, bitcoin_spv, bitvm_covenant,
    casper_ffg, chain_key_ni_dkg, da_sampling, dag_bft, ghostdag, heterogeneous_multiprover,
    hotstuff, mina_recursive, mysticeti_dag, near_doomslug, nipopow, ouroboros_mithril,
    pospace_vdf, restaking_avs, simplex_bft, solana_tower_bft, stark_validity_rollup, stellar_fba,
    tendermint, ton_catchain,
};
use crate::crypto::facts::CryptoFacts;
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
