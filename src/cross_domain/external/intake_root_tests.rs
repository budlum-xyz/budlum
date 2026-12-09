use super::*;
use crate::cross_domain::external::intake::tests::accepted_intake;

#[test]
fn an_accepted_attestation_opens_against_the_intake_root() {
    let (state, key, attestation) = accepted_intake();
    let root = state.state_digest().expect("the intake encodes");
    let proof = state
        .prove_acceptance(&key, attestation.height, attestation.evidence_version)
        .expect("the intake encodes")
        .expect("the accepted attestation has a leaf");
    assert_eq!(proof.attestation, attestation);
    proof
        .verify(&root)
        .expect("the proof rebuilds the root the header carries");
}

#[test]
fn an_attestation_never_accepted_has_no_proof() {
    let (state, key, attestation) = accepted_intake();
    assert_eq!(
        state
            .prove_acceptance(&key, attestation.height + 1, attestation.evidence_version)
            .expect("the intake encodes"),
        None
    );
    assert_eq!(
        state
            .prove_acceptance(&DomainKey([0x5a; 32]), attestation.height, 0)
            .expect("the intake encodes"),
        None
    );
}

#[test]
fn a_proof_carrying_another_state_root_is_refused() {
    let (state, key, attestation) = accepted_intake();
    let root = state.state_digest().expect("the intake encodes");
    let mut proof = state
        .prove_acceptance(&key, attestation.height, attestation.evidence_version)
        .expect("the intake encodes")
        .expect("the accepted attestation has a leaf");
    proof.attestation.state_root[0] ^= 1;
    assert!(proof.verify(&root).is_err());
}

#[test]
fn a_proof_moved_to_another_height_or_version_is_refused() {
    let (state, key, attestation) = accepted_intake();
    let root = state.state_digest().expect("the intake encodes");
    let honest = state
        .prove_acceptance(&key, attestation.height, attestation.evidence_version)
        .expect("the intake encodes")
        .expect("the accepted attestation has a leaf");

    let mut moved = honest.clone();
    moved.attestation.height += 1;
    assert!(moved.verify(&root).is_err());

    let mut renamed = honest.clone();
    renamed.evidence_version += 1;
    assert!(
        renamed.verify(&root).is_err(),
        "a version the attestation does not carry is refused"
    );

    let mut other_domain = honest;
    other_domain.attestation.domain = DomainKey([0x5a; 32]);
    assert!(other_domain.verify(&root).is_err());
}

#[test]
fn a_proof_with_a_shifted_index_or_count_is_refused() {
    let (state, key, attestation) = accepted_intake();
    let root = state.state_digest().expect("the intake encodes");
    let honest = state
        .prove_acceptance(&key, attestation.height, attestation.evidence_version)
        .expect("the intake encodes")
        .expect("the accepted attestation has a leaf");

    let mut shifted = honest.clone();
    shifted.index ^= 1;
    assert!(shifted.verify(&root).is_err());

    let mut recounted = honest.clone();
    recounted.leaf_count += 1;
    assert!(recounted.verify(&root).is_err());

    let mut outside = honest;
    outside.index = outside.leaf_count;
    assert!(outside.verify(&root).is_err());
}

#[test]
fn a_proof_against_another_intake_is_refused() {
    let (state, key, attestation) = accepted_intake();
    let proof = state
        .prove_acceptance(&key, attestation.height, attestation.evidence_version)
        .expect("the intake encodes")
        .expect("the accepted attestation has a leaf");
    let empty = IntakeState::new()
        .state_digest()
        .expect("the empty intake encodes");
    assert!(proof.verify(&empty).is_err());
}

/// The tree covers the whole intake: a change to a per-domain field, to the
/// rest leaf, or to one attestation each moves the root.
#[test]
fn every_part_of_the_intake_moves_the_root() {
    let (state, key, attestation) = accepted_intake();
    let root = state.state_digest().expect("the intake encodes");

    let mut height_moved = state.clone();
    height_moved
        .registry
        .set_height(height_moved.registry.height() + 1);
    assert_ne!(height_moved.state_digest().unwrap(), root);

    let mut entry_moved = state.clone();
    entry_moved
        .entries
        .get_mut(&key)
        .expect("the domain has an entry")
        .registrant = crate::core::address::Address([7u8; 32]);
    assert_ne!(entry_moved.state_digest().unwrap(), root);

    let mut record_moved = state.clone();
    record_moved
        .registry
        .domain_mut(&key)
        .expect("the domain is registered")
        .record
        .attestations_refused += 1;
    assert_ne!(record_moved.state_digest().unwrap(), root);

    let mut attestation_moved = state.clone();
    attestation_moved
        .registry
        .domain_mut(&key)
        .expect("the domain is registered")
        .attestations
        .get_mut(&(attestation.height, attestation.evidence_version))
        .expect("the attestation is held")
        .finalized_at += 1;
    assert_ne!(attestation_moved.state_digest().unwrap(), root);

    let mut pin_moved = state;
    pin_moved.pinned_bitcoin_timestamps.insert(
        "regtest".to_string(),
        crate::cross_domain::external::bitcoin_spv::PinnedBitcoinTimestamps {
            epoch_start_timestamp: 1,
            prior_timestamps: [1; crate::cross_domain::external::bitcoin_spv::MTP_WINDOW_LEN],
        },
    );
    assert_ne!(pin_moved.state_digest().unwrap(), root);
}

/// Leaves are keyed and sorted: the rest leaf first, then one leaf per
/// domain, then one per acceptance, each kind in key order.
#[test]
fn leaves_are_in_key_order_with_one_leaf_per_acceptance() {
    let (state, key, attestation) = accepted_intake();
    let leaves = state.root_leaves().expect("the intake encodes");
    let keys: Vec<IntakeLeafKey> = leaves.iter().map(|(k, _)| *k).collect();
    assert_eq!(
        keys,
        vec![
            IntakeLeafKey::Rest,
            IntakeLeafKey::Domain(key),
            IntakeLeafKey::Acceptance {
                domain: key,
                height: attestation.height,
                evidence_version: attestation.evidence_version,
            },
        ]
    );
    let bytes: Vec<Vec<u8>> = keys.iter().map(IntakeLeafKey::to_bytes).collect();
    let mut sorted = bytes.clone();
    sorted.sort();
    assert_eq!(bytes, sorted, "the derived order is the key byte order");
}
