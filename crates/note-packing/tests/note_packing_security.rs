use budlum_note_packing::{CommitmentHash, Digest4, HashTaggedCommitment};

#[test]
fn poseidon_all_zero_digest4_is_rejected() {
    let zero_d4 = Digest4::try_new([0, 0, 0, 0]).expect("canonical field limbs");
    assert_eq!(
        HashTaggedCommitment::from_poseidon_digest4(zero_d4),
        None,
        "all-zero Digest4 must be rejected by HashTaggedCommitment"
    );
}

#[test]
fn all_zero_wire_commitments_are_rejected_under_every_hash() {
    for hash in [
        CommitmentHash::PoseidonG12V1,
        CommitmentHash::Sha3_256V1,
        CommitmentHash::Blake3_256V1,
    ] {
        let mut raw = [0u8; 33];
        raw[0] = hash.as_byte();
        assert_eq!(
            HashTaggedCommitment::decode(&raw),
            None,
            "all-zero commitment under {hash:?} must fail decode"
        );
    }
}

#[test]
fn v1_64bit_zero_padded_commitments_are_rejected_for_sha3_and_blake3() {
    for hash in [CommitmentHash::Sha3_256V1, CommitmentHash::Blake3_256V1] {
        let mut truncated = [0u8; 33];
        truncated[0] = hash.as_byte();
        truncated[1..9].copy_from_slice(&42u64.to_le_bytes());
        assert_eq!(
            HashTaggedCommitment::decode(&truncated),
            None,
            "64-bit zero-padded digest under {hash:?} must fail decode"
        );
    }
}

#[test]
fn a_64bit_commitment_in_any_lane_is_refused_under_every_hash() {
    for lane in 0..4usize {
        let mut limbs = [0u64; 4];
        limbs[lane] = 0xDEAD_BEEF_CAFE_0001;
        let d4 = Digest4::try_new(limbs).expect("canonical field limbs");
        assert!(d4.is_single_limb_truncated(), "lane {lane}");
        assert_eq!(HashTaggedCommitment::from_poseidon_digest4(d4), None);
        for hash in [
            CommitmentHash::PoseidonG12V1,
            CommitmentHash::Sha3_256V1,
            CommitmentHash::Blake3_256V1,
        ] {
            let mut raw = [0u8; 33];
            raw[0] = hash.as_byte();
            let start = 1 + lane * 8;
            raw[start..start + 8].copy_from_slice(&0xDEAD_BEEF_CAFE_0001u64.to_le_bytes());
            assert_eq!(
                HashTaggedCommitment::decode(&raw),
                None,
                "lane {lane} under {hash:?}"
            );
        }
    }
}
