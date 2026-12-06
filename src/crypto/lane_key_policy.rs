//! The key types each lane of locked dual finality announces on mainnet.
//!
//! WIRING: unwired - the lane registration door of the node lands when the
//! two lanes become the live finality path (docs/pq/LDF_DESIGN.md section 18);
//! the rule is fixed here first and pinned by this file's test.

use crate::crypto::mainnet_policy::MainnetKeyPolicyViolation;
use crate::crypto::scheme::SchemeId;
use crate::ldf::work_lane::Lane;

/// The key types a mainnet validator of `lane` announces: a BLS key and a
/// BPQS-2 key of the validator profile on the signing lane, an LMS key on the
/// work lane, and nothing else. No lattice key is part of finality.
///
/// # Errors
///
/// [`MainnetKeyPolicyViolation::LaneKeyMissing`] or
/// [`MainnetKeyPolicyViolation::LaneKeyForeign`].
///
/// WIRING: the lane registration door of the node; see the module note.
pub fn check_mainnet_lane_keys(
    lane: Lane,
    announced: &[SchemeId],
) -> Result<(), MainnetKeyPolicyViolation> {
    let required: &[SchemeId] = match lane {
        Lane::Signing => &[SchemeId::BLS12381_MINSIG, SchemeId::BPQS2_L5_H24],
        Lane::Work => &[SchemeId::LMS_SHA256_M32_H20_W8],
    };
    if announced.iter().any(|scheme| !required.contains(scheme)) {
        return Err(MainnetKeyPolicyViolation::LaneKeyForeign);
    }
    if required.iter().any(|scheme| !announced.contains(scheme)) {
        return Err(MainnetKeyPolicyViolation::LaneKeyMissing);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_lane_announces_its_own_key_types_and_no_lattice_key() {
        let signing = [SchemeId::BLS12381_MINSIG, SchemeId::BPQS2_L5_H24];
        assert!(check_mainnet_lane_keys(Lane::Signing, &signing).is_ok());
        assert!(check_mainnet_lane_keys(Lane::Work, &[SchemeId::LMS_SHA256_M32_H20_W8]).is_ok());
        assert_eq!(
            check_mainnet_lane_keys(Lane::Signing, &[SchemeId::BLS12381_MINSIG]),
            Err(MainnetKeyPolicyViolation::LaneKeyMissing)
        );
        assert_eq!(
            check_mainnet_lane_keys(
                Lane::Signing,
                &[
                    SchemeId::BLS12381_MINSIG,
                    SchemeId::BPQS2_L5_H24,
                    SchemeId::ML_DSA_65
                ]
            ),
            Err(MainnetKeyPolicyViolation::LaneKeyForeign)
        );
        assert_eq!(
            check_mainnet_lane_keys(Lane::Work, &signing),
            Err(MainnetKeyPolicyViolation::LaneKeyForeign)
        );
        assert_eq!(
            check_mainnet_lane_keys(Lane::Work, &[]),
            Err(MainnetKeyPolicyViolation::LaneKeyMissing)
        );
    }
}
