//! What a quantum alarm changes.
//!
//! WIRING: wired - the `CanaryReveal` arm of the executor
//! (`src/execution/executor.rs`) calls [`apply_to_state`] in the block that
//! accepts the proof, and [`sweep_while_isolated`] behind every accepted
//! settlement and external-domain transaction; `Blockchain::handle_finality_cert`
//! (`src/chain/blockchain.rs`) reads [`bls_required_for_finality`];
//! `AccountState::register_relayed_cross_domain_message` reads
//! [`classical_intake`]; the lift of an alarm (`AccountState`) calls
//! `sync_foreign_lane`. Rules are pinned by this file's tests.
//!
//! The levels, from the alarm of `quantum_canary` (`BUDLUM.md`, "Canaries"):
//!
//! | Level | Effect |
//! |---|---|
//! | Watch | a classical-class message waits `CLASSICAL_MESSAGE_WAIT_BLOCKS`; the RPC warns |
//! | Restrict | a classical-class message is no longer taken; account sessions are suspended; the stamp (aggregation) is off; no new classical key registers and no foreign account binds; the lane of foreign accounts takes only moves to a post-quantum account |
//! | Isolate | `ED25519` and `BLS12381_MINSIG` go `Disabled` (the classical leg is a dead leg); classical native domains freeze, classical external domains isolate (an heir resting on BLS loses its eligibility); the BLS half leaves finality; a V4 transaction is refused; the lane of foreign accounts takes only adoptions |
//!
//! A broken signature family is separate from the level: its canary takes
//! the family's rows along the status ladder to `Disabled` in the same
//! block. The dead-leg rule then skips that leg of every account policy,
//! and the lanes move to their standby keys at the next checkpoint:
//!
//! | Canary | Closes | Effect |
//! |---|---|---|
//! | `C-LAT-87` | `ML_DSA_87` | the lattice leg dies; the stamp turns off |
//! | `C-SLH-256S` | `SLH_DSA_SHAKE_256S` | the root dies; the recovery lock becomes usable |
//! | `C-BUDL2` | every BUDL-2 row | lane A moves to its LMS standby; the device leg dies and `LMS_SHA256_W8_DEVICE` opens |
//! | `C-LMS-SHA256` | `LMS_SHA256_W8`, `LMS_SHA256` | lane B moves to its BUDL-2 standby |
//! | `C-ZK` | aggregation | the stamp turns off; the scheme registry does not change |

use super::quantum_canary::{AlarmKind, AlarmLevel, QuantumAlarmState};
use crate::core::account::AccountState;
use crate::crypto::scheme::{SchemeId, SchemeStatus};

/// Blocks a classical-class message waits at Watch: seven days of one-second
/// blocks, and longer in days on a chain with a longer slot (three weeks at
/// three seconds).
pub(crate) const CLASSICAL_MESSAGE_WAIT_BLOCKS: u64 = 7 * 24 * 60 * 60;

/// What the message door does with a classical-class message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassicalIntake {
    /// No alarm: taken as before.
    Open,
    /// Watch: taken only after this many blocks past its source height.
    Wait(u64),
    /// Restrict and above: not taken.
    Stopped,
}

/// The class-dependent intake rule of the message door.
#[must_use]
pub fn classical_intake(alarm: &QuantumAlarmState) -> ClassicalIntake {
    match alarm.level() {
        AlarmLevel::Clear => ClassicalIntake::Open,
        AlarmLevel::Watch => ClassicalIntake::Wait(CLASSICAL_MESSAGE_WAIT_BLOCKS),
        AlarmLevel::Restrict | AlarmLevel::Isolate => ClassicalIntake::Stopped,
    }
}

/// Whether finality still needs the BLS aggregate next to the two lanes'
/// hash signatures. At Isolate the BLS half drops out and the hash
/// signatures of both lanes alone carry the LDF certificate.
#[must_use]
pub fn bls_required_for_finality(alarm: &QuantumAlarmState) -> bool {
    alarm.level() < AlarmLevel::Isolate
}

/// Every BUDL-2 row: what the BUDL-2 canary closes.
pub(crate) const BUDL2_ROWS: [SchemeId; 7] = [
    SchemeId::BUDL2_L5_W8,
    SchemeId::BUDL2_L5_DEVICE_W8,
    SchemeId::BUDL2_L3_DEVICE_W8,
    SchemeId::BUDL2_L5,
    SchemeId::BUDL2_L5_DEVICE,
    SchemeId::BUDL2_L3,
    SchemeId::BUDL2_TEST,
];

/// The LMS rows: what the LMS canary closes.
const LMS_ROWS: [SchemeId; 3] = [
    SchemeId::LMS_SHA256_W8,
    SchemeId::LMS_SHA256,
    SchemeId::LMS_SHA256_W8_DEVICE,
];

/// The signature schemes the alarm takes with it: a broken family's rows,
/// and at Isolate the classical curves.
#[must_use]
pub(crate) fn dropped_schemes(alarm: &QuantumAlarmState) -> Vec<SchemeId> {
    let mut schemes = Vec::new();
    if alarm.has(AlarmKind::LatticeBreak) {
        schemes.push(SchemeId::ML_DSA_87);
    }
    if alarm.has(AlarmKind::HashSigBreak) {
        schemes.push(SchemeId::SLH_DSA_SHAKE_256S);
    }
    if alarm.has(AlarmKind::Budl2Break) {
        schemes.extend(BUDL2_ROWS);
    }
    if alarm.has(AlarmKind::LmsBreak) {
        schemes.extend(LMS_ROWS);
    }
    if alarm.level() >= AlarmLevel::Isolate {
        schemes.push(SchemeId::ED25519);
        schemes.push(SchemeId::BLS12381_MINSIG);
    }
    schemes
}

/// The one activation a canary takes: a BUDL-2 break opens the LMS device
/// row, so devices can register a SHA-256 key, unless LMS is broken too.
#[must_use]
fn activated_schemes(alarm: &QuantumAlarmState) -> Vec<SchemeId> {
    if alarm.has(AlarmKind::Budl2Break) && !alarm.has(AlarmKind::LmsBreak) {
        vec![SchemeId::LMS_SHA256_W8_DEVICE]
    } else {
        Vec::new()
    }
}

/// Whether the stamp (the aggregation layer) is closed: the proof system or
/// the lattice leg it proves is broken, or the alarm stands at Restrict or
/// above. While closed, `AggMode` counts as `Off`.
#[must_use]
pub fn stamp_closed(alarm: &QuantumAlarmState) -> bool {
    alarm.has(AlarmKind::ProofSoundness)
        || alarm.has(AlarmKind::LatticeBreak)
        || alarm.level() >= AlarmLevel::Restrict
}

/// Whether a new key of `scheme` may register: not for a classical curve at
/// Restrict or above, and not for a scheme the alarm drops.
#[must_use]
pub fn registration_open(alarm: &QuantumAlarmState, scheme: SchemeId) -> bool {
    let classical = scheme == SchemeId::ED25519 || scheme == SchemeId::BLS12381_MINSIG;
    if classical && alarm.level() >= AlarmLevel::Restrict {
        return false;
    }
    !dropped_schemes(alarm).contains(&scheme)
}

/// What [`apply_to_state`] changed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AlarmEffectReport {
    /// Schemes moved to `Disabled`.
    pub schemes_disabled: Vec<SchemeId>,
    /// Schemes the alarm opened.
    pub schemes_activated: Vec<SchemeId>,
    /// Native domains frozen.
    pub domains_frozen: Vec<u32>,
    /// External domains isolated.
    pub external_isolated: usize,
}

/// Apply the effects of the alarm the state is in, idempotently. A scheme that
/// is `Active` or `Deprecated` takes the ladder to `Disabled` (one rung at a
/// time, source `CanaryAlarm`); a `Reserved` scheme is left alone, because
/// moving it would activate it. At Isolate the classical native domains freeze
/// and the classical external domains isolate.
pub fn apply_to_state(state: &mut AccountState) -> AlarmEffectReport {
    let mut report = AlarmEffectReport::default();
    let (schemes, opened, isolate) = {
        let alarm = state.settlement.quantum.alarm();
        (
            dropped_schemes(alarm),
            activated_schemes(alarm),
            alarm.level() >= AlarmLevel::Isolate,
        )
    };
    for scheme in schemes {
        let mut moved = false;
        while let Some(status) = state.scheme_registry.scheme_status(scheme) {
            if !matches!(status, SchemeStatus::Active | SchemeStatus::Deprecated) {
                break;
            }
            let Some(next) = status.next() else {
                break;
            };
            if state.scheme_transition_from_alarm(scheme, next).is_err() {
                break;
            }
            moved = true;
        }
        if moved {
            report.schemes_disabled.push(scheme);
        }
    }
    // The spare opens behind the break: the registry takes this activation
    // only once a row it replaces is closed.
    for scheme in opened {
        if state.scheme_registry.scheme_status(scheme) == Some(SchemeStatus::Reserved)
            && state
                .scheme_transition_from_alarm(scheme, SchemeStatus::Active)
                .is_ok()
        {
            report.schemes_activated.push(scheme);
        }
    }
    if isolate {
        report.domains_frozen = freeze_classical_domains(state);
        report.external_isolated = state
            .settlement
            .external_intake
            .registry
            .isolate_classical_domains();
    }
    sync_foreign_lane(state);
    report
}

/// Put the lane of foreign (classical) accounts at the level of the alarm:
/// from Restrict on it takes only moves to a post-quantum account, at Isolate
/// only an adoption. Runs wherever the level changes, up and down.
pub(crate) fn sync_foreign_lane(state: &mut AccountState) {
    state.execution_state.foreign_lane.quantum_alert_level =
        state.settlement.quantum.alarm().level().into();
}

/// Freeze the active classical domains, and suspend the relayer intents on
/// them from this block as every other freeze does: a solver cannot deliver
/// to a domain the alarm closed and must not pay for that.
fn freeze_classical_domains(state: &mut AccountState) -> Vec<crate::domain::types::DomainId> {
    let frozen = state.settlement.domains.freeze_classical_domains();
    for id in &frozen {
        state
            .settlement
            .relayer_policy
            .record_domain_freeze(*id, state.current_block_height);
    }
    frozen
}

/// Re-apply the Isolate sweep behind an accepted transaction.
///
/// [`apply_to_state`] runs once, in the block the alarm reaches Isolate. A
/// domain can still come to deserve isolation afterwards: evidence accepted
/// under the alarm shows a classical scheme, or a record changes. The
/// executor calls this behind every accepted settlement and external-domain
/// transaction while the alarm stands at Isolate. It moves nothing on a
/// registry the sweep has already been applied to, and nothing at all below
/// Isolate.
pub fn sweep_while_isolated(state: &mut AccountState) -> AlarmEffectReport {
    let mut report = AlarmEffectReport::default();
    if state.settlement.quantum.alarm().level() < AlarmLevel::Isolate {
        return report;
    }
    report.domains_frozen = freeze_classical_domains(state);
    report.external_isolated = state
        .settlement
        .external_intake
        .registry
        .isolate_classical_domains();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::quantum_canary::{CanaryBook, CanaryClaim, CanaryId};

    fn alarm_with(ids: &[CanaryId]) -> QuantumAlarmState {
        let mut book = CanaryBook::new();
        for id in ids {
            book.force_solved(
                *id,
                CanaryClaim {
                    commit_height: 1,
                    claimer: crate::core::address::Address([1; 32]),
                    accepted_height: 2,
                },
            );
        }
        book.alarm().clone()
    }

    #[test]
    fn the_levels_set_the_intake_and_bls_rules() {
        let clear = alarm_with(&[]);
        assert_eq!(classical_intake(&clear), ClassicalIntake::Open);
        assert!(bls_required_for_finality(&clear));

        let watch = alarm_with(&[CanaryId::Ecc192]);
        assert_eq!(
            classical_intake(&watch),
            ClassicalIntake::Wait(CLASSICAL_MESSAGE_WAIT_BLOCKS)
        );
        assert!(bls_required_for_finality(&watch));

        let restrict = alarm_with(&[CanaryId::Ecc224]);
        assert_eq!(classical_intake(&restrict), ClassicalIntake::Stopped);
        assert!(bls_required_for_finality(&restrict));

        let isolate = alarm_with(&[CanaryId::EccK1]);
        assert_eq!(classical_intake(&isolate), ClassicalIntake::Stopped);
        assert!(!bls_required_for_finality(&isolate));
    }

    #[test]
    fn a_broken_family_drops_its_schemes_and_a_curve_does_not() {
        // A curve below Isolate drops nothing; at Isolate it drops the
        // classical curves themselves.
        assert!(dropped_schemes(&alarm_with(&[CanaryId::Ecc224])).is_empty());
        assert_eq!(
            dropped_schemes(&alarm_with(&[CanaryId::EccK1])),
            vec![SchemeId::ED25519, SchemeId::BLS12381_MINSIG]
        );
        assert_eq!(
            dropped_schemes(&alarm_with(&[CanaryId::Lat87])),
            vec![SchemeId::ML_DSA_87]
        );
        assert_eq!(
            dropped_schemes(&alarm_with(&[CanaryId::Slh256s])),
            vec![SchemeId::SLH_DSA_SHAKE_256S]
        );
        assert!(dropped_schemes(&alarm_with(&[CanaryId::HashSha3])).is_empty());
    }

    fn state_with_alarm(ids: &[CanaryId]) -> AccountState {
        let mut state = AccountState::new();
        for id in ids {
            state.settlement.quantum.force_solved(
                *id,
                CanaryClaim {
                    commit_height: 1,
                    claimer: crate::core::address::Address([1; 32]),
                    accepted_height: 2,
                },
            );
        }
        state
    }

    fn register_domain(state: &mut AccountState, id: u32, bls: bool) {
        use crate::crypto::facts::{CryptoFacts, ObservedScheme};
        use crate::domain::types::ConsensusKind;
        state
            .settlement
            .domains
            .register(crate::domain::default_domain(
                id,
                ConsensusKind::PoS,
                1338,
                "pos",
                0,
            ))
            .expect("domain registers");
        let mut facts = CryptoFacts::new();
        facts.record(ObservedScheme::Scheme(if bls {
            SchemeId::BLS12381_MINSIG
        } else {
            SchemeId::LMS_SHA256
        }));
        state.settlement.domains.record_observed(id, &facts);
    }

    /// Watch and Restrict change no state by themselves: they act at the doors.
    #[test]
    fn watch_and_restrict_leave_domains_and_schemes_alone() {
        for ids in [&[CanaryId::Ecc192][..], &[CanaryId::Ecc224][..]] {
            let mut state = state_with_alarm(ids);
            register_domain(&mut state, 1, true);
            let before = state.scheme_registry.clone();
            assert_eq!(apply_to_state(&mut state), AlarmEffectReport::default());
            assert_eq!(state.scheme_registry, before);
            assert_eq!(
                state.settlement.domains.get(1).map(|d| d.status),
                Some(crate::domain::types::DomainStatus::Active)
            );
        }
    }

    /// The lane of classical foreign accounts closes with the alarm and opens
    /// again with its lift. Nothing raised it before: the lane stayed open
    /// while a curve its accounts sign with had fallen.
    #[test]
    fn the_foreign_lane_follows_the_alarm_up_and_down() {
        use crate::execution::coordinator::foreign::QuantumAlertLevel;
        let lane = |state: &AccountState| state.execution_state.foreign_lane.quantum_alert_level;
        for (ids, level) in [
            (&[][..], QuantumAlertLevel::Level0Open),
            (&[CanaryId::Ecc192][..], QuantumAlertLevel::Level1Advisory),
            (&[CanaryId::Ecc224][..], QuantumAlertLevel::Level2Restricted),
            (&[CanaryId::EccK1][..], QuantumAlertLevel::Level3Isolated),
        ] {
            let mut state = state_with_alarm(ids);
            apply_to_state(&mut state);
            assert_eq!(lane(&state), level);
        }
        let mut state = state_with_alarm(&[CanaryId::EccK1]);
        apply_to_state(&mut state);
        state.lift_quantum_alarm(AlarmLevel::Watch.code()).unwrap();
        assert_eq!(lane(&state), QuantumAlertLevel::Level1Advisory);
    }

    /// Isolate freezes the classical native domain and leaves the hash-signed one.
    #[test]
    fn isolate_freezes_classical_domains_only() {
        let mut state = state_with_alarm(&[CanaryId::EccK1]);
        register_domain(&mut state, 1, true);
        register_domain(&mut state, 2, false);
        let report = apply_to_state(&mut state);
        assert_eq!(report.domains_frozen, vec![1]);
        assert_eq!(
            state.settlement.domains.get(1).map(|d| d.status),
            Some(crate::domain::types::DomainStatus::Frozen)
        );
        assert_eq!(
            state.settlement.domains.get(2).map(|d| d.status),
            Some(crate::domain::types::DomainStatus::Active)
        );
        // The freeze suspends the relayer intents on the domain, as every
        // other freeze does.
        let suspended = &state.settlement.relayer_policy.frozen_domains;
        assert_eq!(suspended.keys().copied().collect::<Vec<_>>(), [1]);
        // Idempotent: a second pass moves nothing.
        assert_eq!(apply_to_state(&mut state), AlarmEffectReport::default());
    }

    /// Under the alarm at Isolate a classical-class native domain is not
    /// registered at all; below Isolate the same registration goes through.
    #[test]
    fn a_classical_domain_registration_is_refused_under_isolate() {
        use crate::domain::types::ConsensusKind;
        let classical =
            || crate::domain::default_domain(9, ConsensusKind::PoS, 1338, "pos-qc-finality", 0);
        let mut alarmed = state_with_alarm(&[CanaryId::EccK1]);
        let err = crate::settlement::domains::register_domain(&mut alarmed, classical())
            .expect_err("Isolate refuses a classical domain");
        assert!(err.contains("quantum alarm at Isolate"), "{err}");
        assert!(alarmed.settlement.domains.get(9).is_none());
        let mut watched = state_with_alarm(&[CanaryId::Ecc192]);
        if let Err(err) = crate::settlement::domains::register_domain(&mut watched, classical()) {
            assert!(!err.contains("quantum alarm"), "{err}");
        }
    }

    /// A domain shown to be classical after the alarm reached Isolate is
    /// frozen by the transaction that showed it; below Isolate the sweep
    /// moves nothing.
    #[test]
    fn the_sweep_catches_a_domain_shown_classical_after_the_alarm() {
        use crate::crypto::facts::{CryptoFacts, ObservedScheme};
        let mut state = state_with_alarm(&[CanaryId::EccK1]);
        register_domain(&mut state, 2, false);
        assert_eq!(apply_to_state(&mut state).domains_frozen, Vec::<u32>::new());
        // Late evidence shows a classical scheme on domain 2.
        let mut facts = CryptoFacts::new();
        facts.record(ObservedScheme::Secp256k1);
        state.settlement.domains.record_observed(2, &facts);
        assert_eq!(sweep_while_isolated(&mut state).domains_frozen, vec![2]);
        assert_eq!(
            state.settlement.domains.get(2).map(|d| d.status),
            Some(crate::domain::types::DomainStatus::Frozen)
        );
        assert_eq!(
            sweep_while_isolated(&mut state),
            AlarmEffectReport::default()
        );

        let mut watched = state_with_alarm(&[CanaryId::Ecc224]);
        register_domain(&mut watched, 1, true);
        assert_eq!(
            sweep_while_isolated(&mut watched),
            AlarmEffectReport::default()
        );
        assert_eq!(
            watched.settlement.domains.get(1).map(|d| d.status),
            Some(crate::domain::types::DomainStatus::Active)
        );
    }

    /// A lattice break takes the ML-DSA family to Disabled in the same pass.
    #[test]
    fn lattice_canary_disables_the_account_policy_scheme() {
        let mut state = state_with_alarm(&[CanaryId::Lat87]);
        assert!(state.scheme_registry.scheme_verifies(SchemeId::ML_DSA_87));
        let report = apply_to_state(&mut state);
        assert!(report.schemes_disabled.contains(&SchemeId::ML_DSA_87));
        assert!(!state.scheme_registry.scheme_verifies(SchemeId::ML_DSA_87));
        assert_eq!(
            state.scheme_registry.scheme_status(SchemeId::ML_DSA_87),
            Some(SchemeStatus::Disabled)
        );
        // The hash-based family is untouched.
        assert!(state
            .scheme_registry
            .scheme_verifies(SchemeId::SLH_DSA_SHAKE_256S));
    }

    fn status(state: &AccountState, id: SchemeId) -> Option<SchemeStatus> {
        state.scheme_registry.scheme_status(id)
    }

    /// `C-BUDL2` closes every BUDL-2 row, opens the LMS device row, leaves
    /// the LMS rows alone and refuses a new BUDL-2 key.
    #[test]
    fn budl2_canary_disables_budl2_rows() {
        let mut state = state_with_alarm(&[CanaryId::Budl2]);
        assert_eq!(
            status(&state, SchemeId::LMS_SHA256_W8_DEVICE),
            Some(SchemeStatus::Reserved)
        );
        let report = apply_to_state(&mut state);
        for row in BUDL2_ROWS {
            assert!(
                !state.scheme_registry.scheme_signs(row),
                "{row:?} still signs"
            );
            assert!(!registration_open(state.settlement.quantum.alarm(), row));
        }
        assert!(report.schemes_disabled.contains(&SchemeId::BUDL2_L5_W8));
        assert_eq!(
            report.schemes_activated,
            vec![SchemeId::LMS_SHA256_W8_DEVICE]
        );
        assert_eq!(
            status(&state, SchemeId::LMS_SHA256_W8_DEVICE),
            Some(SchemeStatus::Active)
        );
        assert!(state.scheme_registry.scheme_signs(SchemeId::LMS_SHA256_W8));
        assert!(state.scheme_registry.scheme_signs(SchemeId::ML_DSA_87));
        // The lanes read the registry at the next checkpoint: lane A's
        // primary row is dead, so its members sign with their LMS standby.
        assert!(!state.scheme_registry.scheme_signs(SchemeId::BUDL2_L5_W8));
        // Idempotent.
        assert_eq!(apply_to_state(&mut state), AlarmEffectReport::default());
    }

    /// `C-LMS-SHA256` closes the LMS rows and keeps the device row shut,
    /// even when BUDL-2 is broken too.
    #[test]
    fn lms_canary_disables_lms_rows() {
        let mut state = state_with_alarm(&[CanaryId::LmsSha256]);
        let report = apply_to_state(&mut state);
        assert!(!state.scheme_registry.scheme_signs(SchemeId::LMS_SHA256_W8));
        assert!(!state.scheme_registry.scheme_signs(SchemeId::LMS_SHA256));
        assert!(report.schemes_disabled.contains(&SchemeId::LMS_SHA256_W8));
        assert!(report.schemes_activated.is_empty());
        assert!(state.scheme_registry.scheme_signs(SchemeId::BUDL2_L5_W8));

        let mut both = state_with_alarm(&[CanaryId::LmsSha256, CanaryId::Budl2]);
        let report = apply_to_state(&mut both);
        assert!(report.schemes_activated.is_empty());
        assert!(!both
            .scheme_registry
            .scheme_signs(SchemeId::LMS_SHA256_W8_DEVICE));
    }

    /// `C-ZK` turns the stamp off and changes no scheme.
    #[test]
    fn zk_canary_turns_agg_off() {
        assert!(!stamp_closed(&alarm_with(&[])));
        assert!(!stamp_closed(&alarm_with(&[CanaryId::Ecc192])));
        assert!(stamp_closed(&alarm_with(&[CanaryId::Zk])));
        assert!(stamp_closed(&alarm_with(&[CanaryId::Lat87])));
        let mut state = state_with_alarm(&[CanaryId::Zk]);
        let before = state.scheme_registry.clone();
        assert_eq!(apply_to_state(&mut state), AlarmEffectReport::default());
        assert_eq!(state.scheme_registry, before);
    }

    /// Restrict: account sessions are suspended, the stamp is off and no new
    /// classical key registers; schemes stay where they are.
    #[test]
    fn restrict_suspends_sessions_and_stamps() {
        let state = state_with_alarm(&[CanaryId::Ecc224]);
        let alarm = state.settlement.quantum.alarm();
        assert_eq!(alarm.level(), AlarmLevel::Restrict);
        assert!(state.quantum_alarm_restricts());
        assert!(stamp_closed(alarm));
        assert!(!registration_open(alarm, SchemeId::BLS12381_MINSIG));
        assert!(!registration_open(alarm, SchemeId::ED25519));
        assert!(registration_open(alarm, SchemeId::ML_DSA_87));
        let watch = state_with_alarm(&[CanaryId::Ecc192]);
        assert!(!watch.quantum_alarm_restricts());
        assert!(registration_open(
            watch.settlement.quantum.alarm(),
            SchemeId::BLS12381_MINSIG
        ));
    }

    /// Isolate: the classical curves go `Disabled` (the dead-leg rule skips
    /// them), the classical native domain freezes and an heir resting on it
    /// loses its eligibility.
    #[test]
    fn isolate_applies_dead_leg_and_standby() {
        let mut state = state_with_alarm(&[CanaryId::EccK1]);
        register_domain(&mut state, 1, true);
        state.settlement.ldf.succession.client.roots.push(
            crate::consensus::ldf::heir_client::HeirRoot {
                slot: 1,
                state_root: [7; 32],
            },
        );
        let chain_id = 0x00B0_A1A1;
        let heir = crate::consensus::ldf::heir::HeirConfig {
            heir_order: vec![1],
            ledger_address: "0x".to_string() + &"11".repeat(20),
            heir_chain_id: 11_155_111,
            checkpoint: None,
        };
        crate::consensus::ldf::heir::declare_heir(chain_id, &heir).expect("heir declares");
        assert_eq!(
            crate::consensus::ldf::lane_tx::eligible_heir_root(&state, chain_id, &[7; 32]),
            Some([7; 32])
        );

        let report = apply_to_state(&mut state);
        assert!(report.schemes_disabled.contains(&SchemeId::ED25519));
        assert!(!state.scheme_registry.scheme_signs(SchemeId::ED25519));
        assert_eq!(report.domains_frozen, vec![1]);
        assert_eq!(
            crate::consensus::ldf::lane_tx::eligible_heir_root(&state, chain_id, &[7; 32]),
            None,
            "a frozen heir domain is no longer eligible"
        );
        // The hash rows and the lanes they carry stay live.
        assert!(state.scheme_registry.scheme_signs(SchemeId::BUDL2_L5_W8));
        assert!(state.scheme_registry.scheme_signs(SchemeId::LMS_SHA256_W8));
    }
}
