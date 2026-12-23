//! The life of a validator, as steps of `testnet_rehearsal_doors.rs`.

/// The alarms these steps cause.
#[cfg(test)]
pub(super) const ALARMS: &[&str] = &[
    "BudlumEchoDomainStale",
    "BudlumValidatorSuspended",
    "BudlumLaneSeatsHeld",
];
