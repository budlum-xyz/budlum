//! The life of a validator, as steps of `testnet_rehearsal_doors.rs`.

/// The nodes these steps start beside the seats, with their place in the
/// port ranges: the validator that joins and the second holder of a seat's
/// keys.
pub(super) const GUESTS: [(&str, u16); 2] = [("joiner", 11), ("copy", 12)];

/// The alarms these steps cause.
#[cfg(test)]
pub(super) const ALARMS: &[&str] = &[
    "BudlumEchoDomainStale",
    "BudlumValidatorSuspended",
    "BudlumLaneSeatsHeld",
];
