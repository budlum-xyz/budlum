//! Mobile Self - the mobile node profile, and hosting your own B.U.D.
//!
//! Mobile Self lets people run a Budlum node on their own phone. This module
//! defines the working profile that fits what a mobile device actually has:
//! battery, bandwidth, and storage are all limited.
//!
//! # What it provides
//!
//! - **Battery-aware challenge policy:** verification frequency follows the
//!   battery level.
//! - **NAT topology:** records network hints; relay/STUN/DCUtR remain unwired
//!   and cannot be reported as active connectivity.
//! - **Self-hosted B.U.D.:** serving B.U.D. storage from the device.
//! - **Lightweight sync:** stateless verification.

use crate::core::address::Address;
use serde::{Deserialize, Serialize};

/// A mobile node profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileNodeProfile {
    /// Node address.
    pub address: Address,
    /// Device kind.
    pub device_type: DeviceType,
    /// Battery state.
    pub battery: BatteryStatus,
    /// Network state.
    pub network: NetworkStatus,
    /// Storage state.
    pub storage: StorageStatus,
    /// Challenge policy, tuned to the battery state.
    pub challenge_policy: ChallengePolicy,
    /// NAT traversal state.
    pub nat_status: NatTraversalStatus,
    /// When it was last seen (epoch).
    pub last_seen_epoch: u64,
}

/// The kind of device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceType {
    /// A smartphone.
    Phone,
    /// Tablet.
    Tablet,
    /// A laptop on a mobile connection.
    Laptop,
    /// An `IoT` device.
    IoT,
}

/// Battery state.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct BatteryStatus {
    /// Battery level, 0-100.
    pub level_pct: u8,
    /// Is it charging?
    pub charging: bool,
    /// Estimated minutes remaining.
    pub estimated_minutes: u32,
}

impl BatteryStatus {
    #[must_use]
    pub const fn full() -> Self {
        Self {
            level_pct: 100,
            charging: true,
            estimated_minutes: u32::MAX,
        }
    }

    #[must_use]
    #[cfg(test)]
    const fn critical() -> Self {
        Self {
            level_pct: 5,
            charging: false,
            estimated_minutes: 15,
        }
    }

    /// The working mode implied by the battery level.
    #[must_use]
    pub const fn power_mode(&self) -> PowerMode {
        if self.charging {
            PowerMode::Full
        } else if self.level_pct > 50 {
            PowerMode::Normal
        } else if self.level_pct > 20 {
            PowerMode::PowerSaving
        } else {
            PowerMode::Critical
        }
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if self.level_pct > 100 {
            return Err("BatteryStatus level_pct must be <= 100".into());
        }
        if !self.charging && self.level_pct == 0 && self.estimated_minutes > 0 {
            return Err("BatteryStatus empty battery cannot report remaining minutes".into());
        }
        Ok(())
    }
}

/// Power mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PowerMode {
    /// Full power: accept every task.
    Full,
    /// Normal: standard tasks.
    Normal,
    /// Saving: essential tasks only.
    PowerSaving,
    /// Critical: listen only, accept no tasks.
    Critical,
}

/// Network state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkStatus {
    /// Connection kind.
    pub connection_type: ConnectionType,
    /// Estimated bandwidth, in Kbps.
    pub bandwidth_kbps: u64,
    /// Latency, in milliseconds.
    pub latency_ms: u32,
    /// NAT classification.
    pub nat_type: NatType,
    /// Is there public IP reachability?
    pub public_ip: bool,
}

/// The kind of connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionType {
    WiFi,
    Cellular4G,
    Cellular5G,
    Ethernet,
    Unknown,
}

/// NAT classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatType {
    /// No NAT: public IP.
    None,
    /// Full cone NAT: the most permissive.
    FullCone,
    /// Restricted Cone NAT.
    RestrictedCone,
    /// Port Restricted Cone NAT.
    PortRestrictedCone,
    /// Symmetric NAT: the most restrictive.
    Symmetric,
    /// Unknown.
    Unknown,
}

impl NetworkStatus {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if self.bandwidth_kbps == 0 {
            return Err("NetworkStatus bandwidth_kbps must be >= 1".into());
        }
        if self.latency_ms > 60_000 {
            return Err("NetworkStatus latency_ms too high".into());
        }
        if self.nat_type == NatType::None && !self.public_ip {
            return Err("NetworkStatus NatType::None requires public_ip".into());
        }
        Ok(())
    }
}

/// Storage state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageStatus {
    /// Total storage, in bytes.
    pub total_bytes: u64,
    /// Usable storage, in bytes.
    pub available_bytes: u64,
    /// Space reserved for B.U.D., in bytes.
    pub bud_reserved_bytes: u64,
}

impl StorageStatus {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if self.total_bytes == 0 {
            return Err("StorageStatus total_bytes must be >= 1".into());
        }
        if self.available_bytes > self.total_bytes {
            return Err("StorageStatus available_bytes cannot exceed total_bytes".into());
        }
        if self.bud_reserved_bytes > self.total_bytes {
            return Err("StorageStatus bud_reserved_bytes cannot exceed total_bytes".into());
        }
        Ok(())
    }

    /// Space available to B.U.D., in bytes.
    #[must_use]
    pub fn bud_available(&self) -> u64 {
        self.bud_reserved_bytes.min(self.available_bytes)
    }

    /// Is there enough storage, meaning at least 1 GB for B.U.D.?
    #[must_use]
    pub fn is_sufficient_for_bud(&self) -> bool {
        self.bud_available() >= 1_073_741_824 // 1 GB
    }

    /// Convenience: R-34 threshold (2 GiB free) below which mobile custody releases shares.
    #[must_use]
    pub const fn must_release_shares(&self) -> bool {
        self.available_bytes < MOBILE_LOW_SPACE_RELEASE_BYTES
    }
}

/// Convenience: Android 15+ 24-hour runtime cap on `dataSync` foreground services (6h).
pub const ANDROID_15_DATASYNC_LIMIT_MINUTES_PER_24H: u32 = 360;

/// Convenience: `WorkManager` unmetered fallback period when foreground service stops.
pub const MOBILE_WORKMANAGER_PERIOD_MINUTES: u32 = 15;

/// Convenience: free-space floor (2 GiB, R-34) triggering `ReleaseShares`.
pub const MOBILE_LOW_SPACE_RELEASE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Convenience: Android foreground service type modeled for mobile validator duty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AndroidForegroundKind {
    /// Persistent `specialUse` service paired with `WorkManager` fallback.
    SpecialUse,
    /// Legacy `dataSync` service capped to 6 hours per 24 hours on Android 15+.
    DataSync,
}

impl AndroidForegroundKind {
    /// Convenience: maximum continuous foreground minutes per 24h window on Android 15+.
    #[must_use]
    pub const fn max_foreground_minutes_per_24h(self) -> u32 {
        match self {
            Self::SpecialUse => 24 * 60,
            Self::DataSync => ANDROID_15_DATASYNC_LIMIT_MINUTES_PER_24H,
        }
    }

    /// Convenience: only `SpecialUse` sustains 24-hour mobile validator duty.
    #[must_use]
    pub const fn supports_24h_validator_duty(self) -> bool {
        matches!(self, Self::SpecialUse)
    }
}

/// Convenience: platform-aware mobile validator policy (R-33, R-34, R-35).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileValidatorRuntimePolicy {
    pub wifi_only: bool,
    pub foreground_kind: AndroidForegroundKind,
    pub workmanager_period_minutes: u32,
}

impl Default for MobileValidatorRuntimePolicy {
    fn default() -> Self {
        Self {
            wifi_only: true,
            foreground_kind: AndroidForegroundKind::SpecialUse,
            workmanager_period_minutes: MOBILE_WORKMANAGER_PERIOD_MINUTES,
        }
    }
}

impl MobileValidatorRuntimePolicy {
    /// Convenience: R-35 invariant - thermal pause is non-disablable in every policy.
    #[must_use]
    pub const fn thermal_pause_enabled(&self) -> bool {
        true
    }

    /// Convenience: validates Android 15+ foreground service & `WorkManager` bounds.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if !self.foreground_kind.supports_24h_validator_duty() {
            return Err(
                "Android 15+ dataSync foreground service is capped at 6h/24h; \
                 mobile validators must run under specialUse"
                    .into(),
            );
        }
        if self.workmanager_period_minutes < MOBILE_WORKMANAGER_PERIOD_MINUTES
            || self.workmanager_period_minutes > 60
        {
            return Err(format!(
                "WorkManager period {} min outside Android [15, 60] min bounds",
                self.workmanager_period_minutes
            ));
        }
        Ok(())
    }
}

/// The challenge policy, tuned automatically to the battery state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengePolicy {
    /// The most challenges accepted per epoch.
    pub max_challenges_per_epoch: u32,
    /// The most proof tasks accepted.
    pub max_proof_tasks: u32,
    /// Is sync-committee participation on?
    pub sync_committee_participation: bool,
    /// Does it accept storage attestation?
    pub storage_attestation: bool,
    /// Is background sync active?
    pub background_sync: bool,
}

impl ChallengePolicy {
    /// How many peers a node in this mode should hold open.
    ///
    /// `node.rs` used to answer this with `if mobile_mode { 10 } else { 50 }`,
    /// a second table for the same question this type already answers. Two
    /// tables for one question drift: this one distinguishes four power modes
    /// and that one distinguished two, so a phone at 5% battery and a phone on
    /// mains held the same ten connections while every other budget on the
    /// device had already been cut to zero.
    ///
    /// Derived from the work the mode admits rather than picked separately. A
    /// node accepting no challenges and no proof tasks has nothing to gossip
    /// about and needs only enough peers to follow the chain; one running at
    /// full power carries the server budget.
    ///
    /// `server_budget` is a ceiling, not a floor: no mode may hold more peers
    /// than the node was configured for, so each fixed budget is capped by it.
    #[must_use]
    pub const fn peer_budget(mode: PowerMode, server_budget: usize) -> usize {
        let wanted = match mode {
            PowerMode::Full => server_budget,
            PowerMode::Normal => 20,
            PowerMode::PowerSaving => 10,
            // Not zero: a node that accepts no work still has to hear about
            // blocks, or it stops being a node rather than becoming a frugal
            // one.
            PowerMode::Critical => 4,
        };
        if wanted < server_budget {
            wanted
        } else {
            server_budget
        }
    }

    /// Builds a challenge policy from the battery state.
    #[must_use]
    pub const fn from_power_mode(mode: PowerMode) -> Self {
        match mode {
            PowerMode::Full => Self {
                max_challenges_per_epoch: 100,
                max_proof_tasks: 10,
                sync_committee_participation: true,
                storage_attestation: true,
                background_sync: true,
            },
            PowerMode::Normal => Self {
                max_challenges_per_epoch: 50,
                max_proof_tasks: 5,
                sync_committee_participation: true,
                storage_attestation: true,
                background_sync: true,
            },
            PowerMode::PowerSaving => Self {
                max_challenges_per_epoch: 10,
                max_proof_tasks: 1,
                sync_committee_participation: false,
                storage_attestation: true,
                background_sync: false,
            },
            PowerMode::Critical => Self {
                max_challenges_per_epoch: 0,
                max_proof_tasks: 0,
                sync_committee_participation: false,
                storage_attestation: false,
                background_sync: false,
            },
        }
    }

    /// The default policy, for normal mode.
    /// The policy a fresh profile starts with: the one its battery,
    /// [`BatteryStatus::full`], calls for. Deriving it keeps a new profile
    /// consistent with `validate`, which refuses a policy that disagrees
    /// with the battery mode.
    #[must_use]
    pub fn default_policy() -> Self {
        Self::from_power_mode(BatteryStatus::full().power_mode())
    }
}

/// NAT traversal state.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NatTraversalStatus {
    /// Is a relay server in use?
    pub using_relay: bool,
    /// Relay sunucusu adresi.
    pub relay_address: Option<String>,
    /// Was the NAT type detected via the STUN server?
    pub nat_detected: bool,
    /// Did punch-through succeed?
    pub hole_punched: bool,
}

impl NatTraversalStatus {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if self.using_relay && self.relay_address.is_none() {
            return Err("NatTraversalStatus relay_address required when using_relay".into());
        }
        if let Some(relay) = &self.relay_address {
            if relay.is_empty()
                || relay.len() > 256
                || relay.bytes().any(|b| b.is_ascii_whitespace())
            {
                return Err("NatTraversalStatus relay_address invalid".into());
            }
        }
        // These fields are runtime outcomes, not predictions from the NAT type
        // or from a configured address. The current swarm has no relay,
        // DCUtR or AutoNAT behaviour, so it cannot prove any of them.
        if self.using_relay || self.hole_punched || self.nat_detected {
            return Err("NatTraversalStatus claims unimplemented NAT traversal".into());
        }
        Ok(())
    }
}

impl MobileNodeProfile {
    /// Creates a new mobile node profile.
    #[must_use]
    pub fn new(address: Address, device_type: DeviceType) -> Self {
        Self {
            address,
            device_type,
            battery: BatteryStatus::full(),
            network: NetworkStatus {
                connection_type: ConnectionType::WiFi,
                bandwidth_kbps: 10_000,
                latency_ms: 50,
                nat_type: NatType::Unknown,
                public_ip: false,
            },
            storage: StorageStatus {
                total_bytes: 64_000_000_000, // 64 GB
                available_bytes: 32_000_000_000,
                bud_reserved_bytes: 5_000_000_000,
            },
            challenge_policy: ChallengePolicy::default_policy(),
            nat_status: NatTraversalStatus::default(),
            last_seen_epoch: 0,
        }
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self) -> Result<(), String> {
        if self.address == Address::zero() {
            return Err("MobileNodeProfile address cannot be zero".into());
        }
        self.battery.validate()?;
        self.network.validate()?;
        self.storage.validate()?;
        self.nat_status.validate()?;
        if self.network.nat_type == NatType::Symmetric && !self.network.public_ip {
            return Err("MobileNodeProfile symmetric NAT requires an active relay reservation; NAT traversal is unavailable".into());
        }
        // `can_accept_tasks` trusts the stored policy, so a policy that the
        // battery mode does not call for would enable work the battery state
        // must disable. The policy is derived, never chosen.
        if self.challenge_policy != ChallengePolicy::from_power_mode(self.battery.power_mode()) {
            return Err(
                "MobileNodeProfile challenge_policy does not match the battery mode".into(),
            );
        }
        if self.last_seen_epoch == u64::MAX {
            return Err("MobileNodeProfile last_seen_epoch sentinel invalid".into());
        }
        Ok(())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn try_update_battery(
        &mut self,
        level_pct: u8,
        charging: bool,
        estimated_minutes: u32,
    ) -> Result<(), String> {
        let battery = BatteryStatus {
            level_pct,
            charging,
            estimated_minutes,
        };
        battery.validate()?;
        self.battery = battery;
        self.challenge_policy = ChallengePolicy::from_power_mode(self.battery.power_mode());
        Ok(())
    }

    /// Updates the battery state and retunes the challenge policy.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn update_battery(
        &mut self,
        level_pct: u8,
        charging: bool,
        estimated_minutes: u32,
    ) -> Result<(), String> {
        // One door, not two. The body used to be the same write as
        // `try_update_battery` minus the `validate()` call, so this setter
        // accepted a battery level of 101 while the fallible one refused it.
        // The policy is then rebuilt from an impossible battery state.
        self.try_update_battery(level_pct, charging, estimated_minutes)
    }

    /// Updates the NAT state.
    ///
    /// # Errors
    ///
    /// The candidate network state is validated before anything is written,
    /// so `NatType::None` without a public address, which `NetworkStatus`
    /// refuses, leaves the profile unchanged instead of being recorded and
    /// then reported as hole-punched.
    pub fn update_nat(&mut self, nat_type: NatType, public_ip: bool) -> Result<(), String> {
        let candidate = NetworkStatus {
            nat_type,
            public_ip,
            ..self.network.clone()
        };
        candidate.validate()?;
        self.network = candidate;
        // Changing the reported topology cannot establish a relay reservation,
        // perform STUN detection or punch a hole. Invalidate any previous
        // status; an address can be configured again separately, but cannot be
        // reported as a working circuit without an actual transport event.
        self.nat_status = NatTraversalStatus::default();
        Ok(())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn set_relay_address(&mut self, relay_address: String) -> Result<(), String> {
        // Validate a candidate first, like `update_nat`: a refused address leaves the
        // profile as it was.
        let mut candidate = self.nat_status.clone();
        // Configuring a candidate does not obtain a relay reservation.
        candidate.using_relay = false;
        candidate.relay_address = Some(relay_address);
        candidate.hole_punched = false;
        candidate.validate()?;
        self.nat_status = candidate;
        Ok(())
    }

    /// Can the node take on active tasks?
    #[must_use]
    pub const fn can_accept_tasks(&self) -> bool {
        self.challenge_policy.max_challenges_per_epoch > 0
            || self.challenge_policy.max_proof_tasks > 0
    }

    /// Returns a summary of the profile.
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "MobileNode({}{}): battery={}%, mode={:?}, nat={:?}, tasks={}",
            &self.address.to_string()[..8],
            self.device_type_suffix(),
            self.battery.level_pct,
            self.battery.power_mode(),
            self.network.nat_type,
            if self.can_accept_tasks() { "yes" } else { "no" },
        )
    }

    const fn device_type_suffix(&self) -> &'static str {
        match self.device_type {
            DeviceType::Phone => ":phone",
            DeviceType::Tablet => ":tablet",
            DeviceType::Laptop => ":laptop",
            DeviceType::IoT => ":iot",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_address() -> Address {
        Address::from([1u8; 32])
    }

    #[test]
    fn mobile_profile_default_policy() {
        let profile = MobileNodeProfile::new(test_address(), DeviceType::Phone);
        assert!(profile.can_accept_tasks());
        // A fresh profile carries a charging battery, and the policy is the
        // one that battery calls for, not a fixed Normal table.
        assert_eq!(profile.battery.power_mode(), PowerMode::Full);
        assert_eq!(
            profile.challenge_policy,
            ChallengePolicy::from_power_mode(PowerMode::Full)
        );
        assert!(profile.validate().is_ok());
    }

    /// A stored policy the battery mode does not call for is refused: the
    /// policy is derived from the battery, never chosen.
    #[test]
    fn a_policy_that_disagrees_with_the_battery_is_refused() {
        let mut profile = MobileNodeProfile::new(test_address(), DeviceType::Phone);
        profile.try_update_battery(5, false, 10).unwrap();
        assert_eq!(profile.battery.power_mode(), PowerMode::Critical);
        assert!(profile.validate().is_ok());
        profile.challenge_policy = ChallengePolicy::from_power_mode(PowerMode::Full);
        assert!(profile.validate().unwrap_err().contains("challenge_policy"));
    }

    #[test]
    fn battery_power_modes() {
        assert_eq!(BatteryStatus::full().power_mode(), PowerMode::Full);
        assert_eq!(
            BatteryStatus {
                level_pct: 60,
                charging: false,
                estimated_minutes: 300,
            }
            .power_mode(),
            PowerMode::Normal
        );
        assert_eq!(
            BatteryStatus {
                level_pct: 30,
                charging: false,
                estimated_minutes: 120,
            }
            .power_mode(),
            PowerMode::PowerSaving
        );
        assert_eq!(BatteryStatus::critical().power_mode(), PowerMode::Critical);
    }

    #[test]
    fn update_battery_adjusts_policy() {
        let mut profile = MobileNodeProfile::new(test_address(), DeviceType::Phone);
        // A fresh profile is charging, so it starts on the Full policy.
        assert_eq!(profile.challenge_policy.max_challenges_per_epoch, 100);

        // Pil kritik
        profile.update_battery(5, false, 15).unwrap();
        assert_eq!(profile.challenge_policy.max_challenges_per_epoch, 0);
        assert!(!profile.can_accept_tasks());

        // Plug it in to charge
        profile.update_battery(5, true, 60).unwrap();
        assert_eq!(profile.challenge_policy.max_challenges_per_epoch, 100);
    }

    /// `update_battery` and `try_update_battery` are two doors into the same
    /// Field, and one of them used to check nothing: `update_battery(101, ..)`
    /// Wrote a battery level that cannot exist, and `power_mode()` then read
    /// It as a healthy device - handing the profile the peer budget and the
    /// Challenge policy of a state it is not in.
    #[test]
    fn update_battery_refuses_a_level_over_100() {
        let mut profile = MobileNodeProfile::new(test_address(), DeviceType::Phone);
        assert!(profile.try_update_battery(101, false, 1).is_err());
        assert!(
            profile.update_battery(101, false, 1).is_err(),
            "two doors into the battery field must agree on what a battery level is"
        );
    }

    #[test]
    fn nat_symmetric_requires_relay() {
        let mut profile = MobileNodeProfile::new(test_address(), DeviceType::Phone);
        profile.update_nat(NatType::Symmetric, false).unwrap();
        assert!(!profile.nat_status.using_relay);
        assert!(!profile.nat_status.nat_detected);
        assert!(profile
            .validate()
            .unwrap_err()
            .contains("active relay reservation"));
    }

    #[test]
    fn nat_public_ip_no_relay() {
        let mut profile = MobileNodeProfile::new(test_address(), DeviceType::Phone);
        profile.update_nat(NatType::None, true).unwrap();
        assert!(!profile.nat_status.using_relay);
        assert!(!profile.nat_status.hole_punched);
        assert!(!profile.nat_status.nat_detected);
        assert!(profile.validate().is_ok());
    }

    #[test]
    fn changing_network_invalidates_configured_relay_and_old_success_claims() {
        let mut profile = MobileNodeProfile::new(test_address(), DeviceType::Phone);
        profile
            .set_relay_address("relay.example:4001".into())
            .unwrap();
        // Deserialized old profiles can contain stale success claims. A fresh
        // topology input must not preserve them on the new network.
        profile.nat_status.using_relay = true;
        profile.update_nat(NatType::Symmetric, false).unwrap();
        assert!(profile.nat_status.relay_address.is_none());
        assert!(!profile.nat_status.using_relay);
        assert!(!profile.nat_status.hole_punched);
        assert!(!profile.nat_status.nat_detected);
    }

    #[test]
    fn a_refused_relay_address_leaves_the_profile_unchanged() {
        let mut profile = MobileNodeProfile::new(test_address(), DeviceType::Phone);
        assert!(profile.set_relay_address("   ".to_string()).is_err());
        assert!(!profile.nat_status.using_relay);
        assert!(profile.nat_status.relay_address.is_none());
        assert!(profile
            .set_relay_address("relay.example:4001".to_string())
            .is_ok());
        assert_eq!(
            profile.nat_status.relay_address.as_deref(),
            Some("relay.example:4001")
        );
        assert!(!profile.nat_status.using_relay);
        assert!(profile.validate().is_ok());
    }

    /// `NatType::None` without a public address is a contradiction the
    /// network state refuses; the update leaves the profile untouched.
    #[test]
    fn a_contradictory_nat_update_leaves_the_profile_unchanged() {
        let mut profile = MobileNodeProfile::new(test_address(), DeviceType::Phone);
        let before = profile.network.clone();
        assert!(profile.update_nat(NatType::None, false).is_err());
        assert_eq!(profile.network.nat_type, before.nat_type);
        assert_eq!(profile.network.public_ip, before.public_ip);
        assert!(!profile.nat_status.nat_detected);
        assert!(!profile.nat_status.hole_punched);
        assert!(profile.validate().is_ok());
    }

    #[test]
    fn storage_sufficient_for_bud() {
        let storage = StorageStatus {
            total_bytes: 64_000_000_000,
            available_bytes: 10_000_000_000,
            bud_reserved_bytes: 5_000_000_000,
        };
        assert!(storage.is_sufficient_for_bud());
        assert_eq!(storage.bud_available(), 5_000_000_000);
    }

    #[test]
    fn storage_insufficient_for_bud() {
        let storage = StorageStatus {
            total_bytes: 64_000_000_000,
            available_bytes: 500_000_000,
            bud_reserved_bytes: 5_000_000_000,
        };
        assert!(!storage.is_sufficient_for_bud());
        assert_eq!(storage.bud_available(), 500_000_000);
    }

    #[test]
    fn challenge_policy_scales_with_power() {
        let full = ChallengePolicy::from_power_mode(PowerMode::Full);
        let normal = ChallengePolicy::from_power_mode(PowerMode::Normal);
        let saving = ChallengePolicy::from_power_mode(PowerMode::PowerSaving);
        let critical = ChallengePolicy::from_power_mode(PowerMode::Critical);

        assert!(full.max_challenges_per_epoch > normal.max_challenges_per_epoch);
        assert!(normal.max_challenges_per_epoch > saving.max_challenges_per_epoch);
        assert_eq!(critical.max_challenges_per_epoch, 0);
        assert!(full.sync_committee_participation);
        assert!(!saving.sync_committee_participation);
    }

    #[test]
    fn profile_summary_format() {
        let profile = MobileNodeProfile::new(test_address(), DeviceType::Phone);
        let summary = profile.summary();
        assert!(summary.contains("phone"));
        assert!(summary.contains("100%"));
    }

    #[test]
    fn mobile_profile_validate_rejects_impossible_battery() {
        let mut profile = MobileNodeProfile::new(test_address(), DeviceType::Phone);
        assert!(profile.validate().is_ok());
        assert!(profile.try_update_battery(101, false, 1).is_err());
    }

    #[test]
    fn mobile_profile_validate_rejects_invalid_storage_accounting() {
        let mut profile = MobileNodeProfile::new(test_address(), DeviceType::Phone);
        profile.storage.available_bytes = profile.storage.total_bytes.saturating_add(1);
        assert!(profile.validate().unwrap_err().contains("available_bytes"));
    }

    #[test]
    fn configured_relay_is_not_an_active_reservation() {
        let mut profile = MobileNodeProfile::new(test_address(), DeviceType::Phone);
        profile.update_nat(NatType::Symmetric, false).unwrap();
        assert!(profile
            .validate()
            .unwrap_err()
            .contains("active relay reservation"));
        profile
            .set_relay_address("relay.budlum.local:4001".into())
            .unwrap();
        assert!(!profile.nat_status.using_relay);
        assert!(profile
            .validate()
            .unwrap_err()
            .contains("active relay reservation"));
    }

    #[test]
    fn unverified_nat_success_claims_are_rejected() {
        let mut profile = MobileNodeProfile::new(test_address(), DeviceType::Phone);
        profile.nat_status.relay_address = Some("relay.budlum.local:4001".into());
        profile.nat_status.using_relay = true;
        assert!(profile
            .validate()
            .unwrap_err()
            .contains("unimplemented NAT traversal"));
        profile.nat_status.using_relay = false;
        profile.nat_status.hole_punched = true;
        assert!(profile
            .validate()
            .unwrap_err()
            .contains("unimplemented NAT traversal"));
        profile.nat_status.hole_punched = false;
        profile.nat_status.nat_detected = true;
        assert!(profile
            .validate()
            .unwrap_err()
            .contains("unimplemented NAT traversal"));
    }

    #[test]
    fn exported_mobile_module_compiles_and_rejects_zero_address() {
        let profile = MobileNodeProfile::new(Address::zero(), DeviceType::Phone);
        assert!(profile
            .validate()
            .unwrap_err()
            .contains("address cannot be zero"));
    }
}

#[cfg(test)]
mod peer_budget_tests {
    use super::*;

    const SERVER_BUDGET: usize = 50;

    /// The budget must fall as the device's own policy shuts work down.
    ///
    /// The defect this replaces: `node.rs` decided the peer cap with
    /// `if mobile_mode { 10 } else { 50 }`, a two-way split against a
    /// four-way profile. A phone on mains and a phone at 5% both held ten
    /// connections, even though at 5% the profile already declines every
    /// challenge and every proof task. The device paid the largest recurring
    /// cost it has, an open connection, for work it had refused.
    #[test]
    fn peer_budget_falls_with_the_power_mode() {
        let full = ChallengePolicy::peer_budget(PowerMode::Full, SERVER_BUDGET);
        let normal = ChallengePolicy::peer_budget(PowerMode::Normal, SERVER_BUDGET);
        let saving = ChallengePolicy::peer_budget(PowerMode::PowerSaving, SERVER_BUDGET);
        let critical = ChallengePolicy::peer_budget(PowerMode::Critical, SERVER_BUDGET);

        assert_eq!(
            full, SERVER_BUDGET,
            "a charging device pays the server budget"
        );
        assert!(
            full > normal && normal > saving && saving > critical,
            "each step down in power must cost connections: \
             {full} > {normal} > {saving} > {critical}"
        );
        assert!(
            critical > 0,
            "a node that accepts no work must still hear about blocks, or it \
             has stopped being a node rather than become a frugal one"
        );
    }

    /// The two tables must agree about the case that made them disagree.
    ///
    /// Pinned as a relationship rather than as numbers: whenever the policy
    /// says no challenges and no proof tasks, the peer budget has to be
    /// strictly below the one for a device that is accepting work. The old
    /// split could not express this, because it did not know the difference.
    #[test]
    fn a_device_that_declines_work_holds_fewer_peers_than_one_that_does_not() {
        for mode in [
            PowerMode::Full,
            PowerMode::Normal,
            PowerMode::PowerSaving,
            PowerMode::Critical,
        ] {
            let policy = ChallengePolicy::from_power_mode(mode);
            let budget = ChallengePolicy::peer_budget(mode, SERVER_BUDGET);
            let accepting = policy.max_challenges_per_epoch > 0 || policy.max_proof_tasks > 0;
            if accepting {
                assert!(
                    budget >= ChallengePolicy::peer_budget(PowerMode::PowerSaving, SERVER_BUDGET),
                    "{mode:?} accepts work and must not be budgeted below a saving device"
                );
            } else {
                assert!(
                    budget < ChallengePolicy::peer_budget(PowerMode::PowerSaving, SERVER_BUDGET),
                    "{mode:?} accepts no work at all and must cost less than one that does"
                );
            }
        }
    }

    /// A flat battery must move the peer budget, not only the task budget.
    #[test]
    fn draining_the_battery_lowers_the_budget_the_profile_reports() {
        let mut profile = MobileNodeProfile::new(Address::from([9u8; 32]), DeviceType::Phone);
        let charged = ChallengePolicy::peer_budget(profile.battery.power_mode(), SERVER_BUDGET);

        profile
            .try_update_battery(5, false, 15)
            .expect("5% on battery is a valid reading");
        let flat = ChallengePolicy::peer_budget(profile.battery.power_mode(), SERVER_BUDGET);

        assert!(
            flat < charged,
            "a battery going from full to 5% must cost connections: {charged} -> {flat}"
        );
        assert!(
            !profile.can_accept_tasks(),
            "the profile already declined every task at this level, which is \
             why the peer budget had to move with it"
        );
    }

    #[test]
    fn android_15_datasync_rejected_for_24h_validator_duty() {
        let default_policy = MobileValidatorRuntimePolicy::default();
        assert!(default_policy.wifi_only, "R-33 default must be Wi-Fi only");
        assert!(default_policy.thermal_pause_enabled(), "R-35 thermal pause");
        assert!(default_policy.validate().is_ok());

        let datasync_policy = MobileValidatorRuntimePolicy {
            wifi_only: true,
            foreground_kind: AndroidForegroundKind::DataSync,
            workmanager_period_minutes: MOBILE_WORKMANAGER_PERIOD_MINUTES,
        };
        assert_eq!(
            AndroidForegroundKind::DataSync.max_foreground_minutes_per_24h(),
            360
        );
        assert!(datasync_policy.validate().is_err());

        let low_space = StorageStatus {
            total_bytes: 64 * 1_073_741_824,
            available_bytes: MOBILE_LOW_SPACE_RELEASE_BYTES - 1,
            bud_reserved_bytes: 4 * 1_073_741_824,
        };
        assert!(low_space.must_release_shares());
    }
}
