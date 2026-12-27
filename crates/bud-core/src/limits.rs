//! Profiles and the B.U.D. limits.
//!
//! Every limit is a genesis parameter. The values in
//! [`BudLimits::TESTNET`] are starting points: governance changes
//! them once measurements arrive. The segment ceiling is not a parameter: it
//! follows from the profile (`k_max` x `symbol_size`).

use serde::{Deserialize, Serialize};

/// Registered profile id. P0 is 0.
pub type ProfileId = u16;

/// One GiB.
pub const GIB: u64 = 1 << 30;

/// The highest `max_object_bytes` a genesis or governance may set. A decoder
/// refuses a content length past it before it writes, whatever the limit of
/// the day is.
pub const MAX_OBJECT_CEILING_BYTES: u64 = 64 * GIB;

/// The RFC 6330 ceiling of source symbols in one source block.
pub const RFC6330_MAX_SOURCE_SYMBOLS: u32 = 56_403;

/// A transfer profile: the QR and fountain parameters an object is coded with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// Registered id.
    pub id: ProfileId,
    /// QR version of one frame.
    pub qr_version: u8,
    /// Symbol size in bytes: the payload of one QR frame.
    pub symbol_size: u16,
    /// Frames per second of the optical video.
    pub fps: u16,
    /// Source symbols per segment.
    pub k_max: u32,
}

impl Profile {
    /// P0, the canonical profile: QR version 40, ECC L, byte mode, symbol 2911
    /// bytes, 10 fps, `K_MAX` 4096. Identity, storage symbols and the logical
    /// path use it.
    pub const P0: Self = Self {
        id: 0,
        qr_version: 40,
        symbol_size: 2911,
        fps: 10,
        k_max: 4096,
    };

    /// The registered profile with this id. Only P0 is registered: P1 (the
    /// optical profile) is derived per request and never written in an object.
    #[must_use]
    pub const fn by_id(id: ProfileId) -> Option<Self> {
        match id {
            0 => Some(Self::P0),
            _ => None,
        }
    }

    /// The largest segment in bytes.
    #[must_use]
    pub const fn segment_bytes(&self) -> u64 {
        self.k_max as u64 * self.symbol_size as u64
    }

    /// Whether the parameters are usable for RFC 6330 coding.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.symbol_size > 0 && self.k_max > 0 && self.k_max <= RFC6330_MAX_SOURCE_SYMBOLS
    }
}

/// P1, the derived optical presentation profile for screen-to-camera transfer
/// and live display.
///
/// Uses QR version `25..=30`, ECC L, symbol `550..=900` bytes, and `10..=30` fps.
/// P1 is derived on demand and never written inside BOF-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpticalProfile {
    /// ISO QR version (`25..=30`).
    pub qr_version: u8,
    /// Symbol payload bytes per optical QR frame (`550..=900`).
    pub symbol_size: u16,
    /// Display cadence in frames per second (`10..=30`).
    pub fps: u16,
    /// Maximum source symbols per segment (`<= RFC6330_MAX_SOURCE_SYMBOLS`).
    pub k_max: u32,
}

impl OpticalProfile {
    /// Default P1 screen-to-camera profile: QR v28, 768-byte symbols, 15 fps.
    pub const P1_DEFAULT: Self = Self {
        qr_version: 28,
        symbol_size: 768,
        fps: 15,
        k_max: 4096,
    };

    /// Validate that all parameters sit inside the P1 optical envelope.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.qr_version >= 25
            && self.qr_version <= 30
            && self.symbol_size >= 550
            && self.symbol_size <= 900
            && self.fps >= 10
            && self.fps <= 30
            && self.k_max > 0
            && self.k_max <= RFC6330_MAX_SOURCE_SYMBOLS
    }

    /// Project P1 into an ephemeral coding `Profile` for optical framing.
    #[must_use]
    pub const fn as_ephemeral_profile(&self) -> Profile {
        Profile {
            id: 1,
            qr_version: self.qr_version,
            symbol_size: self.symbol_size,
            fps: self.fps,
            k_max: self.k_max,
        }
    }
}

const fn default_member_max() -> u64 {
    super::volume::DEFAULT_MEMBER_MAX_BYTES
}

/// The B.U.D. limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudLimits {
    /// Largest single object in bytes. It bounds the object, never the
    /// content: content longer than one object is stored as parts named by
    /// a reference map. It stays because repair state grows with the
    /// segment count of one object.
    #[serde(alias = "max_content_bytes")]
    pub max_object_bytes: u64,
    /// Largest aggregation volume in bytes. Small objects share one volume,
    /// and the volume is coded as one segment, so the
    /// effective capacity is the smaller of this and the segment.
    pub volume_bytes: u64,
    /// Largest member of a volume in bytes; a longer object is placed on its
    /// own.
    #[serde(default = "default_member_max")]
    pub volume_member_max_bytes: u64,
    /// Lifetime of an upload session, in seconds.
    pub upload_session_secs: u64,
    /// Smallest mobile custody quota in bytes.
    pub mobile_quota_min_bytes: u64,
    /// Largest mobile custody quota in bytes.
    pub mobile_quota_max_bytes: u64,
}

/// Why a limit set or a request against it was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimitError {
    /// A minimum is above its maximum, or a limit is zero.
    Inconsistent(&'static str),
    /// The object is larger than `max_object_bytes`.
    ObjectTooLarge { len: u64, max: u64 },
    /// The mobile quota is outside `[min, max]`.
    QuotaOutOfRange { bytes: u64 },
}

impl BudLimits {
    /// The public testnet's starting limits.
    pub const TESTNET: Self = Self {
        max_object_bytes: 16 * GIB,
        volume_bytes: super::volume::DEFAULT_VOLUME_BYTES,
        volume_member_max_bytes: super::volume::DEFAULT_MEMBER_MAX_BYTES,
        upload_session_secs: 6 * 3600,
        mobile_quota_min_bytes: GIB,
        mobile_quota_max_bytes: 64 * GIB,
    };

    /// Check that the set is internally consistent. Genesis loading calls
    /// this, so a bad parameter file never starts a chain.
    ///
    /// # Errors
    ///
    /// [`LimitError::Inconsistent`] naming the first bad field.
    pub const fn validate(&self) -> Result<(), LimitError> {
        if self.max_object_bytes == 0 {
            return Err(LimitError::Inconsistent("max_object_bytes is zero"));
        }
        if self.max_object_bytes > MAX_OBJECT_CEILING_BYTES {
            return Err(LimitError::Inconsistent(
                "max_object_bytes is above the ceiling decoders accept",
            ));
        }
        if self.volume_bytes == 0 {
            return Err(LimitError::Inconsistent("volume_bytes is zero"));
        }
        if self.volume_member_max_bytes == 0 || self.volume_member_max_bytes >= self.volume_bytes {
            return Err(LimitError::Inconsistent(
                "volume_member_max_bytes is zero or does not fit a volume",
            ));
        }
        if self.upload_session_secs == 0 {
            return Err(LimitError::Inconsistent("upload_session_secs is zero"));
        }
        if self.mobile_quota_min_bytes == 0
            || self.mobile_quota_min_bytes > self.mobile_quota_max_bytes
        {
            return Err(LimitError::Inconsistent("mobile quota bounds"));
        }
        Ok(())
    }

    /// Admit an object length.
    ///
    /// # Errors
    ///
    /// [`LimitError::ObjectTooLarge`].
    pub const fn admit_object(&self, len: u64) -> Result<(), LimitError> {
        if len > self.max_object_bytes {
            return Err(LimitError::ObjectTooLarge {
                len,
                max: self.max_object_bytes,
            });
        }
        Ok(())
    }

    /// Admit a mobile custody quota.
    ///
    /// # Errors
    ///
    /// [`LimitError::QuotaOutOfRange`].
    #[cfg(test)]
    const fn admit_mobile_quota(&self, bytes: u64) -> Result<(), LimitError> {
        if bytes < self.mobile_quota_min_bytes || bytes > self.mobile_quota_max_bytes {
            return Err(LimitError::QuotaOutOfRange { bytes });
        }
        Ok(())
    }
}

impl Default for BudLimits {
    fn default() -> Self {
        Self::TESTNET
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p0_matches_the_canonical_profile() {
        let p = Profile::P0;
        assert_eq!(
            (p.id, p.qr_version, p.symbol_size, p.fps, p.k_max),
            (0, 40, 2911, 10, 4096)
        );
        assert!(p.is_valid());
        // About 11.9 MB per segment.
        assert_eq!(p.segment_bytes(), 11_923_456);
        assert_eq!(Profile::by_id(0), Some(Profile::P0));
        assert_eq!(Profile::by_id(1), None, "P1 is never written in an object");
    }

    #[test]
    fn profiles_above_the_rfc_ceiling_are_invalid() {
        let mut p = Profile::P0;
        p.k_max = RFC6330_MAX_SOURCE_SYMBOLS + 1;
        assert!(!p.is_valid());
        p.k_max = 0;
        assert!(!p.is_valid());
    }

    #[test]
    fn bud_limits_are_genesis_parameters() {
        let l = BudLimits::default();
        assert_eq!(l, BudLimits::TESTNET);
        assert!(l.validate().is_ok());
        assert_eq!(l.max_object_bytes, 16 * GIB);
        assert_eq!(l.volume_bytes, super::super::volume::DEFAULT_VOLUME_BYTES);
        assert_eq!(l.upload_session_secs, 21_600);

        // The set round-trips through the genesis encoding unchanged.
        let json = serde_json::to_string(&l).unwrap();
        let back: BudLimits = serde_json::from_str(&json).unwrap();
        assert_eq!(back, l);

        // A genesis file written with the old field name still loads.
        let mut legacy = serde_json::to_value(l).unwrap();
        let ceiling = legacy["max_object_bytes"].take();
        legacy.as_object_mut().unwrap().remove("max_object_bytes");
        legacy["max_content_bytes"] = ceiling;
        let back: BudLimits = serde_json::from_value(legacy).unwrap();
        assert_eq!(back, l);
        // So does one that still names the session limits, which are now
        // each gateway's own.
        let mut older = serde_json::to_value(l).unwrap();
        older["sessions_per_account"] = 4.into();
        older["daily_upload_bytes_per_account"] = 1.into();
        older["sessions_per_gateway"] = 64.into();
        let back: BudLimits = serde_json::from_value(older).unwrap();
        assert_eq!(back, l);
        let mut bad = l;
        bad.volume_member_max_bytes = bad.volume_bytes;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn requests_outside_the_limits_are_refused() {
        let l = BudLimits::TESTNET;
        assert!(l.admit_object(16 * GIB).is_ok());
        assert_eq!(
            l.admit_object(16 * GIB + 1),
            Err(LimitError::ObjectTooLarge {
                len: 16 * GIB + 1,
                max: 16 * GIB
            })
        );
        assert!(l.admit_mobile_quota(GIB - 1).is_err());
        assert!(l.admit_mobile_quota(64 * GIB).is_ok());
    }
}
