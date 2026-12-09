//! The data market's base types: `AssetId`, `Signature64` and `GrantId`.
//!
//! * `AssetId` serializes as a hex string, so it can key a `serde_json`
//!   object (a raw `[u8; 32]` key cannot).
//! * `Signature64` is a bounded Ed25519 signature whose `Default` is the
//!   zero sentinel; no verification passes with the sentinel.
//! * `GrantId` has the format of `AssetId`.
//!
//! `cross_domain::AssetId` (the `Hash32` alias) is a different type.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// A JSON-safe map key: a hex-string serde wrapper, the Address pattern.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssetId(pub [u8; 32]);

impl AssetId {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn from_hex(s: &str) -> Result<Self, String> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(s).map_err(|e| e.to_string())?;
        if bytes.len() != 32 {
            return Err(format!(
                "Invalid asset id length: expected 32, got {}",
                bytes.len()
            ));
        }
        let mut id = [0u8; 32];
        id.copy_from_slice(&bytes);
        Ok(Self(id))
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    #[must_use]
    pub fn zero() -> Self {
        Self([0u8; 32])
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Default for AssetId {
    fn default() -> Self {
        Self::zero()
    }
}

impl FromStr for AssetId {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl fmt::Display for AssetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl fmt::Debug for AssetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AssetId({})", self.to_hex())
    }
}

impl Serialize for AssetId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for AssetId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

impl From<[u8; 32]> for AssetId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// An Ed25519 signature: bounded, with a sentinel default.
///
/// `Default` is the zero signature (the invalid sentinel): a signature field
/// left empty cannot behave like a valid signature; verification always
/// rejects the sentinel.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature64(pub [u8; 64]);

impl Signature64 {
    /// The invalid-signature sentinel (the same value as `Default`).
    pub const SENTINEL: Self = Self([0u8; 64]);

    #[must_use]
    pub fn is_sentinel(&self) -> bool {
        self.0 == [0u8; 64]
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn from_hex(s: &str) -> Result<Self, String> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(s).map_err(|e| e.to_string())?;
        if bytes.len() != 64 {
            return Err(format!(
                "Invalid signature length: expected 64, got {}",
                bytes.len()
            ));
        }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&bytes);
        Ok(Self(sig))
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl Default for Signature64 {
    fn default() -> Self {
        Self::SENTINEL
    }
}

impl FromStr for Signature64 {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl fmt::Display for Signature64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl fmt::Debug for Signature64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature64({})", self.to_hex())
    }
}

impl Serialize for Signature64 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Signature64 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

impl From<[u8; 64]> for Signature64 {
    fn from(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }
}

/// The grant id: a deterministic key over the hash of the grant payload.
/// It is left as an alias: its format is the same as `AssetId` (a doc-lock test
/// pins this down).
pub type GrantId = AssetId;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn asset_id_hex_roundtrip() {
        let id = AssetId::from([7u8; 32]);
        let hex = id.to_hex();
        assert_eq!(AssetId::from_hex(&hex).unwrap(), id);
        assert_eq!(AssetId::from_hex(&format!("0x{hex}")).unwrap(), id);
    }

    #[test]
    fn asset_id_rejects_bad_length() {
        assert!(AssetId::from_hex(&"ab".repeat(31)).is_err());
        assert!(AssetId::from_hex(&"ab".repeat(33)).is_err());
        assert!(AssetId::from_hex("not-hex").is_err());
    }

    /// `BTreeMap<AssetId, _>` must round trip as a `serde_json`
    /// object key and the keys must be strings (a raw [u8; 32] key is FORBIDDEN).
    #[test]
    fn asset_id_is_json_map_key_safe() {
        let mut map = BTreeMap::new();
        map.insert(AssetId::from([1u8; 32]), 10u64);
        map.insert(AssetId::from([2u8; 32]), 20u64);
        let json = serde_json::to_string(&map).unwrap();
        assert!(json.starts_with("{\""), "the key must be a string: {json}");
        let back: BTreeMap<AssetId, u64> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, map);
    }

    #[test]
    fn asset_id_orders_deterministically() {
        let a = AssetId::from([1u8; 32]);
        let b = AssetId::from([2u8; 32]);
        let mut map = BTreeMap::new();
        map.insert(b, ());
        map.insert(a, ());
        assert_eq!(map.keys().next().unwrap(), &a);
    }

    #[test]
    fn signature64_hex_roundtrip() {
        let sig = Signature64::from([9u8; 64]);
        assert_eq!(Signature64::from_hex(&sig.to_hex()).unwrap(), sig);
        assert!(Signature64::from_hex(&"ab".repeat(63)).is_err());
        assert!(Signature64::from_hex(&"ab".repeat(65)).is_err());
    }

    /// `Default` is the sentinel and no non-zero signature is the sentinel.
    #[test]
    fn signature64_default_is_sentinel() {
        assert_eq!(Signature64::default(), Signature64::SENTINEL);
        assert!(Signature64::default().is_sentinel());
        assert!(!Signature64::from([1u8; 64]).is_sentinel());
    }

    #[test]
    fn signature64_json_roundtrip() {
        let sig = Signature64::from([3u8; 64]);
        let json = serde_json::to_string(&sig).unwrap();
        assert!(json.starts_with('"'));
        assert_eq!(serde_json::from_str::<Signature64>(&json).unwrap(), sig);
    }

    /// The `GrantId` alias serializes the same as `AssetId`.
    #[test]
    fn grant_id_alias_matches_asset_id_format() {
        let grant: GrantId = AssetId::from([5u8; 32]);
        let asset = AssetId::from([5u8; 32]);
        assert_eq!(
            serde_json::to_string(&grant).unwrap(),
            serde_json::to_string(&asset).unwrap()
        );
    }
}
