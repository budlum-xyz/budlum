//! Scheme registry.
//!
//! Every signature, key-exchange and proof system carries a [`SchemeId`]. A
//! scheme is never recovered from the length of a key or a signature: the
//! identifier travels with the object, and the lengths in [`SCHEMES`] are used
//! only to reject an object whose bytes do not match the scheme it names.
//!
//! The lifecycle of a scheme is a one-way ladder:
//! `Reserved -> Active -> Deprecated -> Disabled`. A step is taken by exactly
//! one of three sources ([`TransitionSource`]): the Frost Alarm (automatic),
//! a forward-dated protocol decision that retires a scheme at its cutoff
//! height, or ordinary governance, which may only move `Reserved -> Active`.
//! No key and no committee outside the two lanes can move a scheme.
//!
//! This file has no dependency on the rest of the node. `crates/wallet-core`
//! mounts the same source (see `docs/pq/README.md`).

use std::collections::BTreeMap;

/// A signature, key-exchange or proof scheme identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchemeId(pub u16);

/// Wire numbers burned by protocol decision. A burned number has no `SchemeInfo`
/// row, alias, parameters or implementation and can never be assigned again.
pub const BURNED_SCHEME_IDS: &[u16] = &[0x0102];

impl SchemeId {
    /// Ed25519, RFC 8032 (peer component only).
    pub const ED25519: Self = Self(0x0001);
    /// BLS12-381 min-signature, RFC 9380 with proof of possession.
    pub const BLS12381_MINSIG: Self = Self(0x0002);
    /// sr25519 VRF.
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const SR25519_VRF: Self = Self(0x0003);
    /// ML-DSA-44, FIPS 204.
    pub const ML_DSA_44: Self = Self(0x0101);
    /// Burned wire identifier `0x0102`; it has no assigned scheme.
    pub const BURNED_0102: Self = Self(0x0102);
    /// ML-DSA-87, FIPS 204.
    pub const ML_DSA_87: Self = Self(0x0103);
    /// SLH-DSA-SHAKE-128s, FIPS 205.
    pub const SLH_DSA_SHAKE_128S: Self = Self(0x0201);
    /// SLH-DSA-SHAKE-256s, FIPS 205.
    pub const SLH_DSA_SHAKE_256S: Self = Self(0x0203);
    /// SLH-DSA-SHAKE-256f, FIPS 205. Held in reserve; no SHA-2 variant of
    /// SLH-DSA is defined.
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const SLH_DSA_SHAKE_256F: Self = Self(0x0204);
    /// LMS over SHA-256 (RFC 8554, `LMOTS_SHA256_N32_W4`): the lane B
    /// signature of LDF, and the only SHA-2 family hash signature.
    pub const LMS_SHA256: Self = Self(0x0210);
    /// FN-DSA-512.
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const FN_DSA_512: Self = Self(0x0301);
    /// FN-DSA-1024.
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const FN_DSA_1024: Self = Self(0x0302);
    /// The first BPQS lane signature (one root seed, no seed chain, no
    /// eras). Burned: nothing verifies under it and the identifier is never
    /// given to another scheme.
    pub const BPQS1_BURNED: Self = Self(0x0401);
    /// BPQS-2 level 5 over SHAKE-256 on the 2^16-leaf tree: the lane A
    /// signature of LDF. Leaf `i` signs chain epoch `era_start + i`, the
    /// epoch seeds are links of a forward-secure chain, and a spent tree
    /// hands over to the next era's key.
    pub const BPQS2_L5: Self = Self(0x0411);
    /// BPQS-2 level 5 on the 1024-leaf device tree: the per-device hash key
    /// of the account policy.
    pub const BPQS2_L5_DEVICE: Self = Self(0x0412);
    /// BPQS-2 level 3 (`N = 24`) on the 2^16-leaf tree: the carried budget,
    /// defined and not in use.
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const BPQS2_L3: Self = Self(0x0413);
    /// BPQS-2 on the 16-leaf test tree. No network genesis carries a key of
    /// it; devnet and the test battery do.
    pub const BPQS2_TEST: Self = Self(0x0414);
    /// The LDF pair seal: the finality domain of the chain, one A-lane
    /// signer and one B-lane locker per block. It has no key of its own; it
    /// names the rule. It can never be disabled.
    pub const LDF_PAIR_SEAL: Self = Self(0x0601);
    /// X25519MLKEM768, RFC 10024.
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const X25519_MLKEM768: Self = Self(0x1001);
    /// HPKE KEM MLKEM768-X25519 (code point 0x647a).
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const HPKE_MLKEM768_X25519: Self = Self(0x1002);
    /// ML-KEM-1024, FIPS 203.
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const ML_KEM_1024: Self = Self(0x1003);
    /// `BudZero` STARK, version 2.
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const BUDZERO_STARK_V2: Self = Self(0x2001);

    /// First identifier of the range held for the NIST additional-signature
    /// round-3 candidates.
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const NIST_ADDITIONAL_FIRST: u16 = 0x0500;
    /// Last identifier of that range.
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const NIST_ADDITIONAL_LAST: u16 = 0x05FF;

    /// Big-endian wire form. Signed preimages use this, never a length.
    #[must_use]
    pub const fn to_be_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }

    /// Whether the identifier is inside the reserved NIST candidate range.
    #[must_use]
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const fn is_nist_additional(self) -> bool {
        self.0 >= Self::NIST_ADDITIONAL_FIRST && self.0 <= Self::NIST_ADDITIONAL_LAST
    }

    /// The row of [`SCHEMES`] for this identifier, `None` when unlisted.
    #[must_use]
    pub const fn info(self) -> Option<&'static SchemeInfo> {
        let mut rest = SCHEMES;
        while let [head, tail @ ..] = rest {
            if head.id.0 == self.0 {
                return Some(head);
            }
            rest = tail;
        }
        None
    }

    /// The short name used in genesis files (for example `ml-dsa-87`).
    #[must_use]
    pub const fn short_name(self) -> Option<&'static str> {
        match self.info() {
            Some(info) => Some(info.short),
            None => None,
        }
    }
}

/// The assumption family a scheme rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemeFamily {
    /// Elliptic curve or pairing based. Broken by Shor.
    Classical,
    /// Lattice signature.
    Lattice,
    /// Hash-based signature.
    Hash,
    /// Hybrid key exchange (classical plus lattice).
    HybridKem,
    /// Lattice key exchange.
    LatticeKem,
    /// Hash-based proof system.
    Stark,
    /// A consensus rule that combines the signatures of both lanes.
    PairConsensus,
}

/// The lifecycle state of a scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchemeStatus {
    /// Defined, not usable.
    Reserved,
    /// Usable for signing and verification.
    Active,
    /// Verification only. New objects are not created.
    Deprecated,
    /// Nothing is accepted.
    Disabled,
    /// The identifier is spent: nothing is accepted, no transition leaves or
    /// reaches this status, and the identifier is never given to another
    /// scheme.
    Burned,
}

impl SchemeStatus {
    /// The next rung of the ladder, `None` for `Disabled`.
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self {
            Self::Reserved => Some(Self::Active),
            Self::Active => Some(Self::Deprecated),
            Self::Deprecated => Some(Self::Disabled),
            Self::Disabled | Self::Burned => None,
        }
    }

    /// The byte a status travels as in a snapshot and in the registry commitment.
    #[must_use]
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Reserved => 0,
            Self::Active => 1,
            Self::Deprecated => 2,
            Self::Disabled => 3,
            Self::Burned => 4,
        }
    }

    /// The status of a byte, `None` for a byte no status uses.
    #[must_use]
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Reserved),
            1 => Some(Self::Active),
            2 => Some(Self::Deprecated),
            3 => Some(Self::Disabled),
            4 => Some(Self::Burned),
            _ => None,
        }
    }

    /// Whether an object of this scheme may still be verified.
    #[must_use]
    pub const fn verifies(self) -> bool {
        matches!(self, Self::Active | Self::Deprecated)
    }

    /// Whether new objects of this scheme may be created.
    #[must_use]
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const fn signs(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// One row of the scheme table.
#[derive(Debug, Clone, Copy)]
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub struct SchemeInfo {
    /// Wire identifier.
    pub id: SchemeId,
    /// Canonical string (section 6.5).
    pub canonical: &'static str,
    /// Short name used in genesis files.
    pub short: &'static str,
    /// Assumption family.
    pub family: SchemeFamily,
    /// NIST security category, `None` for classical schemes and proof systems.
    pub nist_category: Option<u8>,
    /// Status in a fresh genesis.
    pub genesis_status: SchemeStatus,
    /// Public key length in bytes, `None` when the scheme has no fixed key.
    pub public_key_len: Option<usize>,
    /// Signature length in bytes, `None` when the scheme has no fixed one.
    pub signature_len: Option<usize>,
}

/// The scheme table of section 6.5. Sorted by identifier.
///
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub const SCHEMES: &[SchemeInfo] = &[
    SchemeInfo {
        id: SchemeId::ED25519,
        canonical: "ed25519-rfc8032-v1",
        short: "ed25519",
        family: SchemeFamily::Classical,
        nist_category: None,
        genesis_status: SchemeStatus::Active,
        public_key_len: Some(32),
        signature_len: Some(64),
    },
    SchemeInfo {
        id: SchemeId::BLS12381_MINSIG,
        canonical: "bls12381-minsig-rfc9380-pop-v1",
        short: "bls12-381",
        family: SchemeFamily::Classical,
        nist_category: None,
        genesis_status: SchemeStatus::Active,
        public_key_len: Some(96),
        signature_len: Some(48),
    },
    SchemeInfo {
        id: SchemeId::SR25519_VRF,
        canonical: "sr25519-vrf-v1",
        short: "sr25519-vrf",
        family: SchemeFamily::Classical,
        nist_category: None,
        genesis_status: SchemeStatus::Disabled,
        public_key_len: Some(32),
        signature_len: None,
    },
    SchemeInfo {
        id: SchemeId::ML_DSA_44,
        canonical: "ml-dsa-44-fips204-v1",
        short: "ml-dsa-44",
        family: SchemeFamily::Lattice,
        nist_category: Some(2),
        genesis_status: SchemeStatus::Reserved,
        public_key_len: Some(1312),
        signature_len: Some(2420),
    },
    SchemeInfo {
        id: SchemeId::ML_DSA_87,
        canonical: "ml-dsa-87-fips204-v1",
        short: "ml-dsa-87",
        family: SchemeFamily::Lattice,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Active,
        public_key_len: Some(2592),
        signature_len: Some(4627),
    },
    SchemeInfo {
        id: SchemeId::SLH_DSA_SHAKE_128S,
        canonical: "slh-dsa-shake-128s-fips205-v1",
        short: "slh-dsa-shake-128s",
        family: SchemeFamily::Hash,
        nist_category: Some(1),
        genesis_status: SchemeStatus::Reserved,
        public_key_len: Some(32),
        signature_len: Some(7856),
    },
    SchemeInfo {
        id: SchemeId::SLH_DSA_SHAKE_256S,
        canonical: "slh-dsa-shake-256s-fips205-v1",
        short: "slh-dsa-shake-256s",
        family: SchemeFamily::Hash,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Active,
        public_key_len: Some(64),
        signature_len: Some(29792),
    },
    SchemeInfo {
        id: SchemeId::SLH_DSA_SHAKE_256F,
        canonical: "slh-dsa-shake-256f-fips205-v1",
        short: "slh-dsa-shake-256f",
        family: SchemeFamily::Hash,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Reserved,
        public_key_len: Some(64),
        signature_len: Some(49856),
    },
    SchemeInfo {
        id: SchemeId::LMS_SHA256,
        canonical: "lms-sha256-n32-w4",
        short: "lms-sha256",
        family: SchemeFamily::Hash,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Active,
        public_key_len: Some(56),
        signature_len: None,
    },
    SchemeInfo {
        id: SchemeId::FN_DSA_512,
        canonical: "fn-dsa-512-fips206-v1",
        short: "fn-dsa-512",
        family: SchemeFamily::Lattice,
        nist_category: Some(1),
        genesis_status: SchemeStatus::Reserved,
        public_key_len: None,
        signature_len: None,
    },
    SchemeInfo {
        id: SchemeId::FN_DSA_1024,
        canonical: "fn-dsa-1024-fips206-v1",
        short: "fn-dsa-1024",
        family: SchemeFamily::Lattice,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Reserved,
        public_key_len: None,
        signature_len: None,
    },
    SchemeInfo {
        id: SchemeId::BPQS1_BURNED,
        canonical: "budlum-bpqs-l5-v1",
        short: "bpqs-l5",
        family: SchemeFamily::Hash,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Burned,
        public_key_len: None,
        signature_len: None,
    },
    SchemeInfo {
        id: SchemeId::BPQS2_L5,
        canonical: "budlum-bpqs2-l5-shake256-v1",
        short: "bpqs2-l5",
        family: SchemeFamily::Hash,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Active,
        public_key_len: None,
        signature_len: Some(2676),
    },
    SchemeInfo {
        id: SchemeId::BPQS2_L5_DEVICE,
        canonical: "budlum-bpqs2-l5-device-shake256-v1",
        short: "bpqs2-l5-device",
        family: SchemeFamily::Hash,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Active,
        public_key_len: None,
        signature_len: Some(2484),
    },
    SchemeInfo {
        id: SchemeId::BPQS2_L3,
        canonical: "budlum-bpqs2-l3-shake256-v1",
        short: "bpqs2-l3",
        family: SchemeFamily::Hash,
        nist_category: Some(3),
        genesis_status: SchemeStatus::Reserved,
        public_key_len: None,
        signature_len: Some(1628),
    },
    SchemeInfo {
        id: SchemeId::BPQS2_TEST,
        canonical: "budlum-bpqs2-test-shake256-v1",
        short: "bpqs2-test",
        family: SchemeFamily::Hash,
        nist_category: None,
        genesis_status: SchemeStatus::Active,
        public_key_len: None,
        signature_len: Some(2292),
    },
    SchemeInfo {
        id: SchemeId::LDF_PAIR_SEAL,
        canonical: "ldf-v2-pair-seal",
        short: "ldf-v2",
        family: SchemeFamily::PairConsensus,
        nist_category: None,
        genesis_status: SchemeStatus::Active,
        public_key_len: None,
        signature_len: None,
    },
    SchemeInfo {
        id: SchemeId::X25519_MLKEM768,
        canonical: "x25519mlkem768-rfc10024",
        short: "x25519mlkem768",
        family: SchemeFamily::HybridKem,
        nist_category: Some(3),
        genesis_status: SchemeStatus::Active,
        public_key_len: Some(1216),
        signature_len: Some(1120),
    },
    SchemeInfo {
        id: SchemeId::HPKE_MLKEM768_X25519,
        canonical: "hpke-mlkem768-x25519-0x647a",
        short: "hpke-0x647a",
        family: SchemeFamily::HybridKem,
        nist_category: Some(3),
        genesis_status: SchemeStatus::Active,
        public_key_len: Some(1216),
        signature_len: Some(1120),
    },
    SchemeInfo {
        id: SchemeId::ML_KEM_1024,
        canonical: "ml-kem-1024-fips203-v1",
        short: "ml-kem-1024",
        family: SchemeFamily::LatticeKem,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Reserved,
        public_key_len: Some(1568),
        signature_len: Some(1568),
    },
    SchemeInfo {
        id: SchemeId::BUDZERO_STARK_V2,
        canonical: "budzero-stark-v2",
        short: "budzero-stark-v2",
        family: SchemeFamily::Stark,
        nist_category: Some(1),
        genesis_status: SchemeStatus::Active,
        public_key_len: None,
        signature_len: None,
    },
];

/// Who is moving a scheme along the ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionSource {
    /// The Frost Alarm. Automatic, in the block that accepted the proof.
    CanaryAlarm,
    /// A forward-dated protocol decision: a retirement adopted by both lanes
    /// that takes effect at its cutoff height, never before. It retires
    /// (`Active -> Deprecated -> Disabled`) and never activates.
    ProtocolCutoff,
    /// Ordinary governance. Only `Reserved -> Active`.
    Governance,
}

/// A refused registry operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemeError {
    /// The identifier is not in the table.
    UnknownScheme(SchemeId),
    /// The step is not one rung forward.
    IllegalTransition {
        /// The current status.
        from: SchemeStatus,
        /// The requested status.
        to: SchemeStatus,
    },
    /// The source may not take this step.
    SourceNotAllowed {
        /// The refused source.
        source: TransitionSource,
        /// The requested status.
        to: SchemeStatus,
    },
    /// The finality domain cannot leave the ladder's working rungs: no
    /// source may disable it.
    FinalityDomainStaysEnabled,
    /// A forward-dated retirement asked for before its cutoff height.
    BeforeCutoff {
        /// The height the decision takes effect at.
        cutoff_height: u64,
        /// The height of the request.
        height: u64,
    },
}

impl std::fmt::Display for SchemeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownScheme(id) => write!(f, "unknown scheme 0x{:04x}", id.0),
            Self::IllegalTransition { from, to } => {
                write!(f, "illegal scheme transition {from:?} -> {to:?}")
            }
            Self::SourceNotAllowed { source, to } => {
                write!(f, "{source:?} may not move a scheme to {to:?}")
            }
            Self::FinalityDomainStaysEnabled => {
                write!(f, "the finality domain 0x0601 can never be disabled")
            }
            Self::BeforeCutoff {
                cutoff_height,
                height,
            } => write!(
                f,
                "the retirement takes effect at height {cutoff_height}, not at {height}"
            ),
        }
    }
}

impl std::error::Error for SchemeError {}

/// The domain tag of the registry commitment.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub const REGISTRY_COMMITMENT_TAG: &[u8] = b"BDLM_SCHEME_REGISTRY_V1";

/// The scheme statuses of a chain.
///
/// Ordered maps keep iteration deterministic: the registry is consensus data,
/// and every node must walk it in the same order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemeStatusRegistry {
    schemes: BTreeMap<u16, SchemeStatus>,
}

impl SchemeStatusRegistry {
    /// The registry of a fresh genesis: every row at its genesis status.
    #[must_use]
    pub fn genesis() -> Self {
        let mut schemes: BTreeMap<u16, SchemeStatus> =
            SCHEMES.iter().map(|s| (s.id.0, s.genesis_status)).collect();
        // This is a tombstone only: the burned wire number has no SchemeInfo,
        // name, parameters or implementation and cannot be reactivated.
        for id in BURNED_SCHEME_IDS {
            schemes.insert(*id, SchemeStatus::Burned);
        }
        Self { schemes }
    }

    /// Whether every status is the one a fresh genesis gives it.
    #[must_use]
    pub fn is_genesis(&self) -> bool {
        *self == Self::genesis()
    }

    /// The statuses as `(identifier, status byte)` pairs in ascending
    /// identifier order. The snapshot stores this form.
    #[must_use]
    pub fn entries(&self) -> Vec<(u16, u8)> {
        self.schemes
            .iter()
            .map(|(id, s)| (*id, s.to_byte()))
            .collect()
    }

    /// Rebuild a registry from stored entries.
    ///
    /// The result must have exactly the identifiers of the scheme table: a
    /// snapshot that drops a row, adds one or carries a status byte no status
    /// uses is refused, not repaired.
    ///
    /// # Errors
    ///
    /// A message naming the first thing wrong with the entries.
    pub fn from_entries(schemes: &[(u16, u8)]) -> Result<Self, String> {
        let mut registry = Self::genesis();
        let expected = registry.entries();
        let ids = |entries: &[(u16, u8)]| entries.iter().map(|(id, _)| *id).collect::<Vec<u16>>();
        if ids(schemes) != ids(&expected) {
            return Err(String::from(
                "scheme registry entries do not match the scheme table",
            ));
        }
        for (id, byte) in schemes {
            let status = SchemeStatus::from_byte(*byte)
                .ok_or_else(|| format!("scheme 0x{id:04x} has unknown status byte {byte}"))?;
            if BURNED_SCHEME_IDS.contains(id) && status != SchemeStatus::Burned {
                return Err(format!(
                    "burned scheme identifier 0x{id:04x} cannot be restored"
                ));
            }
            registry.schemes.insert(*id, status);
        }
        Ok(registry)
    }

    /// A 32-byte commitment to every status, folded into the state root when
    /// the registry differs from genesis. Every field is fixed width and the
    /// list is counted, so the encoding is unambiguous.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        use sha3::{Digest, Sha3_256};
        let schemes = self.entries();
        let mut hasher = Sha3_256::new();
        hasher.update(REGISTRY_COMMITMENT_TAG);
        hasher.update(
            u32::try_from(schemes.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for (id, byte) in &schemes {
            hasher.update(id.to_be_bytes());
            hasher.update([*byte]);
        }
        hasher.finalize().into()
    }

    /// The status of a scheme. Identifiers in the NIST additional range are
    /// `Reserved`; any other unlisted identifier is `None`.
    #[must_use]
    pub fn scheme_status(&self, id: SchemeId) -> Option<SchemeStatus> {
        if let Some(status) = self.schemes.get(&id.0) {
            return Some(*status);
        }
        id.is_nist_additional().then_some(SchemeStatus::Reserved)
    }

    /// Whether objects of this scheme may be verified.
    #[must_use]
    pub fn scheme_verifies(&self, id: SchemeId) -> bool {
        self.scheme_status(id).is_some_and(SchemeStatus::verifies)
    }

    /// Whether new objects of this scheme may be created.
    #[must_use]
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub fn scheme_signs(&self, id: SchemeId) -> bool {
        self.scheme_status(id).is_some_and(SchemeStatus::signs)
    }

    /// Move a scheme one rung forward.
    ///
    /// # Errors
    ///
    /// [`SchemeError`] when the scheme is unknown, the step is not exactly one
    /// rung forward, or the source may not take that step.
    pub fn transition_scheme(
        &mut self,
        id: SchemeId,
        to: SchemeStatus,
        source: TransitionSource,
    ) -> Result<(), SchemeError> {
        let from = self
            .scheme_status(id)
            .ok_or(SchemeError::UnknownScheme(id))?;
        check_step(id, from, to, source)?;
        self.schemes.insert(id.0, to);
        Ok(())
    }
}

fn check_step(
    id: SchemeId,
    from: SchemeStatus,
    to: SchemeStatus,
    source: TransitionSource,
) -> Result<(), SchemeError> {
    if from.next() != Some(to) {
        return Err(SchemeError::IllegalTransition { from, to });
    }
    if id == SchemeId::LDF_PAIR_SEAL && to == SchemeStatus::Disabled {
        return Err(SchemeError::FinalityDomainStaysEnabled);
    }
    let allowed = match source {
        TransitionSource::CanaryAlarm => true,
        TransitionSource::ProtocolCutoff => to != SchemeStatus::Active,
        TransitionSource::Governance => to == SchemeStatus::Active,
    };
    if !allowed {
        return Err(SchemeError::SourceNotAllowed { source, to });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_table_is_sorted_and_unique() {
        for pair in SCHEMES.windows(2) {
            if let [a, b] = pair {
                assert!(a.id < b.id, "scheme table must be sorted by identifier");
            }
        }
    }

    #[test]
    fn scheme_table_matches_the_spec_sizes() {
        let sizes = |id: SchemeId| {
            id.info()
                .map(|i| (i.public_key_len, i.signature_len, i.nist_category))
        };
        assert_eq!(sizes(SchemeId::BURNED_0102), None);
        assert_eq!(
            sizes(SchemeId::ML_DSA_87),
            Some((Some(2592), Some(4627), Some(5)))
        );
        assert_eq!(
            sizes(SchemeId::SLH_DSA_SHAKE_256S),
            Some((Some(64), Some(29792), Some(5)))
        );
        assert_eq!(
            sizes(SchemeId::SLH_DSA_SHAKE_128S),
            Some((Some(32), Some(7856), Some(1)))
        );
        assert_eq!(sizes(SchemeId::ED25519), Some((Some(32), Some(64), None)));
    }

    #[test]
    fn genesis_statuses_follow_section_6_5() {
        let reg = SchemeStatusRegistry::genesis();
        assert_eq!(
            reg.scheme_status(SchemeId::ML_DSA_87),
            Some(SchemeStatus::Active)
        );
        assert_eq!(
            reg.scheme_status(SchemeId::ML_DSA_44),
            Some(SchemeStatus::Reserved)
        );
        assert_eq!(
            reg.scheme_status(SchemeId::SR25519_VRF),
            Some(SchemeStatus::Disabled)
        );
        assert_eq!(
            reg.scheme_status(SchemeId(0x0512)),
            Some(SchemeStatus::Reserved)
        );
        assert_eq!(reg.scheme_status(SchemeId(0x7777)), None);
    }

    #[test]
    fn unknown_and_disabled_schemes_do_not_verify() {
        let mut reg = SchemeStatusRegistry::genesis();
        assert!(!reg.scheme_verifies(SchemeId(0x7777)));
        assert!(!reg.scheme_verifies(SchemeId::SR25519_VRF));
        assert!(reg.scheme_verifies(SchemeId::ML_DSA_87));
        for to in [SchemeStatus::Deprecated, SchemeStatus::Disabled] {
            assert!(reg
                .transition_scheme(SchemeId::ML_DSA_87, to, TransitionSource::CanaryAlarm)
                .is_ok());
        }
        assert!(!reg.scheme_verifies(SchemeId::ML_DSA_87));
    }

    #[test]
    fn no_source_can_disable_the_finality_domain() {
        let mut reg = SchemeStatusRegistry::genesis();
        assert_eq!(
            reg.scheme_status(SchemeId::LDF_PAIR_SEAL),
            Some(SchemeStatus::Active)
        );
        assert!(reg
            .transition_scheme(
                SchemeId::LDF_PAIR_SEAL,
                SchemeStatus::Deprecated,
                TransitionSource::CanaryAlarm
            )
            .is_ok());
        for source in [
            TransitionSource::CanaryAlarm,
            TransitionSource::ProtocolCutoff,
            TransitionSource::Governance,
        ] {
            assert_eq!(
                reg.transition_scheme(SchemeId::LDF_PAIR_SEAL, SchemeStatus::Disabled, source),
                Err(SchemeError::FinalityDomainStaysEnabled)
            );
        }
        assert!(reg.scheme_verifies(SchemeId::LDF_PAIR_SEAL));
    }

    #[test]
    fn the_ladder_has_no_shortcuts() {
        let mut reg = SchemeStatusRegistry::genesis();
        let skip = reg.transition_scheme(
            SchemeId::ML_DSA_87,
            SchemeStatus::Disabled,
            TransitionSource::ProtocolCutoff,
        );
        assert_eq!(
            skip,
            Err(SchemeError::IllegalTransition {
                from: SchemeStatus::Active,
                to: SchemeStatus::Disabled
            })
        );
        let back = reg.transition_scheme(
            SchemeId::ML_DSA_87,
            SchemeStatus::Reserved,
            TransitionSource::ProtocolCutoff,
        );
        assert!(back.is_err());
    }

    #[test]
    fn a_protocol_cutoff_retires_and_never_activates() {
        let mut reg = SchemeStatusRegistry::genesis();
        assert_eq!(
            reg.transition_scheme(
                SchemeId::ML_DSA_44,
                SchemeStatus::Active,
                TransitionSource::ProtocolCutoff
            ),
            Err(SchemeError::SourceNotAllowed {
                source: TransitionSource::ProtocolCutoff,
                to: SchemeStatus::Active
            })
        );
        for to in [SchemeStatus::Deprecated, SchemeStatus::Disabled] {
            assert!(reg
                .transition_scheme(SchemeId::ED25519, to, TransitionSource::ProtocolCutoff)
                .is_ok());
        }
        assert!(!reg.scheme_verifies(SchemeId::ED25519));
    }

    #[test]
    fn the_second_hash_family_is_lms_alone() {
        let reg = SchemeStatusRegistry::genesis();
        assert_eq!(SchemeId::LMS_SHA256.0, 0x0210);
        assert_eq!(
            reg.scheme_status(SchemeId::LMS_SHA256),
            Some(SchemeStatus::Active)
        );
        assert_eq!(SchemeId::SLH_DSA_SHAKE_256F.0, 0x0204);
        assert_eq!(
            reg.scheme_status(SchemeId::SLH_DSA_SHAKE_256F),
            Some(SchemeStatus::Reserved)
        );
        assert_eq!(
            SchemeId::SLH_DSA_SHAKE_256F.short_name(),
            Some("slh-dsa-shake-256f")
        );
        assert!(SCHEMES
            .iter()
            .all(|s| !s.canonical.starts_with("slh-dsa-sha2")));
        assert_eq!(reg.scheme_status(SchemeId(0x0402)), None);
    }

    #[test]
    fn governance_may_only_activate() {
        let mut reg = SchemeStatusRegistry::genesis();
        assert!(reg
            .transition_scheme(
                SchemeId::ML_DSA_44,
                SchemeStatus::Active,
                TransitionSource::Governance
            )
            .is_ok());
        let refused = reg.transition_scheme(
            SchemeId::ML_DSA_44,
            SchemeStatus::Deprecated,
            TransitionSource::Governance,
        );
        assert_eq!(
            refused,
            Err(SchemeError::SourceNotAllowed {
                source: TransitionSource::Governance,
                to: SchemeStatus::Deprecated
            })
        );
        assert_eq!(
            reg.transition_scheme(
                SchemeId(0x7777),
                SchemeStatus::Active,
                TransitionSource::CanaryAlarm
            ),
            Err(SchemeError::UnknownScheme(SchemeId(0x7777)))
        );
    }

    #[test]
    fn a_burned_identifier_never_comes_back() {
        let mut reg = SchemeStatusRegistry::genesis();
        let burned = SchemeId::BPQS1_BURNED;
        assert_eq!(reg.scheme_status(burned), Some(SchemeStatus::Burned));
        assert!(!reg.scheme_verifies(burned));
        assert!(!reg.scheme_signs(burned));
        for to in [
            SchemeStatus::Reserved,
            SchemeStatus::Active,
            SchemeStatus::Deprecated,
            SchemeStatus::Disabled,
        ] {
            for source in [
                TransitionSource::Governance,
                TransitionSource::CanaryAlarm,
                TransitionSource::ProtocolCutoff,
            ] {
                assert!(reg.transition_scheme(burned, to, source).is_err());
            }
        }
        assert_eq!(
            SchemeStatus::from_byte(SchemeStatus::Burned.to_byte()),
            Some(SchemeStatus::Burned)
        );
        for id in [
            SchemeId::BPQS2_L5,
            SchemeId::BPQS2_L5_DEVICE,
            SchemeId::BPQS2_TEST,
        ] {
            assert!(reg.scheme_signs(id), "{id:?} signs from genesis");
        }
        assert_eq!(
            reg.scheme_status(SchemeId::BPQS2_L3),
            Some(SchemeStatus::Reserved)
        );
    }

    #[test]
    fn burned_0102_is_a_tombstone_not_a_scheme() {
        let registry = SchemeStatusRegistry::genesis();
        let burned = SchemeId::BURNED_0102;
        assert!(BURNED_SCHEME_IDS.contains(&burned.0));
        assert!(burned.info().is_none());
        assert_eq!(registry.scheme_status(burned), Some(SchemeStatus::Burned));
        assert!(!registry.scheme_verifies(burned));
        assert!(!registry.scheme_signs(burned));
        for to in [
            SchemeStatus::Reserved,
            SchemeStatus::Active,
            SchemeStatus::Deprecated,
            SchemeStatus::Disabled,
        ] {
            assert!(registry
                .clone()
                .transition_scheme(burned, to, TransitionSource::CanaryAlarm,)
                .is_err());
        }
        let mut altered = registry.entries();
        if let Some(row) = altered.iter_mut().find(|(id, _)| *id == burned.0) {
            row.1 = SchemeStatus::Active.to_byte();
        }
        assert!(SchemeStatusRegistry::from_entries(&altered).is_err());
    }

    #[test]
    fn registry_entries_round_trip_and_commit() {
        let genesis = SchemeStatusRegistry::genesis();
        assert!(genesis.is_genesis());
        let schemes = genesis.entries();
        assert_eq!(
            SchemeStatusRegistry::from_entries(&schemes),
            Ok(genesis.clone())
        );
        let mut moved = genesis.clone();
        moved
            .transition_scheme(
                SchemeId::ML_DSA_87,
                SchemeStatus::Deprecated,
                TransitionSource::CanaryAlarm,
            )
            .unwrap();
        assert!(!moved.is_genesis());
        assert_ne!(moved.commitment(), genesis.commitment());
        let moved_entries = moved.entries();
        assert_eq!(
            SchemeStatusRegistry::from_entries(&moved_entries),
            Ok(moved)
        );
        // A dropped row, an extra row and an unknown status byte are refused.
        assert!(SchemeStatusRegistry::from_entries(&schemes[1..]).is_err());
        let mut extra = schemes.clone();
        extra.push((0x7777, 1));
        assert!(SchemeStatusRegistry::from_entries(&extra).is_err());
        let mut bad_byte = schemes.clone();
        if let Some(first) = bad_byte.first_mut() {
            first.1 = 9;
        }
        assert!(SchemeStatusRegistry::from_entries(&bad_byte).is_err());
    }
}
