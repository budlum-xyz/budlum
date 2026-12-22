//! Scheme registry.
//!
//! Every signature, key-exchange and proof system carries a [`SchemeId`]. A
//! scheme is never recovered from the length of a key or a signature: the
//! identifier travels with the object, and the lengths in [`SCHEMES`] are used
//! only to reject an object whose bytes do not match the scheme it names.
//!
//! The lifecycle of a scheme is a one-way ladder:
//! `Reserved -> Active -> Deprecated -> Disabled`. A step is taken by exactly
//! one of three sources ([`TransitionSource`]): the quantum canary alarm,
//! which only retires and acts in the block that accepted the proof; a
//! protocol decision adopted by both lanes; or a forward-dated cutoff that
//! such a decision wrote and that takes effect at its height, never before.
//! There is no way back: a scheme that has to return takes a new identifier.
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
const BURNED_SCHEME_IDS: &[u16] = &[0x0003, 0x0101, 0x0102, 0x0201, 0x0301, 0x0302, 0x0401];

impl SchemeId {
    /// Ed25519, RFC 8032 (peer component only).
    pub const ED25519: Self = Self(0x0001);
    /// BLS12-381 min-signature, RFC 9380 with proof of possession.
    pub const BLS12381_MINSIG: Self = Self(0x0002);
    /// Burned wire identifier `0x0102`; it has no assigned scheme.
    pub const BURNED_0102: Self = Self(0x0102);
    /// ML-DSA-87, FIPS 204.
    pub const ML_DSA_87: Self = Self(0x0103);
    /// FN-DSA-1024 (FIPS 206). Reserved: a second row for the lattice leg,
    /// opened only by a protocol decision once FIPS 206 is final, two
    /// independent verifiers agree on the NIST vectors and the wallet signer
    /// is constant time.
    ///
    /// exposed for: the policy tests of a second lattice row.
    pub const FN_DSA_1024: Self = Self(0x0104);
    /// SLH-DSA-SHAKE-256s, FIPS 205.
    pub const SLH_DSA_SHAKE_256S: Self = Self(0x0203);
    /// SLH-DSA-SHAKE-256f, FIPS 205. Held in reserve; no SHA-2 variant of
    /// SLH-DSA is defined.
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const SLH_DSA_SHAKE_256F: Self = Self(0x0204);
    /// SLH-DSA limited-use parameter set (SP 800-230). Reserved: the root
    /// signature may move here once SP 800-230 is final.
    pub const SLH_DSA_LIMITED: Self = Self(0x0205);
    /// LMS over SHA-256 (RFC 8554, `LMOTS_SHA256_N32_W4`). Reserved: the W4
    /// row lane B signed with before the W8 row; a protocol decision may
    /// reopen it.
    pub const LMS_SHA256: Self = Self(0x0210);
    /// LMS over SHA-256 (RFC 8554, `LMOTS_SHA256_N32_W8` with
    /// `LMS_SHA256_M32_H20`): lane B primary, lane A spare. 1 772 B.
    pub const LMS_SHA256_W8: Self = Self(0x0211);
    /// LMS W8 on the 2^10 device tree: the SHA-256 spare for device keys.
    /// Reserved; the BUDL-2 canary alarm opens it (the one activation a
    /// canary alarm takes).
    pub const LMS_SHA256_W8_DEVICE: Self = Self(0x0212);
    /// BUDL-2 level 5, W=16, on the 2^16-leaf tree. Reserved: the W8 row
    /// [`Self::BUDL2_L5_W8`] replaces it; a protocol decision may reopen it.
    pub const BUDL2_L5: Self = Self(0x0411);
    /// BUDL-2 level 5, W=16, on the 1024-leaf device tree. Reserved.
    pub const BUDL2_L5_DEVICE: Self = Self(0x0412);
    /// BUDL-2 level 3 (`N = 24`), W=16, on the 2^16-leaf tree. Reserved.
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub const BUDL2_L3: Self = Self(0x0413);
    /// BUDL-2 on the 16-leaf test tree. No network genesis carries a key of
    /// it; devnet and the test battery do.
    pub const BUDL2_TEST: Self = Self(0x0414);
    /// Hardened BUDL-2 level 5, W=256, on the 2^20-leaf tree: lane A
    /// primary, lane B spare. Leaf `2 * (slot - era_start) + role`.
    pub const BUDL2_L5_W8: Self = Self(0x0415);
    /// Hardened BUDL-2 level 5, W=256, on the 2^10-leaf device tree (D5).
    pub const BUDL2_L5_DEVICE_W8: Self = Self(0x0416);
    /// Hardened BUDL-2 level 3 (`N = 24`), W=256, on the 2^10-leaf device
    /// tree (D3): the default device row.
    pub const BUDL2_L3_DEVICE_W8: Self = Self(0x0417);
    /// The LDF pair seal: the finality domain of the chain, one A-lane
    /// signer and one B-lane locker per block. It has no key of its own; it
    /// names the rule. It can never be disabled.
    pub const LDF_PAIR_SEAL: Self = Self(0x0601);
    /// The LDF succession seal: single-lane mode and the heir certificate
    /// (`SuccessionCertificate`). Like the pair seal it names a rule, has no
    /// key of its own and can never be disabled.
    pub const LDF_SUCCESSION_SEAL: Self = Self(0x0602);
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

    /// Whether the identifier names a finality domain: a rule no source may
    /// ever disable (INV-S2).
    #[must_use]
    const fn is_finality_domain(self) -> bool {
        self.0 == Self::LDF_PAIR_SEAL.0 || self.0 == Self::LDF_SUCCESSION_SEAL.0
    }

    /// Whether the identifier is a stateful hash row (BUDL-2 or LMS). Only
    /// the canary alarm may disable one.
    #[must_use]
    const fn is_hash_row(self) -> bool {
        matches!(
            self.0,
            0x0210..=0x0212 | 0x0411..=0x0417
        )
    }

    /// The account family this identifier is a leg of, `None` for a scheme
    /// that is not an account leg.
    #[must_use]
    pub const fn account_family(self) -> Option<AccountFamily> {
        match self.0 {
            0x0001 => Some(AccountFamily::Classical),
            0x0103 | 0x0104 => Some(AccountFamily::Lattice),
            0x0212 | 0x0412 | 0x0414 | 0x0416 | 0x0417 => Some(AccountFamily::HashDevice),
            _ => None,
        }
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

/// The three families an account is guarded by. A single protocol decision
/// never disables more than one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AccountFamily {
    /// Ed25519.
    Classical,
    /// ML-DSA-87 (and FN-DSA-1024 once opened).
    Lattice,
    /// The device hash key (BUDL-2 device rows, the LMS device spare).
    HashDevice,
}

/// The lifecycle state of a scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchemeStatus {
    /// Defined, not usable.
    Reserved,
    /// Usable for signing and verification.
    Active,
    /// Verification only for new registrations: no new key is registered
    /// under it. An account leg that is already registered under a
    /// deprecated scheme still signs and is still required.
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
    /// Canonical string.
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

/// The scheme table. Sorted by identifier.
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
        id: SchemeId::FN_DSA_1024,
        canonical: "fn-dsa-1024-fips206-v1",
        short: "fn-dsa-1024",
        family: SchemeFamily::Lattice,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Reserved,
        public_key_len: Some(1793),
        signature_len: None,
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
        id: SchemeId::SLH_DSA_LIMITED,
        canonical: "slh-dsa-limited-sp800-230",
        short: "slh-dsa-limited",
        family: SchemeFamily::Hash,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Reserved,
        public_key_len: Some(64),
        signature_len: None,
    },
    SchemeInfo {
        id: SchemeId::LMS_SHA256,
        canonical: "lms-sha256-n32-w4",
        short: "lms-sha256",
        family: SchemeFamily::Hash,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Reserved,
        public_key_len: Some(56),
        signature_len: Some(2828),
    },
    SchemeInfo {
        id: SchemeId::LMS_SHA256_W8,
        canonical: "lms-sha256-m32-h20-lmots-n32-w8",
        short: "lms-sha256-w8",
        family: SchemeFamily::Hash,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Active,
        public_key_len: Some(56),
        signature_len: Some(1772),
    },
    SchemeInfo {
        id: SchemeId::LMS_SHA256_W8_DEVICE,
        canonical: "lms-sha256-m32-h10-lmots-n32-w8",
        short: "lms-sha256-w8-device",
        family: SchemeFamily::Hash,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Reserved,
        public_key_len: Some(56),
        signature_len: Some(1452),
    },
    SchemeInfo {
        id: SchemeId::BUDL2_L5,
        canonical: "budlum-budl2-l5-shake256-v1",
        short: "budl2-l5",
        family: SchemeFamily::Hash,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Reserved,
        public_key_len: None,
        signature_len: Some(2676),
    },
    SchemeInfo {
        id: SchemeId::BUDL2_L5_DEVICE,
        canonical: "budlum-budl2-l5-device-shake256-v1",
        short: "budl2-l5-device",
        family: SchemeFamily::Hash,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Reserved,
        public_key_len: None,
        signature_len: Some(2484),
    },
    SchemeInfo {
        id: SchemeId::BUDL2_L3,
        canonical: "budlum-budl2-l3-shake256-v1",
        short: "budl2-l3",
        family: SchemeFamily::Hash,
        nist_category: Some(3),
        genesis_status: SchemeStatus::Reserved,
        public_key_len: None,
        signature_len: Some(1628),
    },
    SchemeInfo {
        id: SchemeId::BUDL2_TEST,
        canonical: "budlum-budl2-test-shake256-v1",
        short: "budl2-test",
        family: SchemeFamily::Hash,
        nist_category: None,
        genesis_status: SchemeStatus::Active,
        public_key_len: None,
        signature_len: Some(2292),
    },
    SchemeInfo {
        id: SchemeId::BUDL2_L5_W8,
        canonical: "budlum-budl2-l5-w8-shake256-v1",
        short: "budl2-l5-w8",
        family: SchemeFamily::Hash,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Active,
        public_key_len: Some(48),
        signature_len: Some(1748),
    },
    SchemeInfo {
        id: SchemeId::BUDL2_L5_DEVICE_W8,
        canonical: "budlum-budl2-l5-device-w8-shake256-v1",
        short: "budl2-l5-device-w8",
        family: SchemeFamily::Hash,
        nist_category: Some(5),
        genesis_status: SchemeStatus::Active,
        public_key_len: Some(48),
        signature_len: Some(1428),
    },
    SchemeInfo {
        id: SchemeId::BUDL2_L3_DEVICE_W8,
        canonical: "budlum-budl2-l3-device-w8-shake256-v1",
        short: "budl2-l3-device-w8",
        family: SchemeFamily::Hash,
        nist_category: Some(3),
        genesis_status: SchemeStatus::Active,
        public_key_len: Some(40),
        signature_len: Some(884),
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
        id: SchemeId::LDF_SUCCESSION_SEAL,
        canonical: "ldf-v2-succession-seal",
        short: "ldf-v2-succession",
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
    /// The quantum canary alarm, in the block that accepted the proof. It
    /// only retires (`Active -> Deprecated -> Disabled`) and never activates.
    CanaryAlarm,
    /// A decision adopted by both lanes. It may take any one-rung step.
    ProtocolDecision,
    /// A forward-dated retirement that a decision wrote: it takes effect at
    /// its cutoff height, never before, and never activates.
    ProtocolCutoff,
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
    /// A hash row (BUDL-2 or LMS) is disabled only by the canary alarm.
    HashRowDisabledOnlyByCanary(SchemeId),
    /// One protocol decision would disable more than one account family.
    DecisionDisablesTwoAccountFamilies,
    /// A decision listed no step, or listed one scheme twice.
    MalformedDecision,
    /// A forward-dated retirement asked for before its cutoff epoch.
    BeforeCutoff {
        /// The epoch the decision takes effect at.
        cutoff_epoch: u64,
        /// The epoch of the request.
        epoch: u64,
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
            Self::FinalityDomainStaysEnabled => write!(
                f,
                "the finality domains 0x0601 and 0x0602 can never be disabled"
            ),
            Self::HashRowDisabledOnlyByCanary(id) => write!(
                f,
                "hash row 0x{:04x} is disabled only by the canary alarm",
                id.0
            ),
            Self::DecisionDisablesTwoAccountFamilies => write!(
                f,
                "one protocol decision may not disable two account families"
            ),
            Self::MalformedDecision => write!(f, "malformed protocol decision"),
            Self::BeforeCutoff {
                cutoff_epoch,
                epoch,
            } => write!(
                f,
                "the retirement takes effect at epoch {cutoff_epoch}, not at {epoch}"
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

    /// The registry of a chain that disabled the schemes `disabled` and
    /// changed nothing else: what a tool without the chain's state knows from
    /// a node's `disabledSchemes`.
    ///
    /// # Errors
    ///
    /// An identifier the scheme table does not list.
    pub fn with_disabled(disabled: &[u16]) -> Result<Self, String> {
        let mut registry = Self::genesis();
        for id in disabled {
            let status = registry
                .schemes
                .get_mut(id)
                .filter(|status| **status != SchemeStatus::Burned)
                .ok_or_else(|| format!("scheme 0x{id:04x} is not in the scheme table"))?;
            *status = SchemeStatus::Disabled;
        }
        Ok(registry)
    }

    /// The identifiers of the schemes this chain disabled, ascending.
    #[must_use]
    pub fn disabled(&self) -> Vec<u16> {
        self.schemes
            .iter()
            .filter(|(_, status)| **status == SchemeStatus::Disabled)
            .map(|(id, _)| *id)
            .collect()
    }

    /// A registry that lists no scheme, so nothing verifies under it. The
    /// fail-closed stand-in for a caller that holds no chain registry and
    /// must not accept a signature.
    #[must_use]
    pub fn refusing_all() -> Self {
        Self {
            schemes: BTreeMap::new(),
        }
    }

    /// Whether every status is the one a fresh genesis gives it.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn is_genesis(&self) -> bool {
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
        if source == TransitionSource::CanaryAlarm && to == SchemeStatus::Active {
            // The one activation an alarm takes: the SHA-256 device spare,
            // and only once a BUDL-2 device row has left Active.
            let budl_device_hit = [SchemeId::BUDL2_L3_DEVICE_W8, SchemeId::BUDL2_L5_DEVICE_W8]
                .iter()
                .any(|row| {
                    self.scheme_status(*row)
                        .is_some_and(|status| status > SchemeStatus::Active)
                });
            if !budl_device_hit {
                return Err(SchemeError::SourceNotAllowed { source, to });
            }
        }
        self.schemes.insert(id.0, to);
        Ok(())
    }

    /// Apply one protocol decision: a list of one-rung steps adopted by both
    /// lanes as a unit. Either every step applies or none does.
    ///
    /// A decision may disable a leg of at most one account family, so the
    /// guarantee "an account stops only when two families fall" is never
    /// spent by a single vote. Hash rows and finality domains it may not
    /// disable at all ([`check_step`]).
    ///
    /// # Errors
    ///
    /// [`SchemeError`] for the first refused step, or for the decision as a
    /// whole.
    pub fn apply_protocol_decision(
        &mut self,
        steps: &[(SchemeId, SchemeStatus)],
    ) -> Result<(), SchemeError> {
        self.apply_governed_steps(steps, TransitionSource::ProtocolDecision)
    }

    /// The account families none of whose schemes verifies any more.
    #[must_use]
    fn account_families_down(&self) -> std::collections::BTreeSet<AccountFamily> {
        [
            AccountFamily::Classical,
            AccountFamily::Lattice,
            AccountFamily::HashDevice,
        ]
        .into_iter()
        .filter(|family| {
            !SCHEMES
                .iter()
                .any(|row| row.id.account_family() == Some(*family) && self.scheme_verifies(row.id))
        })
        .collect()
    }

    /// Apply the steps of a governed decision (an immediate protocol decision
    /// or a forward-dated cutoff) as a unit. Besides the per-step rules
    /// ([`check_step`]), a decision may disable a leg of at most one account
    /// family, and may never be the one that brings a second family down:
    /// two votes in a row, or two proposals in one block, cannot spend the
    /// guarantee a single vote cannot. Only the canaries take a second
    /// family down.
    ///
    /// # Errors
    ///
    /// [`SchemeError`] for the first refused step, or for the decision as a
    /// whole; the registry is unchanged then.
    pub fn apply_governed_steps(
        &mut self,
        steps: &[(SchemeId, SchemeStatus)],
        source: TransitionSource,
    ) -> Result<(), SchemeError> {
        if steps.is_empty() {
            return Err(SchemeError::MalformedDecision);
        }
        let mut families = std::collections::BTreeSet::new();
        let mut seen = std::collections::BTreeSet::new();
        for (id, to) in steps {
            if !seen.insert(id.0) {
                return Err(SchemeError::MalformedDecision);
            }
            if *to == SchemeStatus::Disabled {
                if let Some(family) = id.account_family() {
                    families.insert(family);
                }
            }
        }
        if families.len() > 1 {
            return Err(SchemeError::DecisionDisablesTwoAccountFamilies);
        }
        let mut next = self.clone();
        for (id, to) in steps {
            next.transition_scheme(*id, *to, source)?;
        }
        let before = self.account_families_down().len();
        let after = next.account_families_down().len();
        if after > before && after >= 2 {
            return Err(SchemeError::DecisionDisablesTwoAccountFamilies);
        }
        *self = next;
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
    if id.is_finality_domain() && to == SchemeStatus::Disabled {
        return Err(SchemeError::FinalityDomainStaysEnabled);
    }
    if id.is_hash_row() && to == SchemeStatus::Disabled && source != TransitionSource::CanaryAlarm {
        return Err(SchemeError::HashRowDisabledOnlyByCanary(id));
    }
    let allowed = match source {
        TransitionSource::CanaryAlarm => {
            to != SchemeStatus::Active || id == SchemeId::LMS_SHA256_W8_DEVICE
        }
        TransitionSource::ProtocolCutoff => to != SchemeStatus::Active,
        TransitionSource::ProtocolDecision => true,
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
        assert_eq!(sizes(SchemeId::ED25519), Some((Some(32), Some(64), None)));
    }

    #[test]
    fn genesis_statuses_follow_the_scheme_table() {
        let reg = SchemeStatusRegistry::genesis();
        assert_eq!(
            reg.scheme_status(SchemeId::ML_DSA_87),
            Some(SchemeStatus::Active)
        );
        assert_eq!(
            reg.scheme_status(SchemeId::SLH_DSA_SHAKE_256F),
            Some(SchemeStatus::Reserved)
        );
        for id in BURNED_SCHEME_IDS {
            assert_eq!(reg.scheme_status(SchemeId(*id)), Some(SchemeStatus::Burned));
            assert!(SchemeId(*id).info().is_none(), "0x{id:04x} has no row");
        }
        assert_eq!(
            reg.scheme_status(SchemeId(0x0512)),
            Some(SchemeStatus::Reserved)
        );
        assert_eq!(reg.scheme_status(SchemeId(0x7777)), None);
    }

    #[test]
    fn a_tool_rebuilds_the_statuses_from_the_disabled_schemes() {
        let told = [SchemeId::ED25519.0, SchemeId::BUDL2_L5_W8.0];
        let registry = SchemeStatusRegistry::with_disabled(&told).unwrap();
        assert_eq!(registry.disabled(), told);
        assert!(!registry.scheme_verifies(SchemeId::ED25519));
        assert!(registry.scheme_verifies(SchemeId::ML_DSA_87));
        let genesis = SchemeStatusRegistry::with_disabled(&[]).unwrap();
        assert!(genesis.is_genesis() && genesis.disabled().is_empty());
        for unknown in [0xfffe, BURNED_SCHEME_IDS[0]] {
            assert!(SchemeStatusRegistry::with_disabled(&[unknown]).is_err());
        }
    }

    #[test]
    fn unknown_and_disabled_schemes_do_not_verify() {
        let mut reg = SchemeStatusRegistry::genesis();
        assert!(!reg.scheme_verifies(SchemeId(0x7777)));
        assert!(!reg.scheme_verifies(SchemeId(0x0003)));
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
            TransitionSource::ProtocolDecision,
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
                SchemeId::SLH_DSA_SHAKE_256F,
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
            Some(SchemeStatus::Reserved)
        );
        assert_eq!(SchemeId::LMS_SHA256_W8.0, 0x0211);
        assert_eq!(
            reg.scheme_status(SchemeId::LMS_SHA256_W8),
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
    fn only_a_protocol_decision_activates() {
        let mut reg = SchemeStatusRegistry::genesis();
        assert_eq!(
            reg.transition_scheme(
                SchemeId::SLH_DSA_SHAKE_256F,
                SchemeStatus::Active,
                TransitionSource::CanaryAlarm
            ),
            Err(SchemeError::SourceNotAllowed {
                source: TransitionSource::CanaryAlarm,
                to: SchemeStatus::Active
            })
        );
        for to in [
            SchemeStatus::Active,
            SchemeStatus::Deprecated,
            SchemeStatus::Disabled,
        ] {
            assert!(reg
                .transition_scheme(
                    SchemeId::SLH_DSA_SHAKE_256F,
                    to,
                    TransitionSource::ProtocolDecision
                )
                .is_ok());
        }
        assert!(!reg.scheme_verifies(SchemeId::SLH_DSA_SHAKE_256F));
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
        let burned = SchemeId(0x0401);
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
                TransitionSource::ProtocolDecision,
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
            SchemeId::BUDL2_L5_W8,
            SchemeId::BUDL2_L5_DEVICE_W8,
            SchemeId::BUDL2_L3_DEVICE_W8,
            SchemeId::BUDL2_TEST,
        ] {
            assert!(reg.scheme_signs(id), "{id:?} signs from genesis");
        }
        for id in [
            SchemeId::BUDL2_L5,
            SchemeId::BUDL2_L5_DEVICE,
            SchemeId::BUDL2_L3,
        ] {
            assert_eq!(reg.scheme_status(id), Some(SchemeStatus::Reserved));
        }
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

    #[test]
    fn scheme_registry_matches_directive_table() {
        use SchemeStatus::{Active, Reserved};
        // (identifier, genesis status, public key, signature) per section 5.
        let table: &[(u16, SchemeStatus, Option<usize>, Option<usize>)] = &[
            (0x0001, Active, Some(32), Some(64)),
            (0x0103, Active, Some(2592), Some(4627)),
            (0x0203, Active, Some(64), Some(29792)),
            (0x0415, Active, Some(48), Some(1748)),
            (0x0416, Active, Some(48), Some(1428)),
            (0x0417, Active, Some(40), Some(884)),
            (0x0211, Active, Some(56), Some(1772)),
            (0x0602, Active, None, None),
            (0x0601, Active, None, None),
            (0x0411, Reserved, None, Some(2676)),
            (0x0412, Reserved, None, Some(2484)),
            (0x0413, Reserved, None, Some(1628)),
            (0x0210, Reserved, Some(56), Some(2828)),
            (0x0212, Reserved, Some(56), Some(1452)),
            (0x0104, Reserved, Some(1793), None),
            (0x0205, Reserved, Some(64), None),
        ];
        let reg = SchemeStatusRegistry::genesis();
        for (id, status, pk, sig) in table {
            let info = SchemeId(*id)
                .info()
                .unwrap_or_else(|| panic!("0x{id:04x} row"));
            assert_eq!(info.genesis_status, *status, "0x{id:04x}");
            assert_eq!(
                reg.scheme_status(SchemeId(*id)),
                Some(*status),
                "0x{id:04x}"
            );
            assert_eq!(info.public_key_len, *pk, "0x{id:04x}");
            assert_eq!(info.signature_len, *sig, "0x{id:04x}");
        }
        // The NIST additional range stays closed.
        for id in [0x0500u16, 0x0555, 0x05FF] {
            assert_eq!(reg.scheme_status(SchemeId(id)), Some(Reserved));
            assert!(!reg.scheme_verifies(SchemeId(id)));
        }
        // Account families: one classical, one lattice, the hash device rows.
        assert_eq!(
            SchemeId::ED25519.account_family(),
            Some(AccountFamily::Classical)
        );
        assert_eq!(
            SchemeId::ML_DSA_87.account_family(),
            Some(AccountFamily::Lattice)
        );
        assert_eq!(
            SchemeId::BUDL2_L3_DEVICE_W8.account_family(),
            Some(AccountFamily::HashDevice)
        );
        assert_eq!(SchemeId::BUDL2_L5_W8.account_family(), None);
    }

    #[test]
    fn reserved_rows_refuse_until_activated() {
        let mut reg = SchemeStatusRegistry::genesis();
        for id in [
            SchemeId::BUDL2_L5,
            SchemeId::BUDL2_L5_DEVICE,
            SchemeId::BUDL2_L3,
            SchemeId::LMS_SHA256,
            SchemeId::LMS_SHA256_W8_DEVICE,
            SchemeId::FN_DSA_1024,
            SchemeId::SLH_DSA_LIMITED,
        ] {
            assert!(!reg.scheme_verifies(id), "{id:?} verifies while reserved");
            assert!(!reg.scheme_signs(id), "{id:?} signs while reserved");
        }
        reg.apply_protocol_decision(&[(SchemeId::BUDL2_L5, SchemeStatus::Active)])
            .unwrap();
        assert!(reg.scheme_verifies(SchemeId::BUDL2_L5));
        assert!(reg.scheme_signs(SchemeId::BUDL2_L5));
        // The canary does not open a reserved row other than the device spare,
        // and opens that one only after a BUDL-2 device row was hit.
        assert!(reg
            .transition_scheme(
                SchemeId::LMS_SHA256,
                SchemeStatus::Active,
                TransitionSource::CanaryAlarm
            )
            .is_err());
        assert!(reg
            .transition_scheme(
                SchemeId::LMS_SHA256_W8_DEVICE,
                SchemeStatus::Active,
                TransitionSource::CanaryAlarm
            )
            .is_err());
        reg.transition_scheme(
            SchemeId::BUDL2_L3_DEVICE_W8,
            SchemeStatus::Deprecated,
            TransitionSource::CanaryAlarm,
        )
        .unwrap();
        reg.transition_scheme(
            SchemeId::LMS_SHA256_W8_DEVICE,
            SchemeStatus::Active,
            TransitionSource::CanaryAlarm,
        )
        .unwrap();
        assert!(reg.scheme_signs(SchemeId::LMS_SHA256_W8_DEVICE));
    }

    /// INV-S1 across decisions: two votes in a row cannot take two account
    /// families down, where one vote cannot; a canary still can.
    #[test]
    fn sequential_decisions_cannot_take_two_account_families_down() {
        let mut reg = SchemeStatusRegistry::genesis();
        for id in [SchemeId::ED25519, SchemeId::ML_DSA_87] {
            reg.apply_protocol_decision(&[(id, SchemeStatus::Deprecated)])
                .unwrap();
        }
        reg.apply_protocol_decision(&[(SchemeId::ED25519, SchemeStatus::Disabled)])
            .unwrap();
        assert_eq!(reg.account_families_down().len(), 1);
        let before = reg.clone();
        assert_eq!(
            reg.apply_protocol_decision(&[(SchemeId::ML_DSA_87, SchemeStatus::Disabled)]),
            Err(SchemeError::DecisionDisablesTwoAccountFamilies)
        );
        assert_eq!(
            reg.apply_governed_steps(
                &[(SchemeId::ML_DSA_87, SchemeStatus::Disabled)],
                TransitionSource::ProtocolCutoff
            ),
            Err(SchemeError::DecisionDisablesTwoAccountFamilies)
        );
        assert_eq!(reg, before, "a refused decision changes nothing");
        // The canary is not a vote.
        reg.transition_scheme(
            SchemeId::ML_DSA_87,
            SchemeStatus::Disabled,
            TransitionSource::CanaryAlarm,
        )
        .unwrap();
        assert_eq!(reg.account_families_down().len(), 2);
    }

    #[test]
    fn protocol_decision_cannot_disable_two_account_families() {
        let mut reg = SchemeStatusRegistry::genesis();
        reg.apply_protocol_decision(&[
            (SchemeId::ED25519, SchemeStatus::Deprecated),
            (SchemeId::ML_DSA_87, SchemeStatus::Deprecated),
        ])
        .unwrap();
        let before = reg.clone();
        assert_eq!(
            reg.apply_protocol_decision(&[
                (SchemeId::ED25519, SchemeStatus::Disabled),
                (SchemeId::ML_DSA_87, SchemeStatus::Disabled),
            ]),
            Err(SchemeError::DecisionDisablesTwoAccountFamilies)
        );
        assert_eq!(reg, before, "a refused decision changes nothing");
        // One family per decision is allowed.
        reg.apply_protocol_decision(&[(SchemeId::ED25519, SchemeStatus::Disabled)])
            .unwrap();
        assert!(!reg.scheme_verifies(SchemeId::ED25519));
        // A failing step rolls the whole decision back.
        let before = reg.clone();
        assert!(reg
            .apply_protocol_decision(&[
                (SchemeId::SLH_DSA_SHAKE_256F, SchemeStatus::Active),
                (SchemeId::LDF_PAIR_SEAL, SchemeStatus::Disabled),
            ])
            .is_err());
        assert_eq!(reg, before);
        assert_eq!(
            reg.apply_protocol_decision(&[]),
            Err(SchemeError::MalformedDecision)
        );
        assert_eq!(
            reg.apply_protocol_decision(&[
                (SchemeId::SLH_DSA_SHAKE_256F, SchemeStatus::Active),
                (SchemeId::SLH_DSA_SHAKE_256F, SchemeStatus::Active),
            ]),
            Err(SchemeError::MalformedDecision)
        );
    }

    #[test]
    fn hash_rows_only_disabled_by_canary() {
        for id in [
            SchemeId::BUDL2_L5_W8,
            SchemeId::BUDL2_L5_DEVICE_W8,
            SchemeId::BUDL2_L3_DEVICE_W8,
            SchemeId::LMS_SHA256_W8,
        ] {
            assert!(id.is_hash_row());
            let mut reg = SchemeStatusRegistry::genesis();
            reg.apply_protocol_decision(&[(id, SchemeStatus::Deprecated)])
                .unwrap();
            assert_eq!(
                reg.apply_protocol_decision(&[(id, SchemeStatus::Disabled)]),
                Err(SchemeError::HashRowDisabledOnlyByCanary(id))
            );
            assert_eq!(
                reg.transition_scheme(id, SchemeStatus::Disabled, TransitionSource::ProtocolCutoff),
                Err(SchemeError::HashRowDisabledOnlyByCanary(id))
            );
            reg.transition_scheme(id, SchemeStatus::Disabled, TransitionSource::CanaryAlarm)
                .unwrap();
            assert!(!reg.scheme_verifies(id));
        }
        assert!(!SchemeId::SLH_DSA_SHAKE_256S.is_hash_row());
    }

    #[test]
    fn no_source_can_disable_the_succession_seal() {
        let mut reg = SchemeStatusRegistry::genesis();
        reg.transition_scheme(
            SchemeId::LDF_SUCCESSION_SEAL,
            SchemeStatus::Deprecated,
            TransitionSource::CanaryAlarm,
        )
        .unwrap();
        for source in [
            TransitionSource::CanaryAlarm,
            TransitionSource::ProtocolCutoff,
            TransitionSource::ProtocolDecision,
        ] {
            assert_eq!(
                reg.transition_scheme(
                    SchemeId::LDF_SUCCESSION_SEAL,
                    SchemeStatus::Disabled,
                    source
                ),
                Err(SchemeError::FinalityDomainStaysEnabled)
            );
        }
    }
}
