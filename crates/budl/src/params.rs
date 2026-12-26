//! Parameter sets. The 2026-09-19 user decision is "dual-budget": the
//! construction is written once against [`BudlParams`], with one canonical
//! parameter row shipped per security level. Everything here is a constant;
//! nothing is config at runtime.
//!
//! Winternitz arithmetic, recorded so an auditor does not have to re-derive:
//! with `w = 16` (nibbles) and digest size `N` bytes,
//! `LEN1 = 8N / 4 = 2N` message digits, and the checksum needs
//! `LEN2 = floor(log16(LEN1 * 15)) + 1` digits. With `w = 256` (bytes),
//! `LEN1 = N` and `LEN2 = floor(log256(LEN1 * 255)) + 1 = 2` for every
//! `N <= 32`. `LEN = LEN1 + LEN2`.
//!
//! Signature layout for every row:
//! `4 (leaf) + 16 (randomizer) + LEN * N + T_LOG2 * N`.
//! The runtime double-check that the literal constants equal the formula
//! lives in this module's tests.

/// Everything a parameter row fixes.
pub trait BudlParams:
    'static + Sized + Clone + Copy + core::fmt::Debug + PartialEq + Eq + core::hash::Hash
{
    /// Digest length in bytes (same for message, chain elements, node values).
    const N: usize;
    /// Winternitz chain base: 16 (nibble chains) or 256 (byte chains).
    const WIN: u32;
    /// Message digits (`2 * N` at `w = 16`, `N` at `w = 256`).
    const LEN1: usize;
    /// Checksum digits (`floor(log_w(LEN1 * (w - 1))) + 1`).
    const LEN2: usize;
    /// Total chain count per epoch key (`LEN1 + LEN2`).
    const LEN: usize;
    /// Epoch Merkle tree height; number of leaves is `1 << T_LOG2`.
    const T_LOG2: usize;
    /// Few-time ceiling per epoch. 2026-09-19 decision: 4. 2026-09-22
    /// decision (bar-1 record, SECURITY-ARGUMENT.md section 6): 1 - the
    /// few-time domination hunt at q=4 was priced ~2^23 classical
    /// (checksum-exact), tens of orders below the level-5 line, so the
    /// in-family posture moved to one-time. The quadratic-shape caveat
    /// stays with the verifier: quota is a ceremony-log rule, not a
    /// property the wire can prove.
    const Q_MAX: u32 = 1;
    /// True only on full-height ceremony rows (`ParamsL5`, `ParamsL3`).
    /// Small-tree test and benchmark rows inherit `false` so production
    /// verifiers refuse them fail-closed.
    const IS_PRODUCTION: bool = false;
    /// True on the account device row: a production row whose tree is a
    /// device's working key, rotated through the account policy when spent,
    /// rather than a committee key minted once per ceremony.
    const IS_DEVICE: bool = false;
    /// Human name, for test vectors and error strings.
    const NAME: &'static str;
}

/// Runtime check of structural Winternitz invariants on any `BudlParams` row.
pub(crate) fn ensure_valid_params<P: BudlParams>() -> Result<(), crate::error::BudlError> {
    if P::N < 16 || P::N > 32 {
        return Err(crate::error::BudlError::Malformed(
            "BUDL lane width N must lie in 16..=32 bytes",
        ));
    }
    if P::WIN != 16 && P::WIN != 256 {
        return Err(crate::error::BudlError::Malformed(
            "BUDL Winternitz base WIN must equal 16 or 256",
        ));
    }
    if P::LEN1 != digits_per_message(P::N, P::WIN) {
        return Err(crate::error::BudlError::Malformed(
            "BUDL LEN1 must equal 2 * N at WIN 16 and N at WIN 256",
        ));
    }
    if P::LEN2 != checksum_digits(P::LEN1, P::WIN) {
        return Err(crate::error::BudlError::Malformed(
            "BUDL LEN2 does not match the checksum digit count",
        ));
    }
    if P::LEN2 == 0 || P::LEN != P::LEN1 + P::LEN2 || P::LEN > 256 {
        return Err(crate::error::BudlError::Malformed(
            "BUDL LEN / LEN2 checksum geometry is out of bounds",
        ));
    }
    if P::T_LOG2 == 0 || P::T_LOG2 > MAX_T_LOG2 {
        return Err(crate::error::BudlError::Malformed(
            "BUDL tree height T_LOG2 must lie in 1..=20",
        ));
    }
    if P::Q_MAX != 1 {
        return Err(crate::error::BudlError::Malformed(
            "BUDL one-time quota requires Q_MAX == 1",
        ));
    }
    if P::IS_PRODUCTION && !P::IS_DEVICE && P::T_LOG2 < 16 {
        return Err(crate::error::BudlError::Malformed(
            "production BUDL committee rows require T_LOG2 in 16..=20",
        ));
    }
    if P::IS_DEVICE && (!P::IS_PRODUCTION || P::T_LOG2 < DEVICE_T_LOG2) {
        return Err(crate::error::BudlError::Malformed(
            "the device BUDL row is a production row with T_LOG2 >= 10",
        ));
    }
    Ok(())
}

/// The tallest tree any row may carry: `2^20` leaves (the lane rows).
pub const MAX_T_LOG2: usize = 20;

/// Message digits of an `n`-byte digest at Winternitz base `win`.
#[must_use]
const fn digits_per_message(n: usize, win: u32) -> usize {
    if win == 256 {
        n
    } else {
        2 * n
    }
}

/// Checksum digits for `len1` message digits at base `win`:
/// `floor(log_win(len1 * (win - 1))) + 1`.
#[must_use]
const fn checksum_digits(len1: usize, win: u32) -> usize {
    let mut value = len1 as u64 * (win as u64 - 1);
    let mut digits = 1usize;
    while value >= win as u64 {
        value /= win as u64;
        digits += 1;
    }
    digits
}

/// The encoded signature length of a row:
/// `4 (leaf) + 16 (randomizer) + LEN * N + T_LOG2 * N`.
#[must_use]
pub const fn signature_len<P: BudlParams>() -> usize {
    4 + 16 + P::LEN * P::N + P::T_LOG2 * P::N
}

/// The encoded public key length of a row: `P (16) || root (N)`.
#[must_use]
pub const fn public_key_len<P: BudlParams>() -> usize {
    16 + P::N
}

/// Reserved W=16 row (scheme 0x0411, `BUDL2_L5`): NIST level-5 budget. Signature
/// `4 (epoch) + 16 (randomizer) + 67 * 32 (chains) + 16 * 32 (path)` ≈ 2.7 KB.
///
/// LEN1 = 2·32 = 64; LEN2 = floor(log16(64·15)) + 1 = floor(2.47) + 1 = 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
///
/// WIRING: exposed for downstream instantiation at the NIST level-5
/// budget; nothing in-tree signs with it in production today, so the
/// parameter math is pinned by this module's tests and the KAT rows.
pub struct ParamsL5;

impl BudlParams for ParamsL5 {
    const N: usize = 32;
    const WIN: u32 = 16;
    const LEN1: usize = 64;
    const LEN2: usize = 3;
    const LEN: usize = 67;
    const T_LOG2: usize = 16;
    const IS_PRODUCTION: bool = true;
    const NAME: &'static str = "budl-l5-research";
}

/// The smallest tree a device row may carry: 1024 leaves.
const DEVICE_T_LOG2: usize = 10;

/// Reserved W=16 device row (scheme 0x0412, `BUDL2_L5_DEVICE`): the level-5 Winternitz shape of [`ParamsL5`] on a
/// 1024-leaf tree. A device signs one transaction per leaf, and a spent tree
/// is handed over to a fresh device key through the account policy, so the
/// key is minted in a second on the device instead of in a ceremony.
/// Signature `4 + 16 + 67 * 32 + 10 * 32` = 2484 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ParamsL5Device;

impl BudlParams for ParamsL5Device {
    const N: usize = 32;
    const WIN: u32 = 16;
    const LEN1: usize = 64;
    const LEN2: usize = 3;
    const LEN: usize = 67;
    const T_LOG2: usize = DEVICE_T_LOG2;
    const IS_PRODUCTION: bool = true;
    const IS_DEVICE: bool = true;
    const NAME: &'static str = "budl-l5-device";
}

/// Reserved W=16 row (scheme 0x0413, `BUDL2_L3`): NIST level-3 budget (2026-09-19 "dual-budget" decision:
/// written once, transportable).
///
/// LEN1 = 2·24 = 48; LEN2 = floor(log16(48·15)) + 1 = floor(2.37) + 1 = 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
///
/// WIRING: exposed for downstream instantiation at the NIST level-3
/// budget; nothing in-tree signs with it in production today, so the
/// parameter math is pinned by this module's tests and the KAT rows.
pub struct ParamsL3;

impl BudlParams for ParamsL3 {
    const N: usize = 24;
    const WIN: u32 = 16;
    const LEN1: usize = 48;
    const LEN2: usize = 3;
    const LEN: usize = 51;
    const T_LOG2: usize = 16;
    const IS_PRODUCTION: bool = true;
    const NAME: &'static str = "budl-l3-research";
}

/// Lane row `BUDL2_L5_W8` (scheme 0x0415): lane A primary and lane B
/// standby. NIST level 5, byte digits, `2^20` leaves (one era is `2^19`
/// slots with two roles per slot).
///
/// LEN1 = 32; LEN2 = floor(log256(32 * 255)) + 1 = 2; LEN = 34.
/// Signature `4 + 16 + 34 * 32 + 20 * 32 = 1748` bytes; public key
/// `16 + 32 = 48` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ParamsL5W8;

impl BudlParams for ParamsL5W8 {
    const N: usize = 32;
    const WIN: u32 = 256;
    const LEN1: usize = 32;
    const LEN2: usize = 2;
    const LEN: usize = 34;
    const T_LOG2: usize = 20;
    const IS_PRODUCTION: bool = true;
    const NAME: &'static str = "budl2-l5-w8";
}

/// Device row `BUDL2_L5_DEVICE_W8` (scheme 0x0416, D5): the level-5 byte
/// digit shape on a 1024-leaf tree, for vault and institutional accounts.
/// Signature `4 + 16 + 34 * 32 + 10 * 32 = 1428` bytes; public key 48 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ParamsL5DeviceW8;

impl BudlParams for ParamsL5DeviceW8 {
    const N: usize = 32;
    const WIN: u32 = 256;
    const LEN1: usize = 32;
    const LEN2: usize = 2;
    const LEN: usize = 34;
    const T_LOG2: usize = DEVICE_T_LOG2;
    const IS_PRODUCTION: bool = true;
    const IS_DEVICE: bool = true;
    const NAME: &'static str = "budl2-l5-device-w8";
}

/// Device row `BUDL2_L3_DEVICE_W8` (scheme 0x0417, D3, the default device
/// row): 192-bit digests, byte digits, 1024 leaves. The 192-bit width is
/// defensible only because every digest binds the signer parameter and the
/// position (see `SECURITY-ARGUMENT.md`).
///
/// LEN1 = 24; LEN2 = floor(log256(24 * 255)) + 1 = 2; LEN = 26.
/// Signature `4 + 16 + 26 * 24 + 10 * 24 = 884` bytes; public key
/// `16 + 24 = 40` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ParamsL3DeviceW8;

impl BudlParams for ParamsL3DeviceW8 {
    const N: usize = 24;
    const WIN: u32 = 256;
    const LEN1: usize = 24;
    const LEN2: usize = 2;
    const LEN: usize = 26;
    const T_LOG2: usize = DEVICE_T_LOG2;
    const IS_PRODUCTION: bool = true;
    const IS_DEVICE: bool = true;
    const NAME: &'static str = "budl2-l3-device-w8";
}

/// Small-tree byte-digit row for the test battery: the `ParamsL5W8` shape on
/// a 16-leaf tree. Not a parameter row; never accepted by a production
/// verifier.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ParamsTestFastW8;

impl BudlParams for ParamsTestFastW8 {
    const N: usize = 32;
    const WIN: u32 = 256;
    const LEN1: usize = 32;
    const LEN2: usize = 2;
    const LEN: usize = 34;
    const T_LOG2: usize = 4;
    const NAME: &'static str = "budl2-fast-w8-test-only";
}

/// Small-tree 192-bit byte-digit row for the test battery: the
/// `ParamsL3DeviceW8` shape on a 16-leaf tree.
///
/// exposed for: `fuzz/fuzz_targets/fuzz_budl_verify.rs` and the crate's tests.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ParamsTestFastL3W8;

impl BudlParams for ParamsTestFastL3W8 {
    const N: usize = 24;
    const WIN: u32 = 256;
    const LEN1: usize = 24;
    const LEN2: usize = 2;
    const LEN: usize = 26;
    const T_LOG2: usize = 4;
    const NAME: &'static str = "budl2-fast-l3-w8-test-only";
}

/// Small-tree set for the test battery: identical Winternitz shape, same
/// chain math, but the epoch tree is 16 leaves instead of 65536 so unit
/// tests do not spend minutes minting one committee key. Not a parameter
/// row: `doc(hidden)`, never referenced by the public signing API, and the
/// acceptance-bar review notes its presence is test-only.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
///
/// Convenience: pub for the test harnesses that mint committee keys
/// with it across this crate's modules; never a signing parameter,
/// as the note above records.
pub struct ParamsTestFast;

impl BudlParams for ParamsTestFast {
    const N: usize = 32;
    const WIN: u32 = 16;
    const LEN1: usize = 64;
    const LEN2: usize = 3;
    const LEN: usize = 67;
    const T_LOG2: usize = 4;
    const NAME: &'static str = "budl-fast-test-only";
}

#[cfg(test)]
mod params_tests {
    use super::*;

    fn formula_len1<P: BudlParams>() -> usize {
        digits_per_message(P::N, P::WIN)
    }

    fn formula_len2<P: BudlParams>() -> usize {
        checksum_digits(formula_len1::<P>(), P::WIN)
    }

    #[test]
    fn win256_rows_match_size_table() {
        assert_eq!(signature_len::<ParamsL5W8>(), 1748);
        assert_eq!(signature_len::<ParamsL5DeviceW8>(), 1428);
        assert_eq!(signature_len::<ParamsL3DeviceW8>(), 884);
        assert_eq!(public_key_len::<ParamsL5W8>(), 48);
        assert_eq!(public_key_len::<ParamsL5DeviceW8>(), 48);
        assert_eq!(public_key_len::<ParamsL3DeviceW8>(), 40);
        assert_eq!(ParamsL5W8::LEN, 34);
        assert_eq!(ParamsL3DeviceW8::LEN, 26);
        assert_eq!(ParamsL5W8::T_LOG2, 20);
        for (len1, len2) in [
            (ParamsL5W8::LEN1, ParamsL5W8::LEN2),
            (ParamsL5DeviceW8::LEN1, ParamsL5DeviceW8::LEN2),
            (ParamsL3DeviceW8::LEN1, ParamsL3DeviceW8::LEN2),
        ] {
            assert_eq!(len2, checksum_digits(len1, 256));
        }
        assert!(ensure_valid_params::<ParamsL5W8>().is_ok());
        assert!(ensure_valid_params::<ParamsL5DeviceW8>().is_ok());
        assert!(ensure_valid_params::<ParamsL3DeviceW8>().is_ok());
        assert!(ensure_valid_params::<ParamsTestFastW8>().is_ok());
        assert!(ensure_valid_params::<ParamsTestFastL3W8>().is_ok());
        // The reserved W=16 rows keep their sizes.
        assert_eq!(signature_len::<ParamsL5>(), 2676);
        assert_eq!(signature_len::<ParamsL5Device>(), 2484);
    }

    #[test]
    fn l5_chain_count_is_67() {
        assert_eq!(ParamsL5::LEN, 67, "LEN1=64 LEN2=3 at N=32");
    }

    #[test]
    fn l3_chain_count_is_51() {
        assert_eq!(ParamsL3::LEN, 51, "LEN1=48 LEN2=3 at N=24");
    }

    #[test]
    fn literal_constants_match_the_winternitz_formula() {
        assert_eq!(ParamsL5::LEN1, formula_len1::<ParamsL5>());
        assert_eq!(ParamsL5::LEN2, formula_len2::<ParamsL5>());
        assert_eq!(ParamsL5::LEN, formula_len1::<ParamsL5>() + ParamsL5::LEN2);
        assert_eq!(ParamsL3::LEN1, formula_len1::<ParamsL3>());
        assert_eq!(ParamsL3::LEN2, formula_len2::<ParamsL3>());
        assert_eq!(ParamsL3::LEN, formula_len1::<ParamsL3>() + ParamsL3::LEN2);
        assert_eq!(ParamsTestFast::LEN, 67);
        assert_eq!(ParamsL5Device::LEN, ParamsL5::LEN);
        assert_eq!(ParamsL5Device::N, ParamsL5::N);
    }

    #[test]
    fn only_the_device_row_is_a_short_production_tree() {
        assert!(ensure_valid_params::<ParamsL5Device>().is_ok());
        assert!(ensure_valid_params::<ParamsL5>().is_ok());
        assert!(ensure_valid_params::<ParamsTestFast>().is_ok());

        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        struct ShortCommittee;
        impl BudlParams for ShortCommittee {
            const N: usize = 32;
            const WIN: u32 = 16;
            const LEN1: usize = 64;
            const LEN2: usize = 3;
            const LEN: usize = 67;
            const T_LOG2: usize = 10;
            const IS_PRODUCTION: bool = true;
            const NAME: &'static str = "short-committee";
        }
        assert!(ensure_valid_params::<ShortCommittee>().is_err());

        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        struct TinyDevice;
        impl BudlParams for TinyDevice {
            const N: usize = 32;
            const WIN: u32 = 16;
            const LEN1: usize = 64;
            const LEN2: usize = 3;
            const LEN: usize = 67;
            const T_LOG2: usize = 4;
            const IS_PRODUCTION: bool = true;
            const IS_DEVICE: bool = true;
            const NAME: &'static str = "tiny-device";
        }
        assert!(ensure_valid_params::<TinyDevice>().is_err());
    }
}
