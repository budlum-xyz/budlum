//! FIPS 204 and FIPS 205 context strings.
//!
//! Every ML-DSA and SLH-DSA signature and verification in this tree passes a
//! non-empty context string. FIPS 204 section 5.2 and FIPS 205 section 10.2
//! make the context part of the signed message, so a signature made for one
//! surface does not verify on another even when the payload bytes are equal.
//! The context is a second separation layer under the `BDLM_*` hash tags; it
//! does not replace them.
//!
//! The table below is the frozen context table plus a small set of
//! registered extras for signing surfaces that exist today and are not in the
//! table (`EXTRAS`). A context is at most 255 bytes (FIPS 204
//! section 5.2); every string here is far shorter.
//!
//! An empty context is refused by the verification facade
//! ([`super::pq::verify_in`]) on every chain. The `pq-ctx-is-bound` gate reads
//! this file: a call site must name one of these constants, never a literal.
//!
//! This file has no dependency on the rest of the node. `crates/wallet-core`
//! mounts the same source (see `docs/pq/README.md`).

/// The longest context FIPS 204 and FIPS 205 accept, in bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

/// This constant is exposed for the tests in `src/tests/regression_ops_crypto.rs`.
///
/// Retired with the composite transaction. Kept for the frozen table indices.
pub const TX_V7: &[u8] = b"BDLM/TX/V7";
/// Retired with the composite multisig transaction. Kept for the frozen table
/// indices.
const TX_V8: &[u8] = b"BDLM/TX/V8";
/// Retired with the ML-DSA-87 block producer signature (block version
/// 0x05): the producer signs a block with Ed25519 and seals it with its lane
/// A key under [`LDF_SEAL_V2`]. Kept for the frozen table indices;
/// [`is_registered`] refuses it ([`REMOVED`]).
pub const BLOCK_V6: &[u8] = b"BDLM/BLOCK/V6";
/// Retired with the quorum certificate blob. Kept for the frozen table
/// indices.
const QC_V2: &[u8] = b"BDLM/QC/V2";
/// Retired with the handoff certificate. Kept for the frozen table indices.
const HANDOFF_V1: &[u8] = b"BDLM/HANDOFF/V1";
/// Retired with the PQ anchor. The slot stays in the frozen table so the
/// table indices of the golden vectors do not move.
const ANCHOR_V2: &[u8] = b"BDLM/ANCHOR/V2";
/// This constant is exposed for the `pq_measure` example, which prints the size table.
///
/// Retired with the Root Seal and removed in the new genesis
/// ([`REMOVED`]). Kept for the frozen table indices; [`is_registered`]
/// refuses it.
pub const SEAL_V1: &[u8] = b"BDLM/SEAL/V1";
/// Retired with the cold committee. Kept for the frozen table indices.
const COLD_V1: &[u8] = b"BDLM/COLD/V1";
/// This constant is exposed for the tests in `src/crypto/pkcs11.rs`.
///
/// Evidence.
pub const EVIDENCE_V2: &[u8] = b"BDLM/EVIDENCE/V2";
/// Snapshot manifest.
const SNAPSHOT_V2: &[u8] = b"BDLM/SNAPSHOT/V2";
/// `PoA` authority signature.
pub const POA_V2: &[u8] = b"BDLM/POA/V2";
/// Storage deal and channel.
pub const STORAGE_V2: &[u8] = b"BDLM/STORAGE/V2";
/// Pollen.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub const POLLEN_V2: &[u8] = b"BDLM/POLLEN/V2";
/// Identity registry.
pub const IDENTITY_V2: &[u8] = b"BDLM/IDENTITY/V2";
/// Peer identity.
const PEER_V1: &[u8] = b"BDLM/PEER/V1";
/// The recovery lock: the commitment and the reveal that replace a policy
/// whose every live leg is gone (`RecoveryCommit`, `RecoveryReveal`). The
/// frozen table already held this string for the retired composite recovery
/// key; the slot is reused, so the table indices do not move.
pub const RECOVERY_V1: &[u8] = b"BDLM/RECOVERY/V1";
/// HCLE commitment record.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub const HCLE_V1: &[u8] = b"BDLM/HCLE/V1";
/// Canary proof.
pub const CANARY_V1: &[u8] = b"BDLM/CANARY/V1";
/// Retired with the reseal certificate. Kept for the frozen table indices.
const RESEAL_V1: &[u8] = b"BDLM/RESEAL/V1";
/// Release signature.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub const RELEASE_V1: &[u8] = b"BDLM/RELEASE/V1";

/// V5 user transaction (ML-DSA-87 alone). Devnet only: `TxV7` replaces it.
pub const TX_V5: &[u8] = b"BDLM/TX/V5";
/// V6 threshold multisig transaction. Devnet only: `TxV8` replaces it.
const TX_V6: &[u8] = b"BDLM/TX/V6";
/// Guardian vote on a wallet recovery proposal.
const GUARDIAN_V1: &[u8] = b"BDLM/GUARDIAN/V1";
/// Private transfer authorization.
pub const PRIVATE_TRANSFER_V1: &[u8] = b"BDLM/PRIVATE_TRANSFER/V1";
/// Key file pairing probe and HSM key binding message.
pub const KEY_BINDING_V1: &[u8] = b"BDLM/KEY_BINDING/V1";

/// A bridge-transfer holder's authorization of a burn (the debit half of a
/// mint). Separate from the transaction context because the holder authorizes
/// the burn and the fee payer authorizes the transaction; one may be the other
/// and neither is implied by the other.
pub const BRIDGE_V1: &[u8] = b"BDLM/BRIDGE/V1";

/// A cross-domain message sender's authentication of the message id (the
/// envelope that binds the relayed message, `BDLM/...`). Distinct from the
/// relay transaction's own context: the sender authenticates the message and
/// the submitting relayer authenticates the transaction.
pub const CROSS_DOMAIN_V1: &[u8] = b"BDLM/CROSS_DOMAIN/V1";

/// Validator operator key: the custody quota update.
pub const VALIDATOR_V1: &[u8] = b"BDLM/VALIDATOR/V1";

/// Foreign-lane account adoption ML-DSA-87 companion signature.
pub const ADOPT_FOREIGN_V1: &[u8] = b"BDLM/ADOPT_FOREIGN/V1";

/// AI answer proof bundle verification-level attestation signature.
pub const APB_LEVEL_V1: &[u8] = b"BDLM/APB_LEVEL/V1";

/// Universal Execution Layer transaction envelope (`UelTx`), signed by the
/// sender's account policy.
pub const UEL_TX_V1: &[u8] = b"BDLM/UEL_TX/V1";
/// A buyer's account-policy signature over a Data Market purchase
/// (`data_market::PurchaseAuthorization`).
pub const DATA_PURCHASE_V1: &[u8] = b"BDLM/DATA_PURCHASE/V1";

/// Aggregator ownership attestation over a segment's `tick_pi`.
const AGG_SEGMENT_V1: &[u8] = b"BDLM/AGG_SEGMENT/V1";
/// An address owner's policy signature binding the address to a Budlum
/// identity (`wallet::identity_profile::LinkedAccountClaim`).
pub const IDENTITY_ADDR_LINK_V1: &[u8] = b"BDLM/IDENTITY_ADDR_LINK/V1";
/// A payer's policy signature over a pre-authorized offline spend voucher
/// (`unification::payment_router::SignedOfflineVoucher`).
pub const OFFLINE_VOUCHER_V1: &[u8] = b"BDLM/OFFLINE_VOUCHER/V1";
/// A transaction signed under the sender's account policy (`TxV10`):
/// Ed25519, ML-DSA-87 and a device BUDL-2 key, every leg that is not
/// disabled. `BDLM/TX/V9` is removed in the new genesis.
pub const TX_V10: &[u8] = b"BDLM/TX/V10";
/// A root or policy signature over an account policy change, a session key
/// or a device handover. `BDLM/AUTH_POLICY/V1` is removed in the new
/// genesis.
pub const AUTH_POLICY_V2: &[u8] = b"BDLM/AUTH_POLICY/V2";
/// LDF lane signature, role 0: the A seal and the B lock over a header.
pub const LDF_SEAL_V2: &[u8] = b"BDLM/LDF/SEAL/V2";
/// LDF lane signature, role 1: a checkpoint and the deep-lock bridge.
pub const LDF_ATTEST_V2: &[u8] = b"BDLM/LDF/ATTEST/V2";
/// LDF lane signature, role 1: the liveness beacon.
pub const LDF_ALIVE_V1: &[u8] = b"BDLM/LDF/ALIVE/V1";
/// The stamp statement tag (`Claim::Leg`). A stamp is a statement, not a
/// signature; the tag is registered so it can never be reused as a context.
pub const AGG_LEG_V1: &[u8] = b"BDLM/AGG/LEG/V1";

/// Contexts removed in the new genesis. Never registered again: a signature
/// made under one of them does not verify anywhere.
pub const REMOVED: &[&[u8]] = &[b"BDLM/TX/V9", b"BDLM/AUTH_POLICY/V1", SEAL_V1, BLOCK_V6];

/// The only contexts ML-DSA-87 signs under. It is never a signature on its
/// own: it is one part of an AND signature, either of an account policy
/// ([`ACCOUNT_POLICY`]) or of a proof-of-authority domain's authority pair
/// with Ed25519 ([`POA_V2`]).
pub const ML_DSA_87_AND_ROLES: [&[u8]; 10] = [
    TX_V10,
    AUTH_POLICY_V2,
    KEY_BINDING_V1,
    UEL_TX_V1,
    ADOPT_FOREIGN_V1,
    IDENTITY_ADDR_LINK_V1,
    IDENTITY_V2,
    OFFLINE_VOUCHER_V1,
    DATA_PURCHASE_V1,
    POA_V2,
];

/// The contexts an account policy signs under: transactions (native and
/// UEL), the proof that a device controls the account (a phone binding
/// itself to its owner), and the statements an account owner makes off the
/// transaction path (adopting a foreign account, linking an address to an
/// identity, a subject's consent to a credential or a guardian's approval of
/// a DID recovery, an offline spend voucher, a Data Market purchase). The
/// context is bound into every domain's signature, so a signature under one
/// is never a signature under another.
pub const ACCOUNT_POLICY: [&[u8]; 9] = [
    TX_V10,
    AUTH_POLICY_V2,
    KEY_BINDING_V1,
    UEL_TX_V1,
    ADOPT_FOREIGN_V1,
    IDENTITY_ADDR_LINK_V1,
    IDENTITY_V2,
    OFFLINE_VOUCHER_V1,
    DATA_PURCHASE_V1,
];

/// This constant is exposed for the tests in `src/crypto/primitives.rs` and for library users through the re-export in `src/crypto/domain_tags.rs`.
///
/// The frozen context table, in its fixed order.
pub const TABLE: &[&[u8]] = &[
    TX_V7,
    TX_V8,
    BLOCK_V6,
    QC_V2,
    HANDOFF_V1,
    ANCHOR_V2,
    SEAL_V1,
    COLD_V1,
    EVIDENCE_V2,
    SNAPSHOT_V2,
    POA_V2,
    STORAGE_V2,
    POLLEN_V2,
    IDENTITY_V2,
    PEER_V1,
    RECOVERY_V1,
    HCLE_V1,
    CANARY_V1,
    RESEAL_V1,
    RELEASE_V1,
];

/// Registered extras for signing surfaces that exist today and have no row in
/// table.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub const EXTRAS: &[&[u8]] = &[
    TX_V5,
    TX_V6,
    GUARDIAN_V1,
    PRIVATE_TRANSFER_V1,
    KEY_BINDING_V1,
    BRIDGE_V1,
    CROSS_DOMAIN_V1,
    VALIDATOR_V1,
    ADOPT_FOREIGN_V1,
    APB_LEVEL_V1,
    UEL_TX_V1,
    DATA_PURCHASE_V1,
    AGG_SEGMENT_V1,
    IDENTITY_ADDR_LINK_V1,
    OFFLINE_VOUCHER_V1,
    TX_V10,
    AUTH_POLICY_V2,
    LDF_SEAL_V2,
    LDF_ATTEST_V2,
    LDF_ALIVE_V1,
    AGG_LEG_V1,
];

/// Whether `ctx` is a registered context string.
#[must_use]
pub fn is_registered(ctx: &[u8]) -> bool {
    !REMOVED.contains(&ctx) && (TABLE.contains(&ctx) || EXTRAS.contains(&ctx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctx_strings_are_unique_ascii_and_short() {
        let mut seen: Vec<&[u8]> = Vec::new();
        for ctx in TABLE.iter().chain(EXTRAS.iter()) {
            assert!(!ctx.is_empty(), "an empty context is never registered");
            assert!(ctx.len() <= MAX_CONTEXT_LEN);
            assert!(ctx.starts_with(b"BDLM/"));
            assert!(ctx
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'/' | b'_')));
            assert!(!seen.contains(ctx), "duplicate context string");
            seen.push(ctx);
        }
        assert_eq!(TABLE.len(), 20, "the context table lists twenty contexts");
    }

    #[test]
    fn every_account_policy_context_carries_the_ml_dsa_part() {
        for ctx in ACCOUNT_POLICY {
            assert!(is_registered(ctx));
            assert!(ML_DSA_87_AND_ROLES.contains(&ctx));
        }
        for ctx in ML_DSA_87_AND_ROLES {
            assert!(ACCOUNT_POLICY.contains(&ctx) || ctx == POA_V2);
        }
    }

    #[test]
    fn ctx_is_registered_accepts_only_the_registry() {
        assert!(is_registered(TX_V5));
        assert!(!is_registered(b""));
        assert!(is_registered(TX_V10));
        assert!(is_registered(AUTH_POLICY_V2));
        assert!(is_registered(RECOVERY_V1));
        assert!(!is_registered(b"BDLM/TX/V11"));
    }

    #[test]
    fn removed_contexts_never_register() {
        for ctx in REMOVED {
            assert!(!is_registered(ctx), "{}", String::from_utf8_lossy(ctx));
            assert!(!EXTRAS.contains(ctx));
        }
        assert!(!is_registered(b"BDLM/TX/V9"));
        assert!(!is_registered(b"BDLM/AUTH_POLICY/V1"));
        assert!(!is_registered(SEAL_V1));
        assert!(!is_registered(BLOCK_V6));
    }

    #[test]
    fn directive_contexts_are_registered() {
        for ctx in [
            &b"BDLM/TX/V10"[..],
            b"BDLM/AUTH_POLICY/V2",
            b"BDLM/RECOVERY/V1",
            b"BDLM/LDF/SEAL/V2",
            b"BDLM/LDF/ATTEST/V2",
            b"BDLM/LDF/ALIVE/V1",
            b"BDLM/AGG/LEG/V1",
        ] {
            assert!(is_registered(ctx), "{}", String::from_utf8_lossy(ctx));
        }
    }
}
