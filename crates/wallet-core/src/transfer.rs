//! Policy (`TxV10`) transfers: the only transfer this wallet signs.

use crate::crypto::key_derivation::PolicyAccount;
use sha3::{Digest, Sha3_256};

/// The signature version of a transaction signed under the sender's account
/// policy (`TxV10`): every live leg of the policy, Ed25519, ML-DSA-87 and a
/// device BUDL-2 key.
pub const SIGNATURE_VERSION_V10: u32 = 10;
/// The node's type tag of `TransactionType::Transfer`.
const TRANSFER_TAG: u8 = 0;

/// A transfer before signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedTransfer {
    pub from: [u8; 32],
    pub to: [u8; 32],
    pub amount: u64,
    pub fee: u64,
    pub max_fee: u64,
    pub priority_fee: u64,
    pub nonce: u64,
    pub timestamp_ms: u128,
    pub chain_id: u64,
}

impl UnsignedTransfer {
    /// Construct an [`UnsignedTransfer`] targeting a `.bud` name ONLY after
    /// verifying `proof` against a header the wallet trusts.
    ///
    /// The root and the epoch are read out of a [`crate::bns::HeaderSource`] at
    /// `proof.header_height`, never taken from the caller or from the node's
    /// answer, so a node answering an RPC call cannot choose what the
    /// signature is checked against. There is no entry point that takes the
    /// root as an argument.
    ///
    /// # Errors
    ///
    /// Refuses malformed names, expired registrations, Merkle root mismatches
    /// and unauthenticated target substitution, plus a missing header at
    /// `proof.header_height` (`HeaderUnknown`) and a header that is stale
    /// against the tip (`StaleProofHeader`).
    /// exposed for: the wallet crate's SDK surface - browser and mobile hosts call these directly.
    #[allow(clippy::too_many_arguments)]
    pub fn to_verified_bud_recipient_from_header<S: crate::bns::HeaderSource + ?Sized>(
        from: [u8; 32],
        bud_name: &str,
        claimed_target: &[u8; 32],
        proof: &crate::bns::WalletBnsProof,
        headers: &S,
        amount: u64,
        fee: u64,
        max_fee: u64,
        priority_fee: u64,
        nonce: u64,
        timestamp_ms: u128,
        chain_id: u64,
    ) -> Result<Self, String> {
        let verified_to = crate::bns::verify_bns_recipient_proof_from_header(
            bud_name,
            claimed_target,
            proof,
            headers,
        )?;
        let transfer = Self {
            from,
            to: verified_to,
            amount,
            fee,
            max_fee,
            priority_fee,
            nonce,
            timestamp_ms,
            chain_id,
        };
        transfer.validate_fields()?;
        Ok(transfer)
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.to == [0u8; 32] {
            return Err("transfer recipient cannot be the zero address".into());
        }
        if self.chain_id == 0 {
            return Err("transfer chain_id must be non-zero".into());
        }
        if self.max_fee < self.fee {
            return Err(format!(
                "transfer max_fee ({}) cannot be less than fee ({})",
                self.max_fee, self.fee
            ));
        }
        if self.priority_fee > self.max_fee {
            return Err(format!(
                "transfer priority_fee ({}) cannot exceed max_fee ({})",
                self.priority_fee, self.max_fee
            ));
        }
        if self.amount.checked_add(self.max_fee).is_none() {
            return Err("transfer amount + max_fee overflows u64".into());
        }
        Ok(())
    }

    /// The hash of the policy transaction (`BDLM_TX_V10`).
    ///
    /// This method is exposed for callers that sign a policy transfer with
    /// their own signer, and for the tests in `lib.rs`.
    #[must_use]
    pub fn signing_hash_v10(&self) -> [u8; 32] {
        self.signing_hash_for(SIGNATURE_VERSION_V10, b"BDLM_TX_V10")
    }

    fn signing_hash_for(&self, version: u32, domain: &[u8]) -> [u8; 32] {
        let mut preimage = Vec::with_capacity(160);
        preimage.push(TRANSFER_TAG);
        preimage.extend_from_slice(&self.from);
        preimage.extend_from_slice(&self.to);
        for value in [
            self.amount,
            self.fee,
            self.max_fee,
            self.priority_fee,
            self.nonce,
        ] {
            preimage.extend_from_slice(&value.to_le_bytes());
        }
        // `data`: a length-prefixed byte string, empty for a transfer.
        preimage.extend_from_slice(&0u64.to_le_bytes());
        preimage.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        preimage.extend_from_slice(&self.chain_id.to_le_bytes());
        preimage.extend_from_slice(&version.to_le_bytes());
        let mut hasher = Sha3_256::new();
        hasher.update(domain);
        hasher.update(&preimage);
        hasher.finalize().into()
    }
}

/// A JSON array of bytes, the way the node's JSON reads a `Vec<u8>`.
fn byte_array(bytes: &[u8]) -> String {
    let items: Vec<String> = bytes.iter().map(u8::to_string).collect();
    format!("[{}]", items.join(","))
}

/// Sign `transfer` under the account policy (`TxV10`, `FULL` mode) with the
/// device leaf `leaf` and return the JSON `bud_sendRawTransaction` takes. The
/// sender is the account's Address V5, whatever `transfer.from` held. `rnd`
/// is 32 fresh random bytes for the hedged ML-DSA-87 signature. The
/// account's first transaction (nonce 0) opens its policy and carries the
/// opening keys; only the device that opened the account signs it.
///
/// The caller owns the leaf counter: it records `leaf + 1` as the next leaf
/// before the JSON leaves the device, so a crash can skip a leaf but never
/// sign two messages with one.
///
/// # Errors
///
/// The signing error text for zero randomness, invalid fields, or a spent or
/// out-of-range leaf.
/// exposed for: the wallet crate's SDK surface - browser and mobile hosts call these directly.
pub fn signed_transfer_v10_json(
    account: &mut PolicyAccount,
    transfer: &UnsignedTransfer,
    leaf: u32,
    rnd: &[u8; 32],
) -> Result<String, String> {
    if rnd.iter().fold(0u8, |acc, &b| acc | b) == 0 {
        return Err("hedged ML-DSA signing randomness rnd cannot be all zeros".into());
    }
    let mut transfer = transfer.clone();
    transfer.from = account.address;
    transfer.validate_fields()?;
    let opening = transfer.nonce == 0;
    if opening && !account.is_opener() {
        return Err(
            "the account's first transaction is signed by the device that opened it".into(),
        );
    }
    let hash = transfer.signing_hash_v10();
    let address = account.address;
    let witness = account
        .signer
        .sign_full(
            crate::crypto::ctx::TX_V10,
            transfer.chain_id,
            &address,
            &hash,
            leaf,
            opening,
            rnd,
        )
        .map_err(|e| e.to_string())?;
    let public_key = if opening {
        account.signer.keys().encode()
    } else {
        Vec::new()
    };
    Ok(format!(
        concat!(
            "{{\"from\":\"{from}\",\"to\":\"{to}\",\"amount\":{amount},\"fee\":{fee},",
            "\"max_fee\":{max_fee},\"priority_fee\":{priority_fee},\"nonce\":{nonce},",
            "\"data\":[],\"timestamp\":{timestamp},\"hash\":\"{hash}\",",
            "\"signature\":{signature},\"signer_public_key\":{public_key},",
            "\"authorization\":null,\"chain_id\":{chain_id},",
            "\"signature_version\":{version},\"tx_type\":\"Transfer\"}}"
        ),
        from = hex::encode(transfer.from),
        to = hex::encode(transfer.to),
        amount = transfer.amount,
        fee = transfer.fee,
        max_fee = transfer.max_fee,
        priority_fee = transfer.priority_fee,
        nonce = transfer.nonce,
        timestamp = transfer.timestamp_ms,
        hash = hex::encode(hash),
        signature = byte_array(&witness),
        public_key = byte_array(&public_key),
        chain_id = transfer.chain_id,
        version = SIGNATURE_VERSION_V10,
    ))
}

/// Sign `transfer` only after the pre-sign checks pass: the simulation the
/// user saw must still describe the live chain
/// ([`crate::tx_safety::verify_simulation_freshness`]), and an agent key must
/// stay inside its spending policy. Nothing is signed and no spend is counted
/// when a check refuses.
///
/// # Errors
///
/// The refusing check, or [`crate::tx_safety::TxSafetyError::SigningFailed`]
/// when the policy signature itself fails.
///
/// This function is exposed for wallet front ends, which sign only after the
/// simulation guard passes; the browser and mobile bindings do not call it
/// yet.
pub fn signed_transfer_after_simulation(
    account: &mut PolicyAccount,
    transfer: &UnsignedTransfer,
    leaf: u32,
    rnd: &[u8; 32],
    sim: &crate::tx_safety::SimulationSnapshot,
    live: &crate::tx_safety::LiveSignContext,
    agent_guard: Option<(
        &mut crate::tx_safety::AgentSpendGuard,
        &crate::tx_safety::AgentExecutionPolicy,
        bool,
    )>,
) -> Result<String, crate::tx_safety::TxSafetyError> {
    crate::tx_safety::verify_simulation_freshness(sim, live)?;
    if live.chain_id != transfer.chain_id {
        return Err(crate::tx_safety::TxSafetyError::ChainMismatch {
            expected: live.chain_id,
            got: transfer.chain_id,
        });
    }
    if live.current_nonce != transfer.nonce {
        return Err(crate::tx_safety::TxSafetyError::StaleNonce {
            simulated: transfer.nonce,
            current: live.current_nonce,
        });
    }
    let amount = u128::from(transfer.amount).saturating_add(u128::from(transfer.max_fee));
    if let Some((guard, policy, human_countersigned)) = agent_guard {
        let mut trial = guard.clone();
        trial.authorize_spend(
            policy,
            live.current_height,
            &transfer.to,
            amount,
            human_countersigned,
        )?;
        let json = signed_transfer_v10_json(account, transfer, leaf, rnd)
            .map_err(crate::tx_safety::TxSafetyError::SigningFailed)?;
        *guard = trial;
        return Ok(json);
    }
    signed_transfer_v10_json(account, transfer, leaf, rnd)
        .map_err(crate::tx_safety::TxSafetyError::SigningFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn simulated(
        chain_id: u64,
        nonce: u64,
    ) -> (
        crate::tx_safety::SimulationSnapshot,
        crate::tx_safety::LiveSignContext,
    ) {
        (
            crate::tx_safety::SimulationSnapshot {
                chain_id,
                sender_nonce: nonce,
                block_height: 10,
                state_epoch: 1,
                quoted_min_out_atoms: 0,
                expected_delegate: None,
                approval_grant: None,
            },
            crate::tx_safety::LiveSignContext {
                chain_id,
                current_nonce: nonce,
                current_height: 11,
                current_epoch: 1,
                tx_min_out_atoms: 0,
                active_delegate: None,
                max_simulation_age_blocks: 4,
            },
        )
    }

    #[test]
    fn signing_after_simulation_signs_fresh_state_and_refuses_stale_state() {
        let wallet = crate::wallet_v3::WalletV3::from_entropy(&[4u8; 32], "").unwrap();
        let mut account = wallet.account(0, 0, 0, &[1; 32], 0).unwrap();
        let transfer = UnsignedTransfer {
            from: account.address,
            to: [0x33; 32],
            amount: 10,
            fee: 1,
            max_fee: 1,
            priority_fee: 0,
            nonce: 2,
            timestamp_ms: 1,
            chain_id: 45_261,
        };
        let (sim, live) = simulated(45_261, 2);
        let json = signed_transfer_after_simulation(
            &mut account,
            &transfer,
            0,
            &[1; 32],
            &sim,
            &live,
            None,
        )
        .unwrap();
        assert!(json.contains("\"signature_version\":10"));

        let (sim, mut stale) = simulated(45_261, 2);
        stale.current_nonce = 3;
        assert!(signed_transfer_after_simulation(
            &mut account,
            &transfer,
            1,
            &[1; 32],
            &sim,
            &stale,
            None
        )
        .is_err());

        let (sim, live) = simulated(45_261, 3);
        assert!(matches!(
            signed_transfer_after_simulation(
                &mut account,
                &transfer,
                1,
                &[1; 32],
                &sim,
                &live,
                None
            ),
            Err(crate::tx_safety::TxSafetyError::StaleNonce { .. })
        ));
    }

    #[test]
    fn an_agent_spend_over_its_cap_is_not_signed_and_not_counted() {
        let wallet = crate::wallet_v3::WalletV3::from_entropy(&[5u8; 32], "").unwrap();
        let mut account = wallet.account(0, 0, 0, &[1; 32], 0).unwrap();
        let transfer = UnsignedTransfer {
            from: account.address,
            to: [0x44; 32],
            amount: 1_000,
            fee: 1,
            max_fee: 1,
            priority_fee: 0,
            nonce: 0,
            timestamp_ms: 1,
            chain_id: 45_261,
        };
        let policy = crate::tx_safety::AgentExecutionPolicy {
            expires_at_height: 100,
            allowed_targets: vec![[0x44; 32]],
            per_tx_cap_atoms: 10,
            epoch_cap_atoms: 10,
            human_veto_above_atoms: 1_000_000,
        };
        let mut guard = crate::tx_safety::AgentSpendGuard::new(1);
        let (sim, live) = simulated(45_261, 0);
        assert!(signed_transfer_after_simulation(
            &mut account,
            &transfer,
            0,
            &[1; 32],
            &sim,
            &live,
            Some((&mut guard, &policy, false))
        )
        .is_err());
        assert_eq!(guard.epoch_spent_atoms(), 0);
    }

    /// The policy (version 10) vector the node pins in `src/wallet/mod.rs`.
    #[test]
    fn the_v10_signing_hash_matches_the_node_vector() {
        let transfer = UnsignedTransfer {
            from: [0x11; 32],
            to: [0x22; 32],
            amount: 1_000_000,
            fee: 1_000,
            max_fee: 1_000,
            priority_fee: 0,
            nonce: 3,
            timestamp_ms: 1_800_000_000_000,
            chain_id: 45_261,
        };
        assert_eq!(
            hex::encode(transfer.signing_hash_v10()),
            "9502699a0c6d2855a86e3157a661bd70b834987dfa2812e0ed910b1672767101"
        );
    }

    /// The whole point of the header-anchored constructor: the signed payload
    /// carries the address proven against the wallet's own header, and a node
    /// that answers with a proof folding to its own root cannot move it.
    #[test]
    fn a_header_anchored_transfer_uses_the_proof_and_refuses_a_missing_header() {
        use crate::bns::{
            compute_bns_leaf_digest, compute_bns_registry_root, fold_bns_merkle_branch,
            HeaderSource, WalletBnsProof,
        };

        struct OneHeader {
            height: u64,
            root: [u8; 32],
            epoch: u64,
        }
        impl HeaderSource for OneHeader {
            fn bns_root_at(&self, height: u64) -> Option<([u8; 32], u64)> {
                (height == self.height).then_some((self.root, self.epoch))
            }
            fn latest_height(&self) -> u64 {
                self.height
            }
        }

        // A record with no forwarding target: the proven recipient is the
        // owner, which is the simplest shape that still exercises the walk.
        let owner = [0x11u8; 32];
        let meta = [0x33u8; 32];
        let sib = [0x44u8; 32];
        let mut hasher = sha2::Sha256::new();
        {
            use sha2::Digest as _;
            hasher.update(b"BDLM_BNS_EXTRAS_V3");
            hasher.update([0u8; 5]);
            hasher.update(0u64.to_le_bytes());
            hasher.update(0u64.to_le_bytes());
        }
        let extras_digest: [u8; 32] = {
            use sha2::Digest as _;
            hasher.finalize().into()
        };
        let leaf = compute_bns_leaf_digest("kaya.bud", &owner, 50, None, None, &extras_digest);
        let names_root = fold_bns_merkle_branch("kaya.bud", leaf, &[sib]).unwrap();
        let root = compute_bns_registry_root(&meta, &names_root);
        let proof = WalletBnsProof {
            name: "kaya.bud".to_string(),
            owner,
            expires_at: 50,
            content_binding: None,
            storage_root: None,
            extras_digest,
            extras_preimage: None,
            meta_digest: meta,
            siblings: vec![sib],
            header_height: 9,
        };
        let headers = OneHeader {
            height: 9,
            root,
            epoch: 12,
        };

        let transfer = UnsignedTransfer::to_verified_bud_recipient_from_header(
            [0x01u8; 32],
            "kaya.bud",
            &owner,
            &proof,
            &headers,
            5,
            1,
            1,
            0,
            0,
            1_800_000_000_000,
            45_261,
        )
        .expect("the proof folds to the header root");
        assert_eq!(transfer.to, owner, "the signed recipient is the proven one");

        // The same proof against a header the wallet does not have is refused
        // before any transfer exists.
        let behind = OneHeader {
            height: 8,
            root,
            epoch: 12,
        };
        let refused = UnsignedTransfer::to_verified_bud_recipient_from_header(
            [0x01u8; 32],
            "kaya.bud",
            &owner,
            &proof,
            &behind,
            5,
            1,
            1,
            0,
            0,
            1_800_000_000_000,
            45_261,
        );
        assert!(
            refused.is_err(),
            "no header at that height means no transfer to sign"
        );
    }

    #[test]
    fn a_signed_policy_transfer_names_the_v5_address_and_version_10() {
        use crate::crypto::auth_policy::DeviceRow;
        use crate::crypto::key_derivation::RootSecret;
        let mut account = RootSecret::derive(&[7u8; 32], "")
            .unwrap()
            .policy_account(0, 0, 0, &[0; 32], DeviceRow::TestFast, 0)
            .unwrap();
        let transfer = UnsignedTransfer {
            from: [0u8; 32],
            to: [0x22; 32],
            amount: 5,
            fee: 1,
            max_fee: 1,
            priority_fee: 0,
            nonce: 0,
            timestamp_ms: 1,
            chain_id: 45_261,
        };
        let json = signed_transfer_v10_json(&mut account, &transfer, 0, &[1u8; 32]).unwrap();
        assert!(json.contains(&format!("\"from\":\"{}\"", hex::encode(account.address))));
        assert!(json.contains("\"signature_version\":10"));
        assert!(!json.contains("\"signer_public_key\":[]"), "nonce 0 opens");
        let mut named = transfer.clone();
        named.from = account.address;
        assert!(json.contains(&hex::encode(named.signing_hash_v10())));
        // A leaf signs once: the same leaf is refused for the next transfer.
        assert!(signed_transfer_v10_json(&mut account, &transfer, 0, &[1u8; 32]).is_err());
        let mut next = transfer.clone();
        next.nonce = 1;
        let json = signed_transfer_v10_json(&mut account, &next, 1, &[1u8; 32]).unwrap();
        assert!(
            json.contains("\"signer_public_key\":[]"),
            "an open account carries no keys"
        );
    }

    #[test]
    fn walcore03_policy_and_header_transfers_reject_zero_recipient_zero_chain_bad_fees_and_zero_rnd(
    ) {
        use crate::crypto::auth_policy::DeviceRow;
        use crate::crypto::key_derivation::RootSecret;
        let mut account = RootSecret::derive(&[7u8; 32], "")
            .unwrap()
            .policy_account(0, 0, 0, &[0; 32], DeviceRow::TestFast, 0)
            .unwrap();
        let valid = UnsignedTransfer {
            from: [0u8; 32],
            to: [0x22; 32],
            amount: 5,
            fee: 1,
            max_fee: 2,
            priority_fee: 1,
            nonce: 0,
            timestamp_ms: 1,
            chain_id: 45_261,
        };
        assert!(signed_transfer_v10_json(&mut account, &valid, 0, &[1u8; 32]).is_ok());

        // 1. Zero recipient address must be refused.
        let mut zero_to = valid.clone();
        zero_to.to = [0u8; 32];
        assert!(
            signed_transfer_v10_json(&mut account, &zero_to, 1, &[1u8; 32]).is_err(),
            "zero recipient burn must be refused"
        );

        // 2. Zero chain_id must be refused.
        let mut zero_chain = valid.clone();
        zero_chain.chain_id = 0;
        assert!(
            signed_transfer_v10_json(&mut account, &zero_chain, 1, &[1u8; 32]).is_err(),
            "chain_id == 0 must be refused"
        );

        // 3. max_fee < fee must be refused.
        let mut bad_max = valid.clone();
        bad_max.fee = 10;
        bad_max.max_fee = 5;
        assert!(
            signed_transfer_v10_json(&mut account, &bad_max, 1, &[1u8; 32]).is_err(),
            "max_fee < fee must be refused"
        );

        // 4. priority_fee > max_fee must be refused.
        let mut bad_prio = valid.clone();
        bad_prio.priority_fee = 3;
        bad_prio.max_fee = 2;
        assert!(
            signed_transfer_v10_json(&mut account, &bad_prio, 1, &[1u8; 32]).is_err(),
            "priority_fee > max_fee must be refused"
        );

        // 5. amount + max_fee u64 overflow must be refused.
        let mut overflow = valid.clone();
        overflow.amount = u64::MAX;
        overflow.fee = 1;
        overflow.max_fee = 1;
        assert!(
            signed_transfer_v10_json(&mut account, &overflow, 1, &[1u8; 32]).is_err(),
            "amount + max_fee overflow must be refused"
        );

        // 6. All-zero hedged signing randomness `rnd` must be refused.
        assert!(
            signed_transfer_v10_json(&mut account, &valid, 1, &[0u8; 32]).is_err(),
            "all-zero rnd must be refused"
        );

        // 7. Header-anchored BNS transfer constructor must enforce the same chain_id/fee/overflow invariants.
        use crate::bns::{
            compute_bns_leaf_digest, compute_bns_registry_root, fold_bns_merkle_branch,
            HeaderSource, WalletBnsProof,
        };
        struct TestHeader {
            height: u64,
            root: [u8; 32],
            epoch: u64,
        }
        impl HeaderSource for TestHeader {
            fn bns_root_at(&self, height: u64) -> Option<([u8; 32], u64)> {
                (height == self.height).then_some((self.root, self.epoch))
            }
            fn latest_height(&self) -> u64 {
                self.height
            }
        }
        let owner = [0x11u8; 32];
        let meta = [0x33u8; 32];
        let sib = [0x44u8; 32];
        let mut h = sha2::Sha256::new();
        {
            use sha2::Digest as _;
            h.update(b"BDLM_BNS_EXTRAS_V3");
            h.update([0u8; 5]);
            h.update(0u64.to_le_bytes());
            h.update(0u64.to_le_bytes());
        }
        let extras_digest: [u8; 32] = {
            use sha2::Digest as _;
            h.finalize().into()
        };
        let leaf = compute_bns_leaf_digest("kaya.bud", &owner, 50, None, None, &extras_digest);
        let names_root = fold_bns_merkle_branch("kaya.bud", leaf, &[sib]).unwrap();
        let root = compute_bns_registry_root(&meta, &names_root);
        let proof = WalletBnsProof {
            name: "kaya.bud".to_string(),
            owner,
            expires_at: 50,
            content_binding: None,
            storage_root: None,
            extras_digest,
            extras_preimage: None,
            meta_digest: meta,
            siblings: vec![sib],
            header_height: 9,
        };
        let headers = TestHeader {
            height: 9,
            root,
            epoch: 12,
        };
        assert!(UnsignedTransfer::to_verified_bud_recipient_from_header(
            [0x01; 32], "kaya.bud", &owner, &proof, &headers, 5, 1, 1, 0, 0, 1, 0
        )
        .is_err());
        assert!(UnsignedTransfer::to_verified_bud_recipient_from_header(
            [0x01; 32], "kaya.bud", &owner, &proof, &headers, 5, 10, 5, 0, 0, 1, 45_261
        )
        .is_err());
        assert!(UnsignedTransfer::to_verified_bud_recipient_from_header(
            [0x01; 32], "kaya.bud", &owner, &proof, &headers, 5, 1, 2, 3, 0, 1, 45_261
        )
        .is_err());
        assert!(UnsignedTransfer::to_verified_bud_recipient_from_header(
            [0x01; 32],
            "kaya.bud",
            &owner,
            &proof,
            &headers,
            u64::MAX,
            1,
            1,
            0,
            0,
            1,
            45_261
        )
        .is_err());
    }
}
