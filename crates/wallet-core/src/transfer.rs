//! V5 and policy (version 9) transfers the node accepts.
//!
//! A wallet built on this crate (browser, mobile) signs a transfer here and
//! submits the JSON [`signed_transfer_json`] returns through
//! `bud_sendRawTransaction`. The signing hash is the node's
//! `Transaction::signing_hash` for a V5 `Transfer`: SHA3-256 over the domain
//! tag `BDLM_TX_V5` and the preimage below, fields little endian. Both sides
//! pin the same test vector, so a change on either side fails a test.

use crate::Wallet;
use sha3::{Digest, Sha3_256};

/// The signature version of an ML-DSA-87 single-signer transaction.
pub const SIGNATURE_VERSION_V5: u32 = 5;
/// The signature version of a transaction signed under the sender's account
/// policy: Ed25519, ML-DSA-87 and a device BPQS key, all three.
pub const SIGNATURE_VERSION_V9: u32 = 9;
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

    /// The hash the node verifies the signature over (V5).
    #[must_use]
    pub fn signing_hash(&self) -> [u8; 32] {
        self.signing_hash_for(SIGNATURE_VERSION_V5, b"BDLM_TX_V5")
    }

    /// The hash of the policy transaction (`BDLM_TX_V9`).
    #[must_use]
    pub fn signing_hash_v9(&self) -> [u8; 32] {
        self.signing_hash_for(SIGNATURE_VERSION_V9, b"BDLM_TX_V9")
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

/// Sign `transfer` with `wallet` and return the transaction JSON
/// `bud_sendRawTransaction` takes. The sender is the wallet's address,
/// whatever `transfer.from` held.
#[must_use]
pub fn signed_transfer_json(wallet: &Wallet, transfer: &UnsignedTransfer) -> String {
    let mut transfer = transfer.clone();
    transfer.from = wallet.address();
    let hash = transfer.signing_hash();
    let signature = wallet.sign(&hash);
    let public_key = wallet.public_key();
    format!(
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
        signature = byte_array(signature.as_ref()),
        public_key = byte_array(public_key.as_ref()),
        chain_id = transfer.chain_id,
        version = SIGNATURE_VERSION_V5,
    )
}

/// Sign `transfer` under the account policy (version 9) with the device leaf
/// `leaf` and return the JSON `bud_sendRawTransaction` takes. The sender is
/// the account's Address V4, whatever `transfer.from` held. `rnd` is 32 fresh
/// random bytes for the hedged ML-DSA-87 signature.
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
pub fn signed_transfer_v9_json(
    account: &mut crate::crypto::key_derivation::PolicyAccount,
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
    let hash = transfer.signing_hash_v9();
    let signature = account
        .signer
        .sign(crate::crypto::ctx::TX_V9, &hash, leaf, rnd)
        .map_err(|e| e.to_string())?;
    let public_key = account.signer.keys().encode();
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
        signature = byte_array(&signature.encode()),
        public_key = byte_array(&public_key),
        chain_id = transfer.chain_id,
        version = SIGNATURE_VERSION_V9,
    ))
}

/// Verify a pre-sign simulation snapshot against live wallet state, refuse
/// self-transfers, authorize optional agent session limits, and sign `transfer`
/// only if every check passes.
///
/// WIRING: Client wallet pre-sign wrapper combining [`crate::tx_safety`] simulation
/// freshness, wash-loop guard, and autonomous agent cap checks with [`signed_transfer_json`].
///
/// # Errors
///
/// Returns [`crate::tx_safety::TxSafetyError`] when simulation state drifted,
/// an approval trap is present, sender equals recipient, or agent spending
/// guardrails refuse the spend.
pub fn signed_transfer_after_simulation(
    wallet: &Wallet,
    transfer: &UnsignedTransfer,
    sim: &crate::tx_safety::SimulationSnapshot,
    live: &crate::tx_safety::LiveSignContext,
    agent_guard: Option<(
        &mut crate::tx_safety::AgentSpendGuard,
        &crate::tx_safety::AgentExecutionPolicy,
        bool,
    )>,
) -> Result<String, crate::tx_safety::TxSafetyError> {
    crate::tx_safety::verify_simulation_freshness(sim, live)?;
    let sender = wallet.address();
    crate::tx_safety::enforce_non_self_agent_transfer(&sender, &transfer.to)?;
    if let Some((guard, policy, human_countersigned)) = agent_guard {
        guard.authorize_spend(
            policy,
            live.current_height,
            &transfer.to,
            u128::from(transfer.amount),
            human_countersigned,
        )?;
    }
    Ok(signed_transfer_json(wallet, transfer))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The policy (version 9) vector the node pins in `src/wallet/mod.rs`.
    #[test]
    fn the_v9_signing_hash_matches_the_node_vector() {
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
            hex::encode(transfer.signing_hash_v9()),
            "6dcfefac2a12cd3b43a8d317c163a13220d629744863e488d8a84a918fd152f2"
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
    fn a_signed_policy_transfer_names_the_v4_address_and_version_9() {
        use crate::crypto::auth_policy::DeviceRow;
        use crate::crypto::key_derivation::RootSecret;
        let mut account = RootSecret::derive(&[7u8; 32], "")
            .unwrap()
            .policy_account(0, 0, 0, DeviceRow::TestFast, 0)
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
        let json = signed_transfer_v9_json(&mut account, &transfer, 0, &[1u8; 32]).unwrap();
        assert!(json.contains(&format!("\"from\":\"{}\"", hex::encode(account.address))));
        assert!(json.contains("\"signature_version\":9"));
        let mut named = transfer.clone();
        named.from = account.address;
        assert!(json.contains(&hex::encode(named.signing_hash_v9())));
        // A leaf signs once: the same leaf is refused for the next transfer.
        assert!(signed_transfer_v9_json(&mut account, &transfer, 0, &[1u8; 32]).is_err());
        assert!(signed_transfer_v9_json(&mut account, &transfer, 1, &[1u8; 32]).is_ok());
    }

    /// The same vector the node pins in `src/wallet/mod.rs`
    /// (`the_v5_transfer_signing_hash_matches_the_published_vector`).
    #[test]
    fn the_signing_hash_matches_the_node_vector() {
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
            hex::encode(transfer.signing_hash()),
            "fb982bceadd9bbd150970eda0e6103abcbba874b3d3622452d8e6a0bb1c22d8e"
        );
    }

    #[test]
    fn a_signed_transfer_names_the_wallet_and_carries_the_hash() {
        let wallet = Wallet::from_entropy(&[7u8; 32]).expect("a 256-bit entropy");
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
        let json = signed_transfer_json(&wallet, &transfer);
        assert!(json.contains(&format!(
            "\"from\":\"{}\"",
            wallet.address_hex().trim_start_matches("0x")
        )));
        let mut named = transfer.clone();
        named.from = wallet.address();
        assert!(json.contains(&hex::encode(named.signing_hash())));
        assert!(json.contains("\"signature_version\":5"));
    }

    #[test]
    fn signed_transfer_after_simulation_gates_stale_state_and_agent_caps() {
        use crate::tx_safety::{
            AgentExecutionPolicy, AgentSpendGuard, LiveSignContext, SimulationSnapshot,
            TxSafetyError,
        };

        let wallet = Wallet::from_entropy(&[9u8; 32]).expect("256-bit entropy");
        let recipient = [0x44; 32];
        let transfer = UnsignedTransfer {
            from: [0u8; 32],
            to: recipient,
            amount: 50,
            fee: 1,
            max_fee: 1,
            priority_fee: 0,
            nonce: 3,
            timestamp_ms: 1,
            chain_id: 45_261,
        };
        let sim = SimulationSnapshot {
            chain_id: 45_261,
            sender_nonce: 3,
            block_height: 100,
            state_epoch: 2,
            quoted_min_out_atoms: 100,
            expected_delegate: None,
            approval_grant: None,
        };
        let mut live = LiveSignContext {
            chain_id: 45_261,
            current_nonce: 3,
            current_height: 101,
            current_epoch: 2,
            tx_min_out_atoms: 100,
            active_delegate: None,
            max_simulation_age_blocks: 5,
        };
        let policy = AgentExecutionPolicy {
            expires_at_height: 200,
            per_tx_cap_atoms: 60,
            epoch_cap_atoms: 80,
            human_veto_above_atoms: 100,
            allowed_targets: vec![recipient],
        };
        let mut guard = AgentSpendGuard::new(2);

        let signed = signed_transfer_after_simulation(
            &wallet,
            &transfer,
            &sim,
            &live,
            Some((&mut guard, &policy, false)),
        )
        .expect("fresh simulation within agent policy must sign");
        assert!(signed.contains("\"signature_version\":5"));
        assert_eq!(guard.epoch_spent_atoms(), 50);

        // Second spend (50 + 50 = 100 > epoch_cap 80) must be refused before signing.
        let err = signed_transfer_after_simulation(
            &wallet,
            &transfer,
            &sim,
            &live,
            Some((&mut guard, &policy, false)),
        )
        .expect_err("epoch cap breach must refuse signing");
        assert!(matches!(err, TxSafetyError::EpochCapExceeded { .. }));

        // Self-transfer wash loop must be refused before signing.
        let mut self_transfer = transfer.clone();
        self_transfer.to = wallet.address();
        assert!(matches!(
            signed_transfer_after_simulation(&wallet, &self_transfer, &sim, &live, None),
            Err(TxSafetyError::SelfTransferProhibited { .. })
        ));

        // Stale nonce must be refused even without agent policy.
        live.current_nonce = 4;
        assert!(matches!(
            signed_transfer_after_simulation(&wallet, &transfer, &sim, &live, None),
            Err(TxSafetyError::StaleNonce { .. })
        ));
    }

    #[test]
    fn walcore03_policy_and_header_transfers_reject_zero_recipient_zero_chain_bad_fees_and_zero_rnd(
    ) {
        use crate::crypto::auth_policy::DeviceRow;
        use crate::crypto::key_derivation::RootSecret;
        let mut account = RootSecret::derive(&[7u8; 32], "")
            .unwrap()
            .policy_account(0, 0, 0, DeviceRow::TestFast, 0)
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
        assert!(signed_transfer_v9_json(&mut account, &valid, 0, &[1u8; 32]).is_ok());

        // 1. Zero recipient address must be refused.
        let mut zero_to = valid.clone();
        zero_to.to = [0u8; 32];
        assert!(
            signed_transfer_v9_json(&mut account, &zero_to, 1, &[1u8; 32]).is_err(),
            "zero recipient burn must be refused"
        );

        // 2. Zero chain_id must be refused.
        let mut zero_chain = valid.clone();
        zero_chain.chain_id = 0;
        assert!(
            signed_transfer_v9_json(&mut account, &zero_chain, 1, &[1u8; 32]).is_err(),
            "chain_id == 0 must be refused"
        );

        // 3. max_fee < fee must be refused.
        let mut bad_max = valid.clone();
        bad_max.fee = 10;
        bad_max.max_fee = 5;
        assert!(
            signed_transfer_v9_json(&mut account, &bad_max, 1, &[1u8; 32]).is_err(),
            "max_fee < fee must be refused"
        );

        // 4. priority_fee > max_fee must be refused.
        let mut bad_prio = valid.clone();
        bad_prio.priority_fee = 3;
        bad_prio.max_fee = 2;
        assert!(
            signed_transfer_v9_json(&mut account, &bad_prio, 1, &[1u8; 32]).is_err(),
            "priority_fee > max_fee must be refused"
        );

        // 5. amount + max_fee u64 overflow must be refused.
        let mut overflow = valid.clone();
        overflow.amount = u64::MAX;
        overflow.fee = 1;
        overflow.max_fee = 1;
        assert!(
            signed_transfer_v9_json(&mut account, &overflow, 1, &[1u8; 32]).is_err(),
            "amount + max_fee overflow must be refused"
        );

        // 6. All-zero hedged signing randomness `rnd` must be refused.
        assert!(
            signed_transfer_v9_json(&mut account, &valid, 1, &[0u8; 32]).is_err(),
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
