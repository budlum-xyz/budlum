#![allow(clippy::too_many_arguments)]

use crate::core::transaction::Transaction;
use jsonrpsee::proc_macros::rpc;
use jsonrpsee::types::error::ErrorObjectOwned;

/// The RPC methods. The trait is exposed for the `rpc` macro, which derives
/// `BudlumApiServer`, the name the server implements, from it.
#[rpc(server)]
#[allow(clippy::too_many_arguments)]
pub(crate) trait BudlumApi {
    #[method(name = "bud_chainId")]
    async fn chain_id(&self) -> Result<String, ErrorObjectOwned>;

    #[method(name = "bud_blockNumber")]
    async fn block_number(&self) -> Result<String, ErrorObjectOwned>;

    #[method(name = "bud_getBlockByNumber")]
    async fn get_block_by_number(&self, number: u64)
        -> Result<serde_json::Value, ErrorObjectOwned>;

    #[method(name = "bud_getBlockByHash")]
    async fn get_block_by_hash(&self, hash: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    #[method(name = "bud_getBalance")]
    async fn get_balance(&self, address: String) -> Result<String, ErrorObjectOwned>;

    #[method(name = "bud_getNonce")]
    async fn get_nonce(&self, address: String) -> Result<String, ErrorObjectOwned>;

    /// Inclusion or absence proof for one account.
    ///
    /// `bud_getBalance` returns what this node says; this returns what it can
    /// prove. The bundle carries the consensus accounts root (folded into the
    /// block state root body) and the height it was drawn at, so a
    /// light client anchors the claim to a finalized block and verifies the
    /// proof against that root.
    #[method(name = "bud_getAccountProof")]
    async fn get_account_proof(
        &self,
        address: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The account policy of one address: its keys, devices with their next
    /// leaf, and the version a root-signed change must name. `null` until the
    /// account's first policy-signed transaction or policy change.
    #[method(name = "bud_getAuthPolicy")]
    async fn get_auth_policy(&self, address: String)
        -> Result<serde_json::Value, ErrorObjectOwned>;

    #[method(name = "bud_sendRawTransaction")]
    async fn send_raw_transaction(&self, tx: Transaction) -> Result<String, ErrorObjectOwned>;

    /// Admit several transactions of one sender, all or none.
    ///
    /// A bundle carries up to `crate::rpc::server::MAX_BUNDLE_TXS`
    /// transactions of one sender, nonces rising by one, each signed on its
    /// own. The node verifies every member before it admits anything, so a
    /// bundle the pool refuses leaves no member behind. Returns the hash of
    /// each member in execution order.
    #[method(name = "bud_sendTxBundle")]
    async fn send_tx_bundle(
        &self,
        members: Vec<Transaction>,
    ) -> Result<Vec<String>, ErrorObjectOwned>;

    #[method(name = "bud_getTransactionByHash")]
    async fn get_transaction_by_hash(
        &self,
        hash: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    #[method(name = "bud_getTransactionReceipt")]
    async fn get_transaction_receipt(
        &self,
        hash: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    #[method(name = "bud_gasPrice")]
    async fn gas_price(&self) -> Result<String, ErrorObjectOwned>;

    #[method(name = "bud_estimateGas")]
    async fn estimate_gas(&self, tx: Transaction) -> Result<String, ErrorObjectOwned>;

    /// Whether the pool would take a signed transaction, with every reason it
    /// would not. One the pool would take is also executed on a copy of the
    /// state (`executed`, for a bounded number between two blocks): a reason
    /// that starts with `refused: ` is the executor's, and the only place it
    /// is told, because no block ever holds such a transaction.
    #[method(name = "bud_txPrecheck")]
    async fn tx_precheck(&self, tx: Transaction) -> Result<serde_json::Value, ErrorObjectOwned>;

    #[method(name = "bud_syncing")]
    async fn syncing(&self) -> Result<bool, ErrorObjectOwned>;

    #[method(name = "bud_netVersion")]
    async fn net_version(&self) -> Result<String, ErrorObjectOwned>;

    #[method(name = "bud_netListening")]
    async fn net_listening(&self) -> Result<bool, ErrorObjectOwned>;

    #[method(name = "bud_netPeerCount")]
    async fn net_peer_count(&self) -> Result<String, ErrorObjectOwned>;

    #[method(name = "bud_getSettlementInfo")]
    async fn get_settlement_info(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The committed global header at a global height, or null.
    #[method(name = "bud_getGlobalHeader")]
    async fn get_global_header(&self, height: u64) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// One named root of the committed global header at global height `key`,
    /// with what ties it to a finalized block: the checkpoint block
    /// hash and state root, and the state root opening. A light client
    /// checks `root_from_opening(stateRootBody, header.hash) == stateRoot`
    /// against a block its finality certificate covers. Null when the header
    /// is unknown.
    #[method(name = "bud_getGlobalHeaderProof")]
    async fn get_global_header_proof(
        &self,
        root: String,
        key: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Canonical three-bucket Universal Finality Certificate at `checkpoint`
    /// (`None` selects the current tip). Refuses when no consensus domain is
    /// registered or when `checkpoint` is beyond the local chain tip.
    #[method(name = "bud_getFinalityCertificate")]
    async fn get_finality_certificate(
        &self,
        checkpoint: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Certified finality row and `O(log N)` Keccak-256 Merkle inclusion proof
    /// for `domain_id` at `checkpoint` (`None` selects the current tip).
    #[method(name = "bud_getDomainFinality")]
    async fn get_domain_finality(
        &self,
        domain_id: u32,
        checkpoint: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Composed cross-domain finality guarantee, economic outflow ceiling, and
    /// verifiable inclusion proofs for the route `source_domain -> hub -> target_domain`.
    #[method(name = "bud_getRouteFinality")]
    async fn get_route_finality(
        &self,
        source_domain: u32,
        target_domain: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Read deterministic Consensus Sentry circuit state, alerts, audit root,
    /// and (when `domain_id` is supplied) the combined finality verdict for a domain.
    #[method(name = "bud_getDomainHealth")]
    async fn get_domain_health(
        &self,
        domain_id: Option<u32>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    #[method(name = "bud_getDomainCommitments")]
    async fn get_domain_commitments(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// One accepted commitment of `domain_id` at `domain_height`, the
    /// settlement height it was accepted at, and its Merkle inclusion proof
    /// against the commitment registry root a global header commits. A
    /// reader checks the commitment without trusting this node.
    /// `latestHeader` names the newest global header and whether it already
    /// commits the registry root; a commitment accepted after it is proven
    /// against the root the next header will carry.
    #[method(name = "bud_getDomainCommitment")]
    async fn get_domain_commitment(
        &self,
        domain_id: u32,
        domain_height: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// One fact of the Fact Ledger by its 32-byte id (hex): the fact, its
    /// first prover, when it was verified, whether it was consumed, whether
    /// it is still live, whether it may leave the hub (a B.U.D. content fact
    /// waits for its checkpoint to be LDF-final), whether its guarantee
    /// carries data availability, and the proof archive. A transaction names
    /// a live fact instead of sending its proof again.
    #[method(name = "bud_getFact")]
    async fn get_fact(&self, fact_id: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The mirrors other chains registered for one B.U.D. object (hex
    /// commitment), and the deletion notices waiting for them: each names
    /// the deletion fact the mirror's contract verifies before it burns or
    /// updates its own record.
    #[method(name = "bud_getContentMirrors")]
    async fn get_content_mirrors(
        &self,
        object: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// One atomic bundle by its 32-byte id (hex): opener, deadline, each
    /// step with the lock digest its domain event carries and the fact that
    /// prepared it, and the hub's decision once LDF finality allows one.
    #[method(name = "bud_getBundle")]
    async fn get_bundle(&self, bundle_id: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// One open swap by its 32-byte id (hex): opener, counterparty, amount,
    /// hash lock, the other chain's payment it waits for, and whether its
    /// timeout passed. `swap: null` once it closed or for an unknown id.
    #[method(name = "bud_getSwap")]
    async fn get_swap(&self, swap_id: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The messages in flight to the external domain `target`: each with
    /// the digest and inbox key its receiver writes, its deadline, and the
    /// value its delivery pays or its absence refunds.
    #[method(name = "bud_getOutboundMessages")]
    async fn get_outbound_messages(
        &self,
        target: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// One account in every standard form: CAIP-10, ERC-7930 binary and
    /// ERC-7828 readable. Accepts any of the three.
    #[method(name = "bud_interopAddress")]
    async fn interop_address(&self, address: String)
        -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The proof of the LDF checkpoint at `height` (the last certified one
    /// when omitted) for a client that runs no node: the certificate with
    /// both lanes' signatures, the two lane sets that signed it and, at a
    /// deep lock height, the deep lock's link and bridge. The wallet core and
    /// the mobile core verify it with `verify_ldf_checkpoint`.
    #[method(name = "bud_getLdfCheckpointProof")]
    async fn get_ldf_checkpoint_proof(
        &self,
        height: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The next checkpoint a client that verified the chain up to `after`
    /// must follow to keep knowing the lane sets: the first certified one at
    /// or above the next block that commits a set change, with the change
    /// opened from its hash. `null` when no later change is certified yet. A
    /// client asks again with the height it followed until the answer is
    /// `null`, and then verifies any newer checkpoint.
    #[method(name = "bud_getLdfRotationProof")]
    async fn get_ldf_rotation_proof(
        &self,
        after: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The root of one state module (`bns_v1`, the `.bud` name registry, for
    /// example) at a checkpoint, with its path to the state root the
    /// checkpoint's certificate signs. `height` is a recent checkpoint; when
    /// omitted, the newest certified one this node holds.
    #[method(name = "bud_getModuleProof")]
    async fn get_module_proof(
        &self,
        tag: String,
        height: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The LDF trust a client starts from: the lane sets of the latest deep
    /// lock and its digest, or the genesis sets before the first one. A
    /// client confirms it out of band before relying on it. The answer also
    /// carries `lane_family_shared`: whether both lanes sign with one hash
    /// family now, as after a scheme alarm moved one lane to its standbys.
    #[method(name = "bud_getLdfTrust")]
    async fn get_ldf_trust(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The lane status (`BUDLUM.md`, "Finality"): the grade of the
    /// newest final height (`succession` below `dual`), each lane's state
    /// (`healthy`, `silent`, `leaking`, `dead`, `returning`), one-lane mode,
    /// `lane_family_shared` and the heir ledger position replayed.
    #[method(name = "bud_getLaneStatus")]
    async fn get_lane_status(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The anchor a silent lane's section needs next: the newest half
    /// certificate of the live lane this node gathered, as `write(bytes)`
    /// calls to the heir's ledger, in order. `null` while no lane has two
    /// thirds alone.
    #[method(name = "bud_getHeirAnchor")]
    async fn get_heir_anchor(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The export proof of the LDF checkpoint at `height` for a target chain
    /// (`profile`: `evm-ldf` or `wasm-ldf`): the certified subject, lane A
    /// with its BLS keys, lane A's BLS quorum, the committee with its LMS
    /// signatures and, at the last checkpoint of an epoch, the rotation the
    /// block's `next_lane_set_root` commits. There is no BLS-only profile.
    #[method(name = "bud_getLdfExportProof")]
    async fn get_ldf_export_proof(
        &self,
        height: u64,
        profile: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The hub messages waiting for an in-tree domain (mandatory inclusion):
    /// each id with the hub height it becomes due at, whether the next block
    /// has to take it in and whether it has expired, and the list the
    /// domain's next block takes in. `mandatory` is false for a domain whose
    /// proof cannot show such a list. The domain producer reads it, as its
    /// hub light client would, before it seals a block.
    #[method(name = "bud_getPendingDeliveries")]
    async fn get_pending_deliveries(
        &self,
        domain_id: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The bridge events (locks and burns) the hub recorded for one block of
    /// a domain, in the order the block's event root commits them, each with
    /// the hub height that recorded it. The domain producer puts them into
    /// that block; a relayer proves one of them once the block's commitment
    /// is on the hub.
    #[method(name = "bud_getDomainEvents")]
    async fn get_domain_events(
        &self,
        domain_id: u32,
        domain_height: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    #[method(name = "bud_getConsensusDomains")]
    async fn get_consensus_domains(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Read one state-rooted `AppBinding` application by its canonical id. Writes
    /// still travel as signed `SettlementTx::AppBinding` transactions.
    #[method(name = "bud_getAppBindingApplication")]
    async fn get_app_binding_application(
        &self,
        app_binding_id_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The shared security restaked validators: the bound Ethereum operator,
    /// the allocated units, the source, the observed epoch, the status and
    /// the capped weight in force this epoch. Facts only, no score.
    #[method(name = "bud_getRestakedValidators")]
    async fn get_restaked_validators(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prove an `AppBinding` payment against the latest checkpoint header whose
    /// payment window holds it. An application checks the
    /// result with `settlement::app_binding::verify_app_binding_payment` and a finalized
    /// checkpoint it trusts. `null` when no recent header covers the payment, or
    /// none whose checkpoint is LDF-final (with a `DualFamily` grade from
    /// 100 000 BUD on, counted with the application's other payments that no
    /// such checkpoint covers yet).
    #[method(name = "bud_appBindingPaymentProof")]
    async fn app_binding_payment_proof(
        &self,
        payment_id_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: registration is a signed `ExternalDomain`
    /// transaction (`ExternalDomainTx::Register`) from the poster, which
    /// runs admission and escrows the bond in block. Operator-only, kept so a
    /// client is pointed at the transaction.
    #[method(name = "bud_registerExternalDomain")]
    async fn register_external_domain(
        &self,
        registration: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: evidence is a signed `ExternalDomainTx::SubmitEvidence`
    /// transaction from the submitter it names.
    #[method(name = "bud_submitExternalEvidence")]
    async fn submit_external_evidence(
        &self,
        evidence: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Reads one external domain's public profile: state, trust model, bond,
    /// accept/refuse history - the facts, with units, judgement left to the
    /// reader.
    #[method(name = "bud_getExternalDomainProfile")]
    async fn get_external_domain_profile(
        &self,
        domain_key_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Lists every registered external domain's profile, each with the
    /// one-line summary the profile module renders.
    #[method(name = "bud_getExternalDomains")]
    async fn get_external_domains(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Reads the bridge economic guard for one settlement domain: its
    /// status, the ceiling in force, the window spent, the prover bond and
    /// pinned key, and the last window breach with the blocks elapsed since.
    #[method(name = "bud_getBridgeGuard")]
    async fn get_bridge_guard(&self, domain: u32) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The deterministic digest of the external-intake state. Two nodes that
    /// applied the same registrations and attestations return the same value;
    /// this is the cross-node commitment until the header earns a root (see
    /// `cross_domain::external::intake`).
    #[method(name = "bud_getExternalIntakeDigest")]
    async fn get_external_intake_digest(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: readmission is a signed `ExternalDomainTx::Readmit`
    /// transaction from the domain's registrant.
    #[method(name = "bud_readmitExternalDomain")]
    async fn readmit_external_domain(
        &self,
        domain_key_hex: String,
        reason: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: a fork is a signed `ExternalDomainTx::ScheduleFork`
    /// transaction from the domain's registrant.
    #[method(name = "bud_scheduleExternalFork")]
    async fn schedule_external_fork(
        &self,
        domain_key_hex: String,
        old_version: u32,
        new_version: u32,
        fork_height: u64,
        grace_heights: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Closed: slashing an external prover needs a proof that an accepted
    /// attestation was false, and no such proof format exists yet. The
    /// method refuses every call and says so.
    #[method(name = "bud_slashExternalProver")]
    async fn slash_external_prover(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: a prover bond is a signed
    /// `ExternalDomainTx::BondProver` transaction from the prover.
    #[method(name = "bud_bondExternalProver")]
    async fn bond_external_prover(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: a quorum policy is a signed
    /// `ExternalDomainTx::SetQuorumPolicy` transaction from the domain's
    /// registrant. Once installed, submissions enter rounds keyed by
    /// external height and nothing commits until enough bonded provers carry
    /// the same claim.
    #[method(name = "bud_setExternalQuorumPolicy")]
    async fn set_external_quorum_policy(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Reads the quorum round for one external height of one domain: its
    /// state, every recorded answer, and who gave it. This is where a
    /// submitter whose evidence returned "round pending" watches the round.
    #[method(name = "bud_getExternalQuorumRound")]
    async fn get_external_quorum_round(
        &self,
        domain_key_hex: String,
        height: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Lists every retained quorum round of one domain with the policy they
    /// run under, oldest external height first.
    #[method(name = "bud_getExternalQuorumRounds")]
    async fn get_external_quorum_rounds(
        &self,
        domain_key_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Assembles submission material for an external domain from its parts,
    /// without submitting anything. For the `BudZKVM` adapter it encodes a
    /// `ZkFinalityEvidence` (envelope + public inputs + program) into the
    /// adapter's payload and wraps the whole evidence into the raw finality
    /// carrier used by consensus domains bridged through the external
    /// framework. It also returns the starting version policy a registrar
    /// would declare (`single`, version pinned to the adapter's constant)
    /// and the payload cap the decoder enforces, so a registrar builds a
    /// registration from this response instead of guessing constants.
    #[method(name = "bud_encodeExternalEvidence")]
    async fn encode_external_evidence(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The full status of one external domain: the registration record
    /// (economics with the honesty arithmetic evaluated, version windows
    /// with their liveness at the current clock, every prover bond with its
    /// sufficiency and slashing history), the latest attestation, and the
    /// profile's derived ratios. Everything the profile's one-line summary
    /// compresses, uncompressed.
    #[method(name = "bud_getExternalDomainStatus")]
    async fn get_external_domain_status(
        &self,
        domain_key_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Re-runs one registered domain's fault probes against its stored
    /// golden sample, without touching the registry: a dry run of the same
    /// admission harness, reporting each probe's outcome by name. This is
    /// how an operator checks "would this domain still pass admission"
    /// before calling `bud_readmitExternalDomain`, which does mutate.
    #[method(name = "bud_replayExternalProbes")]
    async fn replay_external_probes(
        &self,
        domain_key_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Parses a sync-committee update payload without submitting it:
    /// the decoded fields, the participation arithmetic (count, threshold,
    /// supermajority verdict), the slot-to-epoch/period derivations and the
    /// byte layout the parser applied. This is the dry run an integrator
    /// uses to see exactly what the Ethereum adapter would see, with the
    /// same parser - not a lookalike.
    #[method(name = "bud_inspectEthereumUpdate")]
    async fn inspect_ethereum_update(
        &self,
        payload_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: a domain registers through a signed `Settlement`
    /// transaction (`SettlementTx::RegisterDomain`) from its operator.
    #[method(name = "bud_registerConsensusDomain")]
    async fn register_consensus_domain(
        &self,
        domain: crate::domain::ConsensusDomain,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: a template registers through a signed `Settlement`
    /// transaction (`SettlementTx::RegisterSovereignTemplate`).
    #[method(name = "bud_registerSovereignTemplate")]
    async fn register_sovereign_template(
        &self,
        template: crate::domain::SovereignDomainTemplate,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The sovereign template of a consensus domain, which is its operator's
    /// word, and beside it what the chain knows: `domain_status`,
    /// `admission_enforced` (only admitted authorities count) and
    /// `authority_set_current` (the template names the set the domain runs
    /// with).
    #[method(name = "bud_getSovereignTemplate")]
    async fn get_sovereign_template(
        &self,
        domain_id: crate::domain::types::DomainId,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The roots of an audit export over the blocks `from_height` to
    /// `to_height` of a domain: the Merkle root over their commitments and the
    /// hash of the first global header that commits all of them.
    #[method(name = "bud_getSovereignAuditRoots")]
    async fn get_sovereign_audit_roots(
        &self,
        domain_id: crate::domain::types::DomainId,
        from_height: u64,
        to_height: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Check an audit export against the registered template and against the
    /// roots this chain states for the blocks it covers.
    #[method(name = "bud_validateSovereignAuditExport")]
    async fn validate_sovereign_audit_export(
        &self,
        bundle: crate::domain::sovereign::AuditExportBundle,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    #[method(name = "bud_submitDomainCommitment")]
    async fn submit_domain_commitment(
        &self,
        commitment: crate::domain::DomainCommitment,
    ) -> Result<String, ErrorObjectOwned>;

    /// Refused: any account carries a commitment and its finality proof
    /// in a signed `Settlement` transaction
    /// (`SettlementTx::SubmitCommitment`), with no bond.
    #[method(name = "bud_submitVerifiedDomainCommitment")]
    async fn submit_verified_domain_commitment(
        &self,
        payload: crate::domain::VerifiedDomainCommitment,
    ) -> Result<String, ErrorObjectOwned>;

    #[method(name = "bud_submitCrossDomainMessage")]
    async fn submit_cross_domain_message(
        &self,
        msg: crate::cross_domain::CrossDomainMessage,
    ) -> Result<String, ErrorObjectOwned>;

    /// Read a state-rooted cross-domain message by id. Registration remains a
    /// signed `RelayCrossDomainMessage` transaction, not an RPC write.
    #[method(name = "bud_getCrossDomainMessage")]
    async fn get_cross_domain_message(
        &self,
        message_id_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Read the state-rooted bridge transfer associated with a message id.
    /// Bridge lifecycle mutations remain signed transaction doors.
    #[method(name = "bud_getBridgeTransfer")]
    async fn get_bridge_transfer(
        &self,
        message_id_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Read the state-rooted relay queue and, when supplied, one relay record.
    /// `null` returns the bounded summary; relay mutations remain transaction
    /// doors.
    #[method(name = "bud_getRelayerStatus")]
    async fn get_relayer_status(
        &self,
        message_id_hex: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Read one state-rooted outbound relayer intent, its bids, escrow, and
    /// settlement row.
    #[method(name = "bud_getRelayerIntent")]
    async fn get_relayer_intent(
        &self,
        intent_id_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: the home domain's operator registers an asset with a
    /// signed `Bridge` transaction (`BridgeTx::RegisterAsset`).
    #[method(name = "bud_registerBridgeAsset")]
    async fn register_bridge_asset(
        &self,
        asset_id: crate::cross_domain::AssetId,
        domain: crate::domain::DomainId,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    // Security review: `bud_lockBridgeTransfer` was removed from
    // the RPC because it created locks without authentication. A lock is a
    // signed `Bridge` transaction from the owner it debits.

    /// Refused: any account mints with a signed `Bridge`
    /// transaction (`BridgeTx::Mint`) carrying the verified lock event.
    #[method(name = "bud_mintBridgeTransfer")]
    async fn mint_bridge_transfer(
        &self,
        source_domain: crate::domain::DomainId,
        source_height: u64,
        sequence: u64,
        expected_block_hash: Option<crate::domain::Hash32>,
        event: crate::cross_domain::DomainEvent,
        proof: crate::cross_domain::MerkleProof,
        relayer: crate::core::address::Address,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: raw burns are disabled.
    #[method(name = "bud_burnBridgeTransfer")]
    async fn burn_bridge_transfer(
        &self,
        message_id: crate::cross_domain::MessageId,
        domain: crate::domain::DomainId,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: the transfer's recipient burns with a signed `Bridge`
    /// transaction (`BridgeTx::BurnWithEvent`).
    #[method(name = "bud_burnBridgeTransferWithEvent")]
    async fn burn_bridge_transfer_with_event(
        &self,
        message_id: crate::cross_domain::MessageId,
        domain: crate::domain::DomainId,
        domain_height: u64,
        event_index: u32,
        expiry_height: u64,
        // The burner declares the Ethereum destination
        // at burn time.
        recipient_eth: [u8; 20],
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: raw unlocks are disabled.
    #[method(name = "bud_unlockBridgeTransfer")]
    async fn unlock_bridge_transfer(
        &self,
        message_id: crate::cross_domain::MessageId,
        source_domain: crate::domain::DomainId,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: any account unlocks with a signed `Bridge`
    /// transaction (`BridgeTx::Unlock`) carrying the verified burn event.
    #[method(name = "bud_unlockBridgeTransferVerified")]
    async fn unlock_bridge_transfer_verified(
        &self,
        target_domain: crate::domain::DomainId,
        target_height: u64,
        sequence: u64,
        expected_block_hash: Option<crate::domain::Hash32>,
        event: crate::cross_domain::DomainEvent,
        proof: crate::cross_domain::MerkleProof,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: a relay is a signed `Bridge` transaction
    /// (`BridgeTx::RelayProof`), and any account may send it.
    #[method(name = "bud_submitRelayProof")]
    async fn submit_relay_proof(
        &self,
        message_id: crate::cross_domain::message::MessageId,
        relayer: String,
        proof: crate::cross_domain::event_tree::MerkleProof,
        source_domain: crate::domain::types::DomainId,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: headers are built in block at every finality
    /// checkpoint.
    #[method(name = "bud_sealGlobalHeader")]
    async fn seal_global_header(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    // --- Permissionless registry -------------------------------------------
    // These endpoints are permissionless by design: there is NO whitelist,
    // API-key allow-list or approval check gating participation. The only
    // Validation is economic (stake) / cryptographic (evidence).

    /// Register by submitting a signed `Stake` (validator) or
    /// `AiOperatorBond` (`RoleId` 8) transaction. Bonding == registration;
    /// There is no separate approval step. Returns the tx hash.
    #[method(name = "bud_registryRegister")]
    async fn registry_register(
        &self,
        tx: Transaction,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused. This helper bonded an address
    /// into the RELAYER role outside a block, without the address's
    /// signature. A relayer bonds itself with a signed `RoleBond`
    /// transaction (role 3) through `bud_sendRawTransaction`.
    #[method(name = "bud_registryBondRelayer")]
    async fn registry_bond_relayer(
        &self,
        address: String,
        amount: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused. A prover bonds itself with a signed
    /// `RoleBond` transaction (role 4) through `bud_sendRawTransaction`.
    #[method(name = "bud_registryBondProver")]
    async fn registry_bond_prover(
        &self,
        address: String,
        amount: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused. Unbonding a role bond is a signed
    /// `RoleUnbond` transaction from the bonded account, applied in block,
    /// so every node starts the unbonding window at the same height.
    #[method(name = "bud_registryBeginRoleBondUnbonding")]
    async fn registry_begin_role_bond_unbonding(
        &self,
        address: String,
        role_id: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused. Withdrawing a matured role bond is
    /// a signed `RoleWithdraw` transaction from the bonded account, applied
    /// in block.
    #[method(name = "bud_registryWithdrawRoleBond")]
    async fn registry_withdraw_role_bond(
        &self,
        address: String,
        role_id: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Refused: a ZK proof (chain ↔ `BudZKVM` bridge) rides a signed
    /// `Settlement` transaction (`SettlementTx::SubmitZkProof`) from the
    /// submitter the proof names. The door stays permissionless: a valid
    /// proof is accepted regardless of registration, registered provers earn
    /// a reward, and an invalid proof burns the fee.
    #[method(name = "bud_submitZkProof")]
    async fn submit_zk_proof(
        &self,
        submission: crate::prover::ZkProofSubmission,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Query a participant's status for a role (roleId: 1=validator, 2=verifier,
    /// 3=relayer, 4=prover, or any custom id).
    #[method(name = "bud_registryQuery")]
    async fn registry_query(
        &self,
        address: String,
        role_id: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// List active members of a role.
    #[method(name = "bud_registryActiveMembers")]
    async fn registry_active_members(
        &self,
        role_id: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The facts the chain holds about one validator: bond, delegation,
    /// commission, jail and slash record, missed epochs and suspension, lane
    /// keys, and the HCLE chain in force and the one that waits. No score.
    #[method(name = "bud_validatorProfile")]
    async fn validator_profile(
        &self,
        validator: crate::core::address::Address,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Every validator's profile, in address order (bounded list).
    #[method(name = "bud_validatorList")]
    async fn validator_list(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The facts the chain holds about one work-lane member: bond, the eras of
    /// its lane keys, its committee seat and HCLE head, or its pending exit.
    #[method(name = "bud_workMemberProfile")]
    async fn work_member_profile(
        &self,
        member: crate::core::address::Address,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// List active delegation positions for a validator. Delegation state is
    /// rooted and read-only; exits remain visible through their signed
    /// transaction lifecycle rather than an operator-side mutation RPC.
    #[method(name = "bud_getValidatorDelegations")]
    async fn get_validator_delegations(
        &self,
        validator: crate::core::address::Address,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Submit a slashing evidence report. Permissionless: anyone may submit.
    /// The report is only actioned if structurally valid AND consensus-verified;
    /// Unverified reports are rejected without any state change.
    #[method(name = "bud_submitSlashingReport")]
    async fn submit_slashing_report(
        &self,
        report: crate::registry::SlashingReport,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    #[method(name = "bud_health")]
    async fn health(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    #[method(name = "bud_nodeInfo")]
    async fn node_info(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: ban a peer by its libp2p `PeerId`. The public listener
    /// refuses with -32004 before any node state is touched.
    #[method(name = "bud_adminBanPeer")]
    async fn admin_ban_peer(&self, peer_id: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: lift a ban on a peer by its libp2p `PeerId`.
    #[method(name = "bud_adminUnbanPeer")]
    async fn admin_unban_peer(
        &self,
        peer_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: list currently banned peer IDs.
    #[method(name = "bud_adminListBannedPeers")]
    async fn admin_list_banned_peers(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: atomically replace a shielded validator's sentry peer
    /// list at runtime without restarting or exporting validator keys.
    #[method(name = "bud_adminUpdateSentries")]
    async fn admin_update_sentries(
        &self,
        sentries: Vec<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: inspect sentry-architecture role, discovery status, and
    /// active sentry/private-validator connection counts.
    #[method(name = "bud_adminSentryStatus")]
    async fn admin_sentry_status(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: open a party session of this validator with the
    /// validators `with` (hex addresses); `kind` is `message` (default) or
    /// `call`. The other parties take the session and its secret as soon as
    /// they answer.
    #[method(name = "bud_partyOpen")]
    async fn party_open(
        &self,
        with: Vec<String>,
        kind: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: send `content_hex` in a party session, cut into
    /// sealed live links. With `more` true the message goes on in the next
    /// send.
    #[method(name = "bud_partySend")]
    async fn party_send(
        &self,
        session: String,
        content_hex: String,
        more: Option<bool>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: the next message of a party session this node has not
    /// read, opened, or null.
    #[method(name = "bud_partyNext")]
    async fn party_next(&self, session: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: where a party session stands: every party's head, what
    /// is still to be delivered and what was refused.
    #[method(name = "bud_partyStatus")]
    async fn party_status(&self, session: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: close a party session with every other party, comparing
    /// heads.
    #[method(name = "bud_partyClose")]
    async fn party_close(&self, session: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: every party session this node keeps.
    #[method(name = "bud_partyList")]
    async fn party_list(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: remove this node's copy of a party session; the other
    /// parties keep theirs.
    #[method(name = "bud_partyDelete")]
    async fn party_delete(&self, session: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: every message of a party session, opened, for the
    /// user to keep; with `sealed` true, the session's archive instead,
    /// every link byte for byte, as hex.
    #[method(name = "bud_partyExport")]
    async fn party_export(
        &self,
        session: String,
        sealed: Option<bool>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: fetch back from the other parties every link of a party
    /// session this node lost.
    #[method(name = "bud_partyRefill")]
    async fn party_refill(&self, session: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: check a party archive read back from the network
    /// (`archive_hex`): it names the session, its links make the heads this
    /// node keeps, and every link opens under the session's keys.
    #[method(name = "bud_partyCheckArchive")]
    async fn party_check_archive(
        &self,
        session: String,
        archive_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: push one call segment (`segment_hex`) as the next link
    /// of a call session.
    #[method(name = "bud_partyCallPush")]
    async fn party_call_push(
        &self,
        session: String,
        segment_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: the next call segments this node has not played, up to
    /// `max` of them, oldest first; when more are waiting than `max`, the
    /// oldest are coalesced into the first.
    #[method(name = "bud_partyCallNext")]
    async fn party_call_next(
        &self,
        session: String,
        max: Option<u32>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    // --- B.U.D. live streams ---

    /// Operator-only: hand out the next slice of a stream this operator
    /// publishes: the bytes of its object (`slice_hex`) at place `index`.
    #[method(name = "bud_livePush")]
    async fn live_push(
        &self,
        stream: String,
        index: u64,
        slice_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: the stream ended and became the object `content`.
    #[method(name = "bud_liveEnd")]
    async fn live_end(
        &self,
        stream: String,
        content: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Operator-only: take a stream from the node `peer` (its libp2p id) and
    /// hand it out here until it ends.
    #[method(name = "bud_liveFollow")]
    async fn live_follow(
        &self,
        stream: String,
        peer: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The slices of a stream after the one at place `after`, oldest first;
    /// without `after`, the newest. `viewer` is a 16-byte token (hex) the
    /// viewer picked and keeps while it watches: this node takes a bounded
    /// number of viewers a stream.
    #[method(name = "bud_liveNext")]
    async fn live_next(
        &self,
        stream: String,
        viewer: String,
        after: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    // --- B.U.D. Name Service (BNS) ---

    /// Resolve a human-readable name to an address.
    #[method(name = "bud_bnsResolve")]
    async fn bns_resolve(&self, name: String) -> Result<Option<String>, ErrorObjectOwned>;

    /// Resolve a name to full BNS record (address, `storage_root`, etc).
    #[method(name = "bud_bnsResolveFull")]
    async fn bns_resolve_full(&self, name: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// What a live name serves, read through the B.U.D. view. `null`
    /// when the name has no content. Otherwise `content` is the reference
    /// the record holds, `bytes` the rebuilt object, and `view_error` the
    /// reason when this node could not rebuild it.
    #[method(name = "bud_bnsResolveContent")]
    async fn bns_resolve_content(
        &self,
        name: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Resolve a subdomain (e.g. photos.ayaz.bud).
    #[method(name = "bud_bnsResolveSubdomain")]
    async fn bns_resolve_subdomain(
        &self,
        parent_name: String,
        sub_label: String,
    ) -> Result<Option<String>, ErrorObjectOwned>;

    /// The content reference a subdomain holds, or `null` when it has none
    /// of its own, the label does not exist, or the parent name is expired.
    #[method(name = "bud_bnsResolveSubdomainContent")]
    async fn bns_resolve_subdomain_content(
        &self,
        parent_name: String,
        sub_label: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Bidirectionally verified reverse `.bud` resolution for an address.
    #[method(name = "bud_bnsReverseResolve")]
    async fn bns_reverse_resolve(
        &self,
        address: String,
    ) -> Result<Option<String>, ErrorObjectOwned>;

    /// List all `active` and `grace` `.bud` names held by `owner`.
    #[method(name = "bud_bnsListNamesByOwner")]
    async fn bns_list_names_by_owner(
        &self,
        owner: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Generate a compact $O(\log N)$ per-name Merkle inclusion or non-existence proof
    /// against `BnsRegistry::root()` (`BDLM_BNS_REGISTRY_V3`). `height` is a
    /// recent checkpoint, whose registry root `bud_getModuleProof` proves
    /// under tag `bns_v1`; when omitted, the proof is taken at the tip, which
    /// no certificate covers yet.
    #[method(name = "bud_bnsGetProof")]
    async fn bns_get_proof(
        &self,
        name: String,
        height: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The same proof as `bud_bnsGetProof`, under the short name: the
    /// record, the proof path, the state root and the block height, or a
    /// proof that the name is absent.
    #[method(name = "bud_bnsProof")]
    async fn bns_proof(
        &self,
        name: String,
        height: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// A site's verifiable bundle: the name's state proof at the checkpoint
    /// `height` (at the tip when omitted), the content its leaf binds (the
    /// site manifest object), that object's record, the isolation policy the
    /// name's `app.policy` record binds and the bundle digest. A client
    /// checks it against the BNS root of the header at `height` it trusts.
    #[method(name = "bud_bnsGetAppBundle")]
    async fn bns_get_app_bundle(
        &self,
        name: String,
        height: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a signed `BnsSetAddress` forwarding/target update transaction.
    #[method(name = "bud_bnsPrepareSetAddress")]
    async fn bns_prepare_set_address(
        &self,
        name: String,
        owner: String,
        target: Option<String>,
        consensus_domain_id: Option<u32>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a signed `BnsSetPrimary` reverse-name claim/clear transaction.
    #[method(name = "bud_bnsPrepareSetPrimaryName")]
    async fn bns_prepare_set_primary_name(
        &self,
        caller: String,
        name: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The same template as `bud_bnsPrepareSetPrimaryName`, under the short name.
    #[method(name = "bud_bnsPrepareSetPrimary")]
    async fn bns_prepare_set_primary(
        &self,
        caller: String,
        name: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The same answer as `bud_bnsReverseResolve`, under the short name: the
    /// primary name of an address, only when the name resolves back to it.
    #[method(name = "bud_bnsReverse")]
    async fn bns_reverse(&self, address: String) -> Result<Option<String>, ErrorObjectOwned>;

    /// Read all text/profile/multi-chain records of a live `.bud` name (`null` if unknown/expired).
    #[method(name = "bud_bnsGetRecords")]
    async fn bns_get_records(&self, name: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a signed `BnsSetRecords` text/profile/multi-chain record update transaction.
    #[method(name = "bud_bnsPrepareSetRecords")]
    async fn bns_prepare_set_records(
        &self,
        name: String,
        owner: String,
        updates: std::collections::BTreeMap<String, Option<String>>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Fetch a single `.bud` domain offer by id (`null` if unknown).
    #[method(name = "bud_bnsGetOffer")]
    async fn bns_get_offer(&self, offer_id: u64) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// List active `.bud` domain offers, optionally filtered by kind (`"Primary"` or `"Resale"`).
    #[method(name = "bud_bnsListOffers")]
    async fn bns_list_offers(
        &self,
        kind: Option<String>,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a signed `BnsCreateOffer` marketplace listing transaction.
    #[method(name = "bud_bnsPrepareCreateOffer")]
    async fn bns_prepare_create_offer(
        &self,
        seller: String,
        name: String,
        price_atoms: u64,
        duration: u64,
        kind: String,
        expires_at_epoch: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a signed `BnsBuyName` marketplace purchase transaction.
    #[method(name = "bud_bnsPrepareBuyName")]
    async fn bns_prepare_buy_name(
        &self,
        buyer: String,
        offer_id: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a signed `BnsCancelOffer` seller cancellation transaction.
    #[method(name = "bud_bnsPrepareCancelOffer")]
    async fn bns_prepare_cancel_offer(
        &self,
        seller: String,
        offer_id: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a subdomain registration transaction.
    #[method(name = "bud_bnsPrepareRegisterSubdomain")]
    async fn bns_prepare_register_subdomain(
        &self,
        parent_name: String,
        sub_label: String,
        sub_owner: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// List all subdomains of a live `.bud` parent name (`null` if unknown/expired).
    #[method(name = "bud_bnsListSubdomains")]
    async fn bns_list_subdomains(
        &self,
        parent_name: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a signed `BnsRemoveSubdomain` transaction for a live `.bud` parent name.
    #[method(name = "bud_bnsPrepareRemoveSubdomain")]
    async fn bns_prepare_remove_subdomain(
        &self,
        parent_name: String,
        sub_label: String,
        caller: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a `BnsSetSubdomainContent` transaction for the owner of a
    /// subdomain. `content` is a reference in the proof shape
    /// (`kind`, `digest`, `len`, `object_commitment`, `nft_id`); `null`
    /// clears the content.
    #[method(name = "bud_bnsPrepareSetSubdomainContent")]
    async fn bns_prepare_set_subdomain_content(
        &self,
        parent_name: String,
        sub_label: String,
        caller: String,
        content: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a `BnsSetContent` transaction for the owner of a name.
    /// `content` is a reference in the proof shape (`kind`, `digest`, `len`,
    /// `object_commitment`, `nft_id`); `null` clears the content.
    #[method(name = "bud_bnsPrepareSetContent")]
    async fn bns_prepare_set_content(
        &self,
        name: String,
        owner: String,
        content: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a transaction that binds a storage root and its domain to a name.
    #[method(name = "bud_bnsPrepareSetStorage")]
    async fn bns_prepare_set_storage(
        &self,
        name: String,
        owner: String,
        storage_root: String,
        storage_domain_id: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a signed renewal transaction. The caller must be the current
    /// owner; the executor rechecks ownership and liveness in the block.
    #[method(name = "bud_bnsPrepareRenew")]
    async fn bns_prepare_renew(
        &self,
        name: String,
        owner: String,
        duration: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a signed transfer transaction. The caller must be the current
    /// owner; the executor rechecks ownership and liveness in the block.
    #[method(name = "bud_bnsPrepareTransfer")]
    async fn bns_prepare_transfer(
        &self,
        name: String,
        owner: String,
        new_owner: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    // --- B.U.D. SocialFi ---

    /// Get an NFT post by ID.
    #[method(name = "bud_socialGetPost")]
    async fn social_get_post(&self, id: u64) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Get posts by a user (paginated, capped at 1000 per page).
    #[method(name = "bud_socialGetProfile")]
    async fn social_get_profile(
        &self,
        address: String,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// B.U.D. `SocialFi`: Get global social feed.
    #[method(name = "bud_socialGetFeed")]
    async fn social_get_feed(&self, limit: usize) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare an NFT post transaction (Mint) over a registered B.U.D.
    /// object. The content id is read from the object's record when the
    /// transaction applies. `sealed_meta` is the commitment of the sealed
    /// metadata block inside a sealed object; without it the NFT is public.
    #[method(name = "bud_socialPreparePost")]
    async fn social_prepare_post(
        &self,
        author: String,
        object: String,
        author_name: Option<String>,
        sealed_meta: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;
    /// B.U.D. Gateway: Fetch raw content by BNS name (D-Web entry).
    #[method(name = "bud_gatewayFetchContent")]
    async fn gateway_fetch_content(&self, name: String) -> Result<String, ErrorObjectOwned>;

    /// Identity profile bundle for budlum.xyz. Read-only and evidence-labelled.
    #[method(name = "bud_passportGetProfile")]
    async fn passport_get_profile(
        &self,
        name: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Identity profile proof bundle for budlum.xyz. Read-only and evidence-only.
    #[method(name = "bud_passportGetProofBundle")]
    async fn passport_get_proof_bundle(
        &self,
        name: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Explorer evidence wallet context for bud.scan/budlum.xyz. Read-only.
    #[method(name = "bud_atlasGetWalletContext")]
    async fn atlas_get_wallet_context(
        &self,
        address: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    // --- B.U.D. SocialFi extended ---

    /// Prepare an NFT burn transaction.
    #[method(name = "bud_socialPrepareBurn")]
    async fn social_prepare_burn(
        &self,
        owner: String,
        nft_id: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare an NFT boost transaction.
    #[method(name = "bud_socialPrepareBoost")]
    async fn social_prepare_boost(
        &self,
        booster: String,
        nft_id: u64,
        amount: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    // --- B.U.D. AI Data Marketplace ---

    /// List all active data offers.
    #[method(name = "bud_marketGetOffers")]
    async fn market_get_offers(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a data offer transaction.
    #[method(name = "bud_marketPrepareOffer")]
    async fn market_prepare_offer(
        &self,
        seller: String,
        cid: String,
        price: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a data purchase transaction.
    #[method(name = "bud_marketPreparePurchase")]
    async fn market_prepare_purchase(
        &self,
        buyer: String,
        offer_id: u64,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// List Data Market `DataAsset` records visible in chain state.
    #[method(name = "bud_dataMarketGetDataAssets")]
    async fn pollen_get_data_assets(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// List Data Market `AccessGrant` records visible in chain state.
    #[method(name = "bud_dataMarketGetAccessGrants")]
    async fn pollen_get_access_grants(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// List Data Market `SaleAuthorization` records visible in chain state.
    #[method(name = "bud_dataMarketGetSaleAuthorizations")]
    async fn pollen_get_sale_authorizations(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// List Data Market purchase receipts visible in chain state.
    #[method(name = "bud_dataMarketGetPurchaseReceipts")]
    async fn pollen_get_purchase_receipts(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Build canonical `AiInferenceRequest`.`input_ref` for grant-gated data reads.
    #[method(name = "bud_dataMarketBuildAiInputRef")]
    async fn pollen_build_ai_input_ref(
        &self,
        asset_id: String,
        grant_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare unsigned owner/seller authorization for selling a `DataAsset`.
    #[method(name = "bud_dataMarketPrepareSaleAuthorization")]
    async fn pollen_prepare_sale_authorization(
        &self,
        seller: String,
        asset_id: String,
        unit_price: u64,
        expires_at_block: u64,
        max_grants: u32,
        terms_hash: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare an authorization-backed Data Market purchase without mutating state.
    ///
    /// `buyer_signature`: an ed25519 signature by the buyer bound to the whole
    /// purchase set (authorization, price, duration, `max_reads`,
    /// `payment_commitment`, expiry): an unsigned purchase is not accepted.
    #[method(name = "bud_dataMarketPreparePurchase")]
    async fn pollen_prepare_purchase(
        &self,
        authorization_id: String,
        buyer: String,
        grantee: String,
        grant_duration_blocks: u64,
        max_reads: u32,
        payment_commitment: String,
        buyer_signature: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    // --- B.U.D. Hub ---

    /// List registered dApps (paginated).
    #[method(name = "bud_hubGetApps")]
    async fn budlumxyz_get_apps(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// List the `AppBinding` applications (apps on other chains usable with BUD).
    #[method(name = "bud_hubGetAppBindingApps")]
    async fn budlumxyz_get_app_binding_apps(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a dApp registration transaction.
    #[method(name = "bud_hubPrepareRegister")]
    async fn budlumxyz_prepare_register(
        &self,
        developer: String,
        name: String,
        category: crate::budlumxyz::types::AppCategory,
        website_url: String,
        manifest_id: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    // --- B.U.D. Universal Relayer ---

    /// Prepare an external chain relay transaction.
    #[method(name = "bud_relayerPrepareExternalTx")]
    async fn relayer_prepare_external_tx(
        &self,
        from: String,
        chain: crate::core::transaction::ExternalChain,
        target_address: String,
        payload: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    // --- Mobile/Snapshot Pruning API ---

    /// Get current snapshot/pruning status.
    #[method(name = "bud_pruneStatus")]
    async fn prune_status(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The state after block `height`, rebuilt as the snapshot this node would
    /// save there, with `verified` telling whether its digest holds.
    /// `null` selects the current chain height. Operator listener only: the
    /// response is the whole state.
    #[method(name = "bud_getStateSnapshot")]
    async fn get_state_snapshot(
        &self,
        height: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Manually trigger a pruning pass.
    #[method(name = "bud_requestPrune")]
    async fn request_prune(
        &self,
        min_blocks_to_keep: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    // ---: AI Inference & Verifier Layer ---

    /// Query registered AI model specification by `model_id` hex.
    #[method(name = "bud_aiGetModel")]
    async fn ai_get_model(&self, model_id: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare an AI model registration transaction template.
    ///
    /// The governance-tunable registration fee
    /// (`RegistryParams::ai_model_register_fee`) must be attached as
    /// `tx.amount`; the template sets amount 0 - the caller signs the final
    /// amount. Below-fee registrations are rejected atomically by the
    /// executor (`ai_model_register_fee_insufficient`).
    ///
    /// `modality_bits` carries the modality bits (`ModalitySet`). Absent
    /// means the old behaviour (`text_only`). 0 reads nothing (`none` - a
    /// deliberate refusal). 1 is text.
    #[method(name = "bud_aiRegisterModel")]
    async fn ai_register_model(
        &self,
        owner: String,
        model_hash: String,
        min_verifier_count: u32,
        agreement_threshold: u32,
        max_input_ref_bytes: u64,
        max_output_ref_bytes: u64,
        request_deadline_blocks: u64,
        result_deadline_blocks: u64,
        modality_bits: Option<u32>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare an AI inference request transaction.
    ///
    /// The perception declaration: the asset (32B hex), the content (32B hex),
    /// the kind tag (1=text, 2=image, 3=audio, 4=video) and the unit amount.
    /// If all four are given the request is built with a V3 declaration; if
    /// none are given it is built without one (and the executor refuses it,
    /// fail-closed).
    #[method(name = "bud_aiSubmitRequest")]
    async fn ai_submit_request(
        &self,
        requester: String,
        model_id: String,
        input_commitment: String,
        input_ref_hex: String,
        max_fee: u64,
        callback: Option<String>,
        deadline_block: u64,
        perception_asset_id: Option<String>,
        perception_content_id: Option<String>,
        perception_kind_tag: Option<u32>,
        perception_declared_units: Option<u32>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare an AI inference attestation result transaction.
    #[method(name = "bud_aiSubmitResult")]
    async fn ai_submit_result(
        &self,
        verifier: String,
        request_id: String,
        output_commitment: String,
        output_ref_hex: String,
        result_nonce: u64,
        signature_hex: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Open AI requests: no outcome yet, deadline not passed (at most 256).
    #[method(name = "bud_aiOpenRequests")]
    async fn ai_open_requests(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Query finalized AI inference outcome by `request_id` hex.
    #[method(name = "bud_aiGetOutcome")]
    async fn ai_get_outcome(
        &self,
        request_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Query active AI verifiers (`RoleId::AI_VERIFIER` = RoleId(6)).
    #[method(name = "bud_aiGetActiveVerifiers")]
    async fn ai_get_active_verifiers(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Reclaim escrowed `max_fee` for expired unfinalized AI inference request.
    #[method(name = "bud_aiReclaimFee")]
    async fn ai_reclaim_fee(
        &self,
        request_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Check if a verifier has equivocated on a specific AI request.
    #[method(name = "bud_aiEquivocationStatus")]
    async fn ai_equivocation_status(
        &self,
        request_id: String,
        verifier: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Check if an AI request has been cancelled.
    #[method(name = "bud_aiCancelStatus")]
    async fn ai_cancel_status(
        &self,
        request_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Prepare a dispute slash transaction for an equivocating verifier.
    /// This creates an `AiDisputeSlash` transaction template that must be signed
    /// And submitted via `bud_sendRawTransaction`.
    #[method(name = "bud_aiDisputeSlash")]
    async fn ai_dispute_slash(
        &self,
        submitter: String,
        request_id: String,
        verifier: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Query dispute/slash status for a (request, verifier) pair.
    /// Returns equivocation status, dispute window info, and verifier stake details.
    #[method(name = "bud_aiSlashingStatus")]
    async fn ai_slashing_status(
        &self,
        request_id: String,
        verifier: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Query verifier stake information.
    /// Returns stake amount, staking status, and equivocation history.
    #[method(name = "bud_aiVerifierStake")]
    async fn ai_verifier_stake(
        &self,
        verifier: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Query pending callback events for an address.
    /// When an AI inference outcome is finalized with a callback address,
    /// The event is queued here for off-chain delivery.
    #[method(name = "bud_aiCallbackQueue")]
    async fn ai_callback_queue(
        &self,
        callback_address: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Query ZKVM execution proof for a (request, verifier) pair.
    /// Results with execution proofs are "trustless", verified by ZKVM
    /// Mathematics rather than by verifier reputation alone. This is the
    /// Core primitive for the Agentic Economy paradigm shift.
    #[method(name = "bud_aiExecutionProof")]
    async fn ai_execution_proof(
        &self,
        request_id: String,
        verifier: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Query `QoS` metrics for a verifier.
    /// Returns reliability score, finalization rate, equivocation count,
    /// And response time metrics. Enables QoS-aware verifier selection.
    #[method(name = "bud_aiVerifierQos")]
    async fn ai_verifier_qos(
        &self,
        verifier: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Get all verifiers ranked by reliability score.
    /// Returns verifiers ordered from highest to lowest reliability,
    /// Enabling agents to select the most trustworthy verifiers.
    #[method(name = "bud_aiVerifierRanking")]
    async fn ai_verifier_ranking(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Query an agent-to-agent payment by ID.
    #[method(name = "bud_aiAgentPayment")]
    async fn ai_agent_payment(
        &self,
        payment_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Query payments for an agent (from or to).
    #[method(name = "bud_aiAgentPayments")]
    async fn ai_agent_payments(
        &self,
        agent: String,
        direction: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Query the verifier whitelist.
    /// Returns all whitelisted verifier addresses. If empty, the system
    /// Is in permissionless mode (any staked verifier can submit).
    #[method(name = "bud_aiVerifierWhitelist")]
    async fn ai_verifier_whitelist(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    #[method(name = "bud_aiAgentReputation")]
    async fn ai_agent_reputation(
        &self,
        agent: crate::core::address::Address,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    #[method(name = "bud_aiAgentRanking")]
    async fn ai_agent_ranking(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// A read-only status endpoint (independent of the relayer's decision).
    #[method(name = "bud_getStatus")]
    async fn get_status(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Active validator set snapshot.
    #[method(name = "bud_getValidatorSet")]
    async fn get_validator_set(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// One validator's directory record (class, operator key, quota, offers,
    /// pending changes), or null.
    #[method(name = "bud_getValidator")]
    async fn get_validator(&self, owner: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    // The `bud_storage*` reads below are answered by the node's one B.U.D.
    // RPC service (`crate::bud::rpc::BudRpcService::handle_in`) in the chain
    // actor; the server only forwards. Each takes one JSON object, passed as
    // the single positional parameter, with the fields the service reads.

    /// B.U.D. object record and status by `object` (commitment hex); a
    /// map's `bases`, `parts` and `depth` and a part's `part_of`.
    #[method(name = "bud_storageGetObject")]
    async fn storage_get_object(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// B.U.D. custody shares and audit state of one `validator`.
    #[method(name = "bud_storageGetCustody")]
    async fn storage_get_custody(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Paid fallback decode of a public `object` (`payer`, `receipt_id`,
    /// `fee_paid_atoms`): needs a paid on-chain receipt, refuses sealed
    /// objects and market-listed content.
    #[method(name = "bud_storageGetContent")]
    async fn storage_get_content(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// A line range (`first_line`, `line_count`) of a public text object,
    /// under the same paid receipt as `bud_storageGetContent`.
    #[method(name = "bud_storageGetText")]
    async fn storage_get_text(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Symbols `holder` keeps of `object` (`segment`, `first_esi`, `count`),
    /// with the segment root and its path when the holder kept them.
    #[method(name = "bud_storageGetSymbols")]
    async fn storage_get_symbols(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The rule-drawn placement of `object`: holders, health, renewals.
    #[method(name = "bud_storageGetPlacement")]
    async fn storage_get_placement(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The canonical plan for `object_len` bytes over exactly one of
    /// `lifetime_epochs`, `lifetime_days` or `lifetime_secs` (rounded up to
    /// whole epochs): layout, fault base, placement epoch, fee, the chain's
    /// object ceiling, lifetime floor and epoch length; with
    /// `delta_object_len`, the derivative quote beside it; with
    /// `content_len` longer than one object (and `sealed`), the composite:
    /// its parts, levels of maps and whole fee; with `map_bases` and
    /// `owner`, a map's storage, base extension and reference share apart.
    #[method(name = "bud_storagePlan")]
    async fn storage_plan(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The lineage chain of NFT `nft`, checked against its head.
    #[method(name = "bud_storageGetLineage")]
    async fn storage_get_lineage(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The unsigned body of a `BurnReference` for `nft`.
    #[method(name = "bud_storagePrepareBurn")]
    async fn storage_prepare_burn(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The unsigned body of a `RenewObject` for `object` and `extra_epochs`.
    #[method(name = "bud_storagePrepareRenew")]
    async fn storage_prepare_renew(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Where a wallet catalog stands: `{"tag"}` is the catalog tag a wallet
    /// derives from its data root; null when no catalog was set.
    #[method(name = "bud_storageGetCatalog")]
    async fn storage_get_catalog(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Where the pointer `{"owner", "tag"}` stands: its latest object, how
    /// many values came before, and the epoch it moved; null for none.
    #[method(name = "bud_storageGetPointer")]
    async fn storage_get_pointer(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The values of the pointer `{"owner", "tag"}` after `have`, oldest
    /// first. Without `have`, or when the row no longer holds it, the answer
    /// starts at the last whole value.
    #[method(name = "bud_storageSince")]
    async fn storage_since(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The Key Release Board for one grant: `{"grant_tag"}` answers the
    /// members a board capsule must name under the current epoch seed, their
    /// receive keys, and the consumption once the grant was claimed.
    #[method(name = "bud_storageGetBoard")]
    async fn storage_get_board(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Bases for a near copy: `{"sketch"}` (48 hex digits) answers the
    /// public, standalone, live objects sharing a super-feature with it,
    /// from this node's own similarity index. `{"traces"?, "looks"?}` (at
    /// most 4 096 of 16 and 4 of 528 hex digits) answers up to sixteen
    /// public objects a QR video may lean on, the nearest first.
    #[method(name = "bud_storageFindBase")]
    async fn storage_find_base(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The sources a QR video names: `{"name"}` (16 hex digits) answers the
    /// live public objects whose content's video root starts with it. More
    /// than one may; the video's own check tells them apart.
    #[method(name = "bud_storageFindRoot")]
    async fn storage_find_root(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// What a public content leaves to be found by: `{"object", "traces",
    /// "looks"}`, computed where the content is open. Kept in this node's
    /// own index as a hint; the first offer of an object stands.
    #[method(name = "bud_storageOfferTraces")]
    async fn storage_offer_traces(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// A retiring base: `{"object", "elapsed_blocks"?}` answers its
    /// successor, the dependents still to move with their worker, the
    /// rebases and the NFT moves its completion must prove; null otherwise.
    #[method(name = "bud_storageGetRetirement")]
    async fn storage_get_retirement(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// A Polen sale: `{"sale"}`, `{"listing"}` or `{"object"}` answers the
    /// sale in flight, the listing, or an object's listing and sale lock.
    #[method(name = "bud_storageGetSale")]
    async fn storage_get_sale(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// An Embedded Link: `{"link"}` (32 hex digits or the 24-character
    /// Base45 text) answers the live public object it names; null otherwise.
    #[method(name = "bud_storageResolveLink")]
    async fn storage_resolve_link(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The B.U.D. object an NFT names. `{"nft"}` is a `SocialFi` id (a number
    /// or its decimal string) or a 32-byte `NftId` in hex; null when unbound.
    #[method(name = "bud_storageGetNftObject")]
    async fn storage_get_nft_object(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Party records: `{"record"}` answers that record, `{"address"}` every
    /// record the address is a party to, each with its parties, heads,
    /// confirmations, epochs and bound NFTs.
    #[method(name = "bud_storageGetPartyRecords")]
    async fn storage_get_party_records(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The grant row of `grant_tag` and its status (`active`, `expired`,
    /// `revoked`) at the live epoch, or null.
    #[method(name = "bud_storageGetGrant")]
    async fn storage_get_grant(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Deliver a holder's share: `{"holder", "object", "segment", "items"}`
    /// with 1..=64 symbols, each with its custody proof. Every item is
    /// checked against the live record and the rule-drawn holder before it
    /// is kept. A node persists the shares it holds itself and relays the
    /// others to their holder.
    #[method(name = "bud_storagePutSymbols")]
    async fn storage_put_symbols(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Open a gateway upload session: `{"account", "declared_len"}` with
    /// `lifetime_epochs` or `lifetime_days`, `flags` and `pre_sealed` for an
    /// object sealed on the client. Content above the gateway's free
    /// allowance names its upload ticket (`ticket`) and may be of any
    /// length: the gateway cuts it into objects and maps. Answers the
    /// session id, or `status: "wait"` with `retry_after_secs` while the
    /// gateway's disk is full.
    /// `with_extensions` gives the handler the caller's address for the
    /// per-client session cap.
    #[method(name = "bud_storageUploadOpen", with_extensions)]
    async fn storage_upload_open(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Append `{"session_id", "chunk_hex"}` to an open upload session, at
    /// `offset` when given: bytes the gateway has already are skipped, so a
    /// chunk whose answer was lost is sent again. A session on a ticket adds
    /// `signed_total`, `keys_hex` and `signature_hex`, the uploader's
    /// signature over every byte sent on the ticket so far.
    #[method(name = "bud_storageUploadAppend")]
    async fn storage_upload_append(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Finish `{"session_id"}`: the object is coded and its record answered
    /// for the owner to sign in a `RegisterObject` naming this gateway. Its
    /// shares are queued (`delivery: pending`) and pushed to their holders
    /// once the registration is on chain and the placement drawn. A session
    /// on a ticket is coded in the background (`status: "coding"`); the
    /// upload status then lists its objects.
    #[method(name = "bud_storageUploadFinish")]
    async fn storage_upload_finish(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Where a gateway upload stands: `{"session_id"}` answers the bytes
    /// received and, once coded, every object to register, parts first;
    /// `{"object", "account"?}` answers a delivery's stage, the key it is
    /// registered as and the shares and symbols delivered.
    #[method(name = "bud_storageUploadStatus")]
    async fn storage_upload_status(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// An open upload ticket: `{"ticket"}`, and with `len` and
    /// `lifetime_epochs` the price of the next volume member and the total
    /// its uploader has to sign for it.
    #[method(name = "bud_storageGetTicket")]
    async fn storage_get_ticket(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Hand this gateway one small open object for its next volume:
    /// `{"ticket", "content_hex", "lifetime_epochs", "signed_total",
    /// "keys_hex", "signature_hex"}` and optionally `owner`. It is on chain
    /// within an epoch and found by its content digest.
    #[method(name = "bud_storagePutMember")]
    async fn storage_put_member(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The member at `{"volume", "index"}`: its row, its path to the root
    /// the chain keeps and the source symbols that cover it.
    #[method(name = "bud_storageGetMember")]
    async fn storage_get_member(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// [`BudlumApi::storage_get_member`] by `{"content_id"}`, from this
    /// gateway's own index; null when it does not know the member.
    #[method(name = "bud_storageFindMember")]
    async fn storage_find_member(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Hand in lane messages: `{"messages": [hex]}`, at most 1024. Answers
    /// what became of each; a ticket is checked with others within a second.
    #[method(name = "bud_laneSubmit")]
    async fn lane_submit(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// One lane, volume owner or meter, by `{"owner"}`, its number, or by
    /// `{"id"}`, the name its ticket was written to; null when none stands.
    #[method(name = "bud_laneOwner")]
    async fn lane_owner(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The network half of a receipt, once its hour has closed: `{"height",
    /// "leaf"}`. A node that pruned the words of the block has it no more.
    #[method(name = "bud_laneReceipt")]
    async fn lane_receipt(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The way from `{"hour"}` to the newest root of the network's hours: an
    /// old receipt is carried to it.
    #[method(name = "bud_laneHour")]
    async fn lane_hour(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The board, keys and prices of the running ticket season, or of
    /// `{"season"}`.
    #[method(name = "bud_ticketSeason")]
    async fn ticket_season(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// A ticket purchase, `{"purchase"}`, with the board's answers so far.
    #[method(name = "bud_ticketPurchase")]
    async fn ticket_purchase(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The state the owner of a sealed NFT, `{"owner"}`, gave it on to; null
    /// while it did not.
    #[method(name = "bud_sealedMove")]
    async fn sealed_move(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The public contents whose digest begins with `{"prefix"}` (hex of the
    /// first 20 bits, the last digit alone in its byte): a wallet finds out
    /// that a file is public already without saying which file it has.
    #[method(name = "bud_publicDigestPrefix")]
    async fn public_digest_prefix(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The validators that answer sealed questions and keep envelopes, each
    /// with the key a question is sealed to.
    #[method(name = "bud_relayedServers")]
    async fn relayed_servers(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Passes a sealed question on, `{"server", "sealed", "meter"?}`, and
    /// gives the sealed answer back. One scene with a short answer is free;
    /// more is counted on the meter.
    #[method(name = "bud_relayed")]
    async fn relayed(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Leaves an envelope, `{"tag", "envelope", "meter"}`, with the five
    /// validators nearest to its tag.
    #[method(name = "bud_mailboxPut")]
    async fn mailbox_put(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Tells a relay of a meter, `{"owner"}`; whether it is bound to it for
    /// good, and what it has carried and been paid.
    #[method(name = "bud_meterOpen")]
    async fn meter_open(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Pays a relay the steps of a meter up to `{"owner", "at", "key"}`.
    #[method(name = "bud_meterPay")]
    async fn meter_pay(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Gives a relay the blinded root of a device's last hour,
    /// `{"hour", "root"}`.
    #[method(name = "bud_sharedLaneGive")]
    async fn shared_lane_give(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The way from a root that was given, `{"hour", "root"}`, to the word
    /// of the relay's lane, with the word and its mark; null before it.
    #[method(name = "bud_sharedLanePlace")]
    async fn shared_lane_place(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Validators that offer a relay.
    #[method(name = "bud_listRelays")]
    async fn list_relays(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Validators that offer an upload gateway.
    #[method(name = "bud_listGateways")]
    async fn list_gateways(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Domain info by ID.
    #[method(name = "bud_getDomainInfo")]
    async fn get_domain_info(&self, domain_id: u32) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Quantum alarm: level, breaks, solved canaries, pending commits,
    /// the rules the level sets, and the observed crypto facts and quantum
    /// class of every native domain.
    #[method(name = "bud_getQuantumAlarm")]
    async fn get_quantum_alarm(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Slashing history (audit trail).
    #[method(name = "bud_getSlashingHistory")]
    async fn get_slashing_history(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// AI inference layer readiness: chain-derived bonded operator count plus explicit
    /// Fail-closed flags for scheduler, worker, proof, and settlement wiring.
    #[method(name = "bud_aiInferenceStats")]
    async fn ai_stats(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The DID document of a `did:bud:<hex>` subject, as the master registry
    /// holds it: methods with their revocation state AT THIS READ'S EPOCH,
    /// the credential root, guardians, the recovery threshold, and the epoch
    /// and recovery number a guardian's approval is signed over.
    ///
    /// A malformed DID is a refused call, an absent document is `null`: the
    /// two answers must stay tellable apart or a consent screen cannot render
    /// "not registered yet" differently from "typo".
    #[method(name = "bud_identityResolve")]
    async fn identity_resolve(&self, did: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The accounts on other chains bound to a hub address, the hub account
    /// itself in CAIP-10 form, and the one-time number the next binding
    /// statement carries: what a remote key signs to bind its account.
    #[method(name = "bud_identityAccounts")]
    async fn identity_accounts(
        &self,
        address: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// One credential commitment by id, with the registry's own validity
    /// verdict at the current epoch. The commitment is what the chain holds;
    /// the values were never on it.
    #[method(name = "bud_identityCredential")]
    async fn identity_credential(
        &self,
        credential_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Re-verify a wallet's presentation receipt against the registry as it
    /// stands now: the receiving service's door, where a revocation turns
    /// yesterday's accepted document into today's refusal. `valid:false` is
    /// an answer, not a call error - only an ill-formed request errors.
    #[method(name = "bud_identityVerifyPresentation")]
    async fn identity_verify_presentation(
        &self,
        receipt: crate::registry::PresentationReceipt,
        requester: String,
        document: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Read a Universal Object Layer domain charter by settlement domain id.
    #[method(name = "bud_getCharter")]
    async fn get_charter(&self, domain_id: u32) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Read a Universal Object Layer asset class and its recorded custody by 32-byte hex id.
    #[method(name = "bud_getAssetClass")]
    async fn get_asset_class(
        &self,
        class_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Read a Universal Object Layer unique/record asset placement by 32-byte hex id.
    #[method(name = "bud_getAsset")]
    async fn get_asset(&self, asset_id: String) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Governance proposals with their votes, newest first: at most 100, each
    /// with an id below `before_id` when one is given.
    #[method(name = "bud_getProposals")]
    async fn get_proposals(
        &self,
        before_id: Option<u64>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// One governance proposal with its votes by id, or `null`.
    #[method(name = "bud_getProposal")]
    async fn get_proposal(&self, id: u64) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// The `PoA` record of a settlement domain: its admins, every membership
    /// record with its KYC commitment and horizon, the accounts frozen there,
    /// and the retained audit trails of both. The chain holds commitments,
    /// not dossiers.
    #[method(name = "bud_getPoaOnboarding")]
    async fn get_poa_onboarding(
        &self,
        domain_id: u32,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Return the canonical universal blockchain domain catalog and its Merkle root.
    #[method(name = "bud_getUniversalDomains")]
    async fn get_universal_domains(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Compute a dry-run atomic multi-token split-tender payment quote across domains.
    #[method(name = "bud_quoteUniversalPayment")]
    async fn quote_universal_payment(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Compose normalized multi-VM, multi-language execution outputs into one Merkle-verifiable bundle.
    #[method(name = "bud_composeExecutionOutputs")]
    async fn compose_execution_outputs(
        &self,
        plan: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Resolve a universal Web3 / decentralized storage URI (`bud://`, `ipfs://`, `ar://`, `bns://`, ...)
    /// across multi-network replicas ordered by cryptographic verification strength.
    #[method(name = "bud_resolveUnifiedStorage")]
    async fn resolve_unified_storage(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Encode and cryptographically commit a canonical cross-VM, multi-language call envelope
    /// between any two registered executable domains without mutating either chain's inner rules.
    #[method(name = "bud_encodeCrossVmCall")]
    async fn encode_cross_vm_call(
        &self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// Independently verify a composed multi-VM `UnifiedOutputBundle`'s topological order,
    /// binding commitments, steps Merkle root, and final bundle root.
    #[method(name = "bud_verifyUniversalBundle")]
    async fn verify_universal_bundle(
        &self,
        bundle: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// WebSocket subscriptions: `kind` is
    /// `newHeads`, `finalizedHeads` or `logs`; `logs` takes an optional
    /// address and yields the transactions that send to or from it.
    #[subscription(name = "bud_subscribe" => "bud_subscription", unsubscribe = "bud_unsubscribe", item = serde_json::Value)]
    async fn subscribe(
        &self,
        kind: String,
        address: Option<String>,
    ) -> jsonrpsee::core::SubscriptionResult;

    // ---- Ethereum JSON-RPC compatibility gateway ----
    //
    // The table in
    // `src/rpc/compat/ethereum/opening.rs` says what each one answers, the class
    // rows in `src/rpc/method_class.rs` say on which listener, and
    // `docs/RPC_COMPAT.md` says why every EVM-state method refuses today: the
    // opening surface has no validated end-to-end EVM execution environment
    // (the EVM execution environment), so a balance read here would be a number no EVM account backs.

    /// `web3_clientVersion`: this node's name and version.
    #[method(name = "web3_clientVersion")]
    async fn web3_client_version(&self) -> Result<String, ErrorObjectOwned>;

    /// `net_version`: the chain id in decimal, as Ethereum tools expect.
    #[method(name = "net_version")]
    async fn compat_net_version(&self) -> Result<String, ErrorObjectOwned>;

    /// `net_listening`: whether this node accepts connections.
    #[method(name = "net_listening")]
    async fn compat_net_listening(&self) -> Result<bool, ErrorObjectOwned>;

    /// `eth_chainId`: the EIP-155 chain id as a quantity.
    #[method(name = "eth_chainId")]
    async fn eth_chain_id(&self) -> Result<String, ErrorObjectOwned>;

    /// `eth_syncing`: `false`, or the sync state while catching up.
    #[method(name = "eth_syncing")]
    async fn eth_syncing(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_blockNumber`: the head height as a quantity.
    #[method(name = "eth_blockNumber")]
    async fn eth_block_number(&self) -> Result<String, ErrorObjectOwned>;

    /// `eth_getBalance`: refuses until the EVM execution environment (door: `bud_getBalance`).
    #[method(name = "eth_getBalance")]
    async fn eth_get_balance(
        &self,
        address: String,
        block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_getCode`: refuses until the EVM execution environment (door: `bud_getAccountProof`).
    #[method(name = "eth_getCode")]
    async fn eth_get_code(
        &self,
        address: String,
        block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_getStorageAt`: refuses until the EVM execution environment (door: `bud_getAccountProof`).
    #[method(name = "eth_getStorageAt")]
    async fn eth_get_storage_at(
        &self,
        address: String,
        position: String,
        block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_getTransactionCount`: refuses until the EVM execution environment (door: `bud_getNonce`).
    #[method(name = "eth_getTransactionCount")]
    async fn eth_get_transaction_count(
        &self,
        address: String,
        block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_call`: refuses until the EVM execution environment (door: `bud_txPrecheck`).
    #[method(name = "eth_call")]
    async fn eth_call(
        &self,
        call: serde_json::Value,
        block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_estimateGas`: refuses until the EVM execution environment (door: `bud_estimateGas`).
    #[method(name = "eth_estimateGas")]
    async fn eth_estimate_gas(
        &self,
        call: serde_json::Value,
        block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_createAccessList`: refuses until the EVM execution environment (door: `bud_txPrecheck`).
    #[method(name = "eth_createAccessList")]
    async fn eth_create_access_list(
        &self,
        call: serde_json::Value,
        block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_gasPrice`: the base fee in wei per gas unit.
    #[method(name = "eth_gasPrice")]
    async fn eth_gas_price(&self) -> Result<String, ErrorObjectOwned>;

    /// `eth_maxPriorityFeePerGas`: zero, because this chain charges none.
    #[method(name = "eth_maxPriorityFeePerGas")]
    async fn eth_max_priority_fee_per_gas(&self) -> Result<String, ErrorObjectOwned>;

    /// `eth_feeHistory`: refuses until the fee calibration work calibrates the series
    /// (door: `bud_gasPrice`).
    #[method(name = "eth_feeHistory")]
    async fn eth_fee_history(
        &self,
        block_count: String,
        newest_block: String,
        reward_percentiles: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_sendRawTransaction`: refuses until the EVM execution environment accepts the envelope
    /// (door: `bud_sendRawTransaction`).
    #[method(name = "eth_sendRawTransaction")]
    async fn eth_send_raw_transaction(
        &self,
        raw: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_getBlockByNumber`: refuses until the EVM execution environment serves `execution_root`
    /// (door: `bud_getBlockByNumber`).
    #[method(name = "eth_getBlockByNumber")]
    async fn eth_get_block_by_number(
        &self,
        block: String,
        full: Option<bool>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_getBlockByHash`: refuses until the EVM execution environment (door: `bud_getBlockByHash`).
    #[method(name = "eth_getBlockByHash")]
    async fn eth_get_block_by_hash(
        &self,
        hash: String,
        full: Option<bool>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_getBlockTransactionCountByNumber`: refuses until the EVM execution environment
    /// (door: `bud_getBlockByNumber`).
    #[method(name = "eth_getBlockTransactionCountByNumber")]
    async fn eth_get_block_transaction_count_by_number(
        &self,
        block: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_getBlockTransactionCountByHash`: refuses until the EVM execution environment
    /// (door: `bud_getBlockByHash`).
    #[method(name = "eth_getBlockTransactionCountByHash")]
    async fn eth_get_block_transaction_count_by_hash(
        &self,
        hash: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_getTransactionByHash`: refuses until the EVM execution environment
    /// (door: `bud_getTransactionByHash`).
    #[method(name = "eth_getTransactionByHash")]
    async fn eth_get_transaction_by_hash(
        &self,
        hash: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_getTransactionByBlockNumberAndIndex`: refuses until the EVM execution environment
    /// (door: `bud_getBlockByNumber`).
    #[method(name = "eth_getTransactionByBlockNumberAndIndex")]
    async fn eth_get_transaction_by_block_number_and_index(
        &self,
        block: String,
        index: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_getTransactionReceipt`: refuses until the EVM execution environment
    /// (door: `bud_getTransactionReceipt`).
    #[method(name = "eth_getTransactionReceipt")]
    async fn eth_get_transaction_receipt(
        &self,
        hash: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_getBlockReceipts`: refuses until the EVM execution environment
    /// (door: `bud_getBlockByNumber`).
    #[method(name = "eth_getBlockReceipts")]
    async fn eth_get_block_receipts(
        &self,
        block: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_getLogs`: refuses until the EVM execution environment
    /// (door: `bud_getTransactionReceipt`).
    #[method(name = "eth_getLogs")]
    async fn eth_get_logs(
        &self,
        filter: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_newFilter`: admits one record into the bounded filter table.
    /// `with_extensions` gives the handler the peer key for the quota.
    #[method(name = "eth_newFilter", with_extensions)]
    async fn eth_new_filter(
        &self,
        filter: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_newBlockFilter`: admits one block-head filter record.
    #[method(name = "eth_newBlockFilter", with_extensions)]
    async fn eth_new_block_filter(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_getFilterChanges`: refuses log data until the EVM execution environment (door: `bud_subscribe`).
    #[method(name = "eth_getFilterChanges", with_extensions)]
    async fn eth_get_filter_changes(
        &self,
        filter_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_getFilterLogs`: refuses log data until the EVM execution environment (door: `bud_subscribe`).
    #[method(name = "eth_getFilterLogs", with_extensions)]
    async fn eth_get_filter_logs(
        &self,
        filter_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_uninstallFilter`: releases the slot of one filter id.
    #[method(name = "eth_uninstallFilter", with_extensions)]
    async fn eth_uninstall_filter(
        &self,
        filter_id: String,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_accounts`: the empty list. This node holds no unlocked key.
    #[method(name = "eth_accounts")]
    async fn eth_accounts(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `debug_traceTransaction`: operator only; refuses until the EVM execution environment.
    #[method(name = "debug_traceTransaction")]
    async fn debug_trace_transaction(
        &self,
        hash: String,
        options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `debug_traceCall`: operator only; refuses until the EVM execution environment.
    #[method(name = "debug_traceCall")]
    async fn debug_trace_call(
        &self,
        call: serde_json::Value,
        block: Option<String>,
        options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `eth_getProof`: `-32601` on purpose. The Budlum
    /// native proof is `bud_getAccountProof`.
    #[method(name = "eth_getProof")]
    async fn eth_get_proof(
        &self,
        address: String,
        keys: serde_json::Value,
        block: Option<String>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    // ---- Solana JSON-RPC compatibility gateway ----
    //
    // The table in
    // `src/rpc/compat/solana.rs` says what each one answers, the class
    // rows in `src/rpc/method_class.rs` declare listener and effect.
    // State-dependent methods refuse until their production mapping is wired;
    // this gateway never translates native ledger entries into invented SVM accounts.

    /// `getHealth`: this node is up.
    #[method(name = "getHealth")]
    async fn solana_get_health(&self) -> Result<String, ErrorObjectOwned>;

    /// `getVersion`: the Budlum version in the Solana version shape.
    #[method(name = "getVersion")]
    async fn solana_get_version(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getGenesisHash`: refuses until the Solana compatibility gateway (door: `bud_getBlockByNumber`).
    #[method(name = "getGenesisHash")]
    async fn solana_get_genesis_hash(&self) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getSlot`: the head height, as a Solana slot.
    #[method(name = "getSlot")]
    async fn solana_get_slot(
        &self,
        config: Option<crate::rpc::compat::solana::subscriptions::SlotConfig>,
    ) -> Result<u64, ErrorObjectOwned>;

    /// `getBlockHeight`: the head height.
    #[method(name = "getBlockHeight")]
    async fn solana_get_block_height(
        &self,
        config: Option<crate::rpc::compat::solana::subscriptions::SlotConfig>,
    ) -> Result<u64, ErrorObjectOwned>;

    /// `getEpochInfo`: refuses until the Solana compatibility gateway (door: `bud_getStatus`).
    #[method(name = "getEpochInfo")]
    async fn solana_get_epoch_info(
        &self,
        config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getLatestBlockhash`: refuses until the Solana compatibility gateway (door: `bud_getBlockByNumber`).
    #[method(name = "getLatestBlockhash")]
    async fn solana_get_latest_blockhash(
        &self,
        config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `isBlockhashValid`: refuses until the Solana compatibility gateway (door: `bud_getBlockByNumber`).
    #[method(name = "isBlockhashValid")]
    async fn solana_is_blockhash_valid(
        &self,
        blockhash: String,
        config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getBalance`: refuses until the Solana compatibility gateway (door: `bud_getBalance`).
    #[method(name = "getBalance")]
    async fn solana_get_balance(
        &self,
        address: String,
        config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getAccountInfo`: refuses until the Solana compatibility gateway (door: `bud_getAccountProof`).
    #[method(name = "getAccountInfo")]
    async fn solana_get_account_info(
        &self,
        address: String,
        config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getMultipleAccounts`: refuses until the Solana compatibility gateway (door: `bud_getAccountProof`).
    #[method(name = "getMultipleAccounts")]
    async fn solana_get_multiple_accounts(
        &self,
        addresses: Vec<String>,
        config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getProgramAccounts`: refuses until the Solana compatibility gateway (door: `bud_getAccountProof`).
    #[method(name = "getProgramAccounts")]
    async fn solana_get_program_accounts(
        &self,
        program_id: String,
        config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getTokenAccountsByOwner`: refuses until the Solana compatibility gateway (door: `bud_getAccountProof`).
    #[method(name = "getTokenAccountsByOwner")]
    async fn solana_get_token_accounts_by_owner(
        &self,
        owner: String,
        token_accounts_filter: serde_json::Value,
        config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getTokenAccountBalance`: refuses until the Solana compatibility gateway (door: `bud_getBalance`).
    #[method(name = "getTokenAccountBalance")]
    async fn solana_get_token_account_balance(
        &self,
        token_account: String,
        config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getTokenSupply`: refuses until the Solana compatibility gateway (door: `bud_getStatus`).
    #[method(name = "getTokenSupply")]
    async fn solana_get_token_supply(
        &self,
        mint: String,
        config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getMinimumBalanceForRentExemption`: refuses until the Solana compatibility gateway (door: `bud_getStatus`).
    #[method(name = "getMinimumBalanceForRentExemption")]
    async fn solana_get_minimum_balance_for_rent_exemption(
        &self,
        data_size: u64,
        config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getFeeForMessage`: refuses until the Solana compatibility gateway (door: `bud_gasPrice`).
    #[method(name = "getFeeForMessage")]
    async fn solana_get_fee_for_message(
        &self,
        message: String,
        config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getRecentPrioritizationFees`: refuses until the Solana compatibility gateway (door: `bud_gasPrice`).
    #[method(name = "getRecentPrioritizationFees")]
    async fn solana_get_recent_prioritization_fees(
        &self,
        addresses: Option<Vec<String>>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `sendTransaction`: refuses until the Solana compatibility gateway (door: `bud_sendRawTransaction`).
    #[method(name = "sendTransaction")]
    async fn solana_send_transaction(
        &self,
        transaction: String,
        options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `simulateTransaction`: refuses until the Solana compatibility gateway (door: `bud_txPrecheck`).
    #[method(name = "simulateTransaction")]
    async fn solana_simulate_transaction(
        &self,
        transaction: String,
        options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getSignatureStatuses`: refuses until the Solana compatibility gateway (door: `bud_getTransactionReceipt`).
    #[method(name = "getSignatureStatuses")]
    async fn solana_get_signature_statuses(
        &self,
        signatures: Vec<String>,
        options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getSignaturesForAddress`: refuses until the Solana compatibility gateway (door: `bud_getTransactionByHash`).
    #[method(name = "getSignaturesForAddress")]
    async fn solana_get_signatures_for_address(
        &self,
        address: String,
        options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getTransaction`: refuses until the Solana compatibility gateway (door: `bud_getTransactionByHash`).
    #[method(name = "getTransaction")]
    async fn solana_get_transaction(
        &self,
        signature: String,
        options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `getBlock`: refuses until the Solana compatibility gateway (door: `bud_getBlockByNumber`).
    #[method(name = "getBlock")]
    async fn solana_get_block(
        &self,
        slot: u64,
        options: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// `requestAirdrop`: refuses; the testnet faucet is a separate service.
    #[method(name = "requestAirdrop")]
    async fn solana_request_airdrop(
        &self,
        address: String,
        lamports: u64,
        config: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ErrorObjectOwned>;

    /// SVM account notifications are refused by name until the SVM worker exists.
    #[subscription(name = "accountSubscribe" => "accountNotification", unsubscribe = "accountUnsubscribe", item = serde_json::Value)]
    async fn solana_account_subscribe(
        &self,
        address: String,
        config: Option<serde_json::Value>,
    ) -> jsonrpsee::core::SubscriptionResult;

    /// SVM signature notifications are refused by name until the SVM worker exists.
    #[subscription(name = "signatureSubscribe" => "signatureNotification", unsubscribe = "signatureUnsubscribe", item = serde_json::Value)]
    async fn solana_signature_subscribe(
        &self,
        signature: String,
        config: Option<serde_json::Value>,
    ) -> jsonrpsee::core::SubscriptionResult;

    /// Budlum chain-progress notifications in the Solana slot shape.
    #[subscription(name = "slotSubscribe" => "slotNotification", unsubscribe = "slotUnsubscribe", item = serde_json::Value)]
    async fn solana_slot_subscribe(
        &self,
        config: Option<crate::rpc::compat::solana::subscriptions::SlotConfig>,
    ) -> jsonrpsee::core::SubscriptionResult;

    /// SVM log notifications are refused by name until the SVM worker exists.
    #[subscription(name = "logsSubscribe" => "logsNotification", unsubscribe = "logsUnsubscribe", item = serde_json::Value)]
    async fn solana_logs_subscribe(
        &self,
        filter: serde_json::Value,
        config: Option<serde_json::Value>,
    ) -> jsonrpsee::core::SubscriptionResult;

    /// SVM program-account notifications are refused by name until the SVM worker exists.
    #[subscription(name = "programSubscribe" => "programNotification", unsubscribe = "programUnsubscribe", item = serde_json::Value)]
    async fn solana_program_subscribe(
        &self,
        program_id: String,
        config: Option<serde_json::Value>,
    ) -> jsonrpsee::core::SubscriptionResult;

    /// The `OpenRPC` document of this node's JSON-RPC surface (`OpenRPC` service
    /// discovery): every method with its parameters, result, listener and
    /// effect class, read from this trait (`src/rpc/openrpc.rs`).
    #[method(name = "rpc.discover")]
    async fn rpc_discover(&self) -> Result<serde_json::Value, ErrorObjectOwned>;
}
