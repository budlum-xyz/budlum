// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
// EIP-2537/Cancun+ target chains support EIP-3855 PUSH0 natively.
// aderyn-fp-next-line(push-zero-opcode)
pragma solidity 0.8.26;

import {FinalityMode, IBudlumFinality} from "../external-domain/BudlumFinalityVerifier.sol";
import {BudlumHash} from "../lib/BudlumHash.sol";

/// @notice A Budlum AppBinding payment as `AppBindingPayment` (src/settlement/app_binding.rs).
struct AppBindingPayment {
    bytes32 paymentId;
    bytes32 appBindingId;
    bytes32 payer;
    bytes32 recipient;
    uint64 amount;
    bytes originRecipient;
    bytes32 memoHash;
    uint64 paidAtBlock;
    uint64 targetChainId;
    bytes targetReceiver;
}

/// @notice A Budlum checkpoint header (`GlobalBlockHeader`, V12).
struct GlobalHeader {
    uint16 version;
    uint64 globalHeight;
    bytes32 previousGlobalHash;
    uint64 chainId;
    uint128 timestampMs;
    bytes32 domainRegistryRoot;
    bytes32 domainCommitmentRoot;
    bytes32 messageRoot;
    bytes32 bridgeStateRoot;
    bytes32 replayNonceRoot;
    bytes proposer;
    bytes32 settlementFinalityRoot;
    bool hasAiRoot;
    bytes32 aiRoot;
    bool hasIdentityRoot;
    bytes32 identityRoot;
    uint64 checkpointHeight;
    bool hasExternalIntakeRoot;
    bytes32 externalIntakeRoot;
    bool hasAppBindingRoot;
    bytes32 appBindingRoot;
    bool hasDelegationRoot;
    bytes32 delegationRoot;
    bool hasObjectLayerRoot;
    bytes32 objectLayerRoot;
    bool hasProofRoot;
    bytes32 proofRoot;
    uint64 provenHeight;
    bool hasUlpDomainsRoot;
    bytes32 ulpDomainsRoot;
    bool hasFinalityCertificateRoot;
    bytes32 finalityCertificateRoot;
    bytes32 budRoot;
    bytes32 moduleTreeRoot;
    bytes32 ldfRoot;
    bytes32 prevLdfRoot;
    uint64 finalHeight;
    uint32 finalityPolicyId;
    bytes32 laneSetRootA;
    bytes32 laneSetRootB;
    bytes32 deepLockDigest;
    bytes32 echoRoot;
    bytes32 sidecarHash;
}

/// @notice Everything `bud_appBindingPaymentProof` returns, in EVM form.
struct PaymentProof {
    AppBindingPayment payment;
    uint256 index;
    bytes32[] path;
    bytes32 paymentsRoot;
    bytes32 restHash;
    GlobalHeader header;
    bytes32 stateRootBody;
}

/// @title BudlumPaymentReceiver
/// @notice On-chain check of a Budlum AppBinding payment (8.5, level 1 in a contract).
abstract contract BudlumPaymentReceiver {
    uint256 private constant PAYMENT_LEAF_FIELDS = 13;
    uint256 private constant OPENING_TRIPLE_FIELDS = 3;
    uint256 private constant HEADER_FIELDS = 35;
    /// `GLOBAL_HEADER_VERSION` in src/consensus/global_block.rs: the one header
    /// layout this contract hashes.
    uint16 private constant HEADER_VERSION = 12;
    uint256 private constant EVM_ADDRESS_BYTE_LEN = 20;
    uint256 private constant BITS_PER_BYTE = 8;
    uint64 private constant MAX_PAYMENT_WINDOW_BLOCKS = 1e4;
    uint256 private constant MAX_PROOF_AGE_SECONDS = 30 days;
    uint8 private constant TAG_ABSENT = 0;
    uint8 private constant TAG_PRESENT = 1;

    IBudlumFinality public immutable finality;
    bytes32 public immutable appBindingId;

    mapping(bytes32 => bool) public consumed;

    event PaymentConsumed(bytes32 indexed paymentId, bytes32 payer, uint64 amount, bytes32 memoHash);

    error WrongAppBinding(bytes32 expected, bytes32 got);
    error AlreadyConsumed(bytes32 paymentId);
    error ProofInvalid(string link);
    error InvalidReceiverConfig();

    constructor(IBudlumFinality finality_, bytes32 appBindingId_) {
        if (address(finality_) == address(0) || address(finality_).code.length == 0 || appBindingId_ == bytes32(0)) {
            revert InvalidReceiverConfig();
        }
        finality = finality_;
        appBindingId = appBindingId_;
    }

    /// @notice Whether this consumer requires both classical and post-quantum
    ///         finality halves. Defaults to fail-closed hybrid finality.
    function _requiresHybridFinality() internal pure virtual returns (bool) {
        return true;
    }

    function _consumePayment(PaymentProof calldata proof) internal returns (AppBindingPayment calldata) {
        if (proof.payment.appBindingId != appBindingId) {
            revert WrongAppBinding(appBindingId, proof.payment.appBindingId);
        }
        if (consumed[proof.payment.paymentId]) {
            revert AlreadyConsumed(proof.payment.paymentId);
        }
        string memory failed = checkPayment(proof);
        if (bytes(failed).length != 0) {
            revert ProofInvalid(failed);
        }
        consumed[proof.payment.paymentId] = true;
        emit PaymentConsumed(proof.payment.paymentId, proof.payment.payer, proof.payment.amount, proof.payment.memoHash);
        return proof.payment;
    }

    function checkPayment(PaymentProof calldata proof) public view returns (string memory) {
        if (proof.payment.appBindingId != appBindingId) {
            return "wrong app_binding";
        }
        if (proof.payment.paymentId == bytes32(0)) {
            return "payment id";
        }
        if (proof.header.version != HEADER_VERSION) {
            return "header version";
        }
        if (proof.header.checkpointHeight == 0 || proof.stateRootBody == bytes32(0)) {
            return "state root opening";
        }
        (bool fits, bytes32 window) = BudlumHash.rootFromProof(paymentLeaf(proof.payment), proof.index, proof.path);
        if (!fits || window != proof.paymentsRoot) {
            return "payment path";
        }
        if (
            !proof.header.hasAppBindingRoot
                || proof.header.appBindingRoot != appBindingRegistryRoot(proof.paymentsRoot, proof.restHash)
        ) {
            return "app_binding root opening";
        }
        // Consensus-committed deployment binding: targetChainId and
        // targetReceiver live in AppBindingTx::Pay and BDLM_APP_BINDING_PAYMENT_LEAF_V1.
        if (
            uint256(proof.payment.targetChainId) != block.chainid
                || proof.payment.targetReceiver.length != EVM_ADDRESS_BYTE_LEN
                || address(bytes20(proof.payment.targetReceiver)) != address(this)
        ) {
            return "receiver binding";
        }
        if (
            proof.header.checkpointHeight < proof.payment.paidAtBlock
                || proof.header.checkpointHeight - proof.payment.paidAtBlock > MAX_PAYMENT_WINDOW_BLOCKS
        ) {
            return "payment window";
        }
        // The finality mappings are append-only, so without an age bound a
        // stored proof stays redeemable after the payment has left the window.
        uint256 headerSeconds = uint256(proof.header.timestampMs) / 1000;
        if (headerSeconds > block.timestamp || block.timestamp - headerSeconds > MAX_PROOF_AGE_SECONDS) {
            return "proof too old";
        }
        uint64 height = proof.header.checkpointHeight;
        if (!finality.heightFinal(height)) {
            return "checkpoint not final";
        }
        FinalityMode mode = finality.finalityModeAtHeight(height);
        if (mode == FinalityMode.None) {
            return "checkpoint not final";
        }
        if (_requiresHybridFinality() && mode != FinalityMode.Hybrid) {
            return "hybrid finality required";
        }
        uint64 latest = finality.latestFinalHeight();
        if (
            latest < height
                || (latest > proof.payment.paidAtBlock && latest - proof.payment.paidAtBlock > MAX_PAYMENT_WINDOW_BLOCKS)
        ) {
            return "proof too old";
        }
        bytes32 stateRoot = stateRootFromOpening(proof.stateRootBody, headerHash(proof.header));
        if (finality.rootAtHeight(height) != stateRoot) {
            return "state root opening";
        }
        return "";
    }

    function paymentLeaf(AppBindingPayment calldata p) public pure returns (bytes32) {
        bytes[] memory fields = new bytes[](PAYMENT_LEAF_FIELDS);
        fields[0] = "BDLM_APP_BINDING_PAYMENT_LEAF_V1";
        fields[1] = bytes.concat(p.paymentId);
        fields[2] = bytes.concat(p.appBindingId);
        fields[3] = bytes.concat(p.payer);
        fields[4] = bytes.concat(p.recipient);
        fields[5] = BudlumHash.le64(p.amount);
        fields[6] = BudlumHash.le64(uint64(p.originRecipient.length));
        fields[7] = p.originRecipient;
        fields[8] = bytes.concat(p.memoHash);
        fields[9] = BudlumHash.le64(p.paidAtBlock);
        fields[10] = BudlumHash.le64(p.targetChainId);
        fields[11] = BudlumHash.le64(uint64(p.targetReceiver.length));
        fields[12] = p.targetReceiver;
        return BudlumHash.hashFields(fields);
    }

    function appBindingRegistryRoot(bytes32 paymentsRoot, bytes32 restHash) public pure returns (bytes32) {
        bytes[] memory fields = new bytes[](OPENING_TRIPLE_FIELDS);
        fields[0] = "BDLM_APP_BINDING_REGISTRY_V2";
        fields[1] = bytes.concat(paymentsRoot);
        fields[2] = bytes.concat(restHash);
        return BudlumHash.hashFields(fields);
    }

    function stateRootFromOpening(bytes32 body, bytes32 summary) public pure returns (bytes32) {
        if (summary == bytes32(0)) {
            return body;
        }
        bytes[] memory fields = new bytes[](OPENING_TRIPLE_FIELDS);
        fields[0] = "BDLM_STATE_ROOT_GLOBAL_HEADER_V1";
        fields[1] = bytes.concat(body);
        fields[2] = bytes.concat(summary);
        return BudlumHash.hashFields(fields);
    }

    /// @notice `GlobalBlockHeader::calculate_hash_bytes`.
    function headerHash(GlobalHeader calldata h) public pure returns (bytes32) {
        bytes[] memory fields = new bytes[](HEADER_FIELDS);
        fields[0] = "BDLM_GLOBAL_BLOCK_V12";
        fields[1] = _le16(h.version);
        fields[2] = BudlumHash.le64(h.globalHeight);
        fields[3] = bytes.concat(h.previousGlobalHash);
        fields[4] = BudlumHash.le64(h.chainId);
        fields[5] = BudlumHash.le128(h.timestampMs);
        fields[6] = bytes.concat(h.domainRegistryRoot);
        fields[7] = bytes.concat(h.domainCommitmentRoot);
        fields[8] = bytes.concat(h.messageRoot);
        fields[9] = bytes.concat(h.bridgeStateRoot);
        fields[10] = bytes.concat(h.replayNonceRoot);
        fields[11] = h.proposer;
        fields[12] = bytes.concat(h.settlementFinalityRoot);
        fields[13] = _tagged(h.hasAiRoot, h.aiRoot);
        fields[14] = _tagged(h.hasIdentityRoot, h.identityRoot);
        fields[15] = BudlumHash.le64(h.checkpointHeight);
        fields[16] = _tagged(h.hasExternalIntakeRoot, h.externalIntakeRoot);
        fields[17] = _tagged(h.hasAppBindingRoot, h.appBindingRoot);
        fields[18] = _tagged(h.hasDelegationRoot, h.delegationRoot);
        fields[19] = _tagged(h.hasObjectLayerRoot, h.objectLayerRoot);
        fields[20] = _tagged(h.hasProofRoot, h.proofRoot);
        fields[21] = BudlumHash.le64(h.provenHeight);
        fields[22] = _tagged(h.hasUlpDomainsRoot, h.ulpDomainsRoot);
        fields[23] = _tagged(h.hasFinalityCertificateRoot, h.finalityCertificateRoot);
        fields[24] = bytes.concat(h.budRoot);
        fields[25] = bytes.concat(h.moduleTreeRoot);
        fields[26] = bytes.concat(h.ldfRoot);
        fields[27] = bytes.concat(h.prevLdfRoot);
        fields[28] = BudlumHash.le64(h.finalHeight);
        fields[29] = BudlumHash.le32(h.finalityPolicyId);
        fields[30] = bytes.concat(h.laneSetRootA);
        fields[31] = bytes.concat(h.laneSetRootB);
        fields[32] = bytes.concat(h.deepLockDigest);
        fields[33] = bytes.concat(h.echoRoot);
        fields[34] = bytes.concat(h.sidecarHash);
        return BudlumHash.hashFields(fields);
    }

    function _tagged(bool present, bytes32 root) private pure returns (bytes memory) {
        return present ? bytes.concat(bytes1(TAG_PRESENT), root) : bytes.concat(bytes1(TAG_ABSENT), bytes32(0));
    }

    function _le16(uint16 value) private pure returns (bytes memory) {
        return bytes.concat(bytes1(uint8(value)), bytes1(uint8(value >> BITS_PER_BYTE)));
    }
}
