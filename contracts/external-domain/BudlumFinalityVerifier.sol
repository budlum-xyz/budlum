// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
// EIP-2537/Cancun+ target chains support EIP-3855 PUSH0 natively.
// aderyn-fp-next-line(push-zero-opcode)
pragma solidity 0.8.26;

/// @notice Verification mode recorded when a Budlum height becomes final.
///         `Hybrid` is the only mode this verifier records: lane A's BLS12-381
///         quorum (classical) and the work lane's LMS signatures (hash-based)
///         both verified. `ClassicalOnly` and `PostQuantumOnly` are never
///         recorded; they stay in the enum so downstream readers keep one ABI.
enum FinalityMode {
    None,
    ClassicalOnly,
    PostQuantumOnly,
    Hybrid
}

/// @notice Minimal finality read surface consumed by downstream AppBinding receivers.
interface IBudlumFinality {
    function rootAtHeight(uint64 height) external view returns (bytes32);
    function heightFinal(uint64 height) external view returns (bool);
    function latestFinalHeight() external view returns (uint64);
    function finalityModeAtHeight(uint64 height) external view returns (FinalityMode);
}

import {BudlumBls} from "../lib/BudlumBls.sol";
import {BudlumHash} from "../lib/BudlumHash.sol";
import {BudlumLaneSet} from "../lib/BudlumLaneSet.sol";
import {BudlumLms} from "../lib/BudlumLms.sol";

/// @notice A lane A member as the target reads it: the BUDL lane key enters by
///         its digest, the BLS12-381 key (96-byte compressed G2) in full.
struct LaneAMember {
    bytes32 id;
    uint128 weight;
    bytes32 keyDigest;
    bytes exportKey;
}

/// @notice A work-lane committee member: its 56-byte RFC 8554 LMS public key.
struct LaneBMember {
    bytes32 id;
    uint128 weight;
    bytes publicKey;
}

/// @notice Lane A's BLS quorum: one bit per lane A member in id order (low bit
///         first), the signers' keys in the EIP-2537 encoding (256 bytes each,
///         in bit order) and the negated aggregate signature (128 bytes).
struct BlsQuorum {
    uint64 epoch;
    bytes signers;
    bytes[] signerKeys;
    bytes negSignature;
}

/// @notice One committee signature; `member` indexes the lane B list and the
///         indices strictly increase.
struct LaneBSignature {
    uint32 member;
    bytes signature;
}

/// @notice One `evm-ldf` checkpoint proof.
struct LdfProof {
    BudlumLaneSet.Subject subject;
    LaneAMember[] laneA;
    LaneBMember[] laneB;
    BlsQuorum bls;
    LaneBSignature[] laneBSignatures;
}

/// @notice A committee rotation: the hash preimage of the certified block (the
///         last checkpoint of an epoch) and the next sets its
///         `next_lane_set_root` commits.
struct Rotation {
    bytes[] headerFields;
    LaneAMember[] nextLaneA;
    LaneBMember[] nextLaneB;
    bytes32 seatsRoot;
}

/// @title BudlumFinalityVerifier
/// @notice The `evm-ldf` profile: Budlum's dual-lane finality verified on an
///         EVM chain. A checkpoint is recorded only when two thirds of lane A
///         weight signed it with BLS12-381 (EIP-2537) and two thirds of the
///         work-lane committee signed its subject with LMS over SHA-256. Both
///         sets are checked against the roots the certified subject names; the
///         contract follows them from genesis through the `next_lane_set_root`
///         of each epoch's last checkpoint block.
///
///         There is no BLS-only mode, no optimistic window, no fixed attesting
///         key, no ML-DSA and no Ed25519 path, and no admin key, upgrade path
///         or pause switch: once deployed, only proofs move it.
contract BudlumFinalityVerifier is IBudlumFinality {
    address internal constant PRECOMPILE_BLS_G2ADD = address(0x0d);
    /// The BLS12-381 G2 generator in the EIP-2537 encoding.
    bytes internal constant G2_GENERATOR =
        hex"00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be";
    bytes internal constant PRECOMMIT_DOMAIN = "BUDLUM_PRECOMMIT_V2";
    bytes internal constant BLS_SCHEME = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_";
    bytes internal constant BLOCK_TAG = "BDLM_BLOCK_V5";
    bytes internal constant LOCK_TAG = "BDLM_BLOCK_LOCK_FIELDS_V1";
    bytes internal constant HEX_DIGITS = "0123456789abcdef";

    uint256 internal constant PREIMAGE_LOCK_FIELD = 17;
    uint256 internal constant LOCK_NEXT_LANE_SET_ROOT_AT = 171;
    uint256 internal constant PRESENT_ROOT_LEN = 33;
    uint256 internal constant G2_UNCOMPRESSED_LEN = 256;
    uint256 internal constant G2_COMPRESSED_LEN = 96;
    uint256 internal constant HEADER_OPENING_FIELDS = 3;
    uint256 internal constant BITS = 8;

    uint64 public immutable budlumChainId;
    uint32 public immutable policyId;

    /// Lane A's trusted set root.
    bytes32 public laneARoot;
    /// The work-lane committee's trusted set root.
    bytes32 public laneBRoot;
    /// The checkpoint whose block committed the trusted sets (0: genesis).
    uint64 public setsCommittedAt;

    mapping(uint64 => bytes32) public override rootAtHeight;
    mapping(uint64 => bool) public override heightFinal;
    mapping(uint64 => FinalityMode) public override finalityModeAtHeight;
    uint64 public override latestFinalHeight;

    event CheckpointVerified(uint64 indexed height, bytes32 blockHash, bytes32 stateRoot);
    event LaneSetsRotated(uint64 indexed height, bytes32 laneARoot, bytes32 laneBRoot);

    error ZeroRoot();
    error WrongChain(uint64 chainId, uint32 policyId);
    error SetsNotTrusted();
    error SetRootMismatch(uint8 lane);
    error NotInIdOrder(uint8 lane);
    error BadBitmap();
    error BadBlsKey(uint256 member);
    error BadBlsSignature();
    error NoQuorum(uint8 lane);
    error BadLaneBSignature(uint256 member);
    error NotARotation(string why);
    error StaleRotation(uint64 committedAt, uint64 got);
    error ConflictingRoot(uint64 height, bytes32 held, bytes32 got);
    error PrecompileRefused();

    /// @param chainId The Budlum chain id.
    /// @param policy The finality policy id.
    /// @param genesisLaneARoot Lane A's set root at genesis.
    /// @param genesisLaneBRoot The work-lane committee's set root at genesis.
    constructor(uint64 chainId, uint32 policy, bytes32 genesisLaneARoot, bytes32 genesisLaneBRoot) {
        if (genesisLaneARoot == bytes32(0) || genesisLaneBRoot == bytes32(0)) {
            revert ZeroRoot();
        }
        budlumChainId = chainId;
        policyId = policy;
        laneARoot = genesisLaneARoot;
        laneBRoot = genesisLaneBRoot;
    }

    /// @notice The export profile this verifier implements.
    function profile() external pure returns (string memory) {
        return "evm-ldf";
    }

    /// @notice Verify a checkpoint certified by the trusted sets and record its
    ///         state root.
    function submit(LdfProof calldata p) external {
        _verify(p);
        _record(p.subject);
    }

    /// @notice Verify the last checkpoint of an epoch, record it, and move the
    ///         trusted sets to the ones its block's `next_lane_set_root`
    ///         commits.
    function rotate(LdfProof calldata p, Rotation calldata r) external {
        _verify(p);
        uint64 h = p.subject.height;
        if (h <= setsCommittedAt) {
            revert StaleRotation(setsCommittedAt, h);
        }
        bytes32 committed = _committedRoot(r.headerFields, p.subject.blockHash);
        bytes32 a = _laneARoot(r.nextLaneA);
        bytes32 b = _laneBRoot(r.nextLaneB);
        if (BudlumLaneSet.nextLaneSetRoot(a, b, r.seatsRoot) != committed) {
            revert NotARotation("the next sets are not the committed ones");
        }
        _record(p.subject);
        laneARoot = a;
        laneBRoot = b;
        setsCommittedAt = h;
        emit LaneSetsRotated(h, a, b);
    }

    /// @notice Authenticate a global header through the finalized state root.
    function isFinalizedHeader(uint64 height, bytes32 headerHash, bytes32 stateRootBody)
        external
        view
        returns (bool finalized)
    {
        return finalizedHeaderMode(height, headerHash, stateRootBody) != FinalityMode.None;
    }

    /// @notice Authenticate a global header and report the verification mode
    ///         recorded when `height` became final.
    function finalizedHeaderMode(uint64 height, bytes32 headerHash, bytes32 stateRootBody)
        public
        view
        returns (FinalityMode mode)
    {
        mode = finalityModeAtHeight[height];
        if (!heightFinal[height] || mode == FinalityMode.None || headerHash == bytes32(0)) {
            return FinalityMode.None;
        }
        bytes[] memory fields = new bytes[](HEADER_OPENING_FIELDS);
        fields[0] = "BDLM_STATE_ROOT_GLOBAL_HEADER_V1";
        fields[1] = bytes.concat(stateRootBody);
        fields[2] = bytes.concat(headerHash);
        if (rootAtHeight[height] != BudlumHash.hashFields(fields)) {
            return FinalityMode.None;
        }
        return mode;
    }

    /// @notice The bytes lane A's BLS quorum signs for `s` in `epoch`: the
    ///         precommit message of the checkpoint the subject names.
    function blsMessage(BudlumLaneSet.Subject calldata s, uint64 epoch) public pure returns (bytes memory) {
        return bytes.concat(
            PRECOMMIT_DOMAIN,
            BLS_SCHEME,
            BudlumHash.le64(s.chainId),
            BudlumHash.le64(epoch),
            BudlumHash.le64(s.height),
            _hexLower(s.blockHash)
        );
    }

    // ---------------------------------------------------------------------
    // Verification
    // ---------------------------------------------------------------------

    function _verify(LdfProof calldata p) internal view {
        BudlumLaneSet.Subject calldata s = p.subject;
        if (s.chainId != budlumChainId || s.policyId != policyId) {
            revert WrongChain(s.chainId, s.policyId);
        }
        if (s.laneARoot != laneARoot || s.laneBRoot != laneBRoot) {
            revert SetsNotTrusted();
        }
        if (_laneARoot(p.laneA) != s.laneARoot) revert SetRootMismatch(0);
        if (_laneBRoot(p.laneB) != s.laneBRoot) revert SetRootMismatch(1);
        _verifyBls(s, p.laneA, p.bls);
        _verifyLaneB(s, p.laneB, p.laneBSignatures);
    }

    function _laneARoot(LaneAMember[] calldata m) internal pure returns (bytes32) {
        bytes32[] memory keys = new bytes32[](m.length);
        bytes32[] memory leaves = new bytes32[](m.length);
        for (uint256 i = 0; i < m.length; i++) {
            if (i > 0 && m[i].id <= m[i - 1].id) revert NotInIdOrder(0);
            uint256 len = m[i].exportKey.length;
            if (len != 0 && len != G2_COMPRESSED_LEN) revert BadBlsKey(i);
            keys[i] = m[i].id;
            leaves[i] = BudlumLaneSet.memberLeaf(m[i].id, m[i].weight, m[i].keyDigest, m[i].exportKey);
        }
        return BudlumLaneSet.keyedRoot(BudlumLaneSet.LANE_SET_DOMAIN, keys, leaves);
    }

    function _laneBRoot(LaneBMember[] calldata m) internal pure returns (bytes32) {
        bytes32[] memory keys = new bytes32[](m.length);
        bytes32[] memory leaves = new bytes32[](m.length);
        for (uint256 i = 0; i < m.length; i++) {
            if (i > 0 && m[i].id <= m[i - 1].id) revert NotInIdOrder(1);
            keys[i] = m[i].id;
            leaves[i] =
                BudlumLaneSet.memberLeaf(m[i].id, m[i].weight, BudlumLaneSet.lmsKeyDigest(m[i].publicKey), "");
        }
        return BudlumLaneSet.keyedRoot(BudlumLaneSet.LANE_SET_DOMAIN, keys, leaves);
    }

    function _verifyBls(BudlumLaneSet.Subject calldata s, LaneAMember[] calldata laneA, BlsQuorum calldata q)
        internal
        view
    {
        uint256 n = laneA.length;
        if (q.signers.length != (n + BITS - 1) / BITS) revert BadBitmap();
        if (n % BITS != 0 && q.signers.length != 0) {
            if (uint8(q.signers[q.signers.length - 1]) >> (n % BITS) != 0) revert BadBitmap();
        }
        uint256 total = 0;
        uint256 signed = 0;
        uint256 k = 0;
        bytes memory aggregate = new bytes(0);
        // aderyn-fp-next-line(require-revert-in-loop)
        for (uint256 i = 0; i < n; i++) {
            total += laneA[i].weight;
            if (uint8(q.signers[i / BITS]) & (1 << (i % BITS)) == 0) continue;
            if (k >= q.signerKeys.length) revert BadBitmap();
            bytes memory key = q.signerKeys[k];
            if (key.length != G2_UNCOMPRESSED_LEN || !BudlumBls.g2Matches(laneA[i].exportKey, key)) {
                revert BadBlsKey(i);
            }
            aggregate = k == 0 ? key : _g2Add(aggregate, key);
            signed += laneA[i].weight;
            k++;
        }
        if (k != q.signerKeys.length) revert BadBitmap();
        if (total == 0 || signed * 3 < total * 2) revert NoQuorum(0);
        if (!BudlumBls.verify(aggregate, blsMessage(s, q.epoch), q.negSignature, G2_GENERATOR)) {
            revert BadBlsSignature();
        }
    }

    function _verifyLaneB(
        BudlumLaneSet.Subject calldata s,
        LaneBMember[] calldata laneB,
        LaneBSignature[] calldata sigs
    ) internal view {
        bytes memory message = BudlumLaneSet.laneBMessage(BudlumLaneSet.subjectDigest(s));
        uint256 total = 0;
        for (uint256 i = 0; i < laneB.length; i++) {
            total += laneB[i].weight;
        }
        uint256 signed = 0;
        uint256 next = 0;
        // aderyn-fp-next-line(require-revert-in-loop)
        for (uint256 i = 0; i < sigs.length; i++) {
            uint256 m = sigs[i].member;
            if (m < next || m >= laneB.length) revert BadLaneBSignature(m);
            if (!BudlumLms.verify(laneB[m].publicKey, message, sigs[i].signature)) {
                revert BadLaneBSignature(m);
            }
            signed += laneB[m].weight;
            next = m + 1;
        }
        if (total == 0 || signed * 3 < total * 2) revert NoQuorum(1);
    }

    /// The `next_lane_set_root` of the block whose hash preimage is `fields`,
    /// which must hash to `blockHash`.
    function _committedRoot(bytes[] calldata fields, bytes32 blockHash) internal pure returns (bytes32) {
        if (fields.length <= PREIMAGE_LOCK_FIELD) revert NotARotation("no lock fields");
        if (keccak256(fields[0]) != keccak256(BLOCK_TAG)) revert NotARotation("not a block hash preimage");
        if (keccak256(fields[PREIMAGE_LOCK_FIELD - 1]) != keccak256(LOCK_TAG)) {
            revert NotARotation("no lock fields");
        }
        bytes[] memory copy = fields;
        if (BudlumHash.hashFields(copy) != blockHash) {
            revert NotARotation("the preimage does not hash to the block");
        }
        bytes calldata lock = fields[PREIMAGE_LOCK_FIELD];
        if (lock.length < LOCK_NEXT_LANE_SET_ROOT_AT + PRESENT_ROOT_LEN) revert NotARotation("no lock fields");
        if (lock[LOCK_NEXT_LANE_SET_ROOT_AT] != 0x01) {
            revert NotARotation("the block commits no next lane sets");
        }
        return bytes32(lock[LOCK_NEXT_LANE_SET_ROOT_AT + 1:LOCK_NEXT_LANE_SET_ROOT_AT + PRESENT_ROOT_LEN]);
    }

    function _record(BudlumLaneSet.Subject calldata s) internal {
        if (s.stateRoot == bytes32(0)) revert ZeroRoot();
        bytes32 held = rootAtHeight[s.height];
        if (held != bytes32(0)) {
            if (held != s.stateRoot) revert ConflictingRoot(s.height, held, s.stateRoot);
            return;
        }
        rootAtHeight[s.height] = s.stateRoot;
        heightFinal[s.height] = true;
        finalityModeAtHeight[s.height] = FinalityMode.Hybrid;
        if (s.height > latestFinalHeight) {
            latestFinalHeight = s.height;
        }
        emit CheckpointVerified(s.height, s.blockHash, s.stateRoot);
    }

    function _g2Add(bytes memory a, bytes memory b) internal view returns (bytes memory) {
        (bool ok, bytes memory sum) = PRECOMPILE_BLS_G2ADD.staticcall(bytes.concat(a, b));
        if (!ok || sum.length != G2_UNCOMPRESSED_LEN) revert PrecompileRefused();
        return sum;
    }

    function _hexLower(bytes32 value) internal pure returns (bytes memory out) {
        bytes memory digits = HEX_DIGITS;
        out = new bytes(64);
        for (uint256 i = 0; i < 32; i++) {
            uint8 b = uint8(value[i]);
            out[2 * i] = digits[b >> 4];
            out[2 * i + 1] = digits[b & 0x0f];
        }
    }
}
