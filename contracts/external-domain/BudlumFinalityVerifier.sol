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

/// @notice A lane A member as the target reads it: the BUDL lane keys enter by
///         their digests, the BLS12-381 key (96-byte compressed G2) in full. A
///         zero `nextDigest` or `standbyDigest`: the member registered none.
struct LaneAMember {
    bytes32 id;
    uint128 weight;
    bytes32 keyDigest;
    bytes exportKey;
    bytes32 nextDigest;
    bytes32 standbyDigest;
}

/// @notice A work-lane committee member: its 56-byte RFC 8554 LMS public key
///         and the first slot that key signs. `nextPublicKey` is its registered
///         key of the next era, empty when there is none: the member signs with
///         it from `nextEraStart` on. `standbyDigest` is the digest of its key
///         of the other hash family, zero when there is none.
struct LaneBMember {
    bytes32 id;
    uint128 weight;
    bytes publicKey;
    uint64 eraStart;
    bytes nextPublicKey;
    uint64 nextEraStart;
    bytes32 standbyDigest;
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

/// @notice A committee rotation: the hash preimage of the block that commits the
///         next sets in its `next_lane_set_root` (the last checkpoint of an
///         epoch), and those sets. `links` are the preimages of the blocks from
///         the certified one down to the one above that block, newest first:
///         empty when the certified block commits the sets itself, and the way
///         back to it when its own checkpoint missed its certificate.
struct Rotation {
    bytes[][] links;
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
///
///         A set is trusted for `trustWindow` seconds after the block that
///         committed it. Members that left take their bonds out after Budlum's
///         unbonding period and then lose nothing by signing a second history,
///         so the window has to be shorter than that period. A verifier nobody
///         rotated in time accepts nothing more; what it recorded stays.
///
///         One LMS verification costs about a million gas, so a large committee
///         does not fit one transaction: `attestLaneB` records verified
///         committee signatures ahead of the `submit` or `rotate` that counts
///         them.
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

    uint256 internal constant PREIMAGE_TIMESTAMP = 2;
    uint256 internal constant TIMESTAMP_LEN = 16;
    uint256 internal constant MS_PER_SECOND = 1000;
    uint256 internal constant PREIMAGE_PREVIOUS_HASH = 3;
    uint256 internal constant PREIMAGE_LOCK_FIELD = 17;
    uint256 internal constant LOCK_NEXT_LANE_SET_ROOT_AT = 171;
    uint256 internal constant PRESENT_ROOT_LEN = 33;
    uint256 internal constant G2_UNCOMPRESSED_LEN = 256;
    uint256 internal constant G2_COMPRESSED_LEN = 96;
    uint256 internal constant HEADER_OPENING_FIELDS = 3;
    uint256 internal constant BITS = 8;
    /// The leaves a slot spends, and the one of a finality message among them.
    uint256 internal constant LANE_ROLES = 2;
    uint256 internal constant FINALITY_ROLE = 1;
    /// The committee members one attestation bitmap holds. A committee has at
    /// most 32 seats.
    uint256 internal constant MAX_COMMITTEE = 256;

    uint64 public immutable budlumChainId;
    uint32 public immutable policyId;
    /// Seconds the trusted sets certify checkpoints for, from
    /// `setsCommittedTime` on.
    uint64 public immutable trustWindow;

    /// Lane A's trusted set root.
    bytes32 public laneARoot;
    /// The work-lane committee's trusted set root.
    bytes32 public laneBRoot;
    /// The checkpoint whose block committed the trusted sets (0: genesis).
    uint64 public setsCommittedAt;
    /// The Unix time of that block, in seconds.
    uint64 public setsCommittedTime;

    /// The committee members whose signature over a subject `attestLaneB`
    /// verified, by the subject digest: bit `i` is the member at index `i` of
    /// the committee in id order.
    mapping(bytes32 => uint256) public laneBAttested;

    mapping(uint64 => bytes32) public override rootAtHeight;
    mapping(uint64 => bool) public override heightFinal;
    mapping(uint64 => FinalityMode) public override finalityModeAtHeight;
    uint64 public override latestFinalHeight;

    event CheckpointVerified(uint64 indexed height, bytes32 blockHash, bytes32 stateRoot);
    event LaneSetsRotated(uint64 indexed height, bytes32 laneARoot, bytes32 laneBRoot);
    event LaneBAttested(uint64 indexed height, bytes32 indexed subjectDigest, uint256 members);

    error ZeroRoot();
    error WrongChain(uint64 chainId, uint32 policyId);
    error SetsNotTrusted();
    error BadTrustWindow();
    error TrustExpired(uint256 until);
    error SetRootMismatch(uint8 lane);
    error NotInIdOrder(uint8 lane);
    error BadBitmap();
    error BadBlsKey(uint256 member);
    error BadBlsSignature();
    error NoQuorum(uint8 lane);
    error BadLaneBSignature(uint256 member);
    error CommitteeTooLarge(uint256 members);
    error NotARotation(string why);
    error StaleRotation(uint64 committedAt, uint64 got);
    error ConflictingRoot(uint64 height, bytes32 held, bytes32 got);
    error PrecompileRefused();

    /// @param chainId The Budlum chain id.
    /// @param policy The finality policy id.
    /// @param genesisLaneARoot Lane A's set root at genesis.
    /// @param genesisLaneBRoot The work-lane committee's set root at genesis.
    /// @param trustedSince The Unix time, in seconds, of the block that
    ///        committed these sets.
    /// @param trustWindow_ Seconds a set is trusted for; shorter than the
    ///        unbonding period of the Budlum chain.
    constructor(
        uint64 chainId,
        uint32 policy,
        bytes32 genesisLaneARoot,
        bytes32 genesisLaneBRoot,
        uint64 trustedSince,
        uint64 trustWindow_
    ) {
        if (genesisLaneARoot == bytes32(0) || genesisLaneBRoot == bytes32(0)) {
            revert ZeroRoot();
        }
        budlumChainId = chainId;
        policyId = policy;
        laneARoot = genesisLaneARoot;
        laneBRoot = genesisLaneBRoot;
        if (trustWindow_ == 0 || trustedSince > block.timestamp) revert BadTrustWindow();
        trustWindow = trustWindow_;
        setsCommittedTime = trustedSince;
        if (block.timestamp > uint256(trustedSince) + trustWindow_) {
            revert TrustExpired(uint256(trustedSince) + trustWindow_);
        }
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

    /// @notice Verify committee signatures over a checkpoint the trusted sets
    ///         sign and keep them for the `submit` or `rotate` of that
    ///         checkpoint. Nothing is final by it.
    function attestLaneB(
        BudlumLaneSet.Subject calldata s,
        LaneBMember[] calldata laneB,
        LaneBSignature[] calldata signatures
    ) external {
        _checkSubject(s);
        if (_laneBRoot(laneB) != s.laneBRoot) revert SetRootMismatch(1);
        bytes32 digest = BudlumLaneSet.subjectDigest(s);
        uint256 members = laneBAttested[digest] | _verifiedLaneB(s.height, digest, laneB, signatures);
        laneBAttested[digest] = members;
        emit LaneBAttested(s.height, digest, members);
    }

    /// @notice Verify a checkpoint, record it, and move the trusted sets to the
    ///         ones an epoch's last checkpoint block committed: that block is the
    ///         certified one, or one `r.links` lead back to.
    function rotate(LdfProof calldata p, Rotation calldata r) external {
        _verify(p);
        uint64 h = p.subject.height;
        if (h <= setsCommittedAt) {
            revert StaleRotation(setsCommittedAt, h);
        }
        bytes32 at = p.subject.blockHash;
        for (uint256 i = 0; i < r.links.length; i++) {
            at = _previousHash(r.links[i], at);
        }
        bytes32 committed = _committedRoot(r.headerFields, at);
        bytes32 a = _laneARoot(r.nextLaneA);
        bytes32 b = _laneBRoot(r.nextLaneB);
        if (BudlumLaneSet.nextLaneSetRoot(a, b, r.seatsRoot) != committed) {
            revert NotARotation("the next sets are not the committed ones");
        }
        _record(p.subject);
        laneARoot = a;
        laneBRoot = b;
        setsCommittedAt = h;
        setsCommittedTime = _blockTime(r.headerFields);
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

    function _checkSubject(BudlumLaneSet.Subject calldata s) internal view {
        if (s.chainId != budlumChainId || s.policyId != policyId) {
            revert WrongChain(s.chainId, s.policyId);
        }
        if (s.laneARoot != laneARoot || s.laneBRoot != laneBRoot) {
            revert SetsNotTrusted();
        }
        uint256 until = uint256(setsCommittedTime) + trustWindow;
        if (block.timestamp > until) revert TrustExpired(until);
    }

    function _verify(LdfProof calldata p) internal view {
        BudlumLaneSet.Subject calldata s = p.subject;
        _checkSubject(s);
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
            leaves[i] = BudlumLaneSet.memberLeaf(
                m[i].id, m[i].weight, m[i].keyDigest, m[i].exportKey, m[i].nextDigest, m[i].standbyDigest
            );
        }
        return BudlumLaneSet.keyedRoot(BudlumLaneSet.LANE_SET_DOMAIN, keys, leaves);
    }

    function _laneBRoot(LaneBMember[] calldata m) internal pure returns (bytes32) {
        bytes32[] memory keys = new bytes32[](m.length);
        bytes32[] memory leaves = new bytes32[](m.length);
        for (uint256 i = 0; i < m.length; i++) {
            if (i > 0 && m[i].id <= m[i - 1].id) revert NotInIdOrder(1);
            keys[i] = m[i].id;
            leaves[i] = BudlumLaneSet.memberLeaf(
                m[i].id,
                m[i].weight,
                BudlumLaneSet.lmsKeyDigest(m[i].publicKey, m[i].eraStart),
                "",
                m[i].nextPublicKey.length == 0
                    ? bytes32(0)
                    : BudlumLaneSet.lmsKeyDigest(m[i].nextPublicKey, m[i].nextEraStart),
                m[i].standbyDigest
            );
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
        bytes32 digest = BudlumLaneSet.subjectDigest(s);
        uint256 members = laneBAttested[digest] | _verifiedLaneB(s.height, digest, laneB, sigs);
        uint256 total = 0;
        uint256 signed = 0;
        for (uint256 i = 0; i < laneB.length; i++) {
            total += laneB[i].weight;
            if (members & (uint256(1) << i) != 0) signed += laneB[i].weight;
        }
        if (total == 0 || signed * 3 < total * 2) revert NoQuorum(1);
    }

    /// The members of `laneB` whose signature over the subject `digest` at
    /// `height` is among `sigs`, one bit each. Every signature must verify.
    function _verifiedLaneB(
        uint64 height,
        bytes32 digest,
        LaneBMember[] calldata laneB,
        LaneBSignature[] calldata sigs
    ) internal view returns (uint256 members) {
        if (laneB.length > MAX_COMMITTEE) revert CommitteeTooLarge(laneB.length);
        bytes memory message = BudlumLaneSet.laneBMessage(digest);
        uint256 next = 0;
        // aderyn-fp-next-line(require-revert-in-loop)
        for (uint256 i = 0; i < sigs.length; i++) {
            uint256 m = sigs[i].member;
            if (m < next || m >= laneB.length) revert BadLaneBSignature(m);
            if (!_signedBy(laneB[m], height, message, sigs[i].signature)) revert BadLaneBSignature(m);
            members |= uint256(1) << m;
            next = m + 1;
        }
    }

    /// Whether `m` signed `message` at `height` with the key of the era the
    /// height is in. The leaf follows from the slot: a signature on any other
    /// leaf is not the member's attestation of this checkpoint.
    function _signedBy(LaneBMember calldata m, uint64 height, bytes memory message, bytes calldata signature)
        internal
        view
        returns (bool)
    {
        bool later = m.nextPublicKey.length != 0 && height >= m.nextEraStart;
        uint64 start = later ? m.nextEraStart : m.eraStart;
        if (height < start) return false;
        uint256 leaf = uint256(height - start) * LANE_ROLES + FINALITY_ROLE;
        return BudlumLms.verify(later ? m.nextPublicKey : m.publicKey, leaf, message, signature);
    }

    /// Require that `fields` is the hash preimage of the block `blockHash`.
    function _checkPreimage(bytes[] calldata fields, bytes32 blockHash) internal pure {
        if (fields.length <= PREIMAGE_LOCK_FIELD) revert NotARotation("no lock fields");
        if (keccak256(fields[0]) != keccak256(BLOCK_TAG)) revert NotARotation("not a block hash preimage");
        bytes[] memory copy = fields;
        if (BudlumHash.hashFields(copy) != blockHash) {
            revert NotARotation("the preimage does not hash to the block");
        }
    }

    /// The Unix time in seconds of the block whose checked hash preimage is
    /// `fields`. A block's own time and not the time of this call: handed the
    /// hand-overs of long ago, the verifier would trust each old set anew. A
    /// time ahead of this chain's clock counts as now.
    function _blockTime(bytes[] calldata fields) internal view returns (uint64) {
        bytes calldata le = fields[PREIMAGE_TIMESTAMP];
        if (le.length != TIMESTAMP_LEN) revert NotARotation("the preimage names no time");
        uint256 ms = 0;
        for (uint256 i = TIMESTAMP_LEN; i > 0; i--) {
            ms = (ms << BITS) | uint8(le[i - 1]);
        }
        uint256 time = ms / MS_PER_SECOND;
        return uint64(time < block.timestamp ? time : block.timestamp);
    }

    /// The lock bytes of a checked preimage, long enough to hold the
    /// presence-tagged `next_lane_set_root`.
    function _lockField(bytes[] calldata fields) internal pure returns (bytes calldata lock) {
        lock = fields[PREIMAGE_LOCK_FIELD];
        if (
            keccak256(fields[PREIMAGE_LOCK_FIELD - 1]) != keccak256(LOCK_TAG)
                || lock.length < LOCK_NEXT_LANE_SET_ROOT_AT + PRESENT_ROOT_LEN
        ) {
            revert NotARotation("no lock fields");
        }
    }

    /// The hash of the block before the one whose hash preimage is `fields`. A
    /// block that commits next lane sets is refused here: the walk back from a
    /// certified block ends at the newest commitment. One that went on could
    /// end at an older epoch's, and move the verifier back to sets that have
    /// left, whose members have nothing at stake any more.
    function _previousHash(bytes[] calldata fields, bytes32 blockHash) internal pure returns (bytes32) {
        _checkPreimage(fields, blockHash);
        if (_lockField(fields)[LOCK_NEXT_LANE_SET_ROOT_AT] != 0x00) {
            revert NotARotation("a header above the commitment commits newer lane sets");
        }
        return _fromHex(fields[PREIMAGE_PREVIOUS_HASH]);
    }

    /// The `next_lane_set_root` of the block whose hash preimage is `fields`,
    /// which must hash to `blockHash`.
    function _committedRoot(bytes[] calldata fields, bytes32 blockHash) internal pure returns (bytes32) {
        _checkPreimage(fields, blockHash);
        bytes calldata lock = _lockField(fields);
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

    /// The 32 bytes a block names its parent by: 64 lowercase hex digits.
    function _fromHex(bytes calldata text) internal pure returns (bytes32) {
        if (text.length != 64) revert NotARotation("the preimage names no block before");
        uint256 value = 0;
        // aderyn-fp-next-line(require-revert-in-loop)
        for (uint256 i = 0; i < 64; i++) {
            uint8 c = uint8(text[i]);
            uint8 digit;
            if (c >= 0x30 && c <= 0x39) digit = c - 0x30;
            else if (c >= 0x61 && c <= 0x66) digit = c - 0x61 + 10;
            else revert NotARotation("the preimage names no block before");
            value = (value << 4) | digit;
        }
        return bytes32(value);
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
