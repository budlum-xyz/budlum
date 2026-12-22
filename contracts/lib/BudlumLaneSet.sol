// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
// EIP-2537/Cancun+ target chains support EIP-3855 PUSH0 natively.
// aderyn-fp-next-line(push-zero-opcode)
pragma solidity 0.8.26;

import {BudlumHash} from "./BudlumHash.sol";

/// @title BudlumLaneSet
/// @notice The Budlum lane set root and the LDF subject digest, as the node
///         computes them (`LaneSet::root`, `CheckpointSubject::digest`): a
///         keyed tree over member leaves in id order, each leaf
///         `H("BDLM_LANE_MEMBER_V1", id, weight, key digest [, export key]
///         [, "next", next key digest] [, "standby", standby key digest])`.
library BudlumLaneSet {
    bytes internal constant LANE_SET_DOMAIN = "BDLM_LANE_SET_V1";
    bytes1 internal constant LANE_B_TAG = 0xB0;

    uint256 private constant LEAF_FIELDS = 4;
    uint256 private constant KEYED_LEAF_FIELDS = 4;
    uint256 private constant KEYED_NODE_FIELDS = 4;
    uint256 private constant KEYED_EMPTY_FIELDS = 2;
    uint256 private constant KEY_DIGEST_FIELDS = 4;
    uint256 private constant SUBJECT_FIELDS = 10;
    uint256 private constant NEXT_SET_FIELDS = 4;

    /// What both lanes sign for one checkpoint.
    struct Subject {
        uint64 chainId;
        uint64 height;
        bytes32 blockHash;
        bytes32 lockHash;
        bytes32 stateRoot;
        bytes32 prevCertificate;
        bytes32 laneARoot;
        bytes32 laneBRoot;
        uint32 policyId;
    }

    /// A member's leaf. An empty `exportKey` and a zero digest stand for a part
    /// the member does not have, which the leaf leaves out.
    function memberLeaf(
        bytes32 id,
        uint128 weight,
        bytes32 keyDigest,
        bytes memory exportKey,
        bytes32 nextDigest,
        bytes32 standbyDigest
    ) internal pure returns (bytes32) {
        uint256 n = LEAF_FIELDS;
        if (exportKey.length != 0) n += 1;
        if (nextDigest != bytes32(0)) n += 2;
        if (standbyDigest != bytes32(0)) n += 2;
        bytes[] memory fields = new bytes[](n);
        fields[0] = "BDLM_LANE_MEMBER_V1";
        fields[1] = bytes.concat(id);
        fields[2] = BudlumHash.le128(weight);
        fields[3] = bytes.concat(keyDigest);
        uint256 at = LEAF_FIELDS;
        if (exportKey.length != 0) {
            fields[at++] = exportKey;
        }
        if (nextDigest != bytes32(0)) {
            fields[at++] = "next";
            fields[at++] = bytes.concat(nextDigest);
        }
        if (standbyDigest != bytes32(0)) {
            fields[at++] = "standby";
            fields[at++] = bytes.concat(standbyDigest);
        }
        return BudlumHash.hashFields(fields);
    }

    /// The digest of a lane B (LMS) key whose leaf 0 signs slot `eraStart`:
    /// `H("BDLM_LANE_KEY_V2", [0xB0], pk, le64(era start))`.
    function lmsKeyDigest(bytes memory publicKey, uint64 eraStart) internal pure returns (bytes32) {
        bytes[] memory fields = new bytes[](KEY_DIGEST_FIELDS);
        fields[0] = "BDLM_LANE_KEY_V2";
        fields[1] = bytes.concat(LANE_B_TAG);
        fields[2] = publicKey;
        fields[3] = BudlumHash.le64(eraStart);
        return BudlumHash.hashFields(fields);
    }

    /// The keyed root of `values` under `keys`, the keys strictly increasing.
    /// Consumes `values` as scratch space.
    function keyedRoot(bytes memory domain, bytes32[] memory keys, bytes32[] memory values)
        internal
        pure
        returns (bytes32)
    {
        uint256 n = values.length;
        if (n == 0) {
            bytes[] memory empty = new bytes[](KEYED_EMPTY_FIELDS);
            empty[0] = domain;
            empty[1] = hex"02";
            return BudlumHash.hashFields(empty);
        }
        bytes[] memory f = new bytes[](KEYED_LEAF_FIELDS);
        f[0] = domain;
        for (uint256 i = 0; i < n; i++) {
            f[1] = hex"00";
            f[2] = bytes.concat(keys[i]);
            f[3] = bytes.concat(values[i]);
            values[i] = BudlumHash.hashFields(f);
        }
        bytes[] memory node = new bytes[](KEYED_NODE_FIELDS);
        node[0] = domain;
        node[1] = hex"01";
        while (n > 1) {
            uint256 m = 0;
            for (uint256 i = 0; i + 1 < n; i += 2) {
                node[2] = bytes.concat(values[i]);
                node[3] = bytes.concat(values[i + 1]);
                values[m++] = BudlumHash.hashFields(node);
            }
            if (n % 2 == 1) {
                values[m++] = values[n - 1];
            }
            n = m;
        }
        return values[0];
    }

    /// The subject digest.
    function subjectDigest(Subject calldata s) internal pure returns (bytes32) {
        bytes[] memory fields = new bytes[](SUBJECT_FIELDS);
        fields[0] = "BDLM_LDF_SUBJECT_V2";
        fields[1] = BudlumHash.le64(s.chainId);
        fields[2] = BudlumHash.le64(s.height);
        fields[3] = bytes.concat(s.blockHash);
        fields[4] = bytes.concat(s.lockHash);
        fields[5] = bytes.concat(s.stateRoot);
        fields[6] = bytes.concat(s.prevCertificate);
        fields[7] = bytes.concat(s.laneARoot);
        fields[8] = bytes.concat(s.laneBRoot);
        fields[9] = BudlumHash.le32(s.policyId);
        return BudlumHash.hashFields(fields);
    }

    /// The bytes a lane B member signs: `"BDLM_LDF_ATTEST_V1" | 0xB0 | digest`.
    function laneBMessage(bytes32 digest) internal pure returns (bytes memory) {
        return bytes.concat("BDLM_LDF_ATTEST_V1", LANE_B_TAG, digest);
    }

    /// The `next_lane_set_root` a header commits for the given sets.
    function nextLaneSetRoot(bytes32 laneARoot, bytes32 laneBRoot, bytes32 seatsRoot)
        internal
        pure
        returns (bytes32)
    {
        bytes[] memory fields = new bytes[](NEXT_SET_FIELDS);
        fields[0] = "BDLM_NEXT_LANE_SET_V1";
        fields[1] = bytes.concat(laneARoot);
        fields[2] = bytes.concat(laneBRoot);
        fields[3] = bytes.concat(seatsRoot);
        return BudlumHash.hashFields(fields);
    }
}
