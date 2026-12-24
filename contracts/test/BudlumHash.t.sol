// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
pragma solidity ^0.8.24;

import {Harness} from "./Harness.sol";
import {BudlumHash} from "../lib/BudlumHash.sol";

/// @notice The library is `internal`; this harness exposes the tree walk with
///         no logic of its own.
contract TreeHarness {
    function rootFromProof(bytes32 leaf, uint256 index, bytes32[] calldata siblings)
        external
        pure
        returns (bool, bytes32)
    {
        return BudlumHash.rootFromProof(leaf, index, siblings);
    }
}

/// @notice The settlement tree a payment proof walks. Its root is pinned
///         against the node; every shape a prover could bend is refused.
contract BudlumHashTest is Harness {
    TreeHarness internal tree;

    bytes32 internal leafA = keccak256("leafA");
    bytes32 internal leafB = keccak256("leafB");
    bytes32 internal root;

    function setUp() public {
        tree = new TreeHarness();
        root = BudlumHash.merkleNode(leafA, leafB);
    }

    function _siblings(bytes32 s) internal pure returns (bytes32[] memory out) {
        out = new bytes32[](1);
        out[0] = s;
    }

    function _sentinel() internal pure returns (bytes32) {
        bytes[] memory fields = new bytes[](1);
        fields[0] = "BDLM_MERKLE_ODD_SENTINEL_V1";
        return BudlumHash.hashFields(fields);
    }

    function _word(uint8 value) internal pure returns (bytes32) {
        return bytes32(uint256(value) * (type(uint256).max / 255));
    }

    function _opens(bytes32 expected, bytes32 leaf, uint256 index, bytes32[] memory siblings)
        internal
        view
        returns (bool)
    {
        (bool ok, bytes32 computed) = tree.rootFromProof(leaf, index, siblings);
        return ok && computed == expected;
    }

    /// Same values as `the_settlement_tree_opens_as_the_contracts_walk_it` in
    /// src/settlement/commitment_tree.rs: five leaves, so the last one is
    /// promoted twice before it meets a sibling.
    function test_the_tree_opens_as_the_node_builds_it() public view {
        bytes32 expected = hex"12a635910005b9508dff48159b74251fae053bd7081a32898f6a3c444300eb21";
        bytes32 pairs = BudlumHash.merkleNode(
            BudlumHash.merkleNode(_word(1), _word(2)), BudlumHash.merkleNode(_word(3), _word(4))
        );
        bytes32[] memory last = new bytes32[](3);
        last[0] = _sentinel();
        last[1] = _sentinel();
        last[2] = pairs;
        assertTrue(_opens(expected, _word(5), 4, last), "the promoted leaf opens");

        bytes[] memory once = new bytes[](2);
        once[0] = "BDLM_MERKLE_ODD_PROMOTE_V1";
        once[1] = bytes.concat(_word(5));
        bytes[] memory twice = new bytes[](2);
        twice[0] = "BDLM_MERKLE_ODD_PROMOTE_V1";
        twice[1] = bytes.concat(BudlumHash.hashFields(once));
        bytes32[] memory second = new bytes32[](3);
        second[0] = _word(1);
        second[1] = BudlumHash.merkleNode(_word(3), _word(4));
        second[2] = BudlumHash.hashFields(twice);
        assertTrue(_opens(expected, _word(2), 1, second), "a paired leaf opens");
        assertTrue(!_opens(expected, _word(2), 0, second), "at its own place only");
    }

    function test_every_leaf_opens_at_its_own_index_only() public view {
        assertTrue(_opens(root, leafA, 0, _siblings(leafB)), "index 0 must open");
        assertTrue(_opens(root, leafB, 1, _siblings(leafA)), "index 1 must open");
        assertTrue(!_opens(root, leafA, 1, _siblings(leafB)), "a swapped index");
        assertTrue(!_opens(root, leafA, 2, _siblings(leafB)), "an index past the tree");
        assertTrue(!_opens(root, keccak256("other"), 0, _siblings(leafB)), "another leaf");
    }

    function test_a_path_of_the_wrong_length_is_refused() public view {
        bytes32[] memory none = new bytes32[](0);
        assertTrue(_opens(leafA, leafA, 0, none), "a one-leaf tree is its own root");
        assertTrue(!_opens(root, leafA, 0, none), "a missing sibling");
        bytes32[] memory long = new bytes32[](65);
        for (uint256 i = 0; i < long.length; i++) {
            long[i] = keccak256(abi.encode(i));
        }
        (bool ok,) = tree.rootFromProof(leafA, 0, long);
        assertTrue(!ok, "deeper than 64");
    }

    function test_the_sentinel_and_a_zero_are_no_leaf_and_no_sibling() public view {
        bytes32[] memory none = new bytes32[](0);
        (bool ok,) = tree.rootFromProof(_sentinel(), 0, none);
        assertTrue(!ok, "the sentinel is no leaf");
        (ok,) = tree.rootFromProof(bytes32(0), 0, none);
        assertTrue(!ok, "zero is no leaf");
        (ok,) = tree.rootFromProof(leafA, 0, _siblings(bytes32(0)));
        assertTrue(!ok, "zero is no sibling");
        (ok,) = tree.rootFromProof(leafA, 0, _siblings(_sentinel()));
        assertTrue(!ok, "the first leaf is never promoted");
    }
}
