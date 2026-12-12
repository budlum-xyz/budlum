// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
pragma solidity ^0.8.24;

import {Harness} from "./Harness.sol";
import {BudlumFinalityVerifier, FinalityMode} from "../external-domain/BudlumFinalityVerifier.sol";
import {BudlumHash} from "../lib/BudlumHash.sol";
import {BudlumObjectLayerFinality, IBudlumHeaderFinality, ProofFormat} from "../object-layer/BudlumFinalityVerifier.sol";
import {IBudlumFinality} from "../external-domain/BudlumFinalityVerifier.sol";
import {BudlumStateReader} from "../lib/BudlumStateReader.sol";
import {BudlumSettlementEndpoint, IBudlumObjectLayerFinality} from "../object-layer/BudlumSettlementEndpoint.sol";

/// Test tokens: both mutations must roll back when the endpoint refuses custody.
contract CustodyErc20 {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract CustodyErc721 {
    mapping(uint256 => address) public ownerOf;

    function mint(address to, uint256 id) external {
        ownerOf[id] = to;
    }

    function safeTransferFrom(address from, address to, uint256 id) external {
        require(ownerOf[id] == from, "owner");
        ownerOf[id] = to;
        bytes4 received = BudlumSettlementEndpoint(to).onERC721Received(msg.sender, from, id, "");
        require(received == BudlumSettlementEndpoint.onERC721Received.selector, "receiver");
    }
}

/// A finality boolean alone is not a usable header opening.
contract BooleanOnlyFinality is IBudlumObjectLayerFinality {
    function heightFinal(uint64) external pure returns (bool) {
        return true;
    }

    function headerAt(uint64) external pure returns (bytes32) {
        return bytes32(0);
    }

    function finalityModeAt(uint64) external pure returns (FinalityMode) {
        return FinalityMode.Hybrid;
    }
}

/// Only the test fixture may install a finalized root without BLS/ML-DSA.
contract SeededFinalityVerifier is BudlumFinalityVerifier {
    constructor() BudlumFinalityVerifier(45_261, 1, bytes32(uint256(1)), bytes32(uint256(2))) {}

    function seedFinalized(uint64 height, bytes32 stateRoot) external {
        heightFinal[height] = true;
        rootAtHeight[height] = stateRoot;
        finalityModeAtHeight[height] = FinalityMode.Hybrid;
    }

    function seedWithMode(uint64 height, bytes32 stateRoot, FinalityMode mode) external {
        heightFinal[height] = mode != FinalityMode.None;
        rootAtHeight[height] = stateRoot;
        finalityModeAtHeight[height] = mode;
    }
}

/// negative tests. The default profile runs on Cancun, which has
/// neither the BLS nor the ML-DSA precompile: an attestation with no
/// verification path at all is refused. The pending-window, terminal-fraud, and single-pending-claim tests
/// run under the `prague` profile, where the real EIP-2537 pairing
/// precompile answers and ML-DSA is still absent - the BLS-only regime the
/// challenge window exists for. Their BLS material is a valid fixture
/// generated from the Rust side (chain::finality::sign_bls under the Budlum
/// signature DST; root = signingRoot with foundry's chain id 31337), so the
/// classical half really verifies on prague and a mock can never stand in:
/// the probe rejects any address carrying code, which is exactly what
/// `vm.mockCall` places. The deployment rule (item 2): no deployment while
/// any of these is red.
contract BudlumFinalityVerifierTest is Harness {
    uint64 internal constant CHAIN = 45_261;

    BudlumFinalityVerifier internal verifier;

    function setUp() public {
        verifier = new BudlumFinalityVerifier(CHAIN, 1, bytes32(uint256(1)), bytes32(uint256(2)));
    }

    function test_object_layer_header_requires_finalized_state_root_opening() public {
        SeededFinalityVerifier seeded = new SeededFinalityVerifier();
        BudlumObjectLayerFinality objectLayer = new BudlumObjectLayerFinality(IBudlumHeaderFinality(address(seeded)));
        BudlumSettlementEndpoint endpoint =
            new BudlumSettlementEndpoint(IBudlumObjectLayerFinality(address(objectLayer)), 100);
        uint64 height = 45;
        bytes32 body = bytes32(uint256(11));
        bytes32 header = bytes32(uint256(22));
        bytes[] memory fields = new bytes[](3);
        fields[0] = "BDLM_STATE_ROOT_GLOBAL_HEADER_V1";
        fields[1] = abi.encodePacked(body);
        fields[2] = abi.encodePacked(header);
        bytes32 stateRoot = BudlumHash.hashFields(fields);

        // Neither a fabricated checkpoint digest nor an unfinalized root can
        // mark a height final. The old synthetic digest was never accepted by
        // the attestation verifier and did not bind this header to its root.
        bytes32 oldDigest = keccak256(abi.encode("BDLM_OBJECT_LAYER_CHECKPOINT_V1", height, header));
        assertTrue(oldDigest != bytes32(0) && !seeded.heightFinal(height), "synthetic digest is not a checkpoint");
        vm.expectPartialRevert(BudlumObjectLayerFinality.NotAccepted.selector);
        objectLayer.record(height, header, body);
        seeded.seedFinalized(height, stateRoot);

        assertTrue(seeded.isFinalizedHeader(height, header, body), "canonical opening accepted");
        assertTrue(!seeded.isFinalizedHeader(height + 1, header, body), "height must be final");
        assertTrue(!seeded.isFinalizedHeader(height, header, bytes32(uint256(12))), "wrong body refused");
        assertTrue(!seeded.isFinalizedHeader(height, bytes32(uint256(23)), body), "wrong header refused");
        assertTrue(!seeded.isFinalizedHeader(height, bytes32(0), body), "zero header refused");
        vm.expectPartialRevert(BudlumObjectLayerFinality.NotAccepted.selector);
        objectLayer.record(height, bytes32(uint256(23)), body);
        vm.expectPartialRevert(BudlumObjectLayerFinality.NotAccepted.selector);
        objectLayer.record(height, header, bytes32(uint256(12)));
        assertTrue(!objectLayer.heightFinal(height), "failed openings cannot record a height");
        vm.expectPartialRevert(BudlumSettlementEndpoint.NotFinal.selector);
        endpoint.acceptHeader(height);
        assertEq(endpoint.lastAcceptedHeaderHash(), bytes32(0), "unrecorded header cannot reset clock");

        objectLayer.record(height, header, body);
        assertEq(objectLayer.headerAt(height), header, "only finalized header recorded");
        assertTrue(objectLayer.heightFinal(height), "authenticated header available");
        endpoint.acceptHeader(height);
        assertEq(endpoint.lastAcceptedHeaderHash(), header, "endpoint pins exact finalized header");
        assertEq(endpoint.lastAcceptedHeight(), height, "checkpoint height pinned with its hash");
        vm.expectPartialRevert(BudlumSettlementEndpoint.NotNewer.selector);
        endpoint.acceptHeader(height);
    }

    function test_closed_endpoint_derives_home_nft_identity_without_wrapping() public {
        BudlumObjectLayerFinality objectLayer =
            new BudlumObjectLayerFinality(IBudlumHeaderFinality(address(verifier)));
        BudlumSettlementEndpoint endpoint =
            new BudlumSettlementEndpoint(IBudlumObjectLayerFinality(address(objectLayer)), 100);
        address homeToken = address(0x1234);
        bytes32 classId = endpoint.assetClassId(7, 1, homeToken);
        bytes32 nft = endpoint.assetId(7, 1, homeToken, 42);
        // Independently computed from Rust's length-prefixed SHA-256 fields
        // (class kind 1 + 20-byte address, 32-byte big-endian token id).
        assertEq(classId, hex"576171f96ac9ae7b964102b486f5c4f88dfe7e7392c724fabd947d8185c6d35a", "class vector");
        assertEq(nft, hex"5d3daa94a35f601a36f79a53870d2245dc536e6efd31488a02a03c813cdb6a1e", "NFT vector");
        assertEq(endpoint.assetId(7, 1, homeToken, 42), nft, "round trip must retain home id");
        assertTrue(endpoint.assetId(8, 1, homeToken, 42) != nft, "home domain changes identity");
        assertTrue(endpoint.assetId(7, 1, homeToken, 43) != nft, "native token id changes identity");
        assertTrue(endpoint.assetId(7, 1, address(0x1235), 42) != nft, "class changes identity");
        assertTrue(endpoint.assetId(7, 0, homeToken, 0) != nft, "fungible identity differs");
        vm.expectPartialRevert(BudlumSettlementEndpoint.InvalidAssetClass.selector);
        endpoint.assetId(7, 0, homeToken, 42);
        vm.expectPartialRevert(BudlumSettlementEndpoint.InvalidAssetClass.selector);
        endpoint.assetClassId(7, 2, homeToken); // RecordV1 not active
        vm.expectPartialRevert(BudlumSettlementEndpoint.InvalidAssetClass.selector);
        endpoint.assetClassId(7, 1, address(0));
        vm.expectPartialRevert(BudlumSettlementEndpoint.NotOpen.selector);
        endpoint.release(abi.encode(classId, nft, address(this)));
        vm.expectPartialRevert(BudlumSettlementEndpoint.NotOpen.selector);
        endpoint.escape(abi.encode(classId, nft, address(this)));
    }

    function test_endpoint_rejects_finality_boolean_without_header_hash() public {
        BooleanOnlyFinality booleanOnly = new BooleanOnlyFinality();
        BudlumSettlementEndpoint endpoint =
            new BudlumSettlementEndpoint(IBudlumObjectLayerFinality(address(booleanOnly)), 100);
        vm.expectPartialRevert(BudlumSettlementEndpoint.NotFinal.selector);
        endpoint.acceptHeader(1);
        assertEq(endpoint.lastAcceptedHeight(), 0, "boolean cannot advance checkpoint");
        assertEq(endpoint.lastAcceptedHeaderHash(), bytes32(0), "no header was pinned");
    }

    function test_object_layer_ingress_is_closed_until_release_and_escape_work() public {
        BudlumObjectLayerFinality objectLayer =
            new BudlumObjectLayerFinality(IBudlumHeaderFinality(address(verifier)));
        BudlumSettlementEndpoint endpoint =
            new BudlumSettlementEndpoint(IBudlumObjectLayerFinality(address(objectLayer)), 100);
        address owner = address(this);
        CustodyErc20 erc20 = new CustodyErc20();
        erc20.mint(owner, 100);
        vm.expectPartialRevert(BudlumSettlementEndpoint.NotOpen.selector);
        endpoint.deposit20(address(erc20), 50, bytes32(uint256(1)));
        assertEq(erc20.balanceOf(owner), 100, "deposit must not debit ERC-20 owner");
        assertEq(erc20.balanceOf(address(endpoint)), 0, "no ERC-20 custody");

        CustodyErc721 erc721 = new CustodyErc721();
        erc721.mint(owner, 77);
        vm.expectPartialRevert(BudlumSettlementEndpoint.NotOpen.selector);
        erc721.safeTransferFrom(owner, address(endpoint), 77);
        assertTrue(erc721.ownerOf(77) == owner, "safe transfer must roll back NFT ownership");
        vm.expectPartialRevert(BudlumSettlementEndpoint.NotOpen.selector);
        endpoint.onERC721Received(owner, owner, 77, "");

        vm.expectPartialRevert(BudlumSettlementEndpoint.NotOpen.selector);
        endpoint.homeCall(hex"abcd");
        assertEq(endpoint.homeNonce(owner), 0, "closed home calls cannot advance nonce");
        vm.expectPartialRevert(BudlumSettlementEndpoint.NotOpen.selector);
        endpoint.release("");
        vm.expectPartialRevert(BudlumSettlementEndpoint.NotOpen.selector);
        endpoint.escape("");
    }

    function test_object_layer_endpoint_distinguishes_classical_only_from_hybrid() public {
        SeededFinalityVerifier seeded = new SeededFinalityVerifier();
        BudlumObjectLayerFinality objectLayer = new BudlumObjectLayerFinality(IBudlumHeaderFinality(address(seeded)));
        BudlumSettlementEndpoint endpoint =
            new BudlumSettlementEndpoint(IBudlumObjectLayerFinality(address(objectLayer)), 100);
        bytes32 body = bytes32(uint256(11));
        bytes32 headerA = bytes32(uint256(22));
        bytes32 headerB = bytes32(uint256(23));
        bytes[] memory fields = new bytes[](3);
        fields[0] = "BDLM_STATE_ROOT_GLOBAL_HEADER_V1";
        fields[1] = abi.encodePacked(body);
        fields[2] = abi.encodePacked(headerA);
        bytes32 rootA = BudlumHash.hashFields(fields);
        fields[2] = abi.encodePacked(headerB);
        bytes32 rootB = BudlumHash.hashFields(fields);

        seeded.seedWithMode(45, rootA, FinalityMode.ClassicalOnly);
        objectLayer.record(45, headerA, body);
        assertTrue(objectLayer.finalityModeAt(45) == FinalityMode.ClassicalOnly, "recorded as ClassicalOnly");
        vm.expectPartialRevert(BudlumSettlementEndpoint.HybridFinalityRequired.selector);
        endpoint.acceptHeader(45);
        assertEq(endpoint.lastAcceptedHeight(), 0, "ClassicalOnly refused by settlement endpoint");

        seeded.seedWithMode(46, rootB, FinalityMode.Hybrid);
        objectLayer.record(46, headerB, body);
        assertTrue(objectLayer.finalityModeAt(46) == FinalityMode.Hybrid, "recorded as Hybrid");
        endpoint.acceptHeader(46);
        assertEq(endpoint.lastAcceptedHeight(), 46, "Hybrid accepted by settlement endpoint");
        assertTrue(endpoint.lastAcceptedFinalityMode() == FinalityMode.Hybrid, "endpoint records Hybrid mode");
    }

    function test_object_layer_ibudlum_finality_parity() public {
        SeededFinalityVerifier seeded = new SeededFinalityVerifier();
        BudlumObjectLayerFinality objectLayer = new BudlumObjectLayerFinality(IBudlumHeaderFinality(address(seeded)));

        assertTrue(objectLayer.acceptedProofFormat() == ProofFormat.Signature, "signature format active");
        assertEq(objectLayer.latestFinalHeight(), 0, "no checkpoint recorded yet");

        bytes32 body = bytes32(uint256(91));
        bytes32 header = bytes32(uint256(92));
        bytes[] memory hdrFields = new bytes[](3);
        hdrFields[0] = "BDLM_STATE_ROOT_GLOBAL_HEADER_V1";
        hdrFields[1] = abi.encodePacked(body);
        hdrFields[2] = abi.encodePacked(header);
        bytes32 expectedRoot = BudlumHash.hashFields(hdrFields);

        seeded.seedWithMode(88, expectedRoot, FinalityMode.Hybrid);
        objectLayer.record(88, header, body);
        assertTrue(objectLayer.heightFinal(88), "object layer heightFinal");
        assertEq(objectLayer.rootAtHeight(88), expectedRoot, "object layer rootAtHeight");
        assertEq(objectLayer.latestFinalHeight(), 88, "object layer latestFinalHeight");
        assertTrue(objectLayer.finalityModeAtHeight(88) == FinalityMode.Hybrid, "object layer finalityModeAtHeight");
    }

    function _fourFactLeaves() internal pure returns (bytes32[4] memory leaves, bytes32[2] memory nodes, bytes32 root) {
        leaves[0] = BudlumHash.balanceLeaf(bytes32(uint256(1)), bytes32(uint256(2)), uint128(500), uint64(3));
        leaves[1] = BudlumHash.bridgeBurnLeaf(
            bytes32(uint256(10)), uint32(1), uint32(2), bytes32(uint256(20)), uint128(250), bytes32(uint256(30))
        );
        leaves[2] = BudlumHash.appBindingPaymentLeaf(
            bytes32(uint256(40)), bytes32(uint256(41)), bytes32(uint256(42)), bytes32(uint256(43)), uint128(77)
        );
        leaves[3] = BudlumHash.crossDomainMessageLeaf(
            bytes32(uint256(50)), uint32(2), uint32(3), uint64(9), bytes32(uint256(51))
        );
        nodes[0] = BudlumHash.merkleNode(leaves[0], leaves[1]);
        nodes[1] = BudlumHash.merkleNode(leaves[2], leaves[3]);
        root = BudlumHash.merkleNode(nodes[0], nodes[1]);
    }

    function test_state_reader_verifies_four_state_facts_and_rejects_tamper() public {
        SeededFinalityVerifier seeded = new SeededFinalityVerifier();
        (bytes32[4] memory leaves, bytes32[2] memory nodes, bytes32 treeRoot) = _fourFactLeaves();
        seeded.seedWithMode(77, treeRoot, FinalityMode.Hybrid);
        IBudlumFinality fin = IBudlumFinality(address(seeded));

        bytes32[] memory proof = new bytes32[](2);
        proof[0] = leaves[1];
        proof[1] = nodes[1];
        assertTrue(
            BudlumStateReader.verifyBalance(
                fin, 77, bytes32(uint256(1)), bytes32(uint256(2)), uint128(500), uint64(3), 0, proof
            ),
            "balance inclusion must verify"
        );
        assertTrue(
            !BudlumStateReader.verifyBalance(
                fin, 78, bytes32(uint256(1)), bytes32(uint256(2)), uint128(500), uint64(3), 0, proof
            ),
            "unfinalized height must fail"
        );

        proof[0] = leaves[0];
        proof[1] = nodes[1];
        assertTrue(
            BudlumStateReader.verifyBridgeBurn(
                fin,
                77,
                bytes32(uint256(10)),
                uint32(1),
                uint32(2),
                bytes32(uint256(20)),
                uint128(250),
                bytes32(uint256(30)),
                1,
                proof
            ),
            "bridge burn inclusion must verify"
        );
        assertTrue(
            !BudlumStateReader.verifyBridgeBurn(
                fin,
                77,
                bytes32(uint256(10)),
                uint32(1),
                uint32(2),
                bytes32(uint256(20)),
                uint128(251),
                bytes32(uint256(30)),
                1,
                proof
            ),
            "tampered burn amount must fail"
        );

        proof[0] = leaves[3];
        proof[1] = nodes[0];
        assertTrue(
            BudlumStateReader.verifyAppBindingPayment(
                fin,
                77,
                bytes32(uint256(40)),
                bytes32(uint256(41)),
                bytes32(uint256(42)),
                bytes32(uint256(43)),
                uint128(77),
                2,
                proof
            ),
            "app-binding payment inclusion must verify"
        );

        proof[0] = leaves[2];
        proof[1] = nodes[0];
        assertTrue(
            BudlumStateReader.verifyCrossDomainMessage(
                fin, 77, bytes32(uint256(50)), uint32(2), uint32(3), uint64(9), bytes32(uint256(51)), 3, proof
            ),
            "cross-domain message inclusion must verify"
        );
    }
}
