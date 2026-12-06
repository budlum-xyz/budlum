// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
pragma solidity ^0.8.24;

import {Harness} from "./Harness.sol";
import {LdfFixture} from "./LdfFixture.sol";
import {
    BudlumFinalityVerifier,
    FinalityMode,
    LaneAMember,
    LaneBMember,
    LdfProof,
    Rotation
} from "../external-domain/BudlumFinalityVerifier.sol";
import {BudlumLaneSet} from "../lib/BudlumLaneSet.sol";
import {BudlumLms} from "../lib/BudlumLms.sol";

/// The verifier's internal hashing, opened for the pin tests: the lane set
/// roots and the rotation commitment are compared with the values the node
/// computed for the same sets and the same block.
contract LdfVerifierProbe is BudlumFinalityVerifier {
    constructor() BudlumFinalityVerifier(LdfFixture.CHAIN_ID, LdfFixture.POLICY_ID, bytes32(uint256(1)), bytes32(uint256(2))) {}

    function laneARootOf(LaneAMember[] calldata m) external pure returns (bytes32) {
        return _laneARoot(m);
    }

    function laneBRootOf(LaneBMember[] calldata m) external pure returns (bytes32) {
        return _laneBRoot(m);
    }

    function committedRootOf(bytes[] calldata fields, bytes32 blockHash) external pure returns (bytes32) {
        return _committedRoot(fields, blockHash);
    }

    function laneBMessageOf(BudlumLaneSet.Subject calldata s) external pure returns (bytes memory) {
        return BudlumLaneSet.laneBMessage(BudlumLaneSet.subjectDigest(s));
    }

    function lmsVerifies(bytes calldata pk, bytes calldata message, bytes calldata sig) external view returns (bool) {
        return BudlumLms.verify(pk, message, sig);
    }
}

/// The `evm-ldf` pull profile against the fixture the node produced
/// (`src/tests/evm_ldf_fixture.rs`).
///
/// `test_ldf_*` run under cancun, which has no EIP-2537: every refusal that
/// comes before the pairing, the hash pins and the LMS verification run
/// there, and a checkpoint is refused because the BLS precompiles are absent,
/// never trusted. `test_prague_*` need the BLS precompiles and run under the
/// `prague` profile: a checkpoint with both lanes is final, a weak lane is
/// not, and a rotation moves the trusted sets.
contract EvmLdfVerifierTest is Harness {
    uint256 internal constant EIP170_LIMIT = 24_576;

    BudlumFinalityVerifier internal verifier;
    LdfVerifierProbe internal probe;

    function setUp() public {
        verifier = new BudlumFinalityVerifier(
            LdfFixture.CHAIN_ID, LdfFixture.POLICY_ID, LdfFixture.LANE_A_ROOT, LdfFixture.LANE_B_ROOT
        );
        probe = new LdfVerifierProbe();
    }

    // -----------------------------------------------------------------
    // cancun: constructor, pins and refusals before the pairing
    // -----------------------------------------------------------------

    function test_ldf_the_verifier_fits_the_eip170_limit() public view {
        assertTrue(address(verifier).code.length <= EIP170_LIMIT, "the verifier deploys on mainnet");
    }

    function test_ldf_a_zero_lane_root_is_refused_at_construction() public {
        vm.expectPartialRevert(BudlumFinalityVerifier.ZeroRoot.selector);
        new BudlumFinalityVerifier(LdfFixture.CHAIN_ID, LdfFixture.POLICY_ID, bytes32(0), LdfFixture.LANE_B_ROOT);
        vm.expectPartialRevert(BudlumFinalityVerifier.ZeroRoot.selector);
        new BudlumFinalityVerifier(LdfFixture.CHAIN_ID, LdfFixture.POLICY_ID, LdfFixture.LANE_A_ROOT, bytes32(0));
    }

    function test_ldf_the_profile_is_named_and_starts_from_the_trusted_sets() public view {
        assertTrue(keccak256(bytes(verifier.profile())) == keccak256("evm-ldf"), "profile name");
        assertEq(verifier.laneARoot(), LdfFixture.LANE_A_ROOT, "lane A root");
        assertEq(verifier.laneBRoot(), LdfFixture.LANE_B_ROOT, "lane B root");
        assertEq(verifier.latestFinalHeight(), 0, "nothing final yet");
    }

    function test_ldf_the_lane_set_roots_are_the_nodes() public view {
        LdfProof memory p = LdfFixture.checkpoint();
        assertEq(probe.laneARootOf(p.laneA), LdfFixture.LANE_A_ROOT, "lane A root");
        assertEq(probe.laneBRootOf(p.laneB), LdfFixture.LANE_B_ROOT, "lane B root");
        Rotation memory r = LdfFixture.rotation();
        assertEq(probe.laneARootOf(r.nextLaneA), LdfFixture.NEXT_LANE_A_ROOT, "next lane A root");
        assertEq(probe.laneBRootOf(r.nextLaneB), LdfFixture.NEXT_LANE_B_ROOT, "next lane B root");
    }

    function test_ldf_the_rotation_commitment_is_read_from_the_block_preimage() public view {
        Rotation memory r = LdfFixture.rotation();
        bytes32 committed = probe.committedRootOf(r.headerFields, LdfFixture.rotationCheckpoint().subject.blockHash);
        assertEq(
            committed,
            BudlumLaneSet.nextLaneSetRoot(LdfFixture.NEXT_LANE_A_ROOT, LdfFixture.NEXT_LANE_B_ROOT, r.seatsRoot),
            "the block commits the next sets"
        );
    }

    function test_ldf_a_tampered_block_preimage_is_not_a_rotation() public {
        Rotation memory r = LdfFixture.rotation();
        bytes32 blockHash = LdfFixture.rotationCheckpoint().subject.blockHash;
        r.headerFields[2] = bytes.concat(r.headerFields[2], hex"00");
        vm.expectPartialRevert(BudlumFinalityVerifier.NotARotation.selector);
        probe.committedRootOf(r.headerFields, blockHash);
    }

    function test_ldf_one_blocks_preimage_does_not_open_another_blocks_rotation() public {
        // The rotation block's preimage hashes to the rotation block only:
        // presented against the plain checkpoint's block it opens nothing.
        Rotation memory r = LdfFixture.rotation();
        vm.expectPartialRevert(BudlumFinalityVerifier.NotARotation.selector);
        probe.committedRootOf(r.headerFields, LdfFixture.checkpoint().subject.blockHash);
    }

    function test_ldf_the_lane_b_message_is_the_nodes() public view {
        (,bytes memory message,) = LdfFixture.lmsVector();
        assertTrue(
            keccak256(probe.laneBMessageOf(LdfFixture.checkpoint().subject)) == keccak256(message),
            "the subject digest and the lane B message match the node"
        );
    }

    function test_ldf_an_lms_signature_of_the_node_verifies_and_a_flipped_one_does_not() public view {
        (bytes memory pk, bytes memory message, bytes memory sig) = LdfFixture.lmsVector();
        assertTrue(probe.lmsVerifies(pk, message, sig), "the node's LMS signature verifies");
        bytes memory otherMessage = bytes.concat(message);
        otherMessage[otherMessage.length - 1] ^= 0x01;
        assertTrue(!probe.lmsVerifies(pk, otherMessage, sig), "another message does not verify");
        bytes memory flipped = bytes.concat(sig);
        flipped[100] ^= 0x01;
        assertTrue(!probe.lmsVerifies(pk, message, flipped), "a flipped chain value does not verify");
        bytes memory flippedPath = bytes.concat(sig);
        flippedPath[flippedPath.length - 1] ^= 0x01;
        assertTrue(!probe.lmsVerifies(pk, message, flippedPath), "a flipped path does not verify");
        assertTrue(!probe.lmsVerifies(pk, message, hex""), "an empty signature does not verify");
    }

    function test_ldf_a_checkpoint_of_another_chain_is_refused() public {
        BudlumFinalityVerifier other = new BudlumFinalityVerifier(
            LdfFixture.CHAIN_ID + 1, LdfFixture.POLICY_ID, LdfFixture.LANE_A_ROOT, LdfFixture.LANE_B_ROOT
        );
        LdfProof memory p = LdfFixture.checkpoint();
        vm.expectPartialRevert(BudlumFinalityVerifier.WrongChain.selector);
        other.submit(p);
    }

    function test_ldf_a_checkpoint_of_another_policy_is_refused() public {
        BudlumFinalityVerifier other = new BudlumFinalityVerifier(
            LdfFixture.CHAIN_ID, LdfFixture.POLICY_ID + 1, LdfFixture.LANE_A_ROOT, LdfFixture.LANE_B_ROOT
        );
        LdfProof memory p = LdfFixture.checkpoint();
        vm.expectPartialRevert(BudlumFinalityVerifier.WrongChain.selector);
        other.submit(p);
    }

    function test_ldf_sets_the_verifier_does_not_trust_are_refused() public {
        LdfProof memory p = LdfFixture.afterRotation();
        vm.expectPartialRevert(BudlumFinalityVerifier.SetsNotTrusted.selector);
        verifier.submit(p);
    }

    function test_ldf_a_lane_a_list_that_is_not_the_certified_one_is_refused() public {
        LdfProof memory p = LdfFixture.checkpoint();
        p.laneA[0].weight += 1;
        vm.expectRevert(abi.encodeWithSelector(BudlumFinalityVerifier.SetRootMismatch.selector, uint8(0)));
        verifier.submit(p);
    }

    function test_ldf_a_lane_a_key_swapped_for_another_is_refused() public {
        LdfProof memory p = LdfFixture.checkpoint();
        p.laneA[0].exportKey = p.laneA[1].exportKey;
        vm.expectRevert(abi.encodeWithSelector(BudlumFinalityVerifier.SetRootMismatch.selector, uint8(0)));
        verifier.submit(p);
    }

    function test_ldf_a_committee_list_that_is_not_the_certified_one_is_refused() public {
        LdfProof memory p = LdfFixture.checkpoint();
        p.laneB[1].publicKey = p.laneB[0].publicKey;
        vm.expectRevert(abi.encodeWithSelector(BudlumFinalityVerifier.SetRootMismatch.selector, uint8(1)));
        verifier.submit(p);
    }

    function test_ldf_a_lane_list_out_of_id_order_is_refused() public {
        LdfProof memory p = LdfFixture.checkpoint();
        LaneAMember memory first = p.laneA[0];
        p.laneA[0] = p.laneA[1];
        p.laneA[1] = first;
        vm.expectRevert(abi.encodeWithSelector(BudlumFinalityVerifier.NotInIdOrder.selector, uint8(0)));
        verifier.submit(p);
    }

    function test_ldf_a_bitmap_of_the_wrong_length_is_refused() public {
        LdfProof memory p = LdfFixture.checkpoint();
        p.bls.signers = bytes.concat(p.bls.signers, hex"00");
        vm.expectRevert(abi.encodeWithSelector(BudlumFinalityVerifier.BadBitmap.selector));
        verifier.submit(p);
    }

    function test_ldf_a_bitmap_naming_a_member_past_the_list_is_refused() public {
        LdfProof memory p = LdfFixture.checkpoint();
        p.bls.signers[0] |= bytes1(uint8(1) << uint8(p.laneA.length));
        vm.expectRevert(abi.encodeWithSelector(BudlumFinalityVerifier.BadBitmap.selector));
        verifier.submit(p);
    }

    function test_ldf_a_bitmap_and_key_list_that_disagree_are_refused() public {
        LdfProof memory p = LdfFixture.checkpoint();
        p.bls.signerKeys = new bytes[](0);
        vm.expectRevert(abi.encodeWithSelector(BudlumFinalityVerifier.BadBitmap.selector));
        verifier.submit(p);
    }

    function test_ldf_a_bls_key_that_is_not_the_members_is_refused() public {
        LdfProof memory p = LdfFixture.checkpoint();
        p.bls.signerKeys[0] = p.bls.signerKeys[1];
        vm.expectPartialRevert(BudlumFinalityVerifier.BadBlsKey.selector);
        verifier.submit(p);
    }

    function test_ldf_without_the_bls_precompiles_a_checkpoint_is_refused_not_trusted() public {
        LdfProof memory p = LdfFixture.checkpoint();
        vm.expectRevert();
        verifier.submit(p);
        assertTrue(!verifier.heightFinal(p.subject.height), "nothing is final without lane A");
        assertEq(verifier.latestFinalHeight(), 0, "nothing is final without lane A");
    }

    // -----------------------------------------------------------------
    // prague: the pairing, both lanes and the rotation
    // -----------------------------------------------------------------

    function test_prague_a_checkpoint_with_both_lanes_is_final() public {
        LdfProof memory p = LdfFixture.checkpoint();
        verifier.submit(p);
        uint64 h = p.subject.height;
        assertTrue(verifier.heightFinal(h), "the checkpoint is final");
        assertEq(verifier.rootAtHeight(h), p.subject.stateRoot, "the certified state root");
        assertTrue(verifier.finalityModeAtHeight(h) == FinalityMode.Hybrid, "both lanes: hybrid");
        assertEq(verifier.latestFinalHeight(), h, "the latest final height");
        // Submitting the same checkpoint again changes nothing.
        verifier.submit(p);
        assertEq(verifier.latestFinalHeight(), h, "a repeat is a no-op");
    }

    /// Gas of the two writes a target pays for: a checkpoint and a committee
    /// rotation. The budget is half a 30M block, so an update always fits
    /// beside other traffic; `docs/EVM_LDF_GAS.md` records the measured values.
    uint256 internal constant LDF_UPDATE_GAS_BUDGET = 15_000_000;

    function test_prague_gas_checkpoint_and_rotation_stay_under_the_budget() public {
        LdfProof memory p = LdfFixture.checkpoint();
        uint256 before = gasleft();
        verifier.submit(p);
        uint256 checkpointGas = before - gasleft();
        assertTrue(checkpointGas < LDF_UPDATE_GAS_BUDGET, "a checkpoint fits the budget");
        LdfProof memory r = LdfFixture.rotationCheckpoint();
        before = gasleft();
        verifier.rotate(r, LdfFixture.rotation());
        uint256 rotationGas = before - gasleft();
        assertTrue(rotationGas < LDF_UPDATE_GAS_BUDGET, "a rotation fits the budget");
    }

    function test_prague_a_weak_lane_a_is_not_final() public {
        LdfProof memory p = LdfFixture.weakLaneA();
        vm.expectRevert(abi.encodeWithSelector(BudlumFinalityVerifier.NoQuorum.selector, uint8(0)));
        verifier.submit(p);
    }

    function test_prague_a_weak_committee_is_not_final() public {
        LdfProof memory p = LdfFixture.weakLaneB();
        vm.expectRevert(abi.encodeWithSelector(BudlumFinalityVerifier.NoQuorum.selector, uint8(1)));
        verifier.submit(p);
    }

    function test_prague_a_bls_signature_over_another_epoch_fails_the_pairing() public {
        LdfProof memory p = LdfFixture.checkpoint();
        p.bls.epoch += 1;
        vm.expectRevert(abi.encodeWithSelector(BudlumFinalityVerifier.BadBlsSignature.selector));
        verifier.submit(p);
    }

    function test_prague_a_forged_committee_signature_is_refused() public {
        LdfProof memory p = LdfFixture.checkpoint();
        p.laneBSignatures[0].signature[100] ^= 0x01;
        vm.expectPartialRevert(BudlumFinalityVerifier.BadLaneBSignature.selector);
        verifier.submit(p);
    }

    function test_prague_a_committee_signature_counted_twice_is_refused() public {
        LdfProof memory p = LdfFixture.checkpoint();
        p.laneBSignatures[1] = p.laneBSignatures[0];
        vm.expectPartialRevert(BudlumFinalityVerifier.BadLaneBSignature.selector);
        verifier.submit(p);
    }

    function test_prague_a_rotation_moves_the_trusted_sets() public {
        LdfProof memory p = LdfFixture.rotationCheckpoint();
        verifier.rotate(p, LdfFixture.rotation());
        assertEq(verifier.laneARoot(), LdfFixture.NEXT_LANE_A_ROOT, "lane A moved");
        assertEq(verifier.laneBRoot(), LdfFixture.NEXT_LANE_B_ROOT, "the committee moved");
        assertTrue(verifier.heightFinal(p.subject.height), "the rotation checkpoint is final");
        assertEq(verifier.setsCommittedAt(), p.subject.height, "where the sets moved");

        LdfProof memory next = LdfFixture.afterRotation();
        verifier.submit(next);
        assertTrue(verifier.heightFinal(next.subject.height), "the next sets certify");

        LdfProof memory old = LdfFixture.checkpoint();
        vm.expectPartialRevert(BudlumFinalityVerifier.SetsNotTrusted.selector);
        verifier.submit(old);
    }

    function test_prague_a_rotation_to_sets_the_block_did_not_commit_is_refused() public {
        Rotation memory r = LdfFixture.rotation();
        r.seatsRoot = bytes32(uint256(r.seatsRoot) ^ 1);
        LdfProof memory p = LdfFixture.rotationCheckpoint();
        vm.expectPartialRevert(BudlumFinalityVerifier.NotARotation.selector);
        verifier.rotate(p, r);
        assertEq(verifier.laneARoot(), LdfFixture.LANE_A_ROOT, "the sets stay");
    }
}
