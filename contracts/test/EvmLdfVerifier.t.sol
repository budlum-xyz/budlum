// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
pragma solidity ^0.8.24;

import {Harness} from "./Harness.sol";
import {LdfFixture} from "./LdfFixture.sol";
import {
    BudlumFinalityVerifier,
    FinalityMode,
    LaneAMember,
    LaneBMember,
    LaneBSignature,
    LdfProof,
    Rotation
} from "../external-domain/BudlumFinalityVerifier.sol";
import {BudlumLaneSet} from "../lib/BudlumLaneSet.sol";
import {BudlumLms} from "../lib/BudlumLms.sol";

/// The verifier's internal hashing, opened for the pin tests: the lane set
/// roots and the rotation commitment are compared with the values the node
/// computed for the same sets and the same block.
contract LdfVerifierProbe is BudlumFinalityVerifier {
    constructor()
        BudlumFinalityVerifier(
            LdfFixture.CHAIN_ID,
            LdfFixture.POLICY_ID,
            bytes32(uint256(1)),
            bytes32(uint256(2)),
            uint64(block.timestamp),
            1 days
        )
    {}

    function blockTimeOf(bytes[] calldata fields) external view returns (uint64) {
        return _blockTime(fields);
    }

    function laneARootOf(LaneAMember[] calldata m) external pure returns (bytes32) {
        return _laneARoot(m);
    }

    function laneBRootOf(LaneBMember[] calldata m) external pure returns (bytes32) {
        return _laneBRoot(m);
    }

    function committedRootOf(bytes[] calldata fields, bytes32 blockHash) external pure returns (bytes32) {
        return _committedRoot(fields, blockHash);
    }

    function previousHashOf(bytes[] calldata fields, bytes32 blockHash) external pure returns (bytes32) {
        return _previousHash(fields, blockHash);
    }

    function subjectDigestOf(BudlumLaneSet.Subject calldata s) external pure returns (bytes32) {
        return BudlumLaneSet.subjectDigest(s);
    }

    function laneBMessageOf(BudlumLaneSet.Subject calldata s) external pure returns (bytes memory) {
        return BudlumLaneSet.laneBMessage(BudlumLaneSet.subjectDigest(s));
    }

    function lmsVerifies(bytes calldata pk, uint256 leaf, bytes calldata message, bytes calldata sig)
        external
        view
        returns (bool)
    {
        return BudlumLms.verify(pk, leaf, message, sig);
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
    /// The second the blocks of the fixture carry.
    uint64 internal constant BLOCK_TIME = 1_700_000_000;
    uint64 internal constant WINDOW = 9 days;

    BudlumFinalityVerifier internal verifier;
    LdfVerifierProbe internal probe;

    function setUp() public {
        vm.warp(BLOCK_TIME);
        verifier = _trusting(BLOCK_TIME - 1 days, WINDOW);
        probe = new LdfVerifierProbe();
    }

    function _trusting(uint64 since, uint64 window) internal returns (BudlumFinalityVerifier) {
        return new BudlumFinalityVerifier(
            LdfFixture.CHAIN_ID,
            LdfFixture.POLICY_ID,
            LdfFixture.LANE_A_ROOT,
            LdfFixture.LANE_B_ROOT,
            since,
            window
        );
    }

    // -----------------------------------------------------------------
    // cancun: constructor, pins and refusals before the pairing
    // -----------------------------------------------------------------

    function test_ldf_a_trust_without_a_window_from_the_future_or_already_over_is_refused() public {
        vm.expectPartialRevert(BudlumFinalityVerifier.BadTrustWindow.selector);
        _trusting(BLOCK_TIME, 0);
        vm.expectPartialRevert(BudlumFinalityVerifier.BadTrustWindow.selector);
        _trusting(BLOCK_TIME + 1, WINDOW);
        vm.expectPartialRevert(BudlumFinalityVerifier.TrustExpired.selector);
        _trusting(BLOCK_TIME - WINDOW - 1, WINDOW);
    }

    /// Members that took their bonds out lose nothing by signing a second
    /// history. Without an end to the trust, the sets of a verifier nobody
    /// rotated could finalize one for as long as the contract stands.
    function test_ldf_sets_trusted_too_long_ago_certify_nothing() public {
        LdfProof memory p = LdfFixture.checkpoint();
        vm.warp(BLOCK_TIME - 1 days + WINDOW);
        verifier.attestLaneB(p.subject, p.laneB, p.laneBSignatures);
        vm.warp(BLOCK_TIME - 1 days + WINDOW + 1);
        vm.expectPartialRevert(BudlumFinalityVerifier.TrustExpired.selector);
        verifier.attestLaneB(p.subject, p.laneB, p.laneBSignatures);
        vm.expectPartialRevert(BudlumFinalityVerifier.TrustExpired.selector);
        verifier.submit(p);
        LdfProof memory last = LdfFixture.rotationCheckpoint();
        Rotation memory r = LdfFixture.rotation();
        vm.expectPartialRevert(BudlumFinalityVerifier.TrustExpired.selector);
        verifier.rotate(last, r);
    }

    function test_ldf_the_time_of_a_rotation_is_the_blocks_and_never_ahead_of_the_clock() public {
        Rotation memory r = LdfFixture.rotation();
        vm.warp(BLOCK_TIME + 5 days);
        assertEq(probe.blockTimeOf(r.headerFields), BLOCK_TIME, "the block's own second");
        vm.warp(BLOCK_TIME - 5 days);
        assertEq(probe.blockTimeOf(r.headerFields), BLOCK_TIME - 5 days, "a time ahead counts as now");
        r.headerFields[2] = hex"00";
        vm.expectPartialRevert(BudlumFinalityVerifier.NotARotation.selector);
        probe.blockTimeOf(r.headerFields);
    }

    function test_ldf_the_verifier_fits_the_eip170_limit() public view {
        assertTrue(address(verifier).code.length <= EIP170_LIMIT, "the verifier deploys on mainnet");
    }

    function test_ldf_a_zero_lane_root_is_refused_at_construction() public {
        vm.expectPartialRevert(BudlumFinalityVerifier.ZeroRoot.selector);
        new BudlumFinalityVerifier(LdfFixture.CHAIN_ID, LdfFixture.POLICY_ID, bytes32(0), LdfFixture.LANE_B_ROOT, BLOCK_TIME, WINDOW);
        vm.expectPartialRevert(BudlumFinalityVerifier.ZeroRoot.selector);
        new BudlumFinalityVerifier(LdfFixture.CHAIN_ID, LdfFixture.POLICY_ID, LdfFixture.LANE_A_ROOT, bytes32(0), BLOCK_TIME, WINDOW);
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
        (,, bytes memory message,) = LdfFixture.lmsVector();
        assertTrue(
            keccak256(probe.laneBMessageOf(LdfFixture.checkpoint().subject)) == keccak256(message),
            "the subject digest and the lane B message match the node"
        );
    }

    function test_ldf_an_lms_signature_of_the_node_verifies_and_a_flipped_one_does_not() public view {
        (bytes memory pk, uint256 leaf, bytes memory message, bytes memory sig) = LdfFixture.lmsVector();
        assertTrue(probe.lmsVerifies(pk, leaf, message, sig), "the node's LMS signature verifies");
        assertTrue(!probe.lmsVerifies(pk, leaf + 1, message, sig), "another leaf does not verify");
        bytes memory otherMessage = bytes.concat(message);
        otherMessage[otherMessage.length - 1] ^= 0x01;
        assertTrue(!probe.lmsVerifies(pk, leaf, otherMessage, sig), "another message does not verify");
        bytes memory flipped = bytes.concat(sig);
        flipped[100] ^= 0x01;
        assertTrue(!probe.lmsVerifies(pk, leaf, message, flipped), "a flipped chain value does not verify");
        bytes memory flippedPath = bytes.concat(sig);
        flippedPath[flippedPath.length - 1] ^= 0x01;
        assertTrue(!probe.lmsVerifies(pk, leaf, message, flippedPath), "a flipped path does not verify");
        assertTrue(!probe.lmsVerifies(pk, leaf, message, hex""), "an empty signature does not verify");
    }

    function test_ldf_a_checkpoint_of_another_chain_is_refused() public {
        BudlumFinalityVerifier other = new BudlumFinalityVerifier(
            LdfFixture.CHAIN_ID + 1, LdfFixture.POLICY_ID, LdfFixture.LANE_A_ROOT, LdfFixture.LANE_B_ROOT, BLOCK_TIME, WINDOW
        );
        LdfProof memory p = LdfFixture.checkpoint();
        vm.expectPartialRevert(BudlumFinalityVerifier.WrongChain.selector);
        other.submit(p);
    }

    function test_ldf_a_checkpoint_of_another_policy_is_refused() public {
        BudlumFinalityVerifier other = new BudlumFinalityVerifier(
            LdfFixture.CHAIN_ID, LdfFixture.POLICY_ID + 1, LdfFixture.LANE_A_ROOT, LdfFixture.LANE_B_ROOT, BLOCK_TIME, WINDOW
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

    function test_ldf_a_committee_key_of_another_era_is_refused() public {
        // The era and the coming key are part of the certified set: a proof
        // cannot name others to make a signature of an old era count.
        LdfProof memory p = LdfFixture.checkpoint();
        p.laneB[0].eraStart += 1;
        vm.expectRevert(abi.encodeWithSelector(BudlumFinalityVerifier.SetRootMismatch.selector, uint8(1)));
        verifier.submit(p);
        p = LdfFixture.checkpoint();
        p.laneB[1].nextPublicKey = p.laneB[0].nextPublicKey;
        vm.expectRevert(abi.encodeWithSelector(BudlumFinalityVerifier.SetRootMismatch.selector, uint8(1)));
        verifier.submit(p);
        p = LdfFixture.checkpoint();
        p.laneB[0].standbyDigest = bytes32(0);
        vm.expectRevert(abi.encodeWithSelector(BudlumFinalityVerifier.SetRootMismatch.selector, uint8(1)));
        verifier.submit(p);
    }

    function test_ldf_committee_signatures_are_kept_and_make_nothing_final() public {
        LdfProof memory p = LdfFixture.checkpoint();
        bytes32 digest = probe.subjectDigestOf(p.subject);
        LaneBSignature[] memory one = new LaneBSignature[](1);
        one[0] = p.laneBSignatures[0];
        verifier.attestLaneB(p.subject, p.laneB, one);
        assertEq(verifier.laneBAttested(digest), 1, "the first member");
        one[0] = p.laneBSignatures[2];
        verifier.attestLaneB(p.subject, p.laneB, one);
        assertEq(verifier.laneBAttested(digest), 5, "the first and the third member");
        assertTrue(!verifier.heightFinal(p.subject.height), "committee signatures alone are not finality");

        one[0].signature[100] ^= 0x01;
        vm.expectPartialRevert(BudlumFinalityVerifier.BadLaneBSignature.selector);
        verifier.attestLaneB(p.subject, p.laneB, one);
        LdfProof memory other = LdfFixture.afterRotation();
        vm.expectPartialRevert(BudlumFinalityVerifier.SetsNotTrusted.selector);
        verifier.attestLaneB(other.subject, other.laneB, other.laneBSignatures);
        p.laneB[0].weight += 1;
        vm.expectRevert(abi.encodeWithSelector(BudlumFinalityVerifier.SetRootMismatch.selector, uint8(1)));
        verifier.attestLaneB(p.subject, p.laneB, p.laneBSignatures);
    }

    function test_ldf_a_missed_checkpoints_rotation_is_read_through_the_headers() public {
        Rotation memory r = LdfFixture.lateRotation();
        bytes32 at = LdfFixture.lateRotationCheckpoint().subject.blockHash;
        for (uint256 i = 0; i < r.links.length; i++) {
            at = probe.previousHashOf(r.links[i], at);
        }
        assertEq(at, LdfFixture.rotationCheckpoint().subject.blockHash, "the headers lead to the committing block");
        vm.expectPartialRevert(BudlumFinalityVerifier.NotARotation.selector);
        probe.previousHashOf(r.links[1], LdfFixture.lateRotationCheckpoint().subject.blockHash);
    }

    function test_ldf_no_header_walk_leads_past_a_newer_commitment() public {
        // A header that commits lane sets of its own is where the walk ends: past
        // it lie the sets of an epoch that is over.
        Rotation memory r = LdfFixture.rotation();
        vm.expectRevert(
            abi.encodeWithSelector(
                BudlumFinalityVerifier.NotARotation.selector, "a header above the commitment commits newer lane sets"
            )
        );
        probe.previousHashOf(r.headerFields, LdfFixture.rotationCheckpoint().subject.blockHash);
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
        assertEq(verifier.setsCommittedTime(), BLOCK_TIME, "when the block committed them");

        LdfProof memory next = LdfFixture.afterRotation();
        verifier.submit(next);
        assertTrue(verifier.heightFinal(next.subject.height), "the next sets certify");

        LdfProof memory old = LdfFixture.checkpoint();
        vm.expectPartialRevert(BudlumFinalityVerifier.SetsNotTrusted.selector);
        verifier.submit(old);
    }

    /// An old hand-over does not start a new window: the sets it leads to are
    /// as old as the block that committed them.
    function test_prague_a_late_rotation_brings_no_new_window() public {
        BudlumFinalityVerifier late = _trusting(BLOCK_TIME, WINDOW);
        vm.warp(BLOCK_TIME + WINDOW);
        late.rotate(LdfFixture.rotationCheckpoint(), LdfFixture.rotation());
        vm.warp(BLOCK_TIME + WINDOW + 1);
        LdfProof memory next = LdfFixture.afterRotation();
        vm.expectPartialRevert(BudlumFinalityVerifier.TrustExpired.selector);
        late.submit(next);
    }

    function test_prague_a_missed_checkpoint_does_not_end_the_verifier() public {
        // The last checkpoint of the epoch has no certificate; the next one
        // the same sets certified leads back to its block.
        LdfProof memory p = LdfFixture.lateRotationCheckpoint();
        Rotation memory r = LdfFixture.lateRotation();
        bytes[][] memory all = r.links;
        r.links = new bytes[][](1);
        r.links[0] = all[0];
        vm.expectPartialRevert(BudlumFinalityVerifier.NotARotation.selector);
        verifier.rotate(p, r);
        r.links = all;
        verifier.rotate(p, r);
        assertEq(verifier.laneBRoot(), LdfFixture.NEXT_LANE_B_ROOT, "the committee moved");
        verifier.submit(LdfFixture.afterRotation());
    }

    function test_prague_signatures_attested_ahead_count_toward_the_quorum() public {
        LdfProof memory p = LdfFixture.checkpoint();
        LaneBSignature[] memory all = p.laneBSignatures;
        LaneBSignature[] memory first = new LaneBSignature[](2);
        (first[0], first[1]) = (all[0], all[1]);
        LaneBSignature[] memory last = new LaneBSignature[](1);
        last[0] = all[2];
        p.laneBSignatures = last;
        vm.expectRevert(abi.encodeWithSelector(BudlumFinalityVerifier.NoQuorum.selector, uint8(1)));
        verifier.submit(p);
        verifier.attestLaneB(p.subject, p.laneB, first);
        verifier.submit(p);
        assertTrue(verifier.heightFinal(p.subject.height), "two attested ahead and one with the proof");
    }

    /// The largest committee has 32 members, 22 of them needed. Six signatures
    /// and the set they are checked against stay under half a block, and under
    /// the 2^24 gas one transaction may use (EIP-7825).
    function test_prague_gas_of_one_committee_signature() public {
        LdfProof memory p = LdfFixture.checkpoint();
        uint256 n = p.laneBSignatures.length;
        uint256 before = gasleft();
        verifier.attestLaneB(p.subject, p.laneB, p.laneBSignatures);
        uint256 each = (before - gasleft()) / n;
        assertTrue(each * 6 < LDF_UPDATE_GAS_BUDGET, "six signatures fit the budget");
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
