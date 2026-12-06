// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
pragma solidity 0.8.26;

import {Harness} from "./Harness.sol";
import {FinalityMode, IBudlumFinality} from "../external-domain/BudlumFinalityVerifier.sol";
import {BudlumHash} from "../lib/BudlumHash.sol";
import {BudlumGateway, HubMessage, IERC7786GatewaySource, IERC7786Recipient} from "../erc7786/BudlumGateway.sol";

/// A verifier stand-in that holds one final root, so the test pins the
/// gateway's own rules: the proof shape, the payload hash, the once-only
/// delivery and the recipient's answer.
contract OneRootFinality is IBudlumFinality {
    bytes32 public root;
    bool public final_;

    function set(bytes32 root_, bool isFinal) external {
        root = root_;
        final_ = isFinal;
    }

    function rootAtHeight(uint64) external view returns (bytes32) {
        return root;
    }

    function heightFinal(uint64) external view returns (bool) {
        return final_;
    }

    function latestFinalHeight() external pure returns (uint64) {
        return 1;
    }

    function finalityModeAtHeight(uint64) external view returns (FinalityMode) {
        return final_ ? FinalityMode.Hybrid : FinalityMode.None;
    }
}

contract RecordingRecipient is IERC7786Recipient {
    bytes32 public lastId;
    bytes public lastPayload;
    bool public refuse;

    function setRefuse(bool r) external {
        refuse = r;
    }

    function receiveMessage(bytes32 receiveId, bytes calldata, bytes calldata payload)
        external
        payable
        returns (bytes4)
    {
        lastId = receiveId;
        lastPayload = payload;
        return refuse ? bytes4(0) : IERC7786Recipient.receiveMessage.selector;
    }
}

contract Erc7786GatewayTest is Harness {
    uint32 internal constant ETHEREUM = 1;

    OneRootFinality internal finality;
    BudlumGateway internal gateway;
    RecordingRecipient internal recipient;

    function setUp() public {
        finality = new OneRootFinality();
        gateway = new BudlumGateway(finality, ETHEREUM);
        recipient = new RecordingRecipient();
    }

    function _message(bytes memory payload) internal view returns (HubMessage memory m) {
        m.height = 1;
        m.messageId = keccak256(payload);
        m.destDomainId = ETHEREUM;
        m.nonce = 7;
        m.sender = hex"0001";
        m.recipient = address(recipient);
        m.payload = payload;
        m.index = 0;
        m.siblings = new bytes32[](0);
    }

    function _leaf(HubMessage memory m) internal view returns (bytes32) {
        bytes32 hash = gateway.payloadHash(m.sender, abi.encodePacked(m.recipient), m.payload);
        return BudlumHash.crossDomainMessageLeaf(m.messageId, 0, m.destDomainId, m.nonce, hash);
    }

    function test_erc7786_send_emits_and_carries_no_value() public {
        bytes32 first = gateway.sendMessage(hex"01", hex"aa", new bytes[](0));
        bytes32 second = gateway.sendMessage(hex"01", hex"aa", new bytes[](0));
        assertTrue(first != second, "every send has its own id");
        assertEq(gateway.nextSequence(), 2, "the sequence advances");
        vm.deal(address(this), 1 ether);
        vm.expectPartialRevert(BudlumGateway.ValueNotCarried.selector);
        gateway.sendMessage{value: 1}(hex"01", hex"aa", new bytes[](0));
        bytes[] memory attributes = new bytes[](1);
        attributes[0] = hex"deadbeef";
        vm.expectPartialRevert(IERC7786GatewaySource.UnsupportedAttribute.selector);
        gateway.sendMessage(hex"01", hex"aa", attributes);
        assertTrue(!gateway.supportsAttribute(0xdeadbeef), "no attribute is supported");
    }

    function test_erc7786_interop_address_is_the_erc7930_form() public {
        vm.chainId(1);
        bytes memory addr = gateway.interopAddress(0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045);
        assertEq(
            keccak256(addr),
            keccak256(hex"00010000010114d8da6bf26964af9d7eed9e03e53415d37aa96045"),
            "the ERC-7930 example"
        );
    }

    function test_erc7786_a_proven_hub_message_is_delivered_once() public {
        HubMessage memory m = _message(hex"c0ffee");
        finality.set(_leaf(m), true);
        gateway.deliver(m);
        assertEq(recipient.lastId(), m.messageId, "the recipient got the message");
        assertTrue(gateway.delivered(m.messageId), "the delivery is recorded");
        vm.expectPartialRevert(BudlumGateway.AlreadyDelivered.selector);
        gateway.deliver(m);
    }

    function test_erc7786_unproven_or_misrouted_messages_are_refused() public {
        HubMessage memory m = _message(hex"c0ffee");
        finality.set(_leaf(m), false);
        vm.expectPartialRevert(BudlumGateway.NotProven.selector);
        gateway.deliver(m);
        finality.set(_leaf(m), true);
        HubMessage memory tampered = _message(hex"c0ffee");
        tampered.payload = hex"bad0";
        vm.expectPartialRevert(BudlumGateway.NotProven.selector);
        gateway.deliver(tampered);
        HubMessage memory elsewhere = _message(hex"c0ffee");
        elsewhere.destDomainId = 2;
        vm.expectPartialRevert(BudlumGateway.NotForThisDomain.selector);
        gateway.deliver(elsewhere);
        recipient.setRefuse(true);
        vm.expectPartialRevert(BudlumGateway.RecipientRefused.selector);
        gateway.deliver(m);
        assertTrue(!gateway.delivered(m.messageId), "a refused delivery is not recorded");
    }
}
