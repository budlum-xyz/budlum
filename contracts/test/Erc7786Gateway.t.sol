// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
pragma solidity 0.8.26;

import {Harness} from "./Harness.sol";
import {BudlumGateway, IERC7786GatewaySource} from "../erc7786/BudlumGateway.sol";

contract Erc7786GatewayTest is Harness {
    BudlumGateway internal gateway;

    function setUp() public {
        gateway = new BudlumGateway();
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

    /// Same value as `the_erc7786_payload_hash_matches_the_gateway` in
    /// src/unification/interop.rs.
    function test_erc7786_payload_hash_is_the_hubs() public view {
        assertEq(
            gateway.payloadHash(hex"0001", abi.encodePacked(address(0x2222222222222222222222222222222222222222)), hex"c0ffee"),
            hex"f5b19acf6dbe397011d80dd9b487b207665d3720c0d5c49190eecdef6db6aa2c",
            "payload hash"
        );
    }
}
