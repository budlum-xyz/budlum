// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
pragma solidity ^0.8.24;

import {Harness} from "./Harness.sol";
import {BudlumHeirLog} from "../BudlumHeirLog.sol";

contract BudlumHeirLogTest is Harness {
    BudlumHeirLog internal log;

    function setUp() public {
        log = new BudlumHeirLog();
        vm.fee(7);
        vm.deal(address(this), 1_000 ether);
    }

    function burn() internal view returns (uint256) {
        return log.BURN_GAS() * block.basefee;
    }

    function test_write_appends_and_chains() public {
        bytes memory first = hex"01aa";
        bytes memory second = hex"02bbcc";
        (uint64 s1, bytes32 a1) = log.write{value: burn()}(first);
        (uint64 s2, bytes32 a2) = log.write{value: burn()}(second);
        bytes32 e1 = keccak256(abi.encodePacked(bytes32(0), keccak256(first)));
        bytes32 e2 = keccak256(abi.encodePacked(e1, keccak256(second)));
        assertEq(s1, 1, "first sequence");
        assertEq(s2, 2, "second sequence");
        assertEq(a1, e1, "first digest");
        assertEq(a2, e2, "second digest");
        assertEq(log.count(), 2, "count");
        assertEq(log.acc(), e2, "acc");
        // The storage layout the chain's proof reads: count in slot 0, acc in slot 1.
        assertEq(uint256(vm.load(address(log), bytes32(uint256(0)))), 2, "slot 0 holds count");
        assertEq(vm.load(address(log), bytes32(uint256(1))), e2, "slot 1 holds acc");
    }

    function test_write_rejects_oversize() public {
        // `burn` and `MAX_ENTRY_BYTES` are calls of their own: they are made
        // before the expectation, which holds for the next call only.
        uint256 needed = burn();
        bytes memory big = new bytes(log.MAX_ENTRY_BYTES() + 1);
        vm.expectPartialRevert(BudlumHeirLog.Oversize.selector);
        log.write{value: needed}(big);
        bytes memory edge = new bytes(log.MAX_ENTRY_BYTES());
        log.write{value: burn()}(edge);
        assertEq(log.count(), 1, "the largest entry fits");
    }

    function test_write_requires_burn() public {
        uint256 needed = burn();
        vm.expectPartialRevert(BudlumHeirLog.Underpaid.selector);
        log.write{value: needed - 1}(hex"01");
        log.write{value: needed}(hex"01");
        assertEq(address(log).balance, needed, "the burn stays in the ledger");
    }

    function test_no_owner_no_upgrade_no_withdraw() public {
        log.write{value: burn()}(hex"01");
        // No receive or fallback: plain value and unknown calls revert.
        (bool sent,) = address(log).call{value: 1}("");
        assertTrue(!sent, "plain value is refused");
        (bool owner,) = address(log).call(abi.encodeWithSignature("owner()"));
        assertTrue(!owner, "no owner");
        (bool upgrade,) = address(log).call(abi.encodeWithSignature("upgradeTo(address)", address(this)));
        assertTrue(!upgrade, "no upgrade");
        (bool withdraw,) = address(log).call(abi.encodeWithSignature("withdraw(uint256)", uint256(1)));
        assertTrue(!withdraw, "no withdraw");
        (bool destruct,) = address(log).call(abi.encodeWithSignature("selfdestruct()"));
        assertTrue(!destruct, "no self-destruct");
        assertEq(address(log).balance, burn(), "the burned value stays");
    }
}
