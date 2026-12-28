// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
pragma solidity ^0.8.24;

import {Harness} from "./Harness.sol";
import {AppBindingExecutor, BudlumAppBindingClaimer} from "../app_binding/AppBindingExecutor.sol";

contract ReturnBombTarget {
    uint256 private constant BOMB_BYTES = 262_144;

    function bombSuccess() external pure {
        assembly {
            return(0, BOMB_BYTES)
        }
    }

    function bombRevert() external pure {
        assembly {
            revert(0, BOMB_BYTES)
        }
    }
}

contract Worker {
    uint256 public done;

    function work() external {
        for (uint256 i = 0; i < 4; i++) {
            done++;
        }
        uint256[8] memory slots;
        for (uint256 i = 0; i < slots.length; i++) {
            assembly {
                sstore(add(100, i), 1)
            }
        }
    }
}

/// Carries on when the call it makes fails, as a multicall does.
contract SwallowingTarget {
    Worker public worker = new Worker();
    uint256 public runs;

    function run() external {
        runs++;
        try worker.work() {} catch {}
    }
}

contract ClaimOutboundHarness is BudlumAppBindingClaimer {
    function claim(uint32 domainKey, bytes32 payout) external {
        _claimBudlumPayout(domainKey, payout);
    }

    function rawEmit(bytes memory kind, bytes32 recipient, bytes32 correlationId, bytes32 payloadHash) external {
        _emitOutbound(kind, recipient, correlationId, payloadHash);
    }
}

contract AppBindingExecutorSecurityTest is Harness {
    AppBindingExecutor internal executor;
    ReturnBombTarget internal bomb;
    bytes32 internal constant SOLVER = bytes32(uint256(0xA11CE));

    function setUp() public {
        executor = new AppBindingExecutor();
        bomb = new ReturnBombTarget();
    }

    function test_authorize_intent_rejects_zero_calldata_or_beneficiary_hash() public {
        vm.expectPartialRevert(AppBindingExecutor.InvalidAuthorization.selector);
        executor.authorizeIntent(
            keccak256("zero-calldata-hash"),
            address(this),
            SOLVER,
            address(bomb),
            bytes32(0),
            0, 170_000,
            keccak256(hex"01")
        );

        vm.expectPartialRevert(AppBindingExecutor.InvalidAuthorization.selector);
        executor.authorizeIntent(
            keccak256("zero-beneficiary-hash"),
            address(this),
            SOLVER,
            address(bomb),
            keccak256(abi.encodeCall(ReturnBombTarget.bombSuccess, ())),
            0, 170_000,
            bytes32(0)
        );
    }

    function test_execute_survives_returnbomb_and_caps_return_and_revert_data() public {
        bytes32 intentOk = keccak256("returnbomb-ok");
        bytes memory okCall = abi.encodeCall(ReturnBombTarget.bombSuccess, ());
        executor.authorizeIntent(
            intentOk, address(this), SOLVER, address(bomb), keccak256(okCall), 0, 170_000, keccak256(hex"01")
        );

        bytes memory ret = executor.execute{gas: 300_000}(intentOk, address(bomb), okCall, hex"01");
        assertTrue(executor.fulfilled(intentOk), "returnbomb target must still fulfill cleanly");
        assertEq(ret.length, 1024, "return data must be capped at 1024 bytes");

        bytes32 intentFail = keccak256("returnbomb-revert");
        bytes memory failCall = abi.encodeCall(ReturnBombTarget.bombRevert, ());
        executor.authorizeIntent(
            intentFail, address(this), SOLVER, address(bomb), keccak256(failCall), 0, 170_000, keccak256(hex"01")
        );

        vm.expectPartialRevert(AppBindingExecutor.CallFailed.selector);
        executor.execute{gas: 300_000}(intentFail, address(bomb), failCall, hex"01");
    }

    function test_a_solver_cannot_starve_the_call_it_is_paid_for() public {
        SwallowingTarget target = new SwallowingTarget();
        bytes32 intent = keccak256("starved");
        bytes memory data = abi.encodeCall(SwallowingTarget.run, ());
        executor.authorizeIntent(
            intent, address(this), SOLVER, address(target), keccak256(data), 0, 400_000, keccak256(hex"01")
        );

        for (uint256 gasGiven = 60_000; gasGiven <= 480_000; gasGiven += 20_000) {
            (bool ok,) = address(executor).call{gas: gasGiven}(
                abi.encodeCall(AppBindingExecutor.execute, (intent, address(target), data, hex"01"))
            );
            assertTrue(!ok && target.runs() == 0, "a call with less gas than agreed must not count");
        }
        executor.execute(intent, address(target), data, hex"01");
        assertEq(target.worker().done(), 4, "the call the solver is paid for did all of its work");
    }

    function test_an_award_names_the_gas_of_its_call() public {
        vm.expectPartialRevert(AppBindingExecutor.InvalidAuthorization.selector);
        executor.authorizeIntent(
            keccak256("no-gas"), address(this), SOLVER, address(bomb), keccak256(hex"02"), 0, 0, keccak256(hex"01")
        );
    }

    function test_claimer_and_outbound_reject_zero_domain_or_malformed_outbound() public {
        ClaimOutboundHarness h = new ClaimOutboundHarness();

        vm.expectRevert();
        h.budlumAppBindingId(0);

        vm.expectRevert();
        h.claim(0, bytes32(uint256(7)));

        vm.expectRevert();
        h.rawEmit("", bytes32(0), bytes32(uint256(1)), bytes32(uint256(2)));

        vm.expectRevert();
        h.rawEmit("budlum/test/v1", bytes32(0), bytes32(0), bytes32(uint256(2)));

        vm.expectRevert();
        h.rawEmit("budlum/test/v1", bytes32(0), bytes32(uint256(1)), bytes32(0));
    }
}
