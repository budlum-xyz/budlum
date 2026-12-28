// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
// EIP-2537/Cancun+ target chains support EIP-3855 PUSH0 natively.
// aderyn-fp-next-line(push-zero-opcode)
pragma solidity 0.8.26;

import {FinalityMode} from "../external-domain/BudlumFinalityVerifier.sol";
import {BudlumPaymentReceiver, AppBindingPayment, IBudlumFinality, PaymentProof} from "./BudlumPaymentReceiver.sol";

/// @title BudlumRemoteAccount
/// @notice An AppBinding level 3 account (8.3): an account on this chain that a
///         Budlum user controls with Budlum proofs alone.
contract BudlumRemoteAccount is BudlumPaymentReceiver {
    /// What a call costs before its own gas is counted (cold account, value,
    /// new account) and what is still to be done here after it.
    uint256 private constant CALL_GAS_OVERHEAD = 50_000;
    /// A call is given at most 63 of every 64 parts of the gas left (EIP-150).
    uint256 private constant FORWARDED_GAS_PARTS = 63;
    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;

    bytes32 public immutable budlumOwner;
    uint256 public nonce;
    uint256 private _reentrancyLock;

    event Executed(uint256 indexed nonce, address indexed target, uint256 value, bool success);

    error NotOwner(bytes32 payer);
    error WrongAuthorization();
    error InvalidCallTarget();
    error InsufficientRelayGas();
    error CallFailed(bytes reason);
    error InvalidOwner();
    error ReentrantCall();
    error HybridFinalityRequired(FinalityMode got);

    constructor(IBudlumFinality finality_, bytes32 appBindingId_, bytes32 budlumOwner_)
        BudlumPaymentReceiver(finality_, appBindingId_)
    {
        if (budlumOwner_ == bytes32(0)) {
            revert InvalidOwner();
        }
        budlumOwner = budlumOwner_;
        _reentrancyLock = _NOT_ENTERED;
    }

    // aderyn-fp-next-line(modifier-used-only-once)
    modifier nonReentrant() {
        if (_reentrancyLock == _ENTERED) {
            revert ReentrantCall();
        }
        _reentrancyLock = _ENTERED;
        _;
        _reentrancyLock = _NOT_ENTERED;
    }

    receive() external payable {}

    /// @notice What the owner signs for: the call, and the gas it is given.
    /// @dev Anybody may relay the proof. A target that carries on after a call
    ///      of its own ran out of gas would let a relayer spend the payment and
    ///      the nonce on half of what the owner asked for, so the gas is part
    ///      of the authorization and not the relayer's choice.
    function callAuthorization(address target, uint256 value, uint64 gasLimit, bytes calldata data, uint256 callNonce)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                "budlum/remote-account/call/v2",
                block.chainid,
                address(this),
                target,
                value,
                gasLimit,
                keccak256(data),
                callNonce
            )
        );
    }

    function execute(PaymentProof calldata proof, address target, uint256 value, uint64 gasLimit, bytes calldata data)
        external
        nonReentrant
        returns (bytes memory result)
    {
        if (
            msg.sender == address(0) || target == address(0) || target == address(this)
                || ((data.length > 0 || value == 0) && target.code.length == 0)
        ) {
            revert InvalidCallTarget();
        }
        // aderyn-fp-next-line(reentrancy-state-change)
        FinalityMode mode = finality.finalityModeAtHeight(proof.header.checkpointHeight);
        if (mode != FinalityMode.Hybrid) {
            revert HybridFinalityRequired(mode);
        }
        AppBindingPayment calldata payment = _consumePayment(proof);
        if (payment.payer != budlumOwner) {
            revert NotOwner(payment.payer);
        }
        uint256 callNonce = nonce;
        if (payment.memoHash != callAuthorization(target, value, gasLimit, data, callNonce)) {
            revert WrongAuthorization();
        }
        nonce = callNonce + 1;
        bool ok;
        (ok, result) = _callWithGas(target, value, gasLimit, data);
        if (!ok) {
            revert CallFailed(result);
        }
        emit Executed(callNonce, target, value, true);
    }

    /// Calls `target` with exactly `gasLimit`, or not at all.
    function _callWithGas(address target, uint256 value, uint256 gasLimit, bytes memory data)
        private
        returns (bool ok, bytes memory result)
    {
        // The input is in memory already: nothing between this check and the
        // call costs gas that the overhead does not cover.
        if (gasleft() < gasLimit + gasLimit / FORWARDED_GAS_PARTS + CALL_GAS_OVERHEAD) {
            revert InsufficientRelayGas();
        }
        assembly {
            ok := call(gasLimit, target, value, add(data, 32), mload(data), 0, 0)
            result := mload(0x40)
            mstore(result, returndatasize())
            returndatacopy(add(result, 32), 0, returndatasize())
            mstore(0x40, and(add(add(result, returndatasize()), 63), not(31)))
        }
    }
}

/// @title BudlumRemoteAccountFactory
/// @notice Deploys one `BudlumRemoteAccount` per Budlum owner at a
///         deterministic CREATE2 address.
contract BudlumRemoteAccountFactory {
    IBudlumFinality public immutable finality;

    event AccountDeployed(bytes32 indexed budlumOwner, bytes32 appBindingId, address account);

    error InvalidFactoryConfig();
    error InvalidAccountParams();
    error AccountAlreadyDeployed(address account);

    constructor(IBudlumFinality finality_) {
        if (address(finality_) == address(0) || address(finality_).code.length == 0) {
            revert InvalidFactoryConfig();
        }
        finality = finality_;
    }

    function _bytecode(bytes32 appBindingId, bytes32 budlumOwner) internal view returns (bytes memory) {
        return bytes.concat(type(BudlumRemoteAccount).creationCode, abi.encode(finality, appBindingId, budlumOwner));
    }

    function accountAddress(bytes32 appBindingId, bytes32 budlumOwner) public view returns (address) {
        bytes32 salt = keccak256(abi.encode(appBindingId, budlumOwner));
        bytes32 digest = keccak256(
            bytes.concat(bytes1(0xff), bytes20(address(this)), salt, keccak256(_bytecode(appBindingId, budlumOwner)))
        );
        return address(uint160(uint256(digest)));
    }

    function deploy(bytes32 appBindingId, bytes32 budlumOwner) external returns (address account) {
        if (appBindingId == bytes32(0) || budlumOwner == bytes32(0)) {
            revert InvalidAccountParams();
        }
        address predicted = accountAddress(appBindingId, budlumOwner);
        if (predicted.code.length != 0) {
            revert AccountAlreadyDeployed(predicted);
        }
        bytes32 salt = keccak256(abi.encode(appBindingId, budlumOwner));
        account = address(new BudlumRemoteAccount{salt: salt}(finality, appBindingId, budlumOwner));
        emit AccountDeployed(budlumOwner, appBindingId, account);
    }
}
