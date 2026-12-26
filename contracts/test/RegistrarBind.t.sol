// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
pragma solidity ^0.8.24;

import {Harness} from "./Harness.sol";
import {AllocationManagerStub} from "./SharedSecurity.t.sol";
import {BudlumRegistrar} from "../shared_security/BudlumRegistrar.sol";
import {BudlumSlasher, DoubleVote} from "../shared_security/BudlumSlasher.sol";

/// The real `bind`, on the profile that has the EIP-2537 precompiles.
///
/// Budlum sees only the registrar's event, never the binding signature. The
/// validator's public key is public, so the signature demanded here is all
/// that keeps a stranger from reporting allocations under that key.
contract RegistrarBindTest is Harness {
    /// The G2 generator (x.c0, x.c1, y.c0, y.c1): the public key of the
    /// secret key 1, whose signature of a message is its hash to G1.
    bytes internal constant KEY =
        hex"00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be";
    bytes internal constant COMPRESSED_KEY =
        hex"93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8";
    bytes internal constant MODULUS =
        hex"1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab";
    bytes internal constant SUITE = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_";

    address internal constant OPERATOR = address(0xA11CE);
    address internal constant STRANGER = address(0xBAD);
    bytes32 internal constant VALIDATOR = bytes32(uint256(2));

    AllocationManagerStub internal manager;
    BudlumRegistrar internal registrar;

    function setUp() public {
        manager = new AllocationManagerStub();
        manager.setMember(OPERATOR, 32 ether);
        manager.setMember(STRANGER, 32 ether);
        address[] memory strategies = new address[](1);
        strategies[0] = address(0x5);
        registrar = new BudlumRegistrar(manager, 1, strategies, 45_261, keccak256(KEY), 1e17);
    }

    function _call(address precompile, bytes memory input) internal view returns (bytes memory out) {
        bool ok;
        (ok, out) = precompile.staticcall(input);
        require(ok, "precompile");
    }

    function _toG1(bytes32 high, bytes32 low) internal view returns (bytes memory) {
        bytes memory reduced = _call(
            address(0x05),
            bytes.concat(bytes32(uint256(64)), bytes32(uint256(1)), bytes32(uint256(48)), high, low, hex"01", MODULUS)
        );
        return _call(address(0x10), bytes.concat(bytes16(0), reduced));
    }

    /// The negated signature of `message` under the secret key 1.
    function _negSignature(bytes memory message) internal view returns (bytes memory point) {
        bytes memory dst = bytes.concat(SUITE, bytes1(uint8(SUITE.length)));
        bytes32 b0 = sha256(bytes.concat(new bytes(64), message, hex"008000", dst));
        bytes32[4] memory b;
        b[0] = sha256(bytes.concat(b0, hex"01", dst));
        for (uint8 i = 1; i < 4; i++) {
            b[i] = sha256(bytes.concat(b0 ^ b[i - 1], bytes1(i + 1), dst));
        }
        point = _call(address(0x0b), bytes.concat(_toG1(b[0], b[1]), _toG1(b[2], b[3])));
        // y becomes p - y.
        uint256 borrow = 0;
        for (uint256 i = 48; i > 0; i--) {
            uint256 y = uint256(uint8(point[79 + i])) + borrow;
            uint256 p = uint8(MODULUS[i - 1]);
            borrow = p < y ? 1 : 0;
            point[79 + i] = bytes1(uint8(p + borrow * 256 - y));
        }
    }

    function _bind(address operator, bytes32 validator, bytes memory negSignature) internal {
        vm.prank(operator);
        registrar.bind(validator, COMPRESSED_KEY, KEY, negSignature, KEY);
    }

    function test_prague_only_the_holder_of_a_key_binds_it() public {
        bytes memory owners = _negSignature(registrar.bindingMessage(OPERATOR, VALIDATOR));
        _bind(OPERATOR, VALIDATOR, owners);
        assertEq(
            keccak256(registrar.compressedKeyOf(VALIDATOR, OPERATOR)), keccak256(COMPRESSED_KEY), "the holder binds"
        );
        assertEq(registrar.reportAllocation(OPERATOR), 32e9, "and reports");

        // The owner's signature is public once it is on chain. It names its
        // operator and its validator, so nobody else binds with it.
        vm.expectPartialRevert(BudlumRegistrar.BindingSignatureInvalid.selector);
        _bind(STRANGER, VALIDATOR, owners);
        vm.expectPartialRevert(BudlumRegistrar.BindingSignatureInvalid.selector);
        _bind(OPERATOR, bytes32(uint256(3)), owners);
        assertEq(registrar.compressedKeyOf(VALIDATOR, STRANGER).length, 0, "no claim is left");
        vm.expectPartialRevert(BudlumRegistrar.NotBound.selector);
        registrar.reportAllocation(STRANGER);
    }

    function test_prague_a_signature_of_another_key_does_not_bind() public {
        bytes memory negOfOne = _negSignature(registrar.bindingMessage(STRANGER, VALIDATOR));
        // Twice the signature of the key 1 is the signature of the key 2.
        bytes memory negOfTwo = _call(address(0x0b), bytes.concat(negOfOne, negOfOne));
        vm.expectPartialRevert(BudlumRegistrar.BindingSignatureInvalid.selector);
        _bind(STRANGER, VALIDATOR, negOfTwo);
    }

    function _doubleVote(BudlumSlasher slasher, address operator) internal view returns (DoubleVote memory) {
        return DoubleVote({
            budlumValidator: VALIDATOR,
            operator: operator,
            epoch: 3,
            height: 40,
            hashA: "ab",
            negSigA: _negSignature(slasher.checkpointSigningMessage(3, 40, "ab")),
            hashB: "cd",
            negSigB: _negSignature(slasher.checkpointSigningMessage(3, 40, "cd"))
        });
    }

    /// The whole path of a real double vote: it slashes the operator that
    /// bound the key, once, also after the operator moved away.
    function test_prague_a_double_vote_slashes_the_operator_once() public {
        BudlumSlasher slasher = registrar.slasher();
        _bind(OPERATOR, VALIDATOR, _negSignature(registrar.bindingMessage(OPERATOR, VALIDATOR)));
        bytes32 next = bytes32(uint256(3));
        _bind(OPERATOR, next, _negSignature(registrar.bindingMessage(OPERATOR, next)));

        // Votes over two heights are no offence.
        DoubleVote memory honest = _doubleVote(slasher, OPERATOR);
        honest.negSigB = _negSignature(slasher.checkpointSigningMessage(3, 41, "cd"));
        vm.expectPartialRevert(BudlumSlasher.SignatureInvalid.selector);
        slasher.slashDoubleVote(honest, KEY, KEY);
        // Nor does the evidence reach an operator that never held the key.
        DoubleVote memory misnamed = _doubleVote(slasher, STRANGER);
        vm.expectPartialRevert(BudlumSlasher.NotBound.selector);
        slasher.slashDoubleVote(misnamed, KEY, KEY);
        assertTrue(manager.lastSlashed() == address(0), "nobody slashed yet");

        DoubleVote memory vote = _doubleVote(slasher, OPERATOR);
        slasher.slashDoubleVote(vote, KEY, KEY);
        assertTrue(manager.lastSlashed() == OPERATOR, "the operator is slashed");

        // The same offence under the other validator, or with its two halves
        // exchanged, is the same offence.
        vote.budlumValidator = next;
        (vote.hashA, vote.hashB) = (vote.hashB, vote.hashA);
        (vote.negSigA, vote.negSigB) = (vote.negSigB, vote.negSigA);
        vm.expectPartialRevert(BudlumSlasher.AlreadySlashed.selector);
        slasher.slashDoubleVote(vote, KEY, KEY);
    }
}
