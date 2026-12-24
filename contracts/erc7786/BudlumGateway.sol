// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
// EIP-2537/Cancun+ target chains support EIP-3855 PUSH0 natively.
// aderyn-fp-next-line(push-zero-opcode)
pragma solidity 0.8.26;

import {BudlumHash} from "../lib/BudlumHash.sol";
import {BudlumOutboundEmitter} from "../lib/BudlumOutbound.sol";

/// @notice ERC-7786 source side: a contract asks the gateway to send.
interface IERC7786GatewaySource {
    event MessageSent(
        bytes32 indexed sendId, bytes sender, bytes recipient, bytes payload, uint256 value, bytes[] attributes
    );

    error UnsupportedAttribute(bytes4 selector);

    function supportsAttribute(bytes4 selector) external view returns (bool);

    function sendMessage(bytes calldata recipient, bytes calldata payload, bytes[] calldata attributes)
        external
        payable
        returns (bytes32 sendId);
}

/// @title BudlumGateway
/// @notice Budlum hub messaging behind the ERC-7786 source interface.
///
/// `sendMessage` emits the standard `MessageSent` log and the one log shape
/// Budlum reads (`BudlumOutbound`); the hub takes the message in as an event
/// of this chain's domain, under this chain's own finality.
///
/// The gateway takes no hub message in. The hub settles a message to an
/// external chain by the inbox slot its receiver writes, up to a deadline
/// (`src/settlement/outbox.rs`), and no receiver of that kind exists here yet:
/// this contract has no `receiveMessage` side to be mistaken for one.
///
/// It holds no value, has no owner, no upgrade path and no pause switch.
/// Addresses are ERC-7930 interoperable addresses.
contract BudlumGateway is IERC7786GatewaySource, BudlumOutboundEmitter {
    error ValueNotCarried();

    uint256 private constant SELECTOR_LEN = 4;

    /// The next outgoing sequence.
    uint256 public nextSequence;

    /// No attribute is supported: a message is a payload and a recipient.
    function supportsAttribute(bytes4) external pure returns (bool) {
        return false;
    }

    // The ERC-7786 ABI is payable, but this implementation rejects every
    // nonzero value below; ordinary calls therefore cannot leave Ether here.
    // aderyn-fp-next-line(contract-locks-ether)
    function sendMessage(bytes calldata recipient, bytes calldata payload, bytes[] calldata attributes)
        external
        payable
        returns (bytes32 sendId)
    {
        if (attributes.length != 0) {
            revert UnsupportedAttribute(attributes[0].length >= SELECTOR_LEN ? bytes4(attributes[0][:SELECTOR_LEN]) : bytes4(0));
        }
        // No custody: the gateway never holds value for a message.
        if (msg.value != 0) revert ValueNotCarried();
        uint256 sequence = nextSequence;
        nextSequence = sequence + 1;
        bytes memory sender = interopAddress(msg.sender);
        sendId = keccak256(abi.encode(block.chainid, address(this), sequence));
        emit MessageSent(sendId, sender, recipient, payload, 0, attributes);
        _emitOutbound("erc7786", keccak256(recipient), sendId, payloadHash(sender, recipient, payload));
    }

    /// The payload hash the hub registers for one message:
    /// `H("BDLM_ERC7786_PAYLOAD_V1", sender, recipient, payload)`.
    function payloadHash(bytes memory sender, bytes memory recipient, bytes calldata payload)
        public
        pure
        returns (bytes32)
    {
        bytes[] memory fields = new bytes[](4);
        fields[0] = "BDLM_ERC7786_PAYLOAD_V1";
        fields[1] = sender;
        fields[2] = recipient;
        fields[3] = payload;
        return BudlumHash.hashFields(fields);
    }

    /// The ERC-7930 address of `account` on this chain: version 1, chain
    /// type eip155, the chain id's minimal big-endian bytes, the address.
    function interopAddress(address account) public view returns (bytes memory) {
        uint256 id = block.chainid;
        uint256 length = 0;
        for (uint256 v = id; v != 0; v >>= 8) {
            length++;
        }
        if (length == 0) length = 1;
        bytes memory chainRef = new bytes(length);
        for (uint256 i = 0; i < length; i++) {
            chainRef[length - 1 - i] = bytes1(uint8(id >> (8 * i)));
        }
        return bytes.concat(hex"00010000", bytes1(uint8(length)), chainRef, hex"14", bytes20(account));
    }
}
