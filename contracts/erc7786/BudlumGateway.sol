// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
// EIP-2537/Cancun+ target chains support EIP-3855 PUSH0 natively.
// aderyn-fp-next-line(push-zero-opcode)
pragma solidity 0.8.26;

import {IBudlumFinality} from "../external-domain/BudlumFinalityVerifier.sol";
import {BudlumHash} from "../lib/BudlumHash.sol";
import {BudlumOutboundEmitter} from "../lib/BudlumOutbound.sol";
import {BudlumStateReader} from "../lib/BudlumStateReader.sol";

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

/// @notice ERC-7786 destination side: what the gateway calls.
interface IERC7786Recipient {
    function receiveMessage(bytes32 receiveId, bytes calldata sender, bytes calldata payload)
        external
        payable
        returns (bytes4);
}

/// @notice A hub message as `deliver` reads it, with its inclusion proof.
struct HubMessage {
    uint64 height;
    bytes32 messageId;
    uint32 destDomainId;
    uint64 nonce;
    bytes sender;
    address recipient;
    bytes payload;
    uint256 index;
    bytes32[] siblings;
}

/// @title BudlumGateway
/// @notice Budlum hub messaging behind the ERC-7786 interface.
///
/// Outgoing: `sendMessage` emits the standard `MessageSent` log and the one
/// log shape Budlum reads (`BudlumOutbound`); the hub takes the message in
/// as an event of this chain's domain, under this chain's own finality.
///
/// Incoming: `deliver` checks the hub message against a checkpoint the
/// Budlum finality verifier holds (both LDF lanes), then calls the
/// recipient once. The gateway holds no value, has no owner, no upgrade
/// path and no pause switch: what it accepts is decided by the verifier.
///
/// Addresses are ERC-7930 interoperable addresses.
contract BudlumGateway is IERC7786GatewaySource, BudlumOutboundEmitter {
    error ZeroVerifier();
    error ZeroDomain();
    error ValueNotCarried();
    error AlreadyDelivered(bytes32 messageId);
    error NotForThisDomain(uint32 destDomainId);
    error NotProven(bytes32 messageId);
    error RecipientRefused(bytes32 messageId);

    /// The hub's domain id.
    uint32 public constant HUB_DOMAIN = 0;
    uint256 private constant SELECTOR_LEN = 4;

    /// The verifier that holds Budlum checkpoints on this chain.
    IBudlumFinality public immutable finality;
    /// This chain's domain id at the hub.
    uint32 public immutable localDomainId;
    /// The next outgoing sequence.
    uint256 public nextSequence;
    /// Hub messages already delivered.
    mapping(bytes32 messageId => bool delivered) public delivered;

    event MessageDelivered(bytes32 indexed messageId, address indexed recipient);

    constructor(IBudlumFinality finality_, uint32 localDomainId_) {
        if (address(finality_) == address(0)) revert ZeroVerifier();
        if (localDomainId_ == 0) revert ZeroDomain();
        finality = finality_;
        localDomainId = localDomainId_;
    }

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

    /// Deliver a hub message to its recipient, proven at a final checkpoint.
    function deliver(HubMessage calldata m) external {
        if (delivered[m.messageId]) revert AlreadyDelivered(m.messageId);
        if (m.destDomainId != localDomainId) revert NotForThisDomain(m.destDomainId);
        if (!_proven(m)) revert NotProven(m.messageId);
        delivered[m.messageId] = true;
        emit MessageDelivered(m.messageId, m.recipient);
        bytes4 answer = IERC7786Recipient(m.recipient).receiveMessage(m.messageId, m.sender, m.payload);
        if (answer != IERC7786Recipient.receiveMessage.selector) revert RecipientRefused(m.messageId);
    }

    function _proven(HubMessage calldata m) private view returns (bool) {
        bytes32 hash = payloadHash(m.sender, abi.encodePacked(m.recipient), m.payload);
        return BudlumStateReader.verifyCrossDomainMessage(
            finality, m.height, m.messageId, HUB_DOMAIN, m.destDomainId, m.nonce, hash, m.index, m.siblings
        );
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
