// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
pragma solidity ^0.8.24;

/// @title BudlumHeirLog
/// @notice The heir's ledger of one-lane mode (signature directive,
///         section 10): an append-only, counted log Budlum reads through a
///         storage proof of `count` (slot 0) and `acc` (slot 1) against the
///         heir's finalized state root, and replays entry by entry from the
///         `Entry` events.
///
///         `acc` chains every entry: `acc' = keccak256(acc ‖ keccak256(data))`.
///         An entry left out or altered breaks the chain, so a relayer can
///         neither skip nor reorder what was written.
///
///         Anyone may write; what an entry means is decided by the chain that
///         reads it (an anchor, an alive mark, a door transaction, or void).
///         A write burns `BURN_GAS * block.basefee` wei: the value stays here
///         for good, since the contract has no owner, no upgrade path and no
///         way to withdraw.
/// @dev    Storage layout is part of the protocol: `count` alone in slot 0,
///         `acc` in slot 1. Do not add state variables before them.
contract BudlumHeirLog {
    /// @notice Entries written.
    uint64 public count;
    /// @notice The digest chain over them.
    bytes32 public acc;

    /// @notice The largest entry.
    uint256 public constant MAX_ENTRY_BYTES = 120_000;
    /// @notice The gas a write burns, priced at the block's base fee.
    uint256 public constant BURN_GAS = 2_000_000;

    /// @notice One entry: its position, the digest chain after it, and its bytes.
    event Entry(uint64 indexed sequence, bytes32 acc, bytes data);

    error Oversize(uint256 length);
    error Underpaid(uint256 paid, uint256 needed);

    /// @notice Append `data` to the ledger.
    function write(bytes calldata data) external payable returns (uint64 sequence, bytes32 next) {
        if (data.length > MAX_ENTRY_BYTES) revert Oversize(data.length);
        uint256 needed = BURN_GAS * block.basefee;
        if (msg.value < needed) revert Underpaid(msg.value, needed);
        next = keccak256(abi.encodePacked(acc, keccak256(data)));
        sequence = count + 1;
        acc = next;
        count = sequence;
        emit Entry(sequence, next, data);
    }
}
