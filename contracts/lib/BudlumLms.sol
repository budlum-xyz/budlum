// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
// EIP-2537/Cancun+ target chains support EIP-3855 PUSH0 natively.
// aderyn-fp-next-line(push-zero-opcode)
pragma solidity 0.8.26;

/// @title BudlumLms
/// @notice RFC 8554 LMS signature verification, `LMOTS_SHA256_N32_W8` with
///         `LMS_SHA256_M32_H5`, `H10`, `H15` or `H20`: the scheme the Budlum
///         work lane (lane B) signs with (`LMS_SHA256_W8`, height 20 on a
///         public network), verified the way `budlum_budl::lms::verify` does.
///         Every hash is one call to the SHA-256 precompile; the Winternitz
///         chains run over one reused scratch buffer, so the memory a
///         transaction expands stays flat however many signatures it checks.
library BudlumLms {
    uint256 internal constant N = 32;
    uint256 internal constant P = 34;
    uint32 internal constant LMOTS_SHA256_N32_W8 = 4;
    uint256 internal constant PUBLIC_KEY_LEN = 56;
    /// `q | ots type | C | y[P]` before the LMS type.
    uint256 internal constant OTS_END = 8 + N + P * N;
    /// The signature length without the authentication path.
    uint256 internal constant SIG_FIXED = OTS_END + 4;

    bytes2 private constant D_MESG = 0x8181;
    bytes2 private constant D_LEAF = 0x8282;
    bytes2 private constant D_INTR = 0x8383;

    /// Message digits of `W8`: one per byte of the 32-byte digest.
    uint256 private constant MSG_DIGITS = 32;
    uint256 private constant MAX_DIGIT = 255;
    uint256 private constant CHAIN_INPUT_LEN = 55;
    uint256 private constant KC_HEADER_LEN = 22;

    /// The LMS types `H5` to `H20` are 5 to 8; the tree height is five times
    /// the distance from 4.
    uint32 private constant LMS_TYPE_H5 = 5;
    uint32 private constant LMS_TYPE_H20 = 8;

    /// Whether `sig` is an LMS signature of `message` under `pk` (the 56-byte
    /// RFC 8554 public key) with leaf `leaf`.
    function verify(bytes calldata pk, uint256 leaf, bytes memory message, bytes calldata sig)
        internal
        view
        returns (bool)
    {
        if (pk.length != PUBLIC_KEY_LEN) return false;
        uint32 lmsType = uint32(bytes4(pk[0:4]));
        if (uint32(bytes4(pk[4:8])) != LMOTS_SHA256_N32_W8) return false;
        if (lmsType < LMS_TYPE_H5 || lmsType > LMS_TYPE_H20) return false;
        uint256 h = 5 * uint256(lmsType - (LMS_TYPE_H5 - 1));
        if (sig.length != SIG_FIXED + h * N) return false;
        uint32 q = uint32(bytes4(sig[0:4]));
        if (uint256(q) != leaf || leaf >= (uint256(1) << h)) return false;
        if (uint32(bytes4(sig[4:8])) != LMOTS_SHA256_N32_W8) return false;
        if (uint32(bytes4(sig[OTS_END:SIG_FIXED])) != lmsType) return false;
        bytes16 id = bytes16(pk[8:24]);
        bytes32 qHash = sha256(abi.encodePacked(id, q, D_MESG, bytes32(sig[8:8 + N]), message));
        bytes32 kc = _otsPublic(id, q, qHash, sig[8 + N:OTS_END]);
        return _climb(id, q, h, kc, sig[SIG_FIXED:]) == bytes32(pk[24:56]);
    }

    /// The candidate OTS public key hash `Kc` from the `P` chain values.
    function _otsPublic(bytes16 id, uint32 q, bytes32 qHash, bytes calldata ys) private view returns (bytes32) {
        uint256 cksm;
        for (uint256 i = 0; i < MSG_DIGITS; i++) {
            cksm += MAX_DIGIT - uint8(qHash[i]);
        }
        bytes memory acc = new bytes(KC_HEADER_LEN + P * N);
        bytes memory buf = new bytes(CHAIN_INPUT_LEN);
        assembly ("memory-safe") {
            let a := add(acc, 32)
            mstore(a, id)
            mstore(add(a, 16), shl(224, q))
            // D_PBLC = 0x8080
            mstore8(add(a, 20), 0x80)
            mstore8(add(a, 21), 0x80)
            let b := add(buf, 32)
            mstore(b, id)
            mstore(add(b, 16), shl(224, q))
        }
        for (uint256 i = 0; i < P; i++) {
            uint256 digit = i < MSG_DIGITS ? uint8(qHash[i]) : (cksm >> (8 * (P - 1 - i))) & MAX_DIGIT;
            assembly ("memory-safe") {
                let b := add(buf, 32)
                let value := add(b, 23)
                let step := add(b, 22)
                mstore8(add(b, 20), shr(8, i))
                mstore8(add(b, 21), and(i, 0xff))
                calldatacopy(value, add(ys.offset, mul(i, 32)), 32)
                for { let j := digit } lt(j, 255) { j := add(j, 1) } {
                    mstore8(step, j)
                    if iszero(staticcall(gas(), 0x02, b, 55, value, 32)) { revert(0, 0) }
                }
                mstore(add(add(acc, 32), add(22, mul(i, 32))), mload(value))
            }
        }
        return sha256(acc);
    }

    /// Climb the authentication path from leaf `q` to the root.
    function _climb(bytes16 id, uint32 q, uint256 h, bytes32 kc, bytes calldata path)
        private
        pure
        returns (bytes32 node)
    {
        uint256 r = (uint256(1) << h) + q;
        node = sha256(abi.encodePacked(id, uint32(r), D_LEAF, kc));
        for (uint256 level = 0; level < h; level++) {
            bytes32 sibling = bytes32(path[level * N:(level + 1) * N]);
            node = r & 1 == 1
                ? sha256(abi.encodePacked(id, uint32(r >> 1), D_INTR, sibling, node))
                : sha256(abi.encodePacked(id, uint32(r >> 1), D_INTR, node, sibling));
            r >>= 1;
        }
    }
}
