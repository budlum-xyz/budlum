// SPDX-License-Identifier: LicenseRef-PolyForm-Shield-1.0.0
// EIP-2537/Cancun+ target chains support EIP-3855 PUSH0 natively.
// aderyn-fp-next-line(push-zero-opcode)
pragma solidity 0.8.26;

/// @title BudlumLms
/// @notice RFC 8554 LMS signature verification, `LMOTS_SHA256_N32_W4` with
///         `LMS_SHA256_M32_H5`, `H10` or `H15`: the scheme the Budlum work
///         lane (lane B) signs with, verified the way `budlum_bpqs::lms::verify`
///         does. Every hash is one call to the SHA-256 precompile; the
///         Winternitz chains run over one reused scratch buffer, so the
///         memory a transaction expands stays flat however many signatures it
///         checks.
library BudlumLms {
    uint256 internal constant N = 32;
    uint256 internal constant P = 67;
    uint32 internal constant LMOTS_SHA256_N32_W4 = 3;
    uint256 internal constant PUBLIC_KEY_LEN = 56;
    /// `q | ots type | C | y[P]` before the LMS type.
    uint256 internal constant OTS_END = 8 + N + P * N;
    /// The signature length without the authentication path.
    uint256 internal constant SIG_FIXED = OTS_END + 4;

    bytes2 private constant D_MESG = 0x8181;
    bytes2 private constant D_LEAF = 0x8282;
    bytes2 private constant D_INTR = 0x8383;

    uint256 private constant MSG_DIGITS = 64;
    uint256 private constant MAX_DIGIT = 15;
    uint256 private constant CHAIN_INPUT_LEN = 55;
    uint256 private constant CHAIN_TMP_AT = 23;
    uint256 private constant KC_HEADER_LEN = 22;

    /// The tree height of an `LMS_SHA256_M32_H*` type code, 0 when unknown.
    function height(uint32 lmsType) internal pure returns (uint256) {
        if (lmsType == 5) return 5;
        if (lmsType == 6) return 10;
        if (lmsType == 7) return 15;
        return 0;
    }

    /// Whether `sig` is an LMS signature of `message` under `pk` (the 56-byte
    /// RFC 8554 public key).
    function verify(bytes calldata pk, bytes memory message, bytes calldata sig) internal view returns (bool) {
        if (pk.length != PUBLIC_KEY_LEN) return false;
        uint32 lmsType = uint32(bytes4(pk[0:4]));
        if (uint32(bytes4(pk[4:8])) != LMOTS_SHA256_N32_W4) return false;
        uint256 h = height(lmsType);
        if (h == 0 || sig.length != SIG_FIXED + h * N) return false;
        uint32 q = uint32(bytes4(sig[0:4]));
        if (uint32(bytes4(sig[4:8])) != LMOTS_SHA256_N32_W4) return false;
        if (uint256(q) >= (uint256(1) << h)) return false;
        if (uint32(bytes4(sig[OTS_END:SIG_FIXED])) != lmsType) return false;
        bytes16 id = bytes16(pk[8:24]);
        bytes32 qHash = sha256(abi.encodePacked(id, q, D_MESG, bytes32(sig[8:8 + N]), message));
        bytes32 kc = _otsPublic(id, q, qHash, sig[8 + N:OTS_END]);
        return _climb(id, q, h, kc, sig[SIG_FIXED:]) == bytes32(pk[24:56]);
    }

    function _nibble(bytes32 value, uint256 i) private pure returns (uint256) {
        uint8 b = uint8(value[i / 2]);
        return i % 2 == 0 ? b >> 4 : b & 0x0f;
    }

    /// The candidate OTS public key hash `Kc` from the `P` chain values.
    function _otsPublic(bytes16 id, uint32 q, bytes32 qHash, bytes calldata ys) private view returns (bytes32) {
        uint256 sum;
        for (uint256 i = 0; i < MSG_DIGITS; i++) {
            sum += MAX_DIGIT - _nibble(qHash, i);
        }
        uint256 cksm = (sum << 4) & 0xffff;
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
            uint256 digit = i < MSG_DIGITS ? _nibble(qHash, i) : (cksm >> (12 - 4 * (i - MSG_DIGITS))) & 0x0f;
            assembly ("memory-safe") {
                let b := add(buf, 32)
                mstore8(add(b, 20), shr(8, i))
                mstore8(add(b, 21), and(i, 0xff))
                calldatacopy(add(b, 23), add(ys.offset, mul(i, 32)), 32)
                for { let j := digit } lt(j, 15) { j := add(j, 1) } {
                    mstore8(add(b, 22), j)
                    if iszero(staticcall(gas(), 0x02, b, 55, add(b, 23), 32)) { revert(0, 0) }
                }
                mstore(add(add(acc, 32), add(22, mul(i, 32))), mload(add(b, 23)))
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
