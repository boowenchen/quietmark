// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @title Byte-exact rebuild of the checkpoint witness response message
/// @notice message = "naa-checkpoint-witness/v1/response\n" || payload, with
///         payload = {"nonce":"<hex64>","checkpoint":"<origin>\n<size>\n<base64(root)>\n"}
///         where each \n inside the JSON string is the two bytes 0x5c 0x6e, <hex64> is lowercase hex,
///         <size> is decimal without leading zeros, and base64 is standard with padding (44 chars).
///         The origin must be 1..64 bytes of printable ASCII without '"' or '\' (see `isValidOrigin`), so it
///         needs no JSON escaping. Nothing here parses caller-supplied JSON.
library WitnessPayload {
    /// fixed part of the message: 35 (prefix) + 10 + 64 + 16 + 2 + 2 + 44 + 4 bytes
    uint256 internal constant FIXED_LENGTH = 177;

    /// @notice the message for (origin, nonce, size, root); `originBytes` must satisfy `isValidOrigin`
    function message(bytes memory originBytes, bytes32 nonce, uint64 size, bytes32 root)
        internal
        pure
        returns (bytes memory out)
    {
        uint256 olen = originBytes.length;
        assembly ("memory-safe") {
            function b64(i, t0, t1) -> c {
                switch lt(i, 32)
                case 1 { c := byte(i, t0) }
                default { c := byte(sub(i, 32), t1) }
            }
            out := mload(0x40)
            let p := add(out, 0x20)
            // "naa-checkpoint-witness/v1/response\n" then {"nonce":"
            mstore(p, "naa-checkpoint-witness/v1/respon")
            mstore(add(p, 32), "se\n{\"nonce\":\"")
            p := add(p, 45)
            // nonce, 64 lowercase hex digits
            let hexd := "0123456789abcdef"
            for { let i := 0 } lt(i, 32) { i := add(i, 1) } {
                let b := byte(i, nonce)
                mstore8(add(p, shl(1, i)), byte(shr(4, b), hexd))
                mstore8(add(p, add(shl(1, i), 1)), byte(and(b, 15), hexd))
            }
            p := add(p, 64)
            mstore(p, "\",\"checkpoint\":\"")
            p := add(p, 16)
            // origin (at most 64 bytes)
            mstore(p, mload(add(originBytes, 0x20)))
            mstore(add(p, 32), mload(add(originBytes, 0x40)))
            p := add(p, olen)
            mstore(p, "\\n")
            p := add(p, 2)
            // size in decimal, digits collected most significant first in one word (at most 20)
            let w := 0
            let nd := 0
            let v := size
            for {} 1 {} {
                w := or(shr(8, w), shl(248, add(48, mod(v, 10))))
                nd := add(nd, 1)
                v := div(v, 10)
                if iszero(v) { break }
            }
            mstore(p, w)
            p := add(p, nd)
            mstore(p, "\\n")
            p := add(p, 2)
            // root, standard base64 with padding: 10 groups of 3 bytes, then 2 bytes and '='
            let t0 := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"
            let t1 := "ghijklmnopqrstuvwxyz0123456789+/"
            for { let g := 0 } lt(g, 10) { g := add(g, 1) } {
                let chunk := and(shr(sub(232, mul(24, g)), root), 0xffffff)
                let q := add(p, shl(2, g))
                mstore8(q, b64(and(shr(18, chunk), 63), t0, t1))
                mstore8(add(q, 1), b64(and(shr(12, chunk), 63), t0, t1))
                mstore8(add(q, 2), b64(and(shr(6, chunk), 63), t0, t1))
                mstore8(add(q, 3), b64(and(chunk, 63), t0, t1))
            }
            let last := shl(2, and(root, 0xffff)) // 16 data bits then two zero bits
            mstore8(add(p, 40), b64(and(shr(12, last), 63), t0, t1))
            mstore8(add(p, 41), b64(and(shr(6, last), 63), t0, t1))
            mstore8(add(p, 42), b64(and(last, 63), t0, t1))
            mstore8(add(p, 43), 0x3d) // '='
            p := add(p, 44)
            mstore(p, "\\n\"}")
            p := add(p, 4)
            mstore(out, sub(sub(p, out), 0x20))
            // allocate, including the tail of the last 32-byte store
            mstore(0x40, add(p, 0x20))
        }
    }

    /// @notice 1..64 bytes, each in 0x21..0x7e and not '"' (0x22) or '\' (0x5c)
    function isValidOrigin(bytes memory origin) internal pure returns (bool) {
        if (origin.length == 0 || origin.length > 64) return false;
        for (uint256 i = 0; i < origin.length; i++) {
            uint8 c = uint8(origin[i]);
            if (c < 0x21 || c > 0x7e || c == 0x22 || c == 0x5c) return false;
        }
        return true;
    }
}
