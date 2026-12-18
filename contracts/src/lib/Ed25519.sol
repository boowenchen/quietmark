// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {p, n, a, d, gx, gy, sqrtm1} from "./scl/src/fields/SCL_wei25519.sol";
import {SCL_EIP6565} from "./scl/src/lib/libSCL_EIP6565.sol";
import {SCL_sha512} from "./scl/src/hash/SCL_sha512.sol";
import {ecGenMulmuladdB4W_core} from "./scl/src/elliptic/SCL_mulmuladdX_fullgenW.sol";

/// @title Ed25519 (RFC 8032, pure Ed25519) verification with strict encodings
/// @notice Arithmetic engine, SHA-512, curve constants and the Weierstrass to Edwards mapping are the
///         vendored Smooth Crypto Lib (src/lib/scl, MIT, unmodified). This file adds strict decoding:
///         - S is read little endian and must satisfy 0 < S < L;
///         - R must be canonical (y < p) and must not be one of the 8 small-order points;
///         - A must be canonical (y < p), decode to a curve point, not have small order, and lie in the
///           prime-order subgroup ([L]A = O); x = 0 with the sign bit set cannot occur after these checks;
///         - the group equation is the cofactorless R == [S]B - [k]A, compared as canonical encodings.
///         The accepted set is a subset of RFC 8032 section 5.1.7: it additionally rejects S = 0 and
///         R = identity, which an honest signer produces with probability about 2^-252.
library Ed25519 {
    uint256 private constant MASK255 = (1 << 255) - 1;
    /// y coordinates of the order-8 points (the other small-order points have y = 0, 1 or p - 1)
    uint256 private constant Y_ORDER8_A = 0x05fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826;
    uint256 private constant Y_ORDER8_B = 0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7;
    uint256 private constant P_MINUS_5_DIV_8 = (p - 5) / 8;

    /// @notice Full verification: decodes the public key, then verifies. Signature is R || S (64 bytes).
    function verify(bytes32 publicKey, bytes memory signature, bytes memory message) internal view returns (bool) {
        if (signature.length != 64) return false;
        (bool ok, uint256 wx, uint256 wy) = decodePublicKey(publicKey);
        if (!ok) return false;
        bytes32 r;
        bytes32 s;
        assembly ("memory-safe") {
            r := mload(add(signature, 0x20))
            s := mload(add(signature, 0x40))
        }
        return verifyPrepared(publicKey, wx, wy, r, s, message);
    }

    /// @notice Verification with a public key already accepted by decodePublicKey (wx, wy = its
    ///         Weierstrass image). The caller must pass the same publicKey that produced (wx, wy).
    function verifyPrepared(bytes32 publicKey, uint256 wx, uint256 wy, bytes32 r, bytes32 s, bytes memory message)
        internal
        view
        returns (bool)
    {
        uint256 sv = SCL_sha512.Swap256(uint256(s));
        if (sv == 0 || sv >= n) return false;
        uint256 ry = SCL_sha512.Swap256(uint256(r));
        if ((ry & MASK255) >= p || isSmallOrderY(ry & MASK255)) return false;
        uint256 k = SCL_EIP6565.SHA512_modq(abi.encodePacked(r, publicKey, message));
        uint256[6] memory q = [wx, wy, p, a, gx, gy];
        // [S]B + [L - k]A = [S]B - [k]A for A in the prime-order subgroup
        uint256 rc = SCL_EIP6565.ecMulmuladd_edCompress(q, sv, k == 0 ? 0 : n - k);
        return SCL_sha512.Swap256(rc) == uint256(r);
    }

    /// @notice Strict RFC 8032 section 5.1.3 decoding plus small-order and subgroup checks.
    /// @return ok true if the key is acceptable
    /// @return wx x of the key on the short Weierstrass model used by the engine
    /// @return wy y of the key on the short Weierstrass model used by the engine
    function decodePublicKey(bytes32 publicKey) internal view returns (bool ok, uint256 wx, uint256 wy) {
        uint256 v = SCL_sha512.Swap256(uint256(publicKey));
        uint256 y = v & MASK255;
        uint256 sign = v >> 255;
        if (y >= p || isSmallOrderY(y)) return (false, 0, 0);
        uint256 y2 = mulmod(y, y, p);
        uint256 u = addmod(y2, p - 1, p); // y^2 - 1, non-zero since y != 1, p - 1
        uint256 w = addmod(mulmod(d, y2, p), 1, p); // d y^2 + 1, non-zero since -1/d is not a square
        uint256 w3 = mulmod(mulmod(w, w, p), w, p);
        uint256 w7 = mulmod(mulmod(w3, w3, p), w, p);
        uint256 x = mulmod(mulmod(u, w3, p), expmod(mulmod(u, w7, p), P_MINUS_5_DIV_8, p), p);
        uint256 wx2 = mulmod(w, mulmod(x, x, p), p);
        if (wx2 != u) {
            if (wx2 != p - u) return (false, 0, 0); // not on the curve
            x = mulmod(x, sqrtm1, p);
        }
        // x != 0 here (x = 0 only for y = 1 or p - 1), so the sign bit always selects a valid root
        if ((x & 1) != sign) x = p - x;
        (wx, wy) = SCL_EIP6565.Edwards2WeierStrass(x, y);
        // prime-order subgroup: [L]A must be the point at infinity (ZZ = 0).
        // Compute [L]A via the scalar_v = 0 branch (table {2A, 3A} only, zero G cross-terms)
        // so mixed-order keys whose small multiples collide with +/-G (e.g. [2^-1 mod L]G + T_2)
        // cannot trigger joint-table degeneracy and falsely return zz == 0.
        uint256[6] memory qOnly = [gx, gy, p, a, wx, wy];
        (,, uint256 zz,) = ecGenMulmuladdB4W_core(qOnly, n, 0);
        if (zz != 0) return (false, 0, 0);
        return (true, wx, wy);
    }

    /// @notice y (already reduced below p) of one of the 8 points of order 1, 2, 4 or 8
    function isSmallOrderY(uint256 y) internal pure returns (bool) {
        return y == 0 || y == 1 || y == p - 1 || y == Y_ORDER8_A || y == Y_ORDER8_B;
    }

    function expmod(uint256 b, uint256 e, uint256 m) private view returns (uint256 r) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, 0x20)
            mstore(add(ptr, 0x20), 0x20)
            mstore(add(ptr, 0x40), 0x20)
            mstore(add(ptr, 0x60), b)
            mstore(add(ptr, 0x80), e)
            mstore(add(ptr, 0xa0), m)
            if iszero(staticcall(gas(), 0x05, ptr, 0xc0, ptr, 0x20)) { revert(0, 0) }
            r := mload(ptr)
        }
    }
}
