// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test, console2} from "forge-std/Test.sol";
import {Ed25519Harness} from "./harness/Ed25519Harness.sol";

contract Ed25519Test is Test {
    Ed25519Harness h;
    uint256 constant P = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed;
    uint256 constant L = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed;

    function setUp() public {
        h = new Ed25519Harness();
    }

    // ---------- helpers ----------
    function _le(uint256 x) internal pure returns (bytes32 r) {
        for (uint256 i = 0; i < 32; i++) {
            r |= bytes32(uint256(uint8(x >> (8 * i))) << (8 * (31 - i)));
        }
    }

    function _fromLe(bytes32 b) internal pure returns (uint256 x) {
        for (uint256 i = 0; i < 32; i++) {
            x |= uint256(uint8(b[i])) << (8 * i);
        }
    }

    function _split(bytes memory sig) internal pure returns (bytes32 r, bytes32 s) {
        assembly {
            r := mload(add(sig, 0x20))
            s := mload(add(sig, 0x40))
        }
    }

    function _live() internal view returns (bytes32 pk, bytes memory msg_, bytes memory sig) {
        string memory j = vm.readFile("../fixtures/sol/ed25519/live.json");
        pk = vm.parseJsonBytes32(j, ".pk");
        msg_ = vm.parseJsonBytes(j, ".msg");
        sig = vm.parseJsonBytes(j, ".sig");
    }

    // ---------- known answers ----------
    function test_rfc8032_vectors() public view {
        string memory j = vm.readFile("../fixtures/sol/ed25519/rfc8032.json");
        bytes32[] memory pk = vm.parseJsonBytes32Array(j, ".pk");
        bytes[] memory m = vm.parseJsonBytesArray(j, ".msg");
        bytes[] memory s = vm.parseJsonBytesArray(j, ".sig");
        assertEq(pk.length, 5);
        for (uint256 i = 0; i < pk.length; i++) {
            assertTrue(h.verify(pk[i], s[i], m[i]), "RFC 8032 vector rejected");
            bytes memory bad = bytes.concat(s[i]);
            bad[i] = bad[i] ^ 0x01;
            assertFalse(h.verify(pk[i], bad, m[i]), "RFC 8032 vector with a flipped bit accepted");
        }
    }

    function test_wycheproof_vectors() public view {
        string memory j = vm.readFile("../fixtures/sol/ed25519/wycheproof.json");
        uint256[] memory id = vm.parseJsonUintArray(j, ".tcId");
        bytes32[] memory pk = vm.parseJsonBytes32Array(j, ".pk");
        bytes[] memory m = vm.parseJsonBytesArray(j, ".msg");
        bytes[] memory s = vm.parseJsonBytesArray(j, ".sig");
        uint256[] memory e = vm.parseJsonUintArray(j, ".expect");
        assertEq(id.length, 210);
        uint256 accepted;
        uint256 mismatches;
        for (uint256 i = 0; i < id.length; i++) {
            bool got = h.verify(pk[i], s[i], m[i]);
            if (got != (e[i] == 1)) {
                console2.log("wycheproof tcId mismatch", id[i]);
                mismatches++;
            }
            if (got) accepted++;
        }
        assertEq(mismatches, 0, "wycheproof mismatches");
        assertEq(accepted, 117, "valid count");
    }

    function test_differential_vs_openssl() public view {
        string memory j = vm.readFile("../fixtures/sol/ed25519/differential.json");
        bytes32[] memory pk = vm.parseJsonBytes32Array(j, ".pk");
        bytes[] memory m = vm.parseJsonBytesArray(j, ".msg");
        bytes[] memory s = vm.parseJsonBytesArray(j, ".sig");
        uint256[] memory e = vm.parseJsonUintArray(j, ".expect");
        assertEq(pk.length, 380);
        for (uint256 i = 0; i < pk.length; i++) {
            assertEq(h.verify(pk[i], s[i], m[i]), e[i] == 1, "differential mismatch");
        }
    }

    function test_live_witness_signature() public view {
        (bytes32 pk, bytes memory m, bytes memory sig) = _live();
        assertEq(m.length, 209);
        assertTrue(h.verify(pk, sig, m));
        for (uint256 i = 0; i < m.length; i += 13) {
            bytes memory bad = bytes.concat(m);
            bad[i] = bad[i] ^ 0x04;
            assertFalse(h.verify(pk, sig, bad));
        }
    }

    // ---------- strict-encoding cases ----------
    function test_rejects_S_not_below_L() public view {
        (bytes32 pk, bytes memory m, bytes memory sig) = _live();
        (bytes32 r, bytes32 s) = _split(sig);
        uint256 sv = _fromLe(s);
        assertFalse(h.verify(pk, abi.encodePacked(r, _le(sv + L)), m), "S + L accepted");
        assertFalse(h.verify(pk, abi.encodePacked(r, _le(L)), m), "S = L accepted");
        assertFalse(h.verify(pk, abi.encodePacked(r, _le(type(uint256).max)), m), "S = 2^256-1 accepted");
        assertFalse(h.verify(pk, abi.encodePacked(r, bytes32(0)), m), "S = 0 accepted");
    }

    function test_rejects_noncanonical_and_small_order_R() public view {
        (bytes32 pk, bytes memory m, bytes memory sig) = _live();
        (, bytes32 s) = _split(sig);
        // y >= p, both sign bits
        for (uint256 y = P; y < (1 << 255); y++) {
            assertFalse(h.verify(pk, abi.encodePacked(_le(y), s), m));
            assertFalse(h.verify(pk, abi.encodePacked(_le(y | (1 << 255)), s), m));
        }
        bytes32[8] memory so = _smallOrder();
        for (uint256 i = 0; i < 8; i++) {
            assertFalse(h.verify(pk, abi.encodePacked(so[i], s), m));
        }
    }

    function test_rejects_bad_public_keys() public view {
        (bytes32 pk, bytes memory m, bytes memory sig) = _live();
        (bool ok,,) = h.decode(pk);
        assertTrue(ok, "live witness key must decode");
        // non-canonical y (y >= p) with either sign
        for (uint256 y = P; y < (1 << 255); y++) {
            (ok,,) = h.decode(_le(y));
            assertFalse(ok);
            (ok,,) = h.decode(_le(y | (1 << 255)));
            assertFalse(ok);
        }
        // small-order points, and x = 0 with the sign bit set (y = 1, y = p - 1)
        bytes32[8] memory so = _smallOrder();
        for (uint256 i = 0; i < 8; i++) {
            (ok,,) = h.decode(so[i]);
            assertFalse(ok);
        }
        (ok,,) = h.decode(_le(1 | (1 << 255)));
        assertFalse(ok);
        (ok,,) = h.decode(_le((P - 1) | (1 << 255)));
        assertFalse(ok);
        // y = 2 is not on the curve (x^2 would be a non-square)
        (ok,,) = h.decode(_le(2));
        assertFalse(ok);
        // the live key with its sign bit flipped is a different valid point: the signature must fail
        bytes32 flipped = pk ^ bytes32(uint256(0x80));
        (ok,,) = h.decode(flipped);
        assertTrue(ok);
        assertFalse(h.verify(flipped, sig, m));
        // wrong signature lengths
        assertFalse(h.verify(pk, bytes.concat(sig, hex"00"), m));
        bytes memory short_ = new bytes(63);
        for (uint256 i = 0; i < 63; i++) short_[i] = sig[i];
        assertFalse(h.verify(pk, short_, m));
    }

    function test_rejects_mixed_order_key() public view {
        // live key + the order-2 point (0, -1): (x, y) -> (-x, -y); canonical encoding of the result
        (bytes32 pk,,) = _live();
        uint256 v = _fromLe(pk);
        uint256 y = v & ((1 << 255) - 1);
        uint256 sign = v >> 255;
        bytes32 mixed = _le((P - y) | ((1 - sign) << 255)); // -x flips the parity of x (x != 0, p odd)
        (bool ok,,) = h.decode(mixed);
        assertFalse(ok, "mixed-order key accepted");
    }

    /// QM-RT-06 regression: Q_mixed = [2^-1 mod L]G + T_2 has order 2L (outside prime-order subgroup)
    /// and previously triggered joint-table degeneracy (2*Q_mixed == G) yielding zz == 0.
    function test_rejects_mixed_order_table_collision_key() public view {
        bytes32 qMixed = hex"41e666f8fcde4d39cf63371ce5576574c4558a4a070140b87aaaaa5c18bb430f";
        (bool ok,,) = h.decode(qMixed);
        assertFalse(ok, "order-2L table-collision key must be rejected by decodePublicKey");
        assertFalse(h.verify(qMixed, abi.encodePacked(bytes32(uint256(1)), _le(1)), "m"));
    }

    /// A = base point B is a weak key for the engine's window table (its result is the point at infinity,
    /// encoded as 0x00..00). Without the small-order R check, R = 0x00..00 with any S would verify.
    function test_weak_key_with_small_order_R_rejected() public view {
        bytes32 basePoint = hex"5866666666666666666666666666666666666666666666666666666666666666";
        (bool ok,,) = h.decode(basePoint);
        assertTrue(ok, "base point is a canonical prime-order point");
        for (uint256 sv = 1; sv < 6; sv++) {
            assertFalse(h.verify(basePoint, abi.encodePacked(bytes32(0), _le(sv)), "m"));
            assertFalse(h.verify(basePoint, abi.encodePacked(bytes32(0), _le(sv)), ""));
        }
    }

    function _smallOrder() internal pure returns (bytes32[8] memory e) {
        e[0] = hex"0100000000000000000000000000000000000000000000000000000000000000"; // identity
        e[1] = hex"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"; // order 2
        e[2] = hex"0000000000000000000000000000000000000000000000000000000000000000"; // order 4
        e[3] = hex"0000000000000000000000000000000000000000000000000000000000000080"; // order 4
        e[4] = hex"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"; // order 8
        e[5] = hex"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"; // order 8
        e[6] = hex"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"; // order 8
        e[7] = hex"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"; // order 8
    }

    // ---------- robustness ----------
    /// arbitrary inputs return a verdict, never revert, and never accept
    function testFuzz_arbitrary_inputs_never_accept(bytes32 pk, bytes32 r, bytes32 s, bytes calldata m) public view {
        assertFalse(h.verify(pk, abi.encodePacked(r, s), m));
    }

    /// any single-bit change of the live signature is rejected
    function testFuzz_live_bitflip(uint16 bit) public view {
        (bytes32 pk, bytes memory m, bytes memory sig) = _live();
        uint256 b = uint256(bit) % 512;
        sig[b >> 3] = sig[b >> 3] ^ bytes1(uint8(1 << (b & 7)));
        assertFalse(h.verify(pk, sig, m));
    }

    // ---------- gas ----------
    function test_gas_live_witness() public view {
        (bytes32 pk, bytes memory m, bytes memory sig) = _live();
        (bool ok, uint256 wx, uint256 wy) = h.decode(pk);
        assertTrue(ok);
        (bytes32 r, bytes32 s) = _split(sig);
        uint256 g0 = gasleft();
        bool okPrepared = h.verifyPrepared(pk, wx, wy, r, s, m);
        uint256 g1 = gasleft();
        bool okFull = h.verify(pk, sig, m);
        uint256 g2 = gasleft();
        h.decode(pk);
        uint256 g3 = gasleft();
        assertTrue(okPrepared && okFull);
        console2.log("verifyPrepared (209-byte witness message), call gas:", g0 - g1);
        console2.log("verify incl. key decode, call gas:", g1 - g2);
        console2.log("decodePublicKey, call gas:", g2 - g3);
    }
}
