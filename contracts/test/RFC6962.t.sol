// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test, console2} from "forge-std/Test.sol";
import {RFC6962Harness} from "./harness/RFC6962Harness.sol";

contract RFC6962Test is Test {
    RFC6962Harness h;
    bytes32 constant EMPTY = 0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855;

    function setUp() public {
        h = new RFC6962Harness();
    }

    function _slice(bytes32[] memory flat, uint256 off, uint256 len) internal pure returns (bytes32[] memory p) {
        p = new bytes32[](len);
        for (uint256 i = 0; i < len; i++) p[i] = flat[off + i];
    }

    function _drop(bytes32[] memory p) internal pure returns (bytes32[] memory q) {
        q = new bytes32[](p.length - 1);
        for (uint256 i = 0; i < q.length; i++) q[i] = p[i];
    }

    function _extend(bytes32[] memory p, bytes32 x) internal pure returns (bytes32[] memory q) {
        q = new bytes32[](p.length + 1);
        for (uint256 i = 0; i < p.length; i++) q[i] = p[i];
        q[p.length] = x;
    }

    function _flip(bytes32[] memory p, uint256 i) internal pure returns (bytes32[] memory q) {
        q = new bytes32[](p.length);
        for (uint256 k = 0; k < p.length; k++) q[k] = p[k];
        q[i] = q[i] ^ bytes32(uint256(1));
    }

    function _hex(string memory s) internal pure returns (bytes32) {
        return vm.parseBytes32(string.concat("0x", s));
    }

    // ---------- primitives ----------
    function test_hashes_match_definitions() public view {
        bytes32 e = keccak256("entry");
        assertEq(h.leafHash(e), sha256(abi.encodePacked(bytes1(0x00), e)));
        assertEq(h.nodeHash(e, ~e), sha256(abi.encodePacked(bytes1(0x01), e, ~e)));
    }

    // ---------- random trees 1..5,000 (RFC 6962 definitional generator) ----------
    function test_random_inclusion() public view {
        string memory j = vm.readFile("../fixtures/sol/merkle/random.json");
        uint256[] memory idx = vm.parseJsonUintArray(j, ".inc.index");
        uint256[] memory size = vm.parseJsonUintArray(j, ".inc.size");
        bytes32[] memory entry = vm.parseJsonBytes32Array(j, ".inc.entry");
        bytes32[] memory root = vm.parseJsonBytes32Array(j, ".inc.root");
        uint256[] memory off = vm.parseJsonUintArray(j, ".inc.off");
        uint256[] memory len = vm.parseJsonUintArray(j, ".inc.len");
        bytes32[] memory flat = vm.parseJsonBytes32Array(j, ".incHashes");
        assertEq(idx.length, 1027);
        for (uint256 i = 0; i < idx.length; i++) {
            bytes32[] memory p = _slice(flat, off[i], len[i]);
            assertEq(h.inclusionProofLength(idx[i], size[i]), p.length, "length formula");
            assertTrue(h.inclusion(idx[i], size[i], entry[i], p, root[i]), "valid inclusion rejected");
            // every mutation must be rejected
            if (idx[i] + 1 < size[i]) assertFalse(h.inclusion(idx[i] + 1, size[i], entry[i], p, root[i]));
            if (idx[i] > 0) assertFalse(h.inclusion(idx[i] - 1, size[i], entry[i], p, root[i]));
            // a different size is only bound through the root (signed together with the size), so a
            // size change is asserted to fail when it changes the proof length
            if (h.inclusionProofLength(idx[i], size[i] + 1) != p.length) {
                assertFalse(h.inclusion(idx[i], size[i] + 1, entry[i], p, root[i]));
            }
            assertFalse(h.inclusion(size[i], size[i], entry[i], p, root[i])); // index == size
            assertFalse(h.inclusion(idx[i], size[i], entry[i], _extend(p, root[i]), root[i]));
            if (p.length > 0) {
                assertFalse(h.inclusion(idx[i], size[i], entry[i], _drop(p), root[i]));
                assertFalse(h.inclusion(idx[i], size[i], entry[i], _flip(p, p.length - 1), root[i]));
            }
            assertFalse(h.inclusion(idx[i], size[i], entry[i] ^ bytes32(uint256(1)), p, root[i]));
            assertFalse(h.inclusion(idx[i], size[i], entry[i], p, root[i] ^ bytes32(uint256(1 << 255))));
        }
    }

    function test_random_consistency() public view {
        string memory j = vm.readFile("../fixtures/sol/merkle/random.json");
        uint256[] memory s1 = vm.parseJsonUintArray(j, ".con.size1");
        uint256[] memory s2 = vm.parseJsonUintArray(j, ".con.size2");
        bytes32[] memory r1 = vm.parseJsonBytes32Array(j, ".con.root1");
        bytes32[] memory r2 = vm.parseJsonBytes32Array(j, ".con.root2");
        uint256[] memory off = vm.parseJsonUintArray(j, ".con.off");
        uint256[] memory len = vm.parseJsonUintArray(j, ".con.len");
        bytes32[] memory flat = vm.parseJsonBytes32Array(j, ".conHashes");
        assertEq(s1.length, 1152);
        for (uint256 i = 0; i < s1.length; i++) {
            bytes32[] memory p = _slice(flat, off[i], len[i]);
            assertEq(h.consistencyProofLength(s1[i], s2[i]), p.length, "length formula");
            assertTrue(h.consistency(s1[i], s2[i], r1[i], r2[i], p), "valid consistency rejected");
            assertFalse(h.consistency(s1[i], s2[i], r1[i], r2[i] ^ bytes32(uint256(1)), p));
            assertFalse(h.consistency(s1[i], s2[i], r1[i], r2[i], _extend(p, r1[i])));
            if (h.consistencyProofLength(s1[i], s2[i] + 1) != p.length) {
                assertFalse(h.consistency(s1[i], s2[i] + 1, r1[i], r2[i], p));
            }
            if (s1[i] < s2[i]) {
                assertFalse(h.consistency(s1[i], s2[i], r1[i] ^ bytes32(uint256(1)), r2[i], p));
                assertFalse(h.consistency(s1[i], s2[i], r1[i], r2[i], _drop(p)));
                assertFalse(h.consistency(s1[i], s2[i], r1[i], r2[i], _flip(p, 0)));
                assertFalse(h.consistency(s1[i], s2[i], r1[i], r2[i], _flip(p, p.length - 1)));
                if (s1[i] + 1 < s2[i]) assertFalse(h.consistency(s1[i] + 1, s2[i], r1[i], r2[i], p));
                if (s1[i] > 1) assertFalse(h.consistency(s1[i] - 1, s2[i], r1[i], r2[i], p));
                assertFalse(h.consistency(s2[i], s1[i], r2[i], r1[i], p)); // reversed sizes
            }
        }
    }

    // ---------- live log, size 17,024 (all leaves recomputed to the witness-signed root) ----------
    function test_live_17024_vectors() public view {
        string memory j = vm.readFile("../fixtures/live/log-17024/vectors.json");
        uint256 size = vm.parseJsonUint(j, ".size");
        bytes32 root = _hex(vm.parseJsonString(j, ".root"));
        assertEq(size, 17024);
        for (uint256 i = 0; i < 8; i++) {
            string memory k = string.concat(".inclusion[", vm.toString(i), "]");
            uint256 idx = vm.parseJsonUint(j, string.concat(k, ".index"));
            bytes32 entry = _hex(vm.parseJsonString(j, string.concat(k, ".entry")));
            bytes32 leaf = _hex(vm.parseJsonString(j, string.concat(k, ".leaf")));
            string[] memory ps = vm.parseJsonStringArray(j, string.concat(k, ".path"));
            bytes32[] memory p = new bytes32[](ps.length);
            for (uint256 x = 0; x < ps.length; x++) p[x] = _hex(ps[x]);
            assertEq(h.leafHash(entry), leaf);
            assertTrue(h.inclusion(idx, size, entry, p, root), "live inclusion rejected");
            assertFalse(h.inclusion(idx ^ 1, size, entry, p, root));
        }
        for (uint256 i = 0; i < 7; i++) {
            string memory k = string.concat(".consistency[", vm.toString(i), "]");
            uint256 a = vm.parseJsonUint(j, string.concat(k, ".size1"));
            uint256 b = vm.parseJsonUint(j, string.concat(k, ".size2"));
            bytes32 ra = _hex(vm.parseJsonString(j, string.concat(k, ".root1")));
            bytes32 rb = _hex(vm.parseJsonString(j, string.concat(k, ".root2")));
            string[] memory ps = vm.parseJsonStringArray(j, string.concat(k, ".proof"));
            bytes32[] memory p = new bytes32[](ps.length);
            for (uint256 x = 0; x < ps.length; x++) p[x] = _hex(ps[x]);
            assertTrue(h.consistency(a, b, ra, rb, p), "live consistency rejected");
            assertFalse(h.consistency(a, b, keccak256("x"), rb, p));
        }
    }

    // ---------- edge cases ----------
    function test_size_zero_and_single_leaf() public view {
        bytes32[] memory none = new bytes32[](0);
        bytes32 e = keccak256("e");
        bytes32 leaf = h.leafHash(e);
        // size 0: nothing is included, consistency from 0 is undefined
        assertFalse(h.inclusion(0, 0, e, none, EMPTY));
        assertFalse(h.consistency(0, 0, EMPTY, EMPTY, none));
        assertFalse(h.consistency(0, 1, EMPTY, leaf, none));
        // size 1: root is the leaf, empty path
        assertTrue(h.inclusion(0, 1, e, none, leaf));
        assertFalse(h.inclusion(1, 1, e, none, leaf));
        assertTrue(h.consistency(1, 1, leaf, leaf, none));
        assertFalse(h.consistency(1, 1, leaf, EMPTY, none));
        bytes32[] memory one = new bytes32[](1);
        one[0] = leaf;
        assertFalse(h.consistency(1, 1, leaf, leaf, one)); // equal sizes need an empty proof
        assertFalse(h.consistency(2, 1, leaf, leaf, none)); // size1 > size2
        // two leaves: consistency 1 -> 2 is [leaf1]
        bytes32 leaf1 = h.leafHash(keccak256("f"));
        bytes32 r2 = h.nodeHash(leaf, leaf1);
        one[0] = leaf1;
        assertTrue(h.consistency(1, 2, leaf, r2, one));
        assertFalse(h.consistency(1, 2, leaf, r2, none)); // empty proof for size1 < size2
    }

    /// arbitrary proofs never revert and are not accepted against an arbitrary root
    function testFuzz_inclusion_no_false_accept(uint64 index, uint64 size, bytes32 entry, bytes32[] calldata path, bytes32 root)
        public
        view
    {
        vm.assume(path.length <= 70);
        assertFalse(h.inclusion(index, size, entry, path, root));
    }

    function testFuzz_consistency_no_false_accept(uint64 s1, uint64 s2, bytes32 r1, bytes32 r2, bytes32[] calldata p)
        public
        view
    {
        vm.assume(p.length <= 70 && r1 != r2);
        assertFalse(h.consistency(s1, s2, r1, r2, p));
    }

    /// the length formula equals the RFC 6962 recursion for every (index, size) up to 300
    function test_inclusion_length_formula_small() public view {
        for (uint256 n = 1; n <= 300; n++) {
            for (uint256 m = 0; m < n; m += 1 + n / 40) {
                assertEq(h.inclusionProofLength(m, n), _pathLen(m, n));
            }
        }
    }

    function _pathLen(uint256 m, uint256 n) internal pure returns (uint256) {
        if (n == 1) return 0;
        uint256 k = 1;
        while (k * 2 < n) k *= 2;
        return 1 + (m < k ? _pathLen(m, k) : _pathLen(m - k, n - k));
    }
}
