// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test, console2} from "forge-std/Test.sol";
import {WitnessedLogClient} from "../src/WitnessedLogClient.sol";
import {IWitnessedLogClient} from "../src/IWitnessedLogClient.sol";
import {MockHeads} from "./utils/MockHeads.sol";

contract WitnessedLogClientTest is Test {
    MockHeads m;
    WitnessedLogClient c;
    bytes32 constant EMPTY = 0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855;
    bytes32[] none;

    // production constants (INTERFACES section 3) and the live head at size 17,024
    string constant LIVE_ORIGIN = "api.agentsonintents.com/log";
    bytes32 constant LIVE_KEY = 0x598165a18b588f504e159c0e2573d73983ae22bf15cf80d36902276d63a11101;
    bytes32 constant LIVE_ROOT_17024 = 0x250bec8f33d7e8eded6c754c5f4fb5eadcf585db2c672056f688b2ce3f5e6bc2;
    bytes32 constant LIVE_NONCE_17024 = 0x2729dd98fc0267d8e36d48c771862fe55fe6e2329f09e6326b1a584cf3baf0fa;

    event HeadAccepted(uint256 indexed index, uint64 size, bytes32 root, bytes32 nonce);
    event Equivocation(uint64 size, bytes32 rootA, bytes32 rootB, address indexed reporter);

    function setUp() public {
        m = new MockHeads();
        c = new WitnessedLogClient(m.origin(), m.witnessKey(), m.size(0), m.root(false, 0));
    }

    // ---------- helpers ----------
    struct Hd {
        uint64 size;
        bytes32 root;
        bytes32 nonce;
        bytes sig;
    }

    /// load everything from the fixture contract first: vm.expectRevert applies to the next external call
    function _hd(bool fork, uint256 i) internal view returns (Hd memory x) {
        x = Hd(m.size(i), m.root(fork, i), m.nonce(fork, i), m.sig(fork, i));
    }

    function _submit(bool fork, uint256 from, uint256 to) internal returns (uint256) {
        return c.submitHead(m.size(to), m.root(fork, to), m.nonce(fork, to), m.sig(fork, to), m.proof(fork, from, to));
    }

    function _flipByte(bytes memory b, uint256 i) internal pure returns (bytes memory o) {
        o = bytes.concat(b);
        o[i] = o[i] ^ 0x01;
    }

    function _liveSig() internal view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile("../fixtures/sol/ed25519/live.json"), ".sig");
    }

    // ---------- construction ----------
    function test_constructor_state() public view {
        assertEq(c.origin(), m.origin());
        assertEq(c.WITNESS_KEY(), m.witnessKey());
        assertEq(c.headCount(), 1);
        (uint64 s, bytes32 r, uint64 t) = c.head(0);
        assertEq(s, 1);
        assertEq(r, m.root(false, 0));
        assertEq(t, block.timestamp);
        assertFalse(c.frozen());
    }

    function test_constructor_rejects_bad_inputs() public {
        vm.expectRevert(IWitnessedLogClient.InvalidOrigin.selector);
        new WitnessedLogClient("", LIVE_KEY, 1, bytes32(uint256(1)));
        vm.expectRevert(IWitnessedLogClient.InvalidOrigin.selector);
        new WitnessedLogClient("bad origin", LIVE_KEY, 1, bytes32(uint256(1)));
        vm.expectRevert(IWitnessedLogClient.InvalidWitnessKey.selector);
        new WitnessedLogClient(LIVE_ORIGIN, bytes32(0), 1, bytes32(uint256(1))); // order-4 point
        vm.expectRevert(IWitnessedLogClient.InvalidWitnessKey.selector);
        new WitnessedLogClient(LIVE_ORIGIN, bytes32(hex"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), 1, bytes32(uint256(1)));
        vm.expectRevert(IWitnessedLogClient.InvalidInitialHead.selector);
        new WitnessedLogClient(LIVE_ORIGIN, LIVE_KEY, 0, bytes32(uint256(1)));
    }

    function test_origin_lengths_roundtrip() public {
        string[4] memory os = ["a", "0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef0", LIVE_ORIGIN];
        for (uint256 i = 0; i < os.length; i++) {
            WitnessedLogClient x = new WitnessedLogClient(os[i], LIVE_KEY, 1, bytes32(uint256(1)));
            assertEq(x.origin(), os[i]);
        }
        bytes memory o64 = new bytes(64);
        for (uint256 i = 0; i < 64; i++) o64[i] = bytes1(uint8(0x41 + (i % 26)));
        assertEq(new WitnessedLogClient(string(o64), LIVE_KEY, 1, bytes32(uint256(1))).origin(), string(o64));
    }

    // ---------- live production head ----------
    function test_live_message_and_noop_resubmission() public {
        WitnessedLogClient live = new WitnessedLogClient(LIVE_ORIGIN, LIVE_KEY, 17024, LIVE_ROOT_17024);
        bytes memory expected = vm.parseJsonBytes(vm.readFile("../fixtures/sol/ed25519/live.json"), ".msg");
        assertEq(live.witnessMessage(LIVE_NONCE_17024, 17024, LIVE_ROOT_17024), expected);
        // the real witness head at the initial size is accepted as a no-op
        uint256 idx = live.submitHead(17024, LIVE_ROOT_17024, LIVE_NONCE_17024, _liveSig(), none);
        assertEq(idx, 0);
        assertEq(live.headCount(), 1);
        // a changed byte in any signed field fails
        vm.expectRevert(IWitnessedLogClient.InvalidSignature.selector);
        live.submitHead(17024, LIVE_ROOT_17024, LIVE_NONCE_17024 ^ bytes32(uint256(1)), _liveSig(), none);
        vm.expectRevert(IWitnessedLogClient.InvalidSignature.selector);
        live.submitHead(17025, LIVE_ROOT_17024, LIVE_NONCE_17024, _liveSig(), none);
    }

    // ---------- submitHead ----------
    function test_submit_chain_through_every_size() public {
        uint256 n = m.count();
        for (uint256 j = 1; j < n; j++) {
            vm.warp(block.timestamp + 7);
            vm.expectEmit(true, false, false, true, address(c));
            emit HeadAccepted(j, m.size(j), m.root(false, j), m.nonce(false, j));
            assertEq(_submit(false, j - 1, j), j);
            (uint64 s, bytes32 r, uint64 t) = c.head(j);
            assertEq(s, m.size(j));
            assertEq(r, m.root(false, j));
            assertEq(t, block.timestamp);
        }
        assertEq(c.headCount(), n);
        (uint256 li, uint64 ls, bytes32 lr,) = c.latestHead();
        assertEq(li, n - 1);
        assertEq(ls, 600);
        assertEq(lr, m.root(false, n - 1));
    }

    function test_submit_jump_and_pairs() public {
        // every (i -> j) proof is accepted from a fresh client at size i
        uint256 n = m.count();
        for (uint256 i = 0; i < n; i += 3) {
            for (uint256 j = i + 1; j < n; j += 4) {
                WitnessedLogClient x = new WitnessedLogClient(m.origin(), m.witnessKey(), m.size(i), m.root(false, i));
                assertEq(
                    x.submitHead(m.size(j), m.root(false, j), m.nonce(false, j), m.sig(false, j), m.proof(false, i, j)),
                    1
                );
            }
        }
    }

    function test_equal_size_same_root_is_noop() public {
        _submit(false, 0, 6); // size 64 becomes head 1
        uint256 before = c.headCount();
        Hd memory x = _hd(false, 6);
        assertEq(c.submitHead(x.size, x.root, x.nonce, x.sig, none), 1);
        assertEq(c.headCount(), before);
        // a proof is not allowed for an equal size
        bytes32[] memory one = new bytes32[](1);
        vm.expectRevert(IWitnessedLogClient.InvalidConsistencyProof.selector);
        c.submitHead(x.size, x.root, x.nonce, x.sig, one);
    }

    function test_equal_size_different_root_rejected() public {
        uint256 i333 = m.indexOf(333);
        _submit(false, 0, i333);
        // F's head at 333 is witness-signed but has a different root
        Hd memory f = _hd(true, i333);
        vm.expectRevert(IWitnessedLogClient.RootMismatch.selector);
        c.submitHead(333, f.root, f.nonce, f.sig, none);
    }

    function test_stale_head_rejected() public {
        _submit(false, 0, 10);
        Hd memory x = _hd(false, 7);
        vm.expectRevert(abi.encodeWithSelector(IWitnessedLogClient.StaleHead.selector, uint64(100), uint64(257)));
        c.submitHead(x.size, x.root, x.nonce, x.sig, none);
    }

    function test_invalid_signatures_rejected() public {
        uint256 j = 8;
        bytes32[] memory p = m.proof(false, 0, j);
        Hd memory x = _hd(false, j);
        bytes memory nextSig = m.sig(false, j + 1);
        for (uint256 b = 0; b < 64; b += 9) {
            bytes memory bad = _flipByte(x.sig, b);
            vm.expectRevert(IWitnessedLogClient.InvalidSignature.selector);
            c.submitHead(x.size, x.root, x.nonce, bad, p);
        }
        bytes memory longer = bytes.concat(x.sig, hex"00");
        vm.expectRevert(IWitnessedLogClient.InvalidSignature.selector);
        c.submitHead(x.size, x.root, x.nonce, longer, p);
        vm.expectRevert(IWitnessedLogClient.InvalidSignature.selector);
        c.submitHead(x.size, x.root, x.nonce, new bytes(0), p);
        // signature of another size's head
        vm.expectRevert(IWitnessedLogClient.InvalidSignature.selector);
        c.submitHead(x.size, x.root, x.nonce, nextSig, p);
        // right bytes, wrong key / wrong origin / request direction
        bytes32[] memory p8 = m.proof(false, 0, m.indexOf(8));
        string[3] memory specials = ["otherKeySig", "wrongOriginSig", "requestDirectionSig"];
        for (uint256 k = 0; k < 3; k++) {
            (uint64 s8, bytes32 r8, bytes32 n8, bytes memory g8) = m.special(specials[k]);
            vm.expectRevert(IWitnessedLogClient.InvalidSignature.selector);
            c.submitHead(s8, r8, n8, g8, p8);
        }
        assertEq(c.headCount(), 1);
    }

    function test_invalid_consistency_rejected() public {
        uint256 j = 12; // size 300
        bytes32[] memory p = m.proof(false, 0, j);
        bytes32[] memory fromOther = m.proof(false, 1, j);
        Hd memory x = _hd(false, j);
        bytes32[] memory bad = new bytes32[](p.length);
        for (uint256 k = 0; k < p.length; k++) bad[k] = p[k];
        bad[p.length - 1] ^= bytes32(uint256(1));
        vm.expectRevert(IWitnessedLogClient.InvalidConsistencyProof.selector);
        c.submitHead(x.size, x.root, x.nonce, x.sig, bad);
        bytes32[] memory shorter = new bytes32[](p.length - 1);
        for (uint256 k = 0; k < shorter.length; k++) shorter[k] = p[k];
        vm.expectRevert(IWitnessedLogClient.InvalidConsistencyProof.selector);
        c.submitHead(x.size, x.root, x.nonce, x.sig, shorter);
        // a proof built from another starting size
        vm.expectRevert(IWitnessedLogClient.InvalidConsistencyProof.selector);
        c.submitHead(x.size, x.root, x.nonce, x.sig, fromOther);
        assertEq(c.headCount(), 1);
    }

    function test_fork_after_divergence_rejected_by_consistency() public {
        uint256 i333 = m.indexOf(333);
        uint256 i400 = m.indexOf(400);
        _submit(false, 0, i333); // H at 333 (past the fork point 300)
        // F's 400 is witness-signed, but not consistent with H's 333 under either tree's proof
        Hd memory f = _hd(true, i400);
        bytes32[] memory pf = m.proof(true, i333, i400);
        bytes32[] memory ph = m.proof(false, i333, i400);
        vm.expectRevert(IWitnessedLogClient.InvalidConsistencyProof.selector);
        c.submitHead(400, f.root, f.nonce, f.sig, pf);
        vm.expectRevert(IWitnessedLogClient.InvalidConsistencyProof.selector);
        c.submitHead(400, f.root, f.nonce, f.sig, ph);
    }

    /// A light client cannot tell which branch is honest before they diverge from its latest head: from
    /// H's 300 it accepts F's 400. The witness signed both 400 roots, which freezes the client.
    function test_fork_before_divergence_then_equivocation_freezes() public {
        uint256 i300 = m.indexOf(300);
        uint256 i400 = m.indexOf(400);
        uint256 i511 = m.indexOf(511);
        _submit(false, 0, i300);
        Hd memory f400 = _hd(true, i400);
        Hd memory h400 = _hd(false, i400);
        Hd memory h511 = _hd(false, i511);
        Hd memory f511 = _hd(true, i511);
        bytes32[] memory pf300to400 = m.proof(true, i300, i400);
        bytes32[] memory ph400to511 = m.proof(false, i400, i511);
        bytes32[] memory pf400to511 = m.proof(true, i400, i511);
        c.submitHead(400, f400.root, f400.nonce, f400.sig, pf300to400);
        vm.expectRevert(IWitnessedLogClient.InvalidConsistencyProof.selector);
        c.submitHead(511, h511.root, h511.nonce, h511.sig, ph400to511);

        vm.expectEmit(true, false, false, true, address(c));
        emit Equivocation(400, h400.root, f400.root, address(this));
        c.reportEquivocation(400, h400.root, h400.nonce, h400.sig, f400.root, f400.nonce, f400.sig);
        assertTrue(c.frozen());
        uint256 count = c.headCount();
        // frozen is terminal
        vm.expectRevert(IWitnessedLogClient.Frozen.selector);
        c.submitHead(511, f511.root, f511.nonce, f511.sig, pf400to511);
        vm.expectRevert(IWitnessedLogClient.Frozen.selector);
        c.reportEquivocation(400, h400.root, h400.nonce, h400.sig, f400.root, f400.nonce, f400.sig);
        assertEq(c.headCount(), count);
    }

    function test_reportEquivocation_needs_two_signed_different_roots() public {
        uint256 i = m.indexOf(512);
        Hd memory h = _hd(false, i);
        Hd memory f = _hd(true, i);
        bytes memory fBad = _flipByte(f.sig, 3);
        bytes memory hBad = _flipByte(h.sig, 40);
        // same root twice
        vm.expectRevert(IWitnessedLogClient.SameRoot.selector);
        c.reportEquivocation(512, h.root, h.nonce, h.sig, h.root, h.nonce, h.sig);
        // one bad signature
        vm.expectRevert(IWitnessedLogClient.InvalidSignature.selector);
        c.reportEquivocation(512, h.root, h.nonce, h.sig, f.root, f.nonce, fBad);
        vm.expectRevert(IWitnessedLogClient.InvalidSignature.selector);
        c.reportEquivocation(512, h.root, h.nonce, hBad, f.root, f.nonce, f.sig);
        // the signed sizes must be the reported size
        vm.expectRevert(IWitnessedLogClient.InvalidSignature.selector);
        c.reportEquivocation(511, h.root, h.nonce, h.sig, f.root, f.nonce, f.sig);
        assertFalse(c.frozen());
        // a report needs no accepted head at that size
        c.reportEquivocation(512, h.root, h.nonce, h.sig, f.root, f.nonce, f.sig);
        assertTrue(c.frozen());
    }

    // ---------- empty initial tree ----------
    function test_initial_empty_tree() public {
        WitnessedLogClient e = new WitnessedLogClient(m.origin(), m.witnessKey(), 0, EMPTY);
        Hd memory x = _hd(false, 3);
        bytes32[] memory one = new bytes32[](1);
        one[0] = x.root;
        vm.expectRevert(IWitnessedLogClient.InvalidConsistencyProof.selector);
        e.submitHead(x.size, x.root, x.nonce, x.sig, one);
        assertEq(e.submitHead(x.size, x.root, x.nonce, x.sig, none), 1);
        assertFalse(e.verifyInclusion(0, 0, bytes32(0), none)); // nothing is in the empty head
    }

    // ---------- verifyInclusion ----------
    function test_verifyInclusion_through_heads() public {
        uint256 n = m.count();
        for (uint256 j = 1; j < n; j++) _submit(false, j - 1, j);
        for (uint256 k = 0; k < m.incCount(false); k++) {
            (uint256 hi, uint256 idx, bytes32 entry, bytes32[] memory path) = m.inclusion(false, k);
            assertTrue(c.verifyInclusion(hi, idx, entry, path), "inclusion rejected");
            assertFalse(c.verifyInclusion(hi, idx, entry ^ bytes32(uint256(1)), path));
            assertFalse(c.verifyInclusion(hi + 1, idx, entry, path)); // another head (other size)
            if (idx + 1 < m.size(hi)) assertFalse(c.verifyInclusion(hi, idx + 1, entry, path));
            assertFalse(c.verifyInclusion(hi, m.size(hi), entry, path)); // leafIndex == size
            bytes32[] memory longer = new bytes32[](path.length + 1);
            for (uint256 x = 0; x < path.length; x++) longer[x] = path[x];
            assertFalse(c.verifyInclusion(hi, idx, entry, longer));
        }
        assertFalse(c.verifyInclusion(n, 0, bytes32(0), none)); // unknown head index
    }

    function test_verifyInclusion_works_when_frozen() public {
        uint256 i = m.indexOf(512);
        for (uint256 j = 1; j <= m.indexOf(600); j++) _submit(false, j - 1, j);
        c.reportEquivocation(512, m.root(false, i), m.nonce(false, i), m.sig(false, i), m.root(true, i), m.nonce(true, i), m.sig(true, i));
        (uint256 hi, uint256 idx, bytes32 entry, bytes32[] memory path) = m.inclusion(false, 0);
        assertTrue(c.frozen());
        assertTrue(c.verifyInclusion(hi, idx, entry, path));
    }

    // ---------- gas ----------
    function test_gas_mock() public {
        uint256 i = m.indexOf(512);
        uint256 j = m.indexOf(600);
        _submit(false, 0, i);
        bytes32[] memory p = m.proof(false, i, j);
        uint256 g = gasleft();
        c.submitHead(600, m.root(false, j), m.nonce(false, j), m.sig(false, j), p);
        console2.log("submitHead 512 -> 600, proof length", p.length, "gas", g - gasleft());
    }
}
