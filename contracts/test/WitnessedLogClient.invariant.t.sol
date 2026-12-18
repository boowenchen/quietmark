// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test, console2} from "forge-std/Test.sol";
import {WitnessedLogClient} from "../src/WitnessedLogClient.sol";
import {MockHeads} from "./utils/MockHeads.sol";

/// @dev Drives C1 with signed heads of two forked trees, corrupted signatures and proofs, unsigned heads,
///      and equivocation reports.
contract C1Handler is Test {
    WitnessedLogClient public immutable c;
    MockHeads public immutable m;
    bool public sawFrozen;
    uint256 public countAtFreeze;
    uint256 public accepted;
    uint256 public rejected;
    uint256 public reports;

    constructor(WitnessedLogClient c_, MockHeads m_) {
        c = c_;
        m = m_;
    }

    function _latestIndex() internal view returns (uint256) {
        (, uint64 s,,) = c.latestHead();
        return m.indexOf(s);
    }

    function _record() internal {
        if (c.frozen() && !sawFrozen) {
            sawFrozen = true;
            countAtFreeze = c.headCount();
        }
    }

    /// mode 0: valid head of tree X with X's proof; 1: one signature byte flipped; 2: one proof hash flipped;
    /// 3: the other tree's proof; 4: an unsigned head (size the witness never signed) with a correct proof and
    /// a signature taken from a signed head
    function submit(uint256 seed, uint8 mode, uint16 dt) external {
        vm.warp(block.timestamp + (uint256(dt) % 3600));
        bool fork = seed & 1 == 1;
        uint256 i = _latestIndex();
        mode %= 5;
        uint64 size;
        bytes32 root;
        bytes32 nonce;
        bytes memory sig;
        bytes32[] memory proof;
        if (mode == 4) {
            uint256 u = (seed >> 8) % m.unsignedCount();
            uint256 j = (seed >> 24) % m.count();
            size = m.unsignedSize(u);
            root = m.unsignedRoot(fork, u);
            nonce = m.nonce(fork, j);
            sig = m.sig(fork, j);
            proof = m.unsignedProof(fork, i, u);
        } else {
            // mostly forward (j > i); one call in eight picks any size (stale and equal sizes)
            uint256 n = m.count();
            uint256 j = ((seed >> 40) % 8 == 0 || i + 1 >= n) ? (seed >> 8) % n : i + 1 + (seed >> 8) % (n - i - 1);
            size = m.size(j);
            root = m.root(fork, j);
            nonce = m.nonce(fork, j);
            sig = m.sig(fork, j);
            proof = i < j ? m.proof(mode == 3 ? !fork : fork, i, j) : new bytes32[](0);
            if (mode == 1) sig[(seed >> 16) % 64] ^= 0x01;
            if (mode == 2 && proof.length > 0) proof[(seed >> 16) % proof.length] ^= bytes32(uint256(1));
        }
        try c.submitHead(size, root, nonce, sig, proof) {
            accepted++;
        } catch {
            rejected++;
        }
        _record();
    }

    function report(uint256 seed, bool corrupt) external {
        uint256 j = seed % m.count();
        bytes memory sigF = m.sig(true, j);
        if (corrupt) sigF[(seed >> 8) % 64] ^= 0x01;
        try c.reportEquivocation(
            m.size(j), m.root(false, j), m.nonce(false, j), m.sig(false, j), m.root(true, j), m.nonce(true, j), sigF
        ) {
            reports++;
        } catch {}
        _record();
    }
}

contract WitnessedLogClientInvariantTest is Test {
    MockHeads m;
    WitnessedLogClient c;
    C1Handler handler;
    bytes32 root0;

    function setUp() public {
        m = new MockHeads();
        root0 = m.root(false, 0);
        c = new WitnessedLogClient(m.origin(), m.witnessKey(), m.size(0), root0);
        handler = new C1Handler(c, m);
        targetContract(address(handler));
        // submit five times as often as report, so runs build several heads before a freeze
        bytes4[] memory sel = new bytes4[](6);
        for (uint256 i = 0; i < 5; i++) sel[i] = C1Handler.submit.selector;
        sel[5] = C1Handler.report.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: sel}));
    }

    /// sizes strictly increase, acceptedAt never decreases, and every head is a witness-signed (size, root)
    function invariant_monotonic_and_signed() public view {
        uint256 n = c.headCount();
        (uint64 s0, bytes32 r0, uint64 t0) = c.head(0);
        assertEq(s0, 1);
        assertEq(r0, root0);
        for (uint256 i = 1; i < n; i++) {
            (uint64 s, bytes32 r, uint64 t) = c.head(i);
            assertGt(s, s0, "size not increasing");
            assertGe(t, t0, "acceptedAt decreasing");
            assertTrue(m.isSigned(s, r), "head without a witness signature");
            (s0, t0) = (s, t);
        }
    }

    /// all heads lie on one tree: H for every head, or F for every head (they agree up to the fork point)
    function invariant_heads_consistent() public view {
        uint256 n = c.headCount();
        bool allH = true;
        bool allF = true;
        for (uint256 i = 0; i < n; i++) {
            (uint64 s, bytes32 r,) = c.head(i);
            uint256 k = m.indexOf(s);
            if (m.root(false, k) != r) allH = false;
            if (m.root(true, k) != r) allF = false;
        }
        assertTrue(allH || allF, "heads from two branches");
    }

    /// frozen is terminal: once frozen, it stays frozen and no head is added
    function invariant_frozen_terminal() public view {
        if (handler.sawFrozen()) {
            assertTrue(c.frozen());
            assertEq(c.headCount(), handler.countAtFreeze());
        }
    }

    /// equal size, different root never coexists (no two heads share a size)
    function invariant_no_two_roots_for_one_size() public view {
        uint256 n = c.headCount();
        for (uint256 i = 1; i < n; i++) {
            (uint64 a,,) = c.head(i - 1);
            (uint64 b,,) = c.head(i);
            assertTrue(a != b);
        }
    }

    function afterInvariant() external view {
        console2.log("heads", c.headCount(), "frozen", c.frozen() ? 1 : 0);
        console2.log("accepted", handler.accepted(), "rejected", handler.rejected());
    }
}
