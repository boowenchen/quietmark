// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test, console2} from "forge-std/Test.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {WitnessedLogClient} from "../../src/WitnessedLogClient.sol";
import {HonkVerifier} from "../../src/verifier/HonkVerifier.sol";
import {QuietmarkRatings} from "../../src/QuietmarkRatings.sol";
import {IERC8004Identity, IERC8004Reputation, IQuietmarkRatings, IReceiptVerifier} from "../../src/IQuietmarkRatings.sol";

interface IERC8004IdentityFull is IERC8004Identity {
    function register() external returns (uint256);
    function approve(address to, uint256 tokenId) external;
    function setApprovalForAll(address operator, bool approved) external;
    function transferFrom(address from, address to, uint256 tokenId) external;
}

/// @notice Fork integration tests against the official ERC-8004 registries on BSC testnet (chain 97).
/// @dev Run against a local anvil fork on port 8631:
///      anvil --fork-url https://bsc-testnet-rpc.publicnode.com --chain-id 97 --port 8631
///      forge test --match-path test/ratings/QuietmarkRatingsFork.t.sol --fork-url http://127.0.0.1:8631 -vv
///      Skips cleanly when executed offline (without a chain-97 fork).
contract QuietmarkRatingsForkTest is Test {
    address internal constant OFFICIAL_IDENTITY = 0x8004A818BFB912233c491871b3d84c89A494BD9e;
    address internal constant OFFICIAL_REPUTATION = 0x8004B663056A597Dffe9eCcC1965A193B7388713;

    // Existing distinct agents on chain 97 ERC-8004 IdentityRegistry (stable across all blocks >= 2026-12-18)
    uint256 internal constant AGENT_A = 10;
    uint256 internal constant AGENT_B = 11;
    uint256 internal constant AGENT_A2 = 12;

    uint256 internal constant INVOICE_KEY_PK = 0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d;
    uint256 internal constant RATING_SIGNER_A_PK = 0xA11CE01;
    uint256 internal constant RATING_SIGNER_A2_PK = 0xA22CE02;
    uint256 internal constant NEW_OWNER_A_PK = 0xCAFE01;
    uint256 internal constant OTHER_PK = 0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a;

    IERC8004IdentityFull internal identity;
    IERC8004Reputation internal reputation;
    WitnessedLogClient internal logClient;
    HonkVerifier internal verifier;
    QuietmarkRatings internal ratings;

    string internal bundleJson;
    address internal ownerA;
    address internal ownerB;
    address internal ownerA2;
    address internal invoiceKey;
    address internal ratingSignerA;
    address internal ratingSignerA2;
    address internal newOwnerA;

    event MirrorFailed(uint256 indexed b, bytes32 indexed nullifier);

    function setUp() public {
        if (block.chainid != 97 || OFFICIAL_IDENTITY.code.length == 0 || OFFICIAL_REPUTATION.code.length == 0) {
            vm.skip(true);
        }

        identity = IERC8004IdentityFull(OFFICIAL_IDENTITY);
        reputation = IERC8004Reputation(OFFICIAL_REPUTATION);

        ownerA = identity.ownerOf(AGENT_A);
        ownerB = identity.ownerOf(AGENT_B);
        ownerA2 = identity.ownerOf(AGENT_A2);
        assertTrue(ownerA != ownerB && ownerA2 != ownerB && ownerA != ownerA2);

        invoiceKey = vm.addr(INVOICE_KEY_PK);
        ratingSignerA = vm.addr(RATING_SIGNER_A_PK);
        ratingSignerA2 = vm.addr(RATING_SIGNER_A2_PK);
        newOwnerA = vm.addr(NEW_OWNER_A_PK);

        // Authorize test rating signers on the real official ERC-8004 IdentityRegistry
        vm.prank(ownerA);
        identity.approve(ratingSignerA, AGENT_A);
        vm.prank(ownerA2);
        identity.approve(ratingSignerA2, AGENT_A2);

        bundleJson = vm.readFile("../fixtures/proofs/fork97-bundle.json");
        string memory origin = vm.parseJsonString(bundleJson, ".origin");
        bytes32 wk = vm.parseJsonBytes32(bundleJson, ".witnessKey");
        uint64 sz0 = uint64(vm.parseJsonUint(bundleJson, ".heads[0].size"));
        bytes32 rt0 = vm.parseJsonBytes32(bundleJson, ".heads[0].root");

        logClient = new WitnessedLogClient(origin, wk, sz0, rt0);
        for (uint256 i = 1; i < 5; i++) {
            vm.warp(block.timestamp + 100);
            _pushHead(logClient, i);
        }

        verifier = new HonkVerifier();
        ratings = new QuietmarkRatings(logClient, IReceiptVerifier(address(verifier)), identity, reputation);

        vm.prank(ownerB);
        ratings.addInvoiceKey(AGENT_B, invoiceKey);
    }

    function _pushHead(WitnessedLogClient lc, uint256 i) internal {
        string memory p = string.concat(".heads[", vm.toString(i), "]");
        lc.submitHead(
            uint64(vm.parseJsonUint(bundleJson, string.concat(p, ".size"))),
            vm.parseJsonBytes32(bundleJson, string.concat(p, ".root")),
            vm.parseJsonBytes32(bundleJson, string.concat(p, ".nonce")),
            vm.parseJsonBytes(bundleJson, string.concat(p, ".witnessSig")),
            vm.parseJsonBytes32Array(bundleJson, string.concat(p, ".consistencyFromPrev"))
        );
    }

    function _receipt(uint256 idx, uint256 headIndex, uint8 minTier, uint8 ratingVal)
        internal
        view
        returns (IQuietmarkRatings.Submission memory s, bytes memory proof)
    {
        string memory p = string.concat(".receipts[", vm.toString(idx), "]");
        s.a = vm.parseUint(vm.parseJsonString(bundleJson, string.concat(p, ".a")));
        s.b = vm.parseUint(vm.parseJsonString(bundleJson, string.concat(p, ".b")));
        s.jobId = vm.parseJsonBytes32(bundleJson, string.concat(p, ".jobId"));
        s.cp = vm.parseJsonBytes32(bundleJson, string.concat(p, ".Cp"));
        s.cprice = vm.parseJsonBytes32(bundleJson, string.concat(p, ".Cprice"));
        s.minTier = minTier;
        s.tier = uint8(vm.parseJsonUint(bundleJson, string.concat(p, ".tier")));
        s.rating = ratingVal;
        s.deadline = uint64(block.timestamp + 3600);
        s.headIndex = headIndex;
        s.leafIndex = vm.parseJsonUint(bundleJson, string.concat(p, ".leafIndex"));
        s.entry = vm.parseJsonBytes32(bundleJson, string.concat(p, ".entry"));
        s.path = vm.parseJsonBytes32Array(bundleJson, string.concat(p, ".pathAtSize5"));
        s.nullifier = vm.parseJsonBytes32(bundleJson, string.concat(p, ".nullifier"));
        s.cutoffHeadIndex = 0;
        proof = vm.parseJsonBytes(bundleJson, string.concat(p, ".proof"));
    }

    function _sign(uint256 pk, bytes32 d) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, d);
        return abi.encodePacked(r, s, v);
    }

    function _signFor(QuietmarkRatings qr, IQuietmarkRatings.Submission memory s, uint256 invPk, uint256 ratPk)
        internal
        view
        returns (bytes memory invSig, bytes memory ratSig)
    {
        bytes32 invD = qr.invoiceDigest(s.a, s.b, s.jobId, s.cp, s.cprice, s.minTier);
        bytes32 ratD = qr.paidRatingDigest(s.a, s.b, s.jobId, invD, s.nullifier, s.tier, s.rating, s.deadline);
        return (_sign(invPk, invD), _sign(ratPk, ratD));
    }

    // --------------------------------------------------- official fork tests

    function test_fork_endToEndAndOfficialReputationSummary() public {
        // Submit two ratings from two distinct payers (10 and 12) for payee 11
        (IQuietmarkRatings.Submission memory s0, bytes memory proof0) = _receipt(0, 4, 1, 90);
        (bytes memory inv0, bytes memory rat0) = _signFor(ratings, s0, INVOICE_KEY_PK, RATING_SIGNER_A_PK);

        uint256 g0 = gasleft();
        uint256 id0 = ratings.submit(s0, proof0, inv0, rat0);
        uint256 gas0 = g0 - gasleft();
        console2.log("fork97 submit #1 gas (cold mirror to official ERC-8004)", gas0);
        assertTrue(ratings.ratingAt(id0).mirrored);

        (IQuietmarkRatings.Submission memory s1, bytes memory proof1) = _receipt(1, 4, 2, 80);
        (bytes memory inv1, bytes memory rat1) = _signFor(ratings, s1, INVOICE_KEY_PK, RATING_SIGNER_A2_PK);

        uint256 g1 = gasleft();
        uint256 id1 = ratings.submit(s1, proof1, inv1, rat1);
        uint256 gas1 = g1 - gasleft();
        console2.log("fork97 submit #2 gas (warm mirror to official ERC-8004)", gas1);
        assertTrue(ratings.ratingAt(id1).mirrored);

        // Verify C3 primary summary (including distinct payers!)
        IQuietmarkRatings.PayeeSummary memory ps = ratings.payeeSummary(AGENT_B);
        assertEq(ps.count, 2);
        assertEq(ps.distinctPayers, 2);
        assertEq(ps.ratingSum, 170);
        assertEq(ps.tierCounts[1], 1);
        assertEq(ps.tierCounts[2], 1);

        // Verify official ERC-8004 ReputationRegistry getSummary
        address[] memory clients = new address[](1);
        clients[0] = address(ratings);
        (uint64 cntAll, int128 valAll, uint8 decAll) = reputation.getSummary(AGENT_B, clients, "quietmark-paid", "");
        assertEq(cntAll, 2);
        assertEq(valAll, 85);
        assertEq(decAll, 0);

        (uint64 cntT1, int128 valT1,) = reputation.getSummary(AGENT_B, clients, "quietmark-paid", "T1");
        assertEq(cntT1, 1);
        assertEq(valT1, 90);
    }

    function test_fork_registerFreshIdentitiesAndInvoiceKeys() public {
        address alice = makeAddr("freshAlice");
        address bob = makeAddr("freshBob");
        vm.prank(alice);
        uint256 idA = identity.register();
        vm.prank(bob);
        uint256 idB = identity.register();
        assertTrue(idB > idA);
        assertEq(identity.ownerOf(idA), alice);
        assertEq(identity.getAgentWallet(idA), alice);
        assertEq(identity.ownerOf(idB), bob);

        vm.prank(bob);
        ratings.addInvoiceKey(idB, invoiceKey);
        assertTrue(ratings.invoiceKey(idB, invoiceKey).registered);

        // Transfer clears agentWallet to 0 on the official ERC-8004 registry
        vm.prank(alice);
        identity.transferFrom(alice, newOwnerA, idA);
        assertEq(identity.ownerOf(idA), newOwnerA);
        assertEq(identity.getAgentWallet(idA), address(0));
    }

    function test_fork_operatorApprovalOnlyBlocksMirror() public {
        // Real official ERC-8004 Identity + Reputation: approving C3 as operator triggers
        // ReputationRegistry's self-feedback check and blocks ONLY the mirror!
        vm.prank(ownerB);
        identity.setApprovalForAll(address(ratings), true);

        (IQuietmarkRatings.Submission memory s0, bytes memory proof0) = _receipt(0, 4, 1, 20);
        (bytes memory inv0, bytes memory rat0) = _signFor(ratings, s0, INVOICE_KEY_PK, RATING_SIGNER_A_PK);

        vm.expectEmit(true, true, false, false, address(ratings));
        emit MirrorFailed(AGENT_B, s0.nullifier);
        uint256 id0 = ratings.submit(s0, proof0, inv0, rat0);

        assertEq(ratings.ratingAt(id0).rating, 20);
        assertFalse(ratings.ratingAt(id0).mirrored);

        // Confirm official ReputationRegistry recorded 0 entries from C3
        address[] memory clients = new address[](1);
        clients[0] = address(ratings);
        (uint64 cnt,,) = reputation.getSummary(AGENT_B, clients, "quietmark-paid", "");
        assertEq(cnt, 0);
    }

    function test_fork_zeroWalletAfterTransfer() public {
        // Transfer real chain-97 identity 10 -> official ERC-8004 clears agentWallet to address(0)
        vm.prank(ownerA);
        identity.transferFrom(ownerA, newOwnerA, AGENT_A);
        assertEq(identity.ownerOf(AGENT_A), newOwnerA);
        assertEq(identity.getAgentWallet(AGENT_A), address(0));

        (IQuietmarkRatings.Submission memory s0, bytes memory proof0) = _receipt(0, 4, 1, 77);
        bytes32 invD = ratings.invoiceDigest(s0.a, s0.b, s0.jobId, s0.cp, s0.cprice, s0.minTier);
        bytes memory invSig = _sign(INVOICE_KEY_PK, invD);

        // Malformed/zero-recovering signature rejected
        vm.expectRevert(ECDSA.ECDSAInvalidSignature.selector);
        ratings.submit(s0, proof0, invSig, new bytes(65));

        // Previously approved signer (cleared on transfer) rejected
        bytes32 ratD = ratings.paidRatingDigest(
            s0.a, s0.b, s0.jobId, invD, s0.nullifier, s0.tier, s0.rating, s0.deadline
        );
        vm.expectRevert(IQuietmarkRatings.UnauthorizedRatingSigner.selector);
        ratings.submit(s0, proof0, invSig, _sign(RATING_SIGNER_A_PK, ratD));

        // New owner succeeds
        uint256 id0 = ratings.submit(s0, proof0, invSig, _sign(NEW_OWNER_A_PK, ratD));
        assertTrue(ratings.ratingAt(id0).mirrored);
    }

    function test_fork_mirrorOutOfGasKeepsRating() public {
        // Pass tight gas (1,180,000) so steps 1-8 finish and official ERC-8004 mirror OOGs while rating is kept
        (IQuietmarkRatings.Submission memory s0, bytes memory proof0) = _receipt(0, 4, 1, 86);
        (bytes memory inv0, bytes memory rat0) = _signFor(ratings, s0, INVOICE_KEY_PK, RATING_SIGNER_A_PK);
        bytes memory data0 = abi.encodeCall(ratings.submit, (s0, proof0, inv0, rat0));

        vm.expectEmit(true, true, false, false, address(ratings));
        emit MirrorFailed(AGENT_B, s0.nullifier);
        (bool okTight, bytes memory ret) = address(ratings).call{gas: 1_180_000}(data0);
        assertTrue(okTight, "tight-gas submit reverted");
        uint256 id0 = abi.decode(ret, (uint256));

        assertEq(ratings.ratingAt(id0).rating, 86);
        assertFalse(ratings.ratingAt(id0).mirrored);
    }

    function test_fork_revocationClockAndSecurityChecks() public {
        // Same owner refused on official registry
        uint256 snap = vm.snapshotState();
        vm.prank(ownerA);
        identity.transferFrom(ownerA, ownerB, AGENT_A);
        (IQuietmarkRatings.Submission memory sSame, bytes memory pSame) = _receipt(0, 4, 1, 80);
        (bytes memory iSame, bytes memory rSame) = _signFor(ratings, sSame, INVOICE_KEY_PK, RATING_SIGNER_A_PK);
        vm.expectRevert(IQuietmarkRatings.SameOwner.selector);
        ratings.submit(sSame, pSame, iSame, rSame);
        vm.revertToState(snap);

        // Revocation clock: head 0 (size 1) @ t0, revoke @ t0+10, head 1 (size 2) @ t0+700 -> cutoff = 2
        uint256 t0 = block.timestamp + 1000;
        vm.warp(t0);
        WitnessedLogClient lc = new WitnessedLogClient(
            vm.parseJsonString(bundleJson, ".origin"),
            vm.parseJsonBytes32(bundleJson, ".witnessKey"),
            uint64(vm.parseJsonUint(bundleJson, ".heads[0].size")),
            vm.parseJsonBytes32(bundleJson, ".heads[0].root")
        );
        QuietmarkRatings qr = new QuietmarkRatings(lc, IReceiptVerifier(address(verifier)), identity, reputation);
        vm.prank(ownerB);
        qr.addInvoiceKey(AGENT_B, invoiceKey);
        vm.warp(t0 + 10);
        vm.prank(ownerB);
        qr.revokeInvoiceKey(AGENT_B, invoiceKey);

        vm.warp(t0 + 700);
        _pushHead(lc, 1);
        vm.warp(t0 + 800);
        _pushHead(lc, 2);
        vm.warp(t0 + 900);
        _pushHead(lc, 3);
        vm.warp(t0 + 1000);
        _pushHead(lc, 4);

        // Before cutoff (leaf 0 < 2) accepted
        (IQuietmarkRatings.Submission memory s0, bytes memory p0) = _receipt(0, 4, 1, 88);
        s0.cutoffHeadIndex = 1;
        (bytes memory i0, bytes memory r0) = _signFor(qr, s0, INVOICE_KEY_PK, RATING_SIGNER_A_PK);
        qr.submit(s0, p0, i0, r0);

        // At cutoff (leaf 2 == 2) rejected
        (IQuietmarkRatings.Submission memory s2, bytes memory p2) = _receipt(2, 4, 1, 88);
        s2.cutoffHeadIndex = 1;
        (bytes memory i2, bytes memory r2) = _signFor(qr, s2, INVOICE_KEY_PK, RATING_SIGNER_A_PK);
        vm.expectRevert(IQuietmarkRatings.InvoiceKeyRevokedError.selector);
        qr.submit(s2, p2, i2, r2);

        // Non-earliest cutoff head (index 2 instead of 1) rejected
        s2.cutoffHeadIndex = 2;
        vm.expectRevert(IQuietmarkRatings.NotEarliestCutoffHead.selector);
        qr.submit(s2, p2, i2, r2);

        // Frozen C1 rejected
        lc.reportEquivocation(
            2,
            vm.parseJsonBytes32(bundleJson, ".heads[1].root"),
            vm.parseJsonBytes32(bundleJson, ".heads[1].nonce"),
            vm.parseJsonBytes(bundleJson, ".heads[1].witnessSig"),
            vm.parseJsonBytes32(bundleJson, ".equivocationAtSize2.root"),
            vm.parseJsonBytes32(bundleJson, ".equivocationAtSize2.nonce"),
            vm.parseJsonBytes(bundleJson, ".equivocationAtSize2.witnessSig")
        );
        (IQuietmarkRatings.Submission memory s1, bytes memory p1) = _receipt(1, 4, 2, 70);
        s1.cutoffHeadIndex = 1;
        (bytes memory i1, bytes memory r1) = _signFor(qr, s1, INVOICE_KEY_PK, RATING_SIGNER_A2_PK);
        vm.expectRevert(IQuietmarkRatings.LogClientFrozen.selector);
        qr.submit(s1, p1, i1, r1);
    }
}
