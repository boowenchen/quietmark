// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test, console2} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {WitnessedLogClient} from "../../src/WitnessedLogClient.sol";
import {HonkVerifier} from "../../src/verifier/HonkVerifier.sol";
import {QuietmarkRatings} from "../../src/QuietmarkRatings.sol";
import {IQuietmarkRatings, IReceiptVerifier} from "../../src/IQuietmarkRatings.sol";
import {MockERC8004Identity, MockERC8004Reputation} from "./MockERC8004.sol";

/// @notice Full unit, cross-language vector, real-proof and THREAT-MODEL section 4 test suite for C3.
contract QuietmarkRatingsTest is Test {
    uint256 internal constant PAYER_A_PK = 0xA11CE;
    uint256 internal constant PAYER_A2_PK = 0xA22CE;
    uint256 internal constant PAYEE_B_PK = 0xB0B01;
    uint256 internal constant INVOICE_KEY_PK = 0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d;
    uint256 internal constant OTHER_KEY_PK = 0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a;
    uint256 internal constant NEW_OWNER_PK = 0xCAFE01;

    address internal constant CHAIN97_IDENTITY_ADDR = 0x8004A818BFB912233c491871b3d84c89A494BD9e;

    address internal payerA;
    address internal payerA2;
    address internal payeeB;
    address internal invoiceKey;
    address internal otherKey;
    address internal newOwner;

    MockERC8004Identity internal identity;
    MockERC8004Reputation internal reputation;
    WitnessedLogClient internal logClient;
    HonkVerifier internal verifier;
    QuietmarkRatings internal ratings;

    string internal forkBundleJson;
    uint256 internal constant AGENT_A = 10;
    uint256 internal constant AGENT_B = 11;
    uint256 internal constant AGENT_A2 = 12;

    uint256 internal constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    event PaidRating(
        uint256 indexed a,
        uint256 indexed b,
        bytes32 indexed jobId,
        uint8 tier,
        uint8 rating,
        uint256 headIndex,
        uint256 leafIndex,
        bytes32 nullifier
    );
    event MirrorSucceeded(uint256 indexed ratingId, uint256 indexed b, bytes32 indexed nullifier);
    event MirrorFailed(uint256 indexed b, bytes32 indexed nullifier);

    function setUp() public {
        vm.chainId(97);
        vm.warp(1_700_000_000);

        payerA = vm.addr(PAYER_A_PK);
        payerA2 = vm.addr(PAYER_A2_PK);
        payeeB = vm.addr(PAYEE_B_PK);
        invoiceKey = vm.addr(INVOICE_KEY_PK);
        otherKey = vm.addr(OTHER_KEY_PK);
        newOwner = vm.addr(NEW_OWNER_PK);

        // Place MockERC8004Identity at the exact chain-97 official address so pre-generated R matches.
        MockERC8004Identity impl = new MockERC8004Identity();
        vm.etch(CHAIN97_IDENTITY_ADDR, address(impl).code);
        identity = MockERC8004Identity(CHAIN97_IDENTITY_ADDR);
        reputation = new MockERC8004Reputation(identity);

        identity.mint(AGENT_A, payerA);
        identity.mint(AGENT_B, payeeB);
        identity.mint(AGENT_A2, payerA2);

        forkBundleJson = vm.readFile("../fixtures/proofs/fork97-bundle.json");
        string memory origin = vm.parseJsonString(forkBundleJson, ".origin");
        bytes32 witnessKey = vm.parseJsonBytes32(forkBundleJson, ".witnessKey");
        uint64 size0 = uint64(vm.parseJsonUint(forkBundleJson, ".heads[0].size"));
        bytes32 root0 = vm.parseJsonBytes32(forkBundleJson, ".heads[0].root");

        logClient = new WitnessedLogClient(origin, witnessKey, size0, root0);
        // Advance heads 1..4 (sizes 2, 3, 4, 5) with 100s spacing
        for (uint256 i = 1; i < 5; i++) {
            vm.warp(block.timestamp + 100);
            _pushBundleHead(i);
        }

        verifier = new HonkVerifier();
        ratings = new QuietmarkRatings(logClient, IReceiptVerifier(address(verifier)), identity, reputation);

        vm.prank(payeeB);
        ratings.addInvoiceKey(AGENT_B, invoiceKey);
    }

    // --------------------------------------------------------------- helpers

    function _pushBundleHead(uint256 i) internal returns (uint256) {
        string memory p = string.concat(".heads[", vm.toString(i), "]");
        uint64 sz = uint64(vm.parseJsonUint(forkBundleJson, string.concat(p, ".size")));
        bytes32 rt = vm.parseJsonBytes32(forkBundleJson, string.concat(p, ".root"));
        bytes32 nonce = vm.parseJsonBytes32(forkBundleJson, string.concat(p, ".nonce"));
        bytes memory sig = vm.parseJsonBytes(forkBundleJson, string.concat(p, ".witnessSig"));
        bytes32[] memory cons = vm.parseJsonBytes32Array(forkBundleJson, string.concat(p, ".consistencyFromPrev"));
        return logClient.submitHead(sz, rt, nonce, sig, cons);
    }

    function _bundleReceipt(uint256 idx, uint256 headIndex, uint8 minTier, uint8 ratingVal, uint64 deadline)
        internal
        view
        returns (IQuietmarkRatings.Submission memory s, bytes memory proof)
    {
        string memory p = string.concat(".receipts[", vm.toString(idx), "]");
        s.a = vm.parseUint(vm.parseJsonString(forkBundleJson, string.concat(p, ".a")));
        s.b = vm.parseUint(vm.parseJsonString(forkBundleJson, string.concat(p, ".b")));
        s.jobId = vm.parseJsonBytes32(forkBundleJson, string.concat(p, ".jobId"));
        s.cp = vm.parseJsonBytes32(forkBundleJson, string.concat(p, ".Cp"));
        s.cprice = vm.parseJsonBytes32(forkBundleJson, string.concat(p, ".Cprice"));
        s.minTier = minTier;
        s.tier = uint8(vm.parseJsonUint(forkBundleJson, string.concat(p, ".tier")));
        s.rating = ratingVal;
        s.deadline = deadline;
        s.headIndex = headIndex;
        s.leafIndex = vm.parseJsonUint(forkBundleJson, string.concat(p, ".leafIndex"));
        s.entry = vm.parseJsonBytes32(forkBundleJson, string.concat(p, ".entry"));
        s.path = headIndex == 4
            ? vm.parseJsonBytes32Array(forkBundleJson, string.concat(p, ".pathAtSize5"))
            : vm.parseJsonBytes32Array(forkBundleJson, string.concat(p, ".pathAtMinSize"));
        s.nullifier = vm.parseJsonBytes32(forkBundleJson, string.concat(p, ".nullifier"));
        s.cutoffHeadIndex = 0;
        proof = vm.parseJsonBytes(forkBundleJson, string.concat(p, ".proof"));
    }

    function _sign(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signSubmission(
        IQuietmarkRatings.Submission memory s,
        uint256 invPk,
        uint256 ratPk
    ) internal view returns (bytes memory invSig, bytes memory ratSig) {
        bytes32 invD = ratings.invoiceDigest(s.a, s.b, s.jobId, s.cp, s.cprice, s.minTier);
        bytes32 ratD = ratings.paidRatingDigest(s.a, s.b, s.jobId, invD, s.nullifier, s.tier, s.rating, s.deadline);
        invSig = _sign(invPk, invD);
        ratSig = _sign(ratPk, ratD);
    }

    // ----------------------------------------- cross-language vector checks

    function test_eip712AndReferenceMatchCrossLanguageVectors() public view {
        string memory vJson = vm.readFile("../fixtures/vectors.json");
        assertEq(ratings.REF_TAG(), vm.parseJsonBytes32(vJson, ".refTag"));
        assertEq(ratings.INVOICE_TYPEHASH(), vm.parseJsonBytes32(vJson, ".eip712.typehashes.Invoice"));
        assertEq(ratings.PAID_RATING_TYPEHASH(), vm.parseJsonBytes32(vJson, ".eip712.typehashes.PaidRating"));

        // Reference vectors (chain 97 cases 0 and 1)
        for (uint256 i = 0; i < 2; i++) {
            string memory rp = string.concat(".reference[", vm.toString(i), "]");
            uint256 a = vm.parseUint(vm.parseJsonString(vJson, string.concat(rp, ".a")));
            uint256 b = vm.parseUint(vm.parseJsonString(vJson, string.concat(rp, ".b")));
            bytes32 jobId = vm.parseJsonBytes32(vJson, string.concat(rp, ".jobId"));
            bytes32 expectedR = vm.parseJsonBytes32(vJson, string.concat(rp, ".R"));
            assertEq(ratings.computeReference(a, b, jobId), expectedR);
        }

        for (uint256 i = 0; i < 3; i++) {
            _checkEip712VectorCase(vJson, string.concat(".eip712.cases[", vm.toString(i), "]"));
        }
    }

    function _checkEip712VectorCase(string memory vJson, string memory cp) internal view {
        uint256 a = vm.parseUint(vm.parseJsonString(vJson, string.concat(cp, ".invoice.message.a")));
        uint256 b = vm.parseUint(vm.parseJsonString(vJson, string.concat(cp, ".invoice.message.b")));
        bytes32 jobId = vm.parseJsonBytes32(vJson, string.concat(cp, ".invoice.message.jobId"));
        bytes32 gotInvDigest = ratings.invoiceDigest(
            a,
            b,
            jobId,
            vm.parseJsonBytes32(vJson, string.concat(cp, ".invoice.message.Cp")),
            vm.parseJsonBytes32(vJson, string.concat(cp, ".invoice.message.Cprice")),
            uint8(vm.parseJsonUint(vJson, string.concat(cp, ".invoice.message.minTier")))
        );
        assertEq(ratings.invoiceDomainSeparator(), vm.parseJsonBytes32(vJson, string.concat(cp, ".invoice.domainSeparator")));
        assertEq(gotInvDigest, vm.parseJsonBytes32(vJson, string.concat(cp, ".invoice.digest")));
        assertEq(
            ECDSA.recover(gotInvDigest, vm.parseJsonBytes(vJson, string.concat(cp, ".invoice.signature"))),
            vm.parseJsonAddress(vJson, string.concat(cp, ".invoice.signer"))
        );

        bytes32 gotRatStruct = _ratingStructHash(vJson, cp, a, b, jobId, gotInvDigest);
        assertEq(gotRatStruct, vm.parseJsonBytes32(vJson, string.concat(cp, ".rating.structHash")));
    }

    function _ratingStructHash(
        string memory vJson,
        string memory cp,
        uint256 a,
        uint256 b,
        bytes32 jobId,
        bytes32 invDigest
    ) internal view returns (bytes32) {
        bytes32 nullifier = vm.parseJsonBytes32(vJson, string.concat(cp, ".rating.message.nullifier"));
        uint8 tier = uint8(vm.parseJsonUint(vJson, string.concat(cp, ".rating.message.tier")));
        uint8 r = uint8(vm.parseJsonUint(vJson, string.concat(cp, ".rating.message.rating")));
        uint64 dl = uint64(vm.parseUint(vm.parseJsonString(vJson, string.concat(cp, ".rating.message.deadline"))));
        return keccak256(abi.encode(ratings.PAID_RATING_TYPEHASH(), a, b, jobId, invDigest, nullifier, tier, r, dl));
    }

    function test_assetAndTierTables() public view {
        assertEq(ratings.assetCount(), 5);
        assertEq(ratings.minUnits(0), 10_000);
        assertEq(ratings.minUnits(1), 1_000_000);
        assertEq(ratings.minUnits(2), 10_000_000);
        assertEq(ratings.minUnits(3), 100_000_000);
        assertEq(ratings.minUnits(4), 1_000_000_000);
        assertEq(ratings.tierTag(0), "T0");
        assertEq(ratings.tierTag(4), "T4");
        (string memory id0, uint8 dec0) = ratings.asset(0);
        assertEq(id0, "nep141:bnb-0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d.omdep.near");
        assertEq(dec0, 18);
        (string memory id3, uint8 dec3) = ratings.asset(3);
        assertEq(id3, "nep141:usdt.tether-token.near");
        assertEq(dec3, 6);
    }

    // ----------------------------------- THREAT-MODEL section 4 attack tests

    function test_noAmountOnChain() public {
        (IQuietmarkRatings.Submission memory s, bytes memory proof) =
            _bundleReceipt(0, 4, 1, 95, uint64(block.timestamp + 3600));
        (bytes memory invSig, bytes memory ratSig) = _signSubmission(s, INVOICE_KEY_PK, PAYER_A_PK);

        bytes memory callData = abi.encodeCall(ratings.submit, (s, proof, invSig, ratSig));
        // Private fields of leaf 0: amount "2500000", recipient "payee-b11-acc0.near", asset "nep141:usdt.tether-token.near"
        assertFalse(_containsBytes(callData, bytes("2500000")), "amount leaked in calldata");
        assertFalse(_containsBytes(callData, bytes("payee-b11-acc0.near")), "recipient leaked in calldata");
        assertFalse(_containsBytes(callData, bytes("nep141:usdt.tether-token.near")), "asset leaked in calldata");

        vm.recordLogs();
        uint256 id = ratings.submit(s, proof, invSig, ratSig);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            assertFalse(_containsBytes(logs[i].data, bytes("2500000")), "amount leaked in logs");
            assertFalse(_containsBytes(logs[i].data, bytes("payee-b11-acc0.near")), "recipient leaked in logs");
        }

        IQuietmarkRatings.RatingRecord memory rec = ratings.ratingAt(id);
        assertEq(rec.a, AGENT_A);
        assertEq(rec.b, AGENT_B);
        assertEq(rec.tier, 1);
        assertEq(rec.rating, 95);
        assertTrue(rec.mirrored);

        address[] memory clients = new address[](1);
        clients[0] = address(ratings);
        (uint64 cnt, int128 val, uint8 dec) = reputation.getSummary(AGENT_B, clients, "quietmark-paid", "T1");
        assertEq(cnt, 1);
        assertEq(val, 95);
        assertEq(dec, 0);
    }

    function test_selfRatingRejected() public {
        (IQuietmarkRatings.Submission memory s, bytes memory proof) =
            _bundleReceipt(0, 4, 1, 90, uint64(block.timestamp + 3600));
        s.a = AGENT_B;
        s.b = AGENT_B;
        (bytes memory invSig, bytes memory ratSig) = _signSubmission(s, INVOICE_KEY_PK, PAYEE_B_PK);
        vm.expectRevert(IQuietmarkRatings.SelfRating.selector);
        ratings.submit(s, proof, invSig, ratSig);

        // Also: rating signer authorized for BOTH a and b must be rejected in step 7
        (IQuietmarkRatings.Submission memory s2, bytes memory proof2) =
            _bundleReceipt(0, 4, 1, 90, uint64(block.timestamp + 3600));
        vm.prank(payeeB);
        identity.approve(payerA, AGENT_B);
        (bytes memory invSig2, bytes memory ratSig2) = _signSubmission(s2, INVOICE_KEY_PK, PAYER_A_PK);
        vm.expectRevert(IQuietmarkRatings.RatingSignerAuthorizedForPayee.selector);
        ratings.submit(s2, proof2, invSig2, ratSig2);
    }

    function test_sameOwnerRejected() public {
        vm.prank(payerA);
        identity.transferFrom(payerA, payeeB, AGENT_A);

        (IQuietmarkRatings.Submission memory s, bytes memory proof) =
            _bundleReceipt(0, 4, 1, 90, uint64(block.timestamp + 3600));
        (bytes memory invSig, bytes memory ratSig) = _signSubmission(s, INVOICE_KEY_PK, PAYEE_B_PK);
        vm.expectRevert(IQuietmarkRatings.SameOwner.selector);
        ratings.submit(s, proof, invSig, ratSig);
    }

    function test_noInvoiceRejected() public {
        (IQuietmarkRatings.Submission memory s, bytes memory proof) =
            _bundleReceipt(0, 4, 1, 10, uint64(block.timestamp + 3600));
        // Signed by an unregistered key (drive-by rater)
        (bytes memory badInvSig, bytes memory ratSig) = _signSubmission(s, OTHER_KEY_PK, PAYER_A_PK);
        vm.expectRevert(IQuietmarkRatings.UnknownInvoiceKey.selector);
        ratings.submit(s, proof, badInvSig, ratSig);
    }

    function test_priceMismatchRejected() public {
        (IQuietmarkRatings.Submission memory s, bytes memory proof) =
            _bundleReceipt(0, 4, 1, 80, uint64(block.timestamp + 3600));
        // Attacker swaps Cprice (different invoiced price than what receipt proves)
        s.cprice = bytes32(uint256(s.cprice) ^ 1);
        (bytes memory invSig, bytes memory ratSig) = _signSubmission(s, INVOICE_KEY_PK, PAYER_A_PK);
        vm.expectRevert(); // HonkVerifier reverts SumcheckFailed / proof check fails
        ratings.submit(s, proof, invSig, ratSig);
    }

    function test_jobSingleUse() public {
        // Submit leaf 0 (job-1, nullifier 0) -> succeeds
        (IQuietmarkRatings.Submission memory s0, bytes memory proof0) =
            _bundleReceipt(0, 4, 1, 88, uint64(block.timestamp + 3600));
        (bytes memory inv0, bytes memory rat0) = _signSubmission(s0, INVOICE_KEY_PK, PAYER_A_PK);
        ratings.submit(s0, proof0, inv0, rat0);

        // Submit leaf 4 (SAME job-1, FRESH nullifier 4, real valid ZK proof!) -> JobUsed
        (IQuietmarkRatings.Submission memory s4, bytes memory proof4) =
            _bundleReceipt(4, 4, 1, 99, uint64(block.timestamp + 3600));
        assertTrue(s4.nullifier != s0.nullifier);
        assertEq(s4.jobId, s0.jobId);
        (bytes memory inv4, bytes memory rat4) = _signSubmission(s4, INVOICE_KEY_PK, PAYER_A_PK);
        vm.expectRevert(IQuietmarkRatings.JobUsed.selector);
        ratings.submit(s4, proof4, inv4, rat4);
    }

    function test_nullifierSingleUse() public {
        (IQuietmarkRatings.Submission memory s0, bytes memory proof0) =
            _bundleReceipt(0, 4, 1, 88, uint64(block.timestamp + 3600));
        (bytes memory inv0, bytes memory rat0) = _signSubmission(s0, INVOICE_KEY_PK, PAYER_A_PK);
        ratings.submit(s0, proof0, inv0, rat0);

        // Try reusing the exact same nullifier even with a different jobId
        s0.jobId = keccak256("other-job");
        (bytes memory inv1, bytes memory rat1) = _signSubmission(s0, INVOICE_KEY_PK, PAYER_A_PK);
        vm.expectRevert(IQuietmarkRatings.NullifierUsed.selector);
        ratings.submit(s0, proof0, inv1, rat1);
    }

    function test_revokedKeyBeforeCutoffAccepted() public {
        // Deploy fresh C1 & C3 with controlled timestamps around revocation:
        // head 0 (size 1) @ t0, revoke @ t0 + 10 (graceEnd = t0 + 610)
        // head 1 (size 2) @ t0 + 700 >= graceEnd  --> cutoff = 2, cutoffHeadIndex = 1
        // head 2 (size 3) @ t0 + 800
        // head 3 (size 4) @ t0 + 900
        // head 4 (size 5) @ t0 + 1000
        (WitnessedLogClient lc, QuietmarkRatings qr) = _deployRevocationScenario();

        // Leaf 1 (leafIndex = 1 < cutoff = 2), proven against head 4 (size 5), with cutoffHeadIndex = 1
        (IQuietmarkRatings.Submission memory s1, bytes memory proof1) =
            _bundleReceipt(1, 4, 1, 91, uint64(block.timestamp + 3600));
        s1.cutoffHeadIndex = 1;
        bytes32 invD = qr.invoiceDigest(s1.a, s1.b, s1.jobId, s1.cp, s1.cprice, s1.minTier);
        bytes32 ratD = qr.paidRatingDigest(s1.a, s1.b, s1.jobId, invD, s1.nullifier, s1.tier, s1.rating, s1.deadline);
        uint256 id = qr.submit(s1, proof1, _sign(INVOICE_KEY_PK, invD), _sign(PAYER_A2_PK, ratD));
        assertEq(qr.ratingAt(id).leafIndex, 1);
        assertEq(lc.headCount(), 5);
    }

    function test_revocationDoesNotVoidPaidInvoices() public {
        // Same as above, verifying leaf 0 paid BEFORE revocation stays rateable even after grace + later heads
        (, QuietmarkRatings qr) = _deployRevocationScenario();

        (IQuietmarkRatings.Submission memory s0, bytes memory proof0) =
            _bundleReceipt(0, 4, 1, 25, uint64(block.timestamp + 3600));
        s0.cutoffHeadIndex = 1;
        bytes32 invD = qr.invoiceDigest(s0.a, s0.b, s0.jobId, s0.cp, s0.cprice, s0.minTier);
        bytes32 ratD = qr.paidRatingDigest(s0.a, s0.b, s0.jobId, invD, s0.nullifier, s0.tier, s0.rating, s0.deadline);
        uint256 id = qr.submit(s0, proof0, _sign(INVOICE_KEY_PK, invD), _sign(PAYER_A_PK, ratD));
        assertEq(qr.ratingAt(id).rating, 25);
    }

    function test_revokedKeyAtCutoffRejected() public {
        (, QuietmarkRatings qr) = _deployRevocationScenario();
        // Leaf 2 has leafIndex == cutoff (2) -> must be rejected
        (IQuietmarkRatings.Submission memory s2, bytes memory proof2) =
            _bundleReceipt(2, 4, 1, 80, uint64(block.timestamp + 3600));
        s2.cutoffHeadIndex = 1;
        bytes32 invD = qr.invoiceDigest(s2.a, s2.b, s2.jobId, s2.cp, s2.cprice, s2.minTier);
        bytes32 ratD = qr.paidRatingDigest(s2.a, s2.b, s2.jobId, invD, s2.nullifier, s2.tier, s2.rating, s2.deadline);
        vm.expectRevert(IQuietmarkRatings.InvoiceKeyRevokedError.selector);
        qr.submit(s2, proof2, _sign(INVOICE_KEY_PK, invD), _sign(PAYER_A_PK, ratD));
    }

    function test_revokedKeyAfterCutoffRejected() public {
        (, QuietmarkRatings qr) = _deployRevocationScenario();
        // Leaf 3 has leafIndex == 3 > cutoff (2) -> must be rejected
        (IQuietmarkRatings.Submission memory s3, bytes memory proof3) =
            _bundleReceipt(3, 4, 0, 80, uint64(block.timestamp + 3600));
        s3.cutoffHeadIndex = 1;
        bytes32 invD = qr.invoiceDigest(s3.a, s3.b, s3.jobId, s3.cp, s3.cprice, s3.minTier);
        bytes32 ratD = qr.paidRatingDigest(s3.a, s3.b, s3.jobId, invD, s3.nullifier, s3.tier, s3.rating, s3.deadline);
        vm.expectRevert(IQuietmarkRatings.InvoiceKeyRevokedError.selector);
        qr.submit(s3, proof3, _sign(INVOICE_KEY_PK, invD), _sign(PAYER_A_PK, ratD));
    }

    function test_notEarliestHeadRejected() public {
        (, QuietmarkRatings qr) = _deployRevocationScenario();
        // Passing cutoffHeadIndex = 2 (size 3) instead of earliest = 1 (size 2) to sneak leaf 2 through
        (IQuietmarkRatings.Submission memory s2, bytes memory proof2) =
            _bundleReceipt(2, 4, 1, 80, uint64(block.timestamp + 3600));
        s2.cutoffHeadIndex = 2;
        bytes32 invD = qr.invoiceDigest(s2.a, s2.b, s2.jobId, s2.cp, s2.cprice, s2.minTier);
        bytes32 ratD = qr.paidRatingDigest(s2.a, s2.b, s2.jobId, invD, s2.nullifier, s2.tier, s2.rating, s2.deadline);
        vm.expectRevert(IQuietmarkRatings.NotEarliestCutoffHead.selector);
        qr.submit(s2, proof2, _sign(INVOICE_KEY_PK, invD), _sign(PAYER_A_PK, ratD));

        // Passing cutoffHeadIndex = 0 (accepted before graceEnd) -> CutoffHeadTooEarly
        s2.cutoffHeadIndex = 0;
        vm.expectRevert(IQuietmarkRatings.CutoffHeadTooEarly.selector);
        qr.submit(s2, proof2, _sign(INVOICE_KEY_PK, invD), _sign(PAYER_A_PK, ratD));

        // Passing out-of-range cutoffHeadIndex -> InvalidCutoffHead
        s2.cutoffHeadIndex = 99;
        vm.expectRevert(IQuietmarkRatings.InvalidCutoffHead.selector);
        qr.submit(s2, proof2, _sign(INVOICE_KEY_PK, invD), _sign(PAYER_A_PK, ratD));
    }

    function test_revokedKeyBeforeGraceHeadArrivesAccepted() public {
        // Revoke key on the default fixture where latest head was accepted BEFORE revokedAt + 10m
        vm.prank(payeeB);
        ratings.revokeInvoiceKey(AGENT_B, invoiceKey);
        (IQuietmarkRatings.Submission memory s0, bytes memory proof0) =
            _bundleReceipt(0, 4, 1, 77, uint64(block.timestamp + 3600));
        (bytes memory inv0, bytes memory rat0) = _signSubmission(s0, INVOICE_KEY_PK, PAYER_A_PK);
        uint256 id = ratings.submit(s0, proof0, inv0, rat0);
        assertEq(ratings.ratingAt(id).rating, 77);
    }

    function test_operatorApprovalOnlyBlocksMirror() public {
        // Censoring payee approves C3 as ERC-8004 operator so ERC-8004 blocks self-feedback from C3
        vm.prank(payeeB);
        identity.setApprovalForAll(address(ratings), true);

        (IQuietmarkRatings.Submission memory s0, bytes memory proof0) =
            _bundleReceipt(0, 4, 1, 15, uint64(block.timestamp + 3600));
        (bytes memory inv0, bytes memory rat0) = _signSubmission(s0, INVOICE_KEY_PK, PAYER_A_PK);

        vm.expectEmit(true, true, false, false, address(ratings));
        emit MirrorFailed(AGENT_B, s0.nullifier);
        uint256 id = ratings.submit(s0, proof0, inv0, rat0);

        IQuietmarkRatings.RatingRecord memory rec = ratings.ratingAt(id);
        assertEq(rec.rating, 15);
        assertFalse(rec.mirrored);
        assertEq(ratings.ratingCount(), 1);
        assertEq(ratings.payeeSummary(AGENT_B).count, 1);
    }

    function test_wrongPayeeRejected() public {
        // Swap b from AGENT_B (11) to AGENT_A2 (12) — invoice key registered on AGENT_A2 too,
        // so it reaches the ZK proof check and fails because R binds b!
        vm.prank(payerA2);
        ratings.addInvoiceKey(AGENT_A2, invoiceKey);

        (IQuietmarkRatings.Submission memory s, bytes memory proof) =
            _bundleReceipt(0, 4, 1, 50, uint64(block.timestamp + 3600));
        s.b = AGENT_A2;
        (bytes memory invSig, bytes memory ratSig) = _signSubmission(s, INVOICE_KEY_PK, PAYER_A_PK);
        vm.expectRevert();
        ratings.submit(s, proof, invSig, ratSig);
    }

    function test_submissionCannotBeAlteredAndRecordsOnce() public {
        (IQuietmarkRatings.Submission memory s, bytes memory proof) =
            _bundleReceipt(0, 4, 1, 82, uint64(block.timestamp + 3600));
        (bytes memory invSig, bytes memory ratSig) = _signSubmission(s, INVOICE_KEY_PK, PAYER_A_PK);

        // Tamper rating value -> rating signature recovers wrong signer
        s.rating = 100;
        vm.expectRevert(IQuietmarkRatings.UnauthorizedRatingSigner.selector);
        ratings.submit(s, proof, invSig, ratSig);
        s.rating = 82;

        // Tamper tier -> fails proof verification
        s.tier = 2;
        vm.expectRevert();
        ratings.submit(s, proof, invSig, ratSig);
        s.tier = 1;

        // Tamper deadline -> rating signature recovers wrong signer
        s.deadline += 1;
        vm.expectRevert(IQuietmarkRatings.UnauthorizedRatingSigner.selector);
        ratings.submit(s, proof, invSig, ratSig);
        s.deadline -= 1;

        // Legitimate submission relayed by anyone succeeds once
        vm.prank(otherKey);
        ratings.submit(s, proof, invSig, ratSig);
        assertEq(ratings.ratingCount(), 1);

        // Identical resend reverts NullifierUsed (recorded once)
        vm.prank(otherKey);
        vm.expectRevert(IQuietmarkRatings.NullifierUsed.selector);
        ratings.submit(s, proof, invSig, ratSig);
        assertEq(ratings.ratingCount(), 1);
    }

    function test_zeroWalletAfterTransfer() public {
        // Transfer identity A to newOwner -> ERC-8004 clears agentWallet(A) to address(0)
        vm.prank(payerA);
        identity.transferFrom(payerA, newOwner, AGENT_A);
        assertEq(identity.ownerOf(AGENT_A), newOwner);
        assertEq(identity.getAgentWallet(AGENT_A), address(0));

        (IQuietmarkRatings.Submission memory s, bytes memory proof) =
            _bundleReceipt(0, 4, 1, 75, uint64(block.timestamp + 3600));
        bytes32 invD = ratings.invoiceDigest(s.a, s.b, s.jobId, s.cp, s.cprice, s.minTier);
        bytes memory invSig = _sign(INVOICE_KEY_PK, invD);

        // 1. Forged/malformed signature that would recover address(0) under raw ecrecover -> OZ ECDSA reverts
        bytes memory zeroSig = new bytes(65);
        vm.expectRevert(ECDSA.ECDSAInvalidSignature.selector);
        ratings.submit(s, proof, invSig, zeroSig);

        // 2. Old owner / old wallet signature rejected
        bytes32 ratD = ratings.paidRatingDigest(s.a, s.b, s.jobId, invD, s.nullifier, s.tier, s.rating, s.deadline);
        vm.expectRevert(IQuietmarkRatings.UnauthorizedRatingSigner.selector);
        ratings.submit(s, proof, invSig, _sign(PAYER_A_PK, ratD));

        // 3. New owner succeeds even though agentWallet is zero
        uint256 id = ratings.submit(s, proof, invSig, _sign(NEW_OWNER_PK, ratD));
        assertEq(ratings.ratingAt(id).rating, 75);
    }

    function test_invalidInclusionRejected() public {
        (IQuietmarkRatings.Submission memory s, bytes memory proof) =
            _bundleReceipt(0, 4, 1, 90, uint64(block.timestamp + 3600));
        (bytes memory invSig, bytes memory ratSig) = _signSubmission(s, INVOICE_KEY_PK, PAYER_A_PK);

        // Tampered Merkle sibling in inclusion path
        s.path[0] = bytes32(uint256(s.path[0]) ^ 1);
        vm.expectRevert(IQuietmarkRatings.InvalidInclusion.selector);
        ratings.submit(s, proof, invSig, ratSig);
        s.path[0] = bytes32(uint256(s.path[0]) ^ 1);

        // Out-of-range headIndex (C1 verifyInclusion returns false)
        s.headIndex = 99;
        vm.expectRevert(IQuietmarkRatings.InvalidInclusion.selector);
        ratings.submit(s, proof, invSig, ratSig);
        s.headIndex = 4;

        // Wrong leafIndex (real proof + real path for leaf 0 claimed at leaf 1)
        s.leafIndex = 1;
        vm.expectRevert(IQuietmarkRatings.InvalidInclusion.selector);
        ratings.submit(s, proof, invSig, ratSig);
    }

    function test_equivocationFreezes() public {
        uint64 sz = uint64(vm.parseJsonUint(forkBundleJson, ".heads[1].size"));
        bytes32 rootA = vm.parseJsonBytes32(forkBundleJson, ".heads[1].root");
        bytes32 nonceA = vm.parseJsonBytes32(forkBundleJson, ".heads[1].nonce");
        bytes memory sigA = vm.parseJsonBytes(forkBundleJson, ".heads[1].witnessSig");

        bytes32 rootB = vm.parseJsonBytes32(forkBundleJson, ".equivocationAtSize2.root");
        bytes32 nonceB = vm.parseJsonBytes32(forkBundleJson, ".equivocationAtSize2.nonce");
        bytes memory sigB = vm.parseJsonBytes(forkBundleJson, ".equivocationAtSize2.witnessSig");

        logClient.reportEquivocation(sz, rootA, nonceA, sigA, rootB, nonceB, sigB);
        assertTrue(logClient.frozen());

        (IQuietmarkRatings.Submission memory s, bytes memory proof) =
            _bundleReceipt(0, 4, 1, 90, uint64(block.timestamp + 3600));
        (bytes memory invSig, bytes memory ratSig) = _signSubmission(s, INVOICE_KEY_PK, PAYER_A_PK);
        vm.expectRevert(IQuietmarkRatings.LogClientFrozen.selector);
        ratings.submit(s, proof, invSig, ratSig);
    }

    function _encodeBundleSubmit(uint256 idx, uint8 minTier, uint8 ratingVal, uint256 payerPk)
        internal
        view
        returns (bytes memory callData, bytes32 nullifier)
    {
        (IQuietmarkRatings.Submission memory s, bytes memory proof) =
            _bundleReceipt(idx, 4, minTier, ratingVal, uint64(block.timestamp + 3600));
        (bytes memory inv, bytes memory rat) = _signSubmission(s, INVOICE_KEY_PK, payerPk);
        return (abi.encodeCall(ratings.submit, (s, proof, inv, rat)), s.nullifier);
    }

    function test_mirrorOutOfGasKeepsRating() public {
        // Case A: mirror burns all forwarded gas (hits MIRROR_GAS cap) -> caught, rating kept!
        reputation.setBurnGas(true);
        (bytes memory data0, bytes32 nul0) = _encodeBundleSubmit(0, 1, 84, PAYER_A_PK);
        vm.expectEmit(true, true, false, false, address(ratings));
        emit MirrorFailed(AGENT_B, nul0);
        (bool okA, bytes memory retA) = address(ratings).call(data0);
        assertTrue(okA);
        uint256 id0 = abi.decode(retA, (uint256));
        assertEq(ratings.ratingAt(id0).rating, 84);
        assertFalse(ratings.ratingAt(id0).mirrored);

        // Case B: caller passes tight gas (1,100,000) leaving < MIRROR_RESERVE_GAS -> mirror skipped, rating kept!
        reputation.setBurnGas(false);
        {
            (bytes memory data2, bytes32 nul2) = _encodeBundleSubmit(2, 1, 71, PAYER_A_PK);
            vm.expectEmit(true, true, false, false, address(ratings));
            emit MirrorFailed(AGENT_B, nul2);
            (bool okB, bytes memory retB) = address(ratings).call{gas: 1_100_000}(data2);
            assertTrue(okB, "Case B call failed");
            uint256 id2 = abi.decode(retB, (uint256));
            assertEq(ratings.ratingAt(id2).rating, 71);
            assertFalse(ratings.ratingAt(id2).mirrored, "Case B should not mirror");
        }

        // Case C: caller passes gas (1,180,000) leaving > 50k reserve but < mirror cost -> mirror OOGs inside giveFeedback
        {
            (bytes memory data3, bytes32 nul3) = _encodeBundleSubmit(3, 0, 62, PAYER_A_PK);
            vm.expectEmit(true, true, false, false, address(ratings));
            emit MirrorFailed(AGENT_B, nul3);
            (bool okC, bytes memory retC) = address(ratings).call{gas: 1_180_000}(data3);
            assertTrue(okC, "Case C call failed");
            uint256 id3 = abi.decode(retC, (uint256));
            assertEq(ratings.ratingAt(id3).rating, 62);
            assertFalse(ratings.ratingAt(id3).mirrored, "Case C should not mirror");
        }
        assertEq(ratings.ratingCount(), 3);
    }

    function test_retryMirrorRecoversFromLowGasFrontRun() public {
        // QM-RT-03 counterexample: attacker front-runs submit() with tight gas so mirror fails (mirrored == false)
        // Cold storage first-submission uses ~1.13M before mirror, so 1,180,000 stores primary rating while starving mirror.
        (bytes memory data2, bytes32 nul2) = _encodeBundleSubmit(2, 1, 71, PAYER_A_PK);
        vm.expectEmit(true, true, false, false, address(ratings));
        emit MirrorFailed(AGENT_B, nul2);
        (bool ok, bytes memory ret) = address(ratings).call{gas: 1_180_000}(data2);
        assertTrue(ok, "tight-gas front-run should still store primary rating");
        uint256 ratingId = abi.decode(ret, (uint256));
        assertFalse(ratings.ratingAt(ratingId).mirrored, "initial mirror should have failed");

        address[] memory clients = new address[](1);
        clients[0] = address(ratings);
        (uint64 cntBefore,,) = reputation.getSummary(AGENT_B, clients, "quietmark-paid", "T1");
        assertEq(cntBefore, 0, "ERC-8004 mirror must be absent before retry");

        // Any permissionless caller retries mirroring with full gas -> succeeds and updates ERC-8004
        vm.prank(otherKey);
        vm.expectEmit(true, true, true, false, address(ratings));
        emit MirrorSucceeded(ratingId, AGENT_B, nul2);
        bool mirrored = ratings.retryMirror(ratingId);
        assertTrue(mirrored, "retryMirror must succeed");
        assertTrue(ratings.ratingAt(ratingId).mirrored, "stored record must now be mirrored");

        (uint64 cntAfter, int128 valAfter, uint8 decAfter) =
            reputation.getSummary(AGENT_B, clients, "quietmark-paid", "T1");
        assertEq(cntAfter, 1);
        assertEq(valAfter, 71);
        assertEq(decAfter, 0);
    }

    function test_retryMirrorEdgeCases() public {
        // 1. Out-of-range ratingId reverts InvalidRatingId
        vm.expectRevert(IQuietmarkRatings.InvalidRatingId.selector);
        ratings.retryMirror(0);

        // 2. Rating suppressed by payee operator approval -> retry returns false until approval revoked
        vm.prank(payeeB);
        identity.setApprovalForAll(address(ratings), true);
        (bytes memory data0, bytes32 nul0) = _encodeBundleSubmit(0, 1, 33, PAYER_A_PK);
        (bool ok0, bytes memory ret0) = address(ratings).call(data0);
        assertTrue(ok0);
        uint256 id0 = abi.decode(ret0, (uint256));
        assertFalse(ratings.ratingAt(id0).mirrored);

        // Starved gas retryMirror reverts InsufficientGasForMirror (cannot spam MirrorFailed cheaply)
        vm.expectRevert(IQuietmarkRatings.InsufficientGasForMirror.selector);
        ratings.retryMirror{gas: 200_000}(id0);

        // While operator approval still blocks giveFeedback, retryMirror returns false cleanly
        vm.expectEmit(true, true, false, false, address(ratings));
        emit MirrorFailed(AGENT_B, nul0);
        assertFalse(ratings.retryMirror(id0));
        assertFalse(ratings.ratingAt(id0).mirrored);

        // Once operator approval is removed, permissionless retryMirror succeeds
        vm.prank(payeeB);
        identity.setApprovalForAll(address(ratings), false);
        assertTrue(ratings.retryMirror(id0));
        assertTrue(ratings.ratingAt(id0).mirrored);

        // 3. Repeated retryMirror on already-mirrored rating reverts AlreadyMirrored
        vm.expectRevert(IQuietmarkRatings.AlreadyMirrored.selector);
        ratings.retryMirror(id0);
    }

    function test_wocRealProofsEndToEnd() public {
        // Run all 6 pre-generated WO-C accept fixture proofs against real C1 initialized with main-73 head
        string memory headJson = vm.readFile("../fixtures/heads/main-73.json");
        string memory origin = vm.parseJsonString(headJson, ".origin");
        bytes32 wk = vm.parseJsonBytes32(headJson, ".witnessKey");
        uint64 sz = uint64(vm.parseJsonUint(headJson, ".size"));
        bytes32 rt = vm.parseJsonBytes32(headJson, ".root");

        WitnessedLogClient wocC1 = new WitnessedLogClient(origin, wk, sz, rt);
        QuietmarkRatings wocC3 = new QuietmarkRatings(wocC1, IReceiptVerifier(address(verifier)), identity, reputation);

        string[6] memory names = [
            "accept-asset0-t0",
            "accept-asset0-t2",
            "accept-asset1-t4",
            "accept-asset2-t2",
            "accept-exact-threshold-t1",
            "accept-max-length"
        ];

        for (uint256 i = 0; i < names.length; i++) {
            string memory rJson = vm.readFile(string.concat("../fixtures/receipts/", names[i], ".json"));
            string memory iJson = vm.readFile(string.concat("../fixtures/inclusion/", names[i], ".json"));
            string memory pJson = vm.readFile(string.concat("../fixtures/proofs/", names[i], ".json"));

            uint256 a = vm.parseUint(vm.parseJsonString(rJson, ".context.a"));
            uint256 b = vm.parseUint(vm.parseJsonString(rJson, ".context.b"));
            identity.mint(a, payerA);
            identity.mint(b, payeeB);
            vm.prank(payeeB);
            wocC3.addInvoiceKey(b, invoiceKey);

            IQuietmarkRatings.Submission memory s;
            s.a = a;
            s.b = b;
            s.jobId = vm.parseJsonBytes32(rJson, ".context.jobId");
            s.cp = vm.parseJsonBytes32(rJson, ".public.Cp");
            s.cprice = vm.parseJsonBytes32(rJson, ".public.Cprice");
            s.tier = uint8(vm.parseJsonUint(rJson, ".context.tier"));
            s.minTier = s.tier;
            s.rating = uint8(70 + i * 5);
            s.deadline = uint64(block.timestamp + 3600);
            s.headIndex = 0;
            s.leafIndex = vm.parseJsonUint(iJson, ".index");
            s.entry = vm.parseJsonBytes32(rJson, ".public.entry");
            s.path = vm.parseJsonBytes32Array(iJson, ".path");
            s.nullifier = vm.parseJsonBytes32(rJson, ".public.nullifier");

            bytes memory proof = vm.parseJsonBytes(pJson, ".proof");
            bytes32 invD = wocC3.invoiceDigest(s.a, s.b, s.jobId, s.cp, s.cprice, s.minTier);
            bytes32 ratD =
                wocC3.paidRatingDigest(s.a, s.b, s.jobId, invD, s.nullifier, s.tier, s.rating, s.deadline);

            uint256 gStart = gasleft();
            uint256 id = wocC3.submit(s, proof, _sign(INVOICE_KEY_PK, invD), _sign(PAYER_A_PK, ratD));
            uint256 used = gStart - gasleft();
            console2.log(names[i], "submit gas", used);
            assertEq(id, i);
            assertTrue(wocC3.ratingAt(id).mirrored);
        }
        assertEq(wocC3.ratingCount(), 6);
    }

    function test_boundsAndMalleabilityAndKeyManagement() public {
        // Non-controller cannot add/revoke invoice keys
        vm.prank(payerA);
        vm.expectRevert(IQuietmarkRatings.NotController.selector);
        ratings.addInvoiceKey(AGENT_B, otherKey);

        // Zero address key rejected
        vm.prank(payeeB);
        vm.expectRevert(IQuietmarkRatings.ZeroAddress.selector);
        ratings.addInvoiceKey(AGENT_B, address(0));

        // Duplicate registration rejected
        vm.prank(payeeB);
        vm.expectRevert(IQuietmarkRatings.InvoiceKeyAlreadyRegistered.selector);
        ratings.addInvoiceKey(AGENT_B, invoiceKey);

        // Distinct agentWallet can add and revoke invoice keys
        vm.prank(payeeB);
        identity.setAgentWallet(AGENT_B, otherKey);
        vm.prank(otherKey);
        ratings.addInvoiceKey(AGENT_B, newOwner);
        assertEq(ratings.invoiceKey(AGENT_B, newOwner).addedByOwner, payeeB);
        vm.prank(otherKey);
        ratings.revokeInvoiceKey(AGENT_B, newOwner);
        assertTrue(ratings.invoiceKey(AGENT_B, newOwner).revoked);

        // Re-registering a revoked key is forbidden
        vm.prank(payeeB);
        vm.expectRevert(IQuietmarkRatings.InvoiceKeyAlreadyRegistered.selector);
        ratings.addInvoiceKey(AGENT_B, newOwner);

        // Bounds: tier < minTier, rating > 100, expired deadline, high-s malleable signature
        (IQuietmarkRatings.Submission memory s, bytes memory proof) =
            _bundleReceipt(0, 4, 2, 80, uint64(block.timestamp + 3600));
        // tier = 1 < minTier = 2
        (bytes memory invSig, bytes memory ratSig) = _signSubmission(s, INVOICE_KEY_PK, PAYER_A_PK);
        vm.expectRevert(IQuietmarkRatings.TierBelowMinimum.selector);
        ratings.submit(s, proof, invSig, ratSig);

        s.minTier = 1;
        s.rating = 101;
        (invSig, ratSig) = _signSubmission(s, INVOICE_KEY_PK, PAYER_A_PK);
        vm.expectRevert(IQuietmarkRatings.InvalidRating.selector);
        ratings.submit(s, proof, invSig, ratSig);

        s.rating = 80;
        s.deadline = uint64(block.timestamp - 1);
        (invSig, ratSig) = _signSubmission(s, INVOICE_KEY_PK, PAYER_A_PK);
        vm.expectRevert(IQuietmarkRatings.RatingExpired.selector);
        ratings.submit(s, proof, invSig, ratSig);

        // High-s malleable signature rejected by OZ ECDSA
        s.deadline = uint64(block.timestamp + 3600);
        bytes32 invD = ratings.invoiceDigest(s.a, s.b, s.jobId, s.cp, s.cprice, s.minTier);
        (uint8 v, bytes32 rSig, bytes32 sSig) = vm.sign(INVOICE_KEY_PK, invD);
        bytes32 highS = bytes32(SECP256K1_N - uint256(sSig));
        uint8 flippedV = v == 27 ? 28 : 27;
        bytes memory malleableInvSig = abi.encodePacked(rSig, highS, flippedV);
        (, ratSig) = _signSubmission(s, INVOICE_KEY_PK, PAYER_A_PK);
        vm.expectRevert(abi.encodeWithSelector(ECDSA.ECDSAInvalidSignatureS.selector, highS));
        ratings.submit(s, proof, malleableInvSig, ratSig);
    }

    // -------------------------------------------------------- internal utils

    function _deployRevocationScenario() internal returns (WitnessedLogClient lc, QuietmarkRatings qr) {
        string memory origin = vm.parseJsonString(forkBundleJson, ".origin");
        bytes32 witnessKey = vm.parseJsonBytes32(forkBundleJson, ".witnessKey");
        uint64 size0 = uint64(vm.parseJsonUint(forkBundleJson, ".heads[0].size"));
        bytes32 root0 = vm.parseJsonBytes32(forkBundleJson, ".heads[0].root");

        uint256 t0 = 1_750_000_000;
        vm.warp(t0);
        lc = new WitnessedLogClient(origin, witnessKey, size0, root0); // head 0 (size 1) @ t0
        qr = new QuietmarkRatings(lc, IReceiptVerifier(address(verifier)), identity, reputation);

        vm.prank(payeeB);
        qr.addInvoiceKey(AGENT_B, invoiceKey);

        vm.warp(t0 + 10);
        vm.prank(payeeB);
        qr.revokeInvoiceKey(AGENT_B, invoiceKey); // revokedAt = t0 + 10, graceEnd = t0 + 610

        // Push head 1 (size 2) @ t0 + 700 >= graceEnd -> earliest head >= graceEnd is index 1 (cutoff = 2)
        vm.warp(t0 + 700);
        _pushHeadOn(lc, 1);
        vm.warp(t0 + 800);
        _pushHeadOn(lc, 2);
        vm.warp(t0 + 900);
        _pushHeadOn(lc, 3);
        vm.warp(t0 + 1000);
        _pushHeadOn(lc, 4);
    }

    function _pushHeadOn(WitnessedLogClient lc, uint256 i) internal {
        string memory p = string.concat(".heads[", vm.toString(i), "]");
        uint64 sz = uint64(vm.parseJsonUint(forkBundleJson, string.concat(p, ".size")));
        bytes32 rt = vm.parseJsonBytes32(forkBundleJson, string.concat(p, ".root"));
        bytes32 nonce = vm.parseJsonBytes32(forkBundleJson, string.concat(p, ".nonce"));
        bytes memory sig = vm.parseJsonBytes(forkBundleJson, string.concat(p, ".witnessSig"));
        bytes32[] memory cons = vm.parseJsonBytes32Array(forkBundleJson, string.concat(p, ".consistencyFromPrev"));
        lc.submitHead(sz, rt, nonce, sig, cons);
    }

    function _containsBytes(bytes memory haystack, bytes memory needle) internal pure returns (bool) {
        if (needle.length == 0 || needle.length > haystack.length) return false;
        for (uint256 i = 0; i <= haystack.length - needle.length; i++) {
            bool matchAll = true;
            for (uint256 j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    matchAll = false;
                    break;
                }
            }
            if (matchAll) return true;
        }
        return false;
    }
}
