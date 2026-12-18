// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {WitnessedLogClient} from "../../src/WitnessedLogClient.sol";
import {HonkVerifier} from "../../src/verifier/HonkVerifier.sol";
import {QuietmarkRatings} from "../../src/QuietmarkRatings.sol";
import {IQuietmarkRatings, IReceiptVerifier} from "../../src/IQuietmarkRatings.sol";
import {MockERC8004Identity, MockERC8004Reputation} from "./MockERC8004.sol";

contract QuietmarkRatingsHandler is Test {
    uint256 internal constant PAYER_A_PK = 0xA11CE;
    uint256 internal constant PAYER_A2_PK = 0xA22CE;
    uint256 internal constant PAYEE_B_PK = 0xB0B01;
    uint256 internal constant INVOICE_KEY_PK = 0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d;
    uint256 internal constant BAD_KEY_PK = 0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a;

    uint256 internal constant AGENT_A = 10;
    uint256 internal constant AGENT_B = 11;
    uint256 internal constant AGENT_A2 = 12;

    MockERC8004Identity public immutable identity;
    MockERC8004Reputation public immutable reputation;
    WitnessedLogClient public immutable logClient;
    QuietmarkRatings public immutable ratings;

    struct PrebuiltReceipt {
        uint256 a;
        uint256 b;
        bytes32 jobId;
        bytes32 cp;
        bytes32 cprice;
        uint8 tier;
        uint256 leafIndex;
        bytes32 entry;
        bytes32[] path;
        bytes32 nullifier;
        bytes proof;
    }

    PrebuiltReceipt[] internal _pool;
    bytes32 internal _equivRootA;
    bytes32 internal _equivNonceA;
    bytes internal _equivSigA;
    bytes32 internal _equivRootB;
    bytes32 internal _equivNonceB;
    bytes internal _equivSigB;

    uint256 public ghostValidAccepted;
    uint256 public ghostInvalidAccepted;
    uint256 public ghostMirrorFailureReverted;
    bool public keyRevoked;

    constructor(
        MockERC8004Identity identity_,
        MockERC8004Reputation reputation_,
        WitnessedLogClient logClient_,
        QuietmarkRatings ratings_,
        string memory bundleJson
    ) {
        identity = identity_;
        reputation = reputation_;
        logClient = logClient_;
        ratings = ratings_;

        for (uint256 i = 0; i < 5; i++) {
            string memory p = string.concat(".receipts[", vm.toString(i), "]");
            _pool.push(
                PrebuiltReceipt({
                    a: vm.parseUint(vm.parseJsonString(bundleJson, string.concat(p, ".a"))),
                    b: vm.parseUint(vm.parseJsonString(bundleJson, string.concat(p, ".b"))),
                    jobId: vm.parseJsonBytes32(bundleJson, string.concat(p, ".jobId")),
                    cp: vm.parseJsonBytes32(bundleJson, string.concat(p, ".Cp")),
                    cprice: vm.parseJsonBytes32(bundleJson, string.concat(p, ".Cprice")),
                    tier: uint8(vm.parseJsonUint(bundleJson, string.concat(p, ".tier"))),
                    leafIndex: vm.parseJsonUint(bundleJson, string.concat(p, ".leafIndex")),
                    entry: vm.parseJsonBytes32(bundleJson, string.concat(p, ".entry")),
                    path: vm.parseJsonBytes32Array(bundleJson, string.concat(p, ".pathAtSize5")),
                    nullifier: vm.parseJsonBytes32(bundleJson, string.concat(p, ".nullifier")),
                    proof: vm.parseJsonBytes(bundleJson, string.concat(p, ".proof"))
                })
            );
        }

        _equivRootA = vm.parseJsonBytes32(bundleJson, ".heads[1].root");
        _equivNonceA = vm.parseJsonBytes32(bundleJson, ".heads[1].nonce");
        _equivSigA = vm.parseJsonBytes(bundleJson, ".heads[1].witnessSig");
        _equivRootB = vm.parseJsonBytes32(bundleJson, ".equivocationAtSize2.root");
        _equivNonceB = vm.parseJsonBytes32(bundleJson, ".equivocationAtSize2.nonce");
        _equivSigB = vm.parseJsonBytes(bundleJson, ".equivocationAtSize2.witnessSig");
    }

    function _makeSub(uint256 idx, uint8 ratingVal, uint64 deadline)
        internal
        view
        returns (IQuietmarkRatings.Submission memory s, bytes memory proof, uint256 payerPk)
    {
        PrebuiltReceipt storage r = _pool[idx];
        s = IQuietmarkRatings.Submission({
            a: r.a,
            b: r.b,
            jobId: r.jobId,
            cp: r.cp,
            cprice: r.cprice,
            minTier: r.tier,
            tier: r.tier,
            rating: ratingVal,
            deadline: deadline,
            headIndex: 4,
            leafIndex: r.leafIndex,
            entry: r.entry,
            path: r.path,
            nullifier: r.nullifier,
            cutoffHeadIndex: 0
        });
        proof = r.proof;
        payerPk = r.a == AGENT_A ? PAYER_A_PK : PAYER_A2_PK;
    }

    function _sign(uint256 pk, bytes32 d) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, d);
        return abi.encodePacked(r, s, v);
    }

    function submitValid(uint8 idxSeed, uint8 ratingSeed) external {
        uint256 idx = idxSeed % _pool.length;
        uint8 ratingVal = uint8(bound(ratingSeed, 0, 100));
        (IQuietmarkRatings.Submission memory s, bytes memory proof, uint256 payerPk) =
            _makeSub(idx, ratingVal, uint64(block.timestamp + 3600));

        bool expectSuccess =
            !logClient.frozen() && !ratings.usedNullifier(s.nullifier) && !ratings.usedJob(s.b, s.jobId);
        bool mirrorBlocked =
            reputation.burnGasOnFeedback() || reputation.revertOnFeedback()
                || identity.isAuthorizedOrOwner(address(ratings), s.b);

        bytes32 invD = ratings.invoiceDigest(s.a, s.b, s.jobId, s.cp, s.cprice, s.minTier);
        bytes32 ratD = ratings.paidRatingDigest(s.a, s.b, s.jobId, invD, s.nullifier, s.tier, s.rating, s.deadline);
        bytes memory invSig = _sign(INVOICE_KEY_PK, invD);
        bytes memory ratSig = _sign(payerPk, ratD);

        try ratings.submit(s, proof, invSig, ratSig) {
            if (expectSuccess) {
                ghostValidAccepted += 1;
            } else {
                ghostInvalidAccepted += 1;
            }
        } catch {
            if (expectSuccess && mirrorBlocked) {
                ghostMirrorFailureReverted += 1;
            }
        }
    }

    function submitBadChecks(uint8 idxSeed, uint8 kindSeed) external {
        uint256 idx = idxSeed % _pool.length;
        uint256 kind = kindSeed % 7;
        (IQuietmarkRatings.Submission memory s, bytes memory proof, uint256 payerPk) =
            _makeSub(idx, 50, uint64(block.timestamp + 3600));

        uint256 invPk = INVOICE_KEY_PK;
        uint256 ratPk = payerPk;

        if (kind == 0) {
            // Bad invoice key
            invPk = BAD_KEY_PK;
        } else if (kind == 1) {
            // Bad rating signer
            ratPk = BAD_KEY_PK;
        } else if (kind == 2) {
            // Expired deadline
            s.deadline = uint64(block.timestamp - 1);
        } else if (kind == 3) {
            // Invalid rating > 100
            s.rating = 101;
        } else if (kind == 4) {
            // Tampered proof byte
            proof[0] = bytes1(uint8(proof[0]) ^ 0x01);
        } else if (kind == 5) {
            // Wrong Cprice (price mismatch)
            s.cprice = bytes32(uint256(s.cprice) ^ 1);
        } else {
            // Tampered Merkle inclusion path
            s.path[0] = bytes32(uint256(s.path[0]) ^ 1);
        }

        bytes32 invD = ratings.invoiceDigest(s.a, s.b, s.jobId, s.cp, s.cprice, s.minTier);
        bytes32 ratD = ratings.paidRatingDigest(s.a, s.b, s.jobId, invD, s.nullifier, s.tier, s.rating, s.deadline);

        try ratings.submit(s, proof, _sign(invPk, invD), _sign(ratPk, ratD)) {
            ghostInvalidAccepted += 1;
        } catch {}
    }

    function toggleMirrorMode(uint8 mode) external {
        uint256 m = mode % 4;
        if (m == 0) {
            reputation.setBurnGas(false);
            reputation.setForceRevert(false);
            vm.prank(vm.addr(PAYEE_B_PK));
            identity.setApprovalForAll(address(ratings), false);
        } else if (m == 1) {
            reputation.setBurnGas(true);
        } else if (m == 2) {
            reputation.setForceRevert(true);
        } else {
            vm.prank(vm.addr(PAYEE_B_PK));
            identity.setApprovalForAll(address(ratings), true);
        }
    }

    function freezeLogClient() external {
        if (logClient.frozen()) return;
        logClient.reportEquivocation(2, _equivRootA, _equivNonceA, _equivSigA, _equivRootB, _equivNonceB, _equivSigB);
    }
}

contract QuietmarkRatingsInvariantTest is Test {
    address internal constant CHAIN97_IDENTITY_ADDR = 0x8004A818BFB912233c491871b3d84c89A494BD9e;

    MockERC8004Identity internal identity;
    MockERC8004Reputation internal reputation;
    WitnessedLogClient internal logClient;
    HonkVerifier internal verifier;
    QuietmarkRatings internal ratings;
    QuietmarkRatingsHandler internal handler;

    function setUp() public {
        vm.chainId(97);
        vm.warp(1_700_000_000);

        MockERC8004Identity impl = new MockERC8004Identity();
        vm.etch(CHAIN97_IDENTITY_ADDR, address(impl).code);
        identity = MockERC8004Identity(CHAIN97_IDENTITY_ADDR);
        reputation = new MockERC8004Reputation(identity);

        identity.mint(10, vm.addr(0xA11CE));
        identity.mint(11, vm.addr(0xB0B01));
        identity.mint(12, vm.addr(0xA22CE));

        string memory bundleJson = vm.readFile("../fixtures/proofs/fork97-bundle.json");
        string memory origin = vm.parseJsonString(bundleJson, ".origin");
        bytes32 wk = vm.parseJsonBytes32(bundleJson, ".witnessKey");
        uint64 sz0 = uint64(vm.parseJsonUint(bundleJson, ".heads[0].size"));
        bytes32 rt0 = vm.parseJsonBytes32(bundleJson, ".heads[0].root");
        logClient = new WitnessedLogClient(origin, wk, sz0, rt0);

        for (uint256 i = 1; i < 5; i++) {
            vm.warp(block.timestamp + 100);
            string memory p = string.concat(".heads[", vm.toString(i), "]");
            logClient.submitHead(
                uint64(vm.parseJsonUint(bundleJson, string.concat(p, ".size"))),
                vm.parseJsonBytes32(bundleJson, string.concat(p, ".root")),
                vm.parseJsonBytes32(bundleJson, string.concat(p, ".nonce")),
                vm.parseJsonBytes(bundleJson, string.concat(p, ".witnessSig")),
                vm.parseJsonBytes32Array(bundleJson, string.concat(p, ".consistencyFromPrev"))
            );
        }

        verifier = new HonkVerifier();
        ratings = new QuietmarkRatings(logClient, IReceiptVerifier(address(verifier)), identity, reputation);

        vm.prank(vm.addr(0xB0B01));
        ratings.addInvoiceKey(11, vm.addr(0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d));

        handler = new QuietmarkRatingsHandler(identity, reputation, logClient, ratings, bundleJson);
        targetContract(address(handler));
    }

    /// @notice Nullifiers and (b, jobId) pairs are used at most once and match stored records.
    function invariant_nullifierAndJobSingleUse() public view {
        uint256 n = ratings.ratingCount();
        for (uint256 i = 0; i < n; i++) {
            IQuietmarkRatings.RatingRecord memory ri = ratings.ratingAt(i);
            assertTrue(ratings.usedNullifier(ri.nullifier));
            assertTrue(ratings.usedJob(ri.b, ri.jobId));
            assertEq(ratings.ratingIdByNullifier(ri.nullifier), i + 1);
            for (uint256 j = i + 1; j < n; j++) {
                IQuietmarkRatings.RatingRecord memory rj = ratings.ratingAt(j);
                assertTrue(ri.nullifier != rj.nullifier, "duplicate nullifier stored");
                if (ri.b == rj.b) {
                    assertTrue(ri.jobId != rj.jobId, "duplicate (b, jobId) stored");
                }
            }
        }
    }

    /// @notice No rating is stored without passing every check, and summary aggregates stay exact.
    function invariant_noRatingWithoutEveryCheck() public view {
        assertEq(handler.ghostInvalidAccepted(), 0, "invalid submission stored a rating");
        uint256 n = ratings.ratingCount();
        assertEq(n, handler.ghostValidAccepted(), "ratingCount diverged from accepted valid submissions");

        uint256 sumB = 0;
        uint64[5] memory tiersB;
        for (uint256 i = 0; i < n; i++) {
            IQuietmarkRatings.RatingRecord memory r = ratings.ratingAt(i);
            assertTrue(r.a != r.b);
            assertLe(r.rating, 100);
            assertLe(r.tier, 4);
            assertGe(r.tier, r.minTier);
            if (r.b == 11) {
                sumB += r.rating;
                tiersB[r.tier] += 1;
            }
        }
        IQuietmarkRatings.PayeeSummary memory s = ratings.payeeSummary(11);
        assertEq(s.count, n);
        assertEq(s.ratingSum, sumB);
        for (uint256 t = 0; t < 5; t++) {
            assertEq(s.tierCounts[t], tiersB[t]);
        }
    }

    /// @notice Mirror failures (operator block, revert, OOG) never cause an otherwise valid rating to revert.
    function invariant_mirrorFailureNeverRevertsStoredRating() public view {
        assertEq(handler.ghostMirrorFailureReverted(), 0, "mirror failure reverted a valid rating");
    }
}
