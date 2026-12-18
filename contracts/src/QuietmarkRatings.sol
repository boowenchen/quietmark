// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IWitnessedLogClient} from "./IWitnessedLogClient.sol";
import {ReceiptPublicInputs} from "./lib/ReceiptPublicInputs.sol";
import {IERC8004Identity, IERC8004Reputation, IQuietmarkRatings, IReceiptVerifier} from "./IQuietmarkRatings.sol";

/// @title QuietmarkRatings (C3)
/// @notice Verifies paid ratings backed by NEAR Intents Agent API confidential transfer receipts
///         included in a witnessed transparency log (C1) and proven in zero knowledge (C2).
///         Stores primary rating records on chain and mirrors them to ERC-8004 Reputation under
///         a gas cap so mirror failures never revert a stored rating. No owner, no upgrade path.
contract QuietmarkRatings is IQuietmarkRatings, ReentrancyGuard {
    uint64 public constant REVOKE_GRACE = 10 minutes;
    uint8 public constant MAX_TIER = 4;
    uint8 public constant MAX_RATING = 100;
    uint256 public constant MIRROR_GAS = 350_000;
    uint256 public constant MIRROR_RESERVE_GAS = 50_000;

    bytes32 public constant REF_TAG = keccak256("quietmark/ref/v1");
    bytes32 public constant INVOICE_TYPEHASH = keccak256(
        "Invoice(uint256 a,uint256 b,bytes32 jobId,bytes32 Cp,bytes32 Cprice,uint8 minTier,address identityRegistry)"
    );
    bytes32 public constant PAID_RATING_TYPEHASH = keccak256(
        "PaidRating(uint256 a,uint256 b,bytes32 jobId,bytes32 invoiceDigest,bytes32 nullifier,uint8 tier,uint8 rating,uint64 deadline)"
    );

    bytes32 private constant INVOICE_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId)");
    bytes32 private constant RATING_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant INVOICE_NAME_HASH = keccak256("Quietmark Invoice");
    bytes32 private constant RATING_NAME_HASH = keccak256("Quietmark");
    bytes32 private constant VERSION_HASH = keccak256("1");

    IWitnessedLogClient public immutable logClient;
    IReceiptVerifier public immutable honkVerifier;
    IERC8004Identity public immutable identity;
    IERC8004Reputation public immutable reputation;

    uint256 private immutable _cachedChainId;
    bytes32 private immutable _cachedInvoiceDomainSeparator;
    bytes32 private immutable _cachedRatingDomainSeparator;

    mapping(uint256 b => mapping(address key => InvoiceKeyInfo info)) private _invoiceKeys;
    mapping(bytes32 nullifier => bool used) public usedNullifier;
    mapping(uint256 b => mapping(bytes32 jobId => bool used)) public usedJob;

    RatingRecord[] private _ratings;
    mapping(bytes32 nullifier => uint256 oneBasedId) public ratingIdByNullifier;
    mapping(uint256 b => uint256[] ids) private _payeeRatingIds;
    mapping(uint256 b => PayeeSummary summary) private _payeeSummaries;
    mapping(uint256 b => mapping(uint256 a => uint256 count)) private _payerToPayeeCount;

    constructor(
        IWitnessedLogClient logClient_,
        IReceiptVerifier honkVerifier_,
        IERC8004Identity identity_,
        IERC8004Reputation reputation_
    ) {
        if (
            address(logClient_) == address(0) || address(honkVerifier_) == address(0)
                || address(identity_) == address(0) || address(reputation_) == address(0)
        ) {
            revert ZeroAddress();
        }
        logClient = logClient_;
        honkVerifier = honkVerifier_;
        identity = identity_;
        reputation = reputation_;

        _cachedChainId = block.chainid;
        _cachedInvoiceDomainSeparator = _buildInvoiceDomainSeparator();
        _cachedRatingDomainSeparator = _buildRatingDomainSeparator();
    }

    // -------------------------------------------------------------- invoice keys

    /// @notice Register an invoice signing key for payee agent `b`.
    ///         Caller must be `ownerOf(b)` or `getAgentWallet(b)` at call time.
    function addInvoiceKey(uint256 b, address key) external {
        if (key == address(0)) revert ZeroAddress();
        address ownerB = _requireController(b);
        InvoiceKeyInfo storage info = _invoiceKeys[b][key];
        if (info.registered) revert InvoiceKeyAlreadyRegistered();

        // casting to 'uint64' is safe because block timestamps stay below 2^64 for billions of years
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 nowTs = uint64(block.timestamp);
        info.registered = true;
        info.addedAt = nowTs;
        info.addedByOwner = ownerB;

        emit InvoiceKeyAdded(b, key, ownerB, msg.sender);
    }

    /// @notice Revoke an invoice signing key for payee agent `b`.
    ///         Receipts included before the earliest C1 head at or after `revokedAt + REVOKE_GRACE`
    ///         remain rateable; later receipts signed by this key are rejected.
    function revokeInvoiceKey(uint256 b, address key) external {
        _requireController(b);
        InvoiceKeyInfo storage info = _invoiceKeys[b][key];
        if (!info.registered) revert UnknownInvoiceKey();
        if (info.revoked) revert InvoiceKeyAlreadyRevoked();

        // casting to 'uint64' is safe because block timestamps stay below 2^64 for billions of years
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 nowTs = uint64(block.timestamp);
        info.revoked = true;
        info.revokedAt = nowTs;

        emit InvoiceKeyRevoked(b, key, nowTs, msg.sender);
    }

    function invoiceKey(uint256 b, address key) external view returns (InvoiceKeyInfo memory) {
        return _invoiceKeys[b][key];
    }

    // ------------------------------------------------------------------- submit

    /// @notice Submit a ZK-proven paid rating following SPEC section 7 steps 1-9.
    function submit(
        Submission calldata s,
        bytes calldata proof,
        bytes calldata invoiceSig,
        bytes calldata ratingSig
    ) external nonReentrant returns (uint256 ratingId) {
        // 1. Distinct agents with distinct owners.
        if (s.a == s.b) revert SelfRating();
        if (identity.ownerOf(s.a) == identity.ownerOf(s.b)) revert SameOwner();

        // 2. Inclusion in C1 and C1 must not be frozen.
        if (logClient.frozen()) revert LogClientFrozen();
        if (!logClient.verifyInclusion(s.headIndex, s.leafIndex, s.entry, s.path)) {
            revert InvalidInclusion();
        }

        // 3. Single-use nullifier and job per payee (set before external verification/mirror).
        if (usedNullifier[s.nullifier]) revert NullifierUsed();
        if (usedJob[s.b][s.jobId]) revert JobUsed();
        usedNullifier[s.nullifier] = true;
        usedJob[s.b][s.jobId] = true;

        // 4. Invoice signature by a valid invoice key of b (with log-clock revocation) and tier >= minTier.
        bytes32 invDigest = _verifyInvoice(s, invoiceSig);

        // 5-6. Recompute R and verify UltraHonk ZK proof against the 11 packed public inputs.
        _verifyReceiptProof(s, proof);

        // 7. Rating signer authorized for a, not authorized for b; within deadline; rating <= 100.
        _verifyRatingSignature(s, invDigest, ratingSig);

        // 8. Store primary rating record and emit PaidRating.
        ratingId = _recordRating(s);

        // 9. Gas-capped mirror to ERC-8004 Reputation with reserved gas to finish.
        _mirrorRating(ratingId, s.b, s.tier, s.rating, s.nullifier);
    }

    /// @notice Permissionlessly retry mirroring a stored primary rating to the ERC-8004
    ///         Reputation Registry if the initial mirror failed (e.g., low-gas front-run or
    ///         transient revert). Enforces enough gas for MIRROR_GAS so callers cannot spam
    ///         starved retries.
    function retryMirror(uint256 ratingId) external nonReentrant returns (bool mirrored) {
        if (ratingId >= _ratings.length) revert InvalidRatingId();
        RatingRecord storage rec = _ratings[ratingId];
        if (rec.mirrored) revert AlreadyMirrored();
        if (gasleft() < (MIRROR_GAS * 64) / 63 + MIRROR_RESERVE_GAS) {
            revert InsufficientGasForMirror();
        }
        // casting to 'int128' is safe because rating <= 100
        // forge-lint: disable-next-line(unsafe-typecast)
        try reputation.giveFeedback{gas: MIRROR_GAS}(
            rec.b,
            int128(uint128(rec.rating)),
            0,
            "quietmark-paid",
            tierTag(rec.tier),
            "",
            "",
            bytes32(0)
        ) {
            rec.mirrored = true;
            emit MirrorSucceeded(ratingId, rec.b, rec.nullifier);
            return true;
        } catch {
            emit MirrorFailed(rec.b, rec.nullifier);
            return false;
        }
    }

    // -------------------------------------------------------------------- views

    function ratingCount() external view returns (uint256) {
        return _ratings.length;
    }

    function ratingAt(uint256 ratingId) external view returns (RatingRecord memory) {
        return _ratings[ratingId];
    }

    function payeeRatingCount(uint256 b) external view returns (uint256) {
        return _payeeRatingIds[b].length;
    }

    function payeeRatingIdAt(uint256 b, uint256 index) external view returns (uint256) {
        return _payeeRatingIds[b][index];
    }

    function payeeSummary(uint256 b) external view returns (PayeeSummary memory) {
        return _payeeSummaries[b];
    }

    function payerToPayeeCount(uint256 b, uint256 a) external view returns (uint256) {
        return _payerToPayeeCount[b][a];
    }

    function invoiceDomainSeparator() public view returns (bytes32) {
        if (block.chainid == _cachedChainId) return _cachedInvoiceDomainSeparator;
        return _buildInvoiceDomainSeparator();
    }

    function ratingDomainSeparator() public view returns (bytes32) {
        if (block.chainid == _cachedChainId) return _cachedRatingDomainSeparator;
        return _buildRatingDomainSeparator();
    }

    function invoiceDigest(
        uint256 a,
        uint256 b,
        bytes32 jobId,
        bytes32 cp,
        bytes32 cprice,
        uint8 minTier
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(INVOICE_TYPEHASH, a, b, jobId, cp, cprice, minTier, address(identity))
        );
        return keccak256(abi.encodePacked("\x19\x01", invoiceDomainSeparator(), structHash));
    }

    function paidRatingDigest(
        uint256 a,
        uint256 b,
        bytes32 jobId,
        bytes32 invDigest,
        bytes32 nullifier,
        uint8 tier,
        uint8 rating,
        uint64 deadline
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(PAID_RATING_TYPEHASH, a, b, jobId, invDigest, nullifier, tier, rating, deadline)
        );
        return keccak256(abi.encodePacked("\x19\x01", ratingDomainSeparator(), structHash));
    }

    function computeReference(uint256 a, uint256 b, bytes32 jobId) public view returns (bytes32) {
        return sha256(abi.encode(REF_TAG, block.chainid, address(identity), a, b, jobId));
    }

    function minUnits(uint8 tier) public pure returns (uint256) {
        if (tier == 0) return 10_000;
        if (tier == 1) return 1_000_000;
        if (tier == 2) return 10_000_000;
        if (tier == 3) return 100_000_000;
        if (tier == 4) return 1_000_000_000;
        revert InvalidTier();
    }

    function tierTag(uint8 tier) public pure returns (string memory) {
        if (tier == 0) return "T0";
        if (tier == 1) return "T1";
        if (tier == 2) return "T2";
        if (tier == 3) return "T3";
        if (tier == 4) return "T4";
        revert InvalidTier();
    }

    function assetCount() external pure returns (uint256) {
        return 5;
    }

    function asset(uint8 index) external pure returns (string memory id, uint8 decimals) {
        if (index == 0) return ("nep141:bnb-0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d.omdep.near", 18);
        if (index == 1) return ("nep141:bnb-0x55d398326f99059ff775485246999027b3197955.omdep.near", 18);
        if (index == 2) return ("nep141:17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1", 6);
        if (index == 3) return ("nep141:usdt.tether-token.near", 6);
        if (index == 4) return ("nep141:base-0x833589fcd6edb6e08f4c7c32d4f71b54bda02913.omft.near", 6);
        revert InvalidAssetIndex();
    }

    // ----------------------------------------------------------------- internal

    function _verifyInvoice(Submission calldata s, bytes calldata invoiceSig) internal view returns (bytes32 invDigest) {
        if (s.minTier > MAX_TIER || s.tier > MAX_TIER) revert InvalidTier();
        if (s.tier < s.minTier) revert TierBelowMinimum();
        invDigest = invoiceDigest(s.a, s.b, s.jobId, s.cp, s.cprice, s.minTier);
        address invoiceSigner = ECDSA.recover(invDigest, invoiceSig);
        if (invoiceSigner == address(0)) revert InvalidSignature();
        InvoiceKeyInfo memory keyInfo = _invoiceKeys[s.b][invoiceSigner];
        if (!keyInfo.registered) revert UnknownInvoiceKey();
        if (keyInfo.revoked) {
            _checkRevocationCutoff(keyInfo.revokedAt, s.leafIndex, s.cutoffHeadIndex);
        }
    }

    function _verifyReceiptProof(Submission calldata s, bytes calldata proof) internal view {
        bytes32 r = computeReference(s.a, s.b, s.jobId);
        bytes32[] memory pubInputs =
            ReceiptPublicInputs.pack(s.entry, r, s.cp, s.cprice, s.nullifier, minUnits(s.tier));
        if (!honkVerifier.verify(proof, pubInputs)) revert InvalidProof();
    }

    function _verifyRatingSignature(Submission calldata s, bytes32 invDigest, bytes calldata ratingSig) internal view {
        if (block.timestamp > s.deadline) revert RatingExpired();
        if (s.rating > MAX_RATING) revert InvalidRating();
        bytes32 ratingDigest =
            paidRatingDigest(s.a, s.b, s.jobId, invDigest, s.nullifier, s.tier, s.rating, s.deadline);
        address ratingSigner = ECDSA.recover(ratingDigest, ratingSig);
        if (ratingSigner == address(0)) revert InvalidSignature();
        if (!_isAuthorizedForAgent(ratingSigner, s.a)) revert UnauthorizedRatingSigner();
        if (_isAuthorizedForAgent(ratingSigner, s.b)) revert RatingSignerAuthorizedForPayee();
    }

    function _recordRating(Submission calldata s) internal returns (uint256 ratingId) {
        ratingId = _ratings.length;
        _ratings.push(
            RatingRecord({
                a: s.a,
                b: s.b,
                jobId: s.jobId,
                nullifier: s.nullifier,
                headIndex: s.headIndex,
                leafIndex: s.leafIndex,
                tier: s.tier,
                minTier: s.minTier,
                rating: s.rating,
                // casting to 'uint64' is safe because block timestamps stay below 2^64 for billions of years
                // forge-lint: disable-next-line(unsafe-typecast)
                timestamp: uint64(block.timestamp),
                mirrored: false
            })
        );
        ratingIdByNullifier[s.nullifier] = ratingId + 1;
        _payeeRatingIds[s.b].push(ratingId);
        PayeeSummary storage summary = _payeeSummaries[s.b];
        summary.count += 1;
        summary.ratingSum += s.rating;
        summary.tierCounts[s.tier] += 1;
        if (_payerToPayeeCount[s.b][s.a] == 0) {
            summary.distinctPayers += 1;
        }
        _payerToPayeeCount[s.b][s.a] += 1;

        emit PaidRating(s.a, s.b, s.jobId, s.tier, s.rating, s.headIndex, s.leafIndex, s.nullifier);
    }

    function _mirrorRating(uint256 ratingId, uint256 b, uint8 tier, uint8 rating, bytes32 nullifier) internal {
        uint256 avail = gasleft();
        if (avail > MIRROR_RESERVE_GAS) {
            uint256 mirrorBudget = avail - MIRROR_RESERVE_GAS;
            if (mirrorBudget > MIRROR_GAS) mirrorBudget = MIRROR_GAS;
            // casting to 'int128' is safe because rating <= 100
            // forge-lint: disable-next-line(unsafe-typecast)
            try reputation.giveFeedback{gas: mirrorBudget}(
                b,
                int128(uint128(rating)),
                0,
                "quietmark-paid",
                tierTag(tier),
                "",
                "",
                bytes32(0)
            ) {
                _ratings[ratingId].mirrored = true;
                emit MirrorSucceeded(ratingId, b, nullifier);
            } catch {
                emit MirrorFailed(b, nullifier);
            }
        } else {
            emit MirrorFailed(b, nullifier);
        }
    }

    function _requireController(uint256 b) internal view returns (address ownerB) {
        ownerB = identity.ownerOf(b);
        if (msg.sender != ownerB) {
            address walletB = identity.getAgentWallet(b);
            if (walletB == address(0) || msg.sender != walletB) revert NotController();
        }
    }

    function _isAuthorizedForAgent(address signer, uint256 agentId) internal view returns (bool) {
        if (identity.isAuthorizedOrOwner(signer, agentId)) return true;
        address wallet = identity.getAgentWallet(agentId);
        return wallet != address(0) && signer == wallet;
    }

    function _checkRevocationCutoff(uint64 revokedAt, uint256 leafIndex, uint256 cutoffHeadIndex) internal view {
        uint256 graceEnd = uint256(revokedAt) + REVOKE_GRACE;
        (, , , uint64 latestAcceptedAt) = logClient.latestHead();
        if (uint256(latestAcceptedAt) < graceEnd) {
            return;
        }
        if (cutoffHeadIndex >= logClient.headCount()) revert InvalidCutoffHead();
        (uint64 cutoffSize, , uint64 cutoffAcceptedAt) = logClient.head(cutoffHeadIndex);
        if (uint256(cutoffAcceptedAt) < graceEnd) revert CutoffHeadTooEarly();
        if (cutoffHeadIndex > 0) {
            (, , uint64 prevAcceptedAt) = logClient.head(cutoffHeadIndex - 1);
            if (uint256(prevAcceptedAt) >= graceEnd) revert NotEarliestCutoffHead();
        }
        if (leafIndex >= cutoffSize) revert InvoiceKeyRevokedError();
    }

    function _buildInvoiceDomainSeparator() internal view returns (bytes32) {
        return keccak256(abi.encode(INVOICE_DOMAIN_TYPEHASH, INVOICE_NAME_HASH, VERSION_HASH, block.chainid));
    }

    function _buildRatingDomainSeparator() internal view returns (bytes32) {
        return keccak256(
            abi.encode(RATING_DOMAIN_TYPEHASH, RATING_NAME_HASH, VERSION_HASH, block.chainid, address(this))
        );
    }
}
