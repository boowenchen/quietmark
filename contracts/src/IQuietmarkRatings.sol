// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IWitnessedLogClient} from "./IWitnessedLogClient.sol";

/// @notice Minimal interface for the UltraHonk receipt verifier (C2).
interface IReceiptVerifier {
    function verify(bytes calldata proof, bytes32[] calldata publicInputs) external view returns (bool);
}

/// @notice Minimal interface for the official ERC-8004 Identity Registry.
interface IERC8004Identity {
    function ownerOf(uint256 agentId) external view returns (address);
    function getAgentWallet(uint256 agentId) external view returns (address);
    function isAuthorizedOrOwner(address spender, uint256 agentId) external view returns (bool);
}

/// @notice Minimal interface for the official ERC-8004 Reputation Registry.
interface IERC8004Reputation {
    function giveFeedback(
        uint256 agentId,
        int128 value,
        uint8 valueDecimals,
        string calldata tag1,
        string calldata tag2,
        string calldata endpoint,
        string calldata feedbackURI,
        bytes32 feedbackHash
    ) external;

    function getSummary(
        uint256 agentId,
        address[] calldata clientAddresses,
        string calldata tag1,
        string calldata tag2
    ) external view returns (uint64 count, int128 summaryValue, uint8 summaryValueDecimals);
}

/// @title C3 interface: QuietmarkRatings (SPEC section 7)
interface IQuietmarkRatings {
    struct Submission {
        uint256 a;
        uint256 b;
        bytes32 jobId;
        bytes32 cp;
        bytes32 cprice;
        uint8 minTier;
        uint8 tier;
        uint8 rating;
        uint64 deadline;
        uint256 headIndex;
        uint256 leafIndex;
        bytes32 entry;
        bytes32[] path;
        bytes32 nullifier;
        uint256 cutoffHeadIndex;
    }

    struct InvoiceKeyInfo {
        bool registered;
        bool revoked;
        uint64 addedAt;
        uint64 revokedAt;
        address addedByOwner;
    }

    struct RatingRecord {
        uint256 a;
        uint256 b;
        bytes32 jobId;
        bytes32 nullifier;
        uint256 headIndex;
        uint256 leafIndex;
        uint8 tier;
        uint8 minTier;
        uint8 rating;
        uint64 timestamp;
        bool mirrored;
    }

    struct PayeeSummary {
        uint64 count;
        uint64 distinctPayers;
        uint256 ratingSum;
        uint64[5] tierCounts;
    }

    event InvoiceKeyAdded(uint256 indexed b, address indexed key, address indexed addedByOwner, address caller);
    event InvoiceKeyRevoked(uint256 indexed b, address indexed key, uint64 revokedAt, address indexed caller);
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

    error ZeroAddress();
    error NotController();
    error InvoiceKeyAlreadyRegistered();
    error UnknownInvoiceKey();
    error InvoiceKeyAlreadyRevoked();
    error SelfRating();
    error SameOwner();
    error LogClientFrozen();
    error InvalidInclusion();
    error NullifierUsed();
    error JobUsed();
    error InvalidTier();
    error TierBelowMinimum();
    error InvalidSignature();
    error InvalidCutoffHead();
    error CutoffHeadTooEarly();
    error NotEarliestCutoffHead();
    error InvoiceKeyRevokedError();
    error InvalidProof();
    error RatingExpired();
    error InvalidRating();
    error UnauthorizedRatingSigner();
    error RatingSignerAuthorizedForPayee();
    error InvalidAssetIndex();
    error InvalidRatingId();
    error AlreadyMirrored();
    error InsufficientGasForMirror();

    function logClient() external view returns (IWitnessedLogClient);
    function honkVerifier() external view returns (IReceiptVerifier);
    function identity() external view returns (IERC8004Identity);
    function reputation() external view returns (IERC8004Reputation);

    function addInvoiceKey(uint256 b, address key) external;
    function revokeInvoiceKey(uint256 b, address key) external;
    function invoiceKey(uint256 b, address key) external view returns (InvoiceKeyInfo memory);

    function submit(
        Submission calldata s,
        bytes calldata proof,
        bytes calldata invoiceSig,
        bytes calldata ratingSig
    ) external returns (uint256 ratingId);

    function retryMirror(uint256 ratingId) external returns (bool mirrored);

    function usedNullifier(bytes32 nullifier) external view returns (bool);
    function usedJob(uint256 b, bytes32 jobId) external view returns (bool);

    function ratingCount() external view returns (uint256);
    function ratingAt(uint256 ratingId) external view returns (RatingRecord memory);
    function ratingIdByNullifier(bytes32 nullifier) external view returns (uint256);
    function payeeRatingCount(uint256 b) external view returns (uint256);
    function payeeRatingIdAt(uint256 b, uint256 index) external view returns (uint256);
    function payeeSummary(uint256 b) external view returns (PayeeSummary memory);
    function payerToPayeeCount(uint256 b, uint256 a) external view returns (uint256);

    function invoiceDomainSeparator() external view returns (bytes32);
    function ratingDomainSeparator() external view returns (bytes32);
    function invoiceDigest(
        uint256 a,
        uint256 b,
        bytes32 jobId,
        bytes32 cp,
        bytes32 cprice,
        uint8 minTier
    ) external view returns (bytes32);
    function paidRatingDigest(
        uint256 a,
        uint256 b,
        bytes32 jobId,
        bytes32 invDigest,
        bytes32 nullifier,
        uint8 tier,
        uint8 rating,
        uint64 deadline
    ) external view returns (bytes32);
    function computeReference(uint256 a, uint256 b, bytes32 jobId) external view returns (bytes32);

    function minUnits(uint8 tier) external pure returns (uint256);
    function tierTag(uint8 tier) external pure returns (string memory);
    function assetCount() external pure returns (uint256);
    function asset(uint8 index) external pure returns (string memory id, uint8 decimals);
}
