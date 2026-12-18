// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @title C1 interface: light client of a witnessed RFC 6962 transparency log
interface IWitnessedLogClient {
    event HeadAccepted(uint256 indexed index, uint64 size, bytes32 root, bytes32 nonce);
    event Equivocation(uint64 size, bytes32 rootA, bytes32 rootB, address indexed reporter);

    error InvalidOrigin();
    error InvalidWitnessKey();
    error InvalidInitialHead();
    error Frozen();
    error StaleHead(uint64 size, uint64 latestSize);
    error InvalidSignature();
    error RootMismatch();
    error InvalidConsistencyProof();
    error SameRoot();

    function WITNESS_KEY() external view returns (bytes32);

    function frozen() external view returns (bool);

    function submitHead(
        uint64 size,
        bytes32 root,
        bytes32 nonce,
        bytes calldata witnessSig,
        bytes32[] calldata consistencyProof
    ) external returns (uint256 index);

    function reportEquivocation(
        uint64 size,
        bytes32 rootA,
        bytes32 nonceA,
        bytes calldata sigA,
        bytes32 rootB,
        bytes32 nonceB,
        bytes calldata sigB
    ) external;

    function verifyInclusion(uint256 headIndex, uint256 leafIndex, bytes32 entry, bytes32[] calldata path)
        external
        view
        returns (bool);

    function head(uint256 i) external view returns (uint64 size, bytes32 root, uint64 acceptedAt);

    function headCount() external view returns (uint256);

    function latestHead() external view returns (uint256 index, uint64 size, bytes32 root, uint64 acceptedAt);

    function origin() external view returns (string memory);

    function witnessMessage(bytes32 nonce, uint64 size, bytes32 root) external view returns (bytes memory);
}
