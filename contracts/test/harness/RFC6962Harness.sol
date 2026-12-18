// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {RFC6962} from "../../src/lib/RFC6962.sol";
import {WitnessPayload} from "../../src/lib/WitnessPayload.sol";

contract RFC6962Harness {
    function inclusion(uint256 index, uint256 size, bytes32 entry, bytes32[] calldata path, bytes32 root)
        external
        view
        returns (bool)
    {
        return RFC6962.verifyInclusion(index, size, RFC6962.leafHash(entry), path, root);
    }

    function inclusionLeaf(uint256 index, uint256 size, bytes32 leaf, bytes32[] calldata path, bytes32 root)
        external
        view
        returns (bool)
    {
        return RFC6962.verifyInclusion(index, size, leaf, path, root);
    }

    function consistency(uint256 size1, uint256 size2, bytes32 root1, bytes32 root2, bytes32[] calldata proof)
        external
        view
        returns (bool)
    {
        return RFC6962.verifyConsistency(size1, size2, root1, root2, proof);
    }

    function leafHash(bytes32 entry) external view returns (bytes32) {
        return RFC6962.leafHash(entry);
    }

    function nodeHash(bytes32 l, bytes32 r) external view returns (bytes32) {
        return RFC6962.nodeHash(l, r);
    }

    function inclusionProofLength(uint256 index, uint256 size) external pure returns (uint256) {
        return RFC6962.inclusionProofLength(index, size);
    }

    function consistencyProofLength(uint256 size1, uint256 size2) external pure returns (uint256) {
        return RFC6962.consistencyProofLength(size1, size2);
    }
}

contract PayloadHarness {
    function message(bytes calldata origin, bytes32 nonce, uint64 size, bytes32 root)
        external
        pure
        returns (bytes memory)
    {
        return WitnessPayload.message(origin, nonce, size, root);
    }

    function isValidOrigin(bytes calldata origin) external pure returns (bool) {
        return WitnessPayload.isValidOrigin(origin);
    }
}
