// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Ed25519} from "../../src/lib/Ed25519.sol";

/// @dev External wrapper so each verification runs in its own call frame (clean memory, measurable gas).
contract Ed25519Harness {
    function verify(bytes32 publicKey, bytes calldata signature, bytes calldata message) external view returns (bool) {
        return Ed25519.verify(publicKey, signature, message);
    }

    function decode(bytes32 publicKey) external view returns (bool ok, uint256 wx, uint256 wy) {
        return Ed25519.decodePublicKey(publicKey);
    }

    function verifyPrepared(
        bytes32 publicKey,
        uint256 wx,
        uint256 wy,
        bytes32 r,
        bytes32 s,
        bytes calldata message
    ) external view returns (bool) {
        return Ed25519.verifyPrepared(publicKey, wx, wy, r, s, message);
    }
}
