// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @notice Public-input layout of the receipt circuit (INTERFACES section 3): entry, R, Cp,
///         Cprice and nullifier each split into first 16 bytes (hi) and last 16 bytes (lo)
///         as big-endian integers, hi first, then minUnits. Eleven field elements in order.
library ReceiptPublicInputs {
    uint256 internal constant COUNT = 11;

    function pack(bytes32 entry, bytes32 r, bytes32 cp, bytes32 cprice, bytes32 nullifier, uint256 minUnits)
        internal
        pure
        returns (bytes32[] memory p)
    {
        p = new bytes32[](COUNT);
        (p[0], p[1]) = split(entry);
        (p[2], p[3]) = split(r);
        (p[4], p[5]) = split(cp);
        (p[6], p[7]) = split(cprice);
        (p[8], p[9]) = split(nullifier);
        p[10] = bytes32(minUnits);
    }

    function split(bytes32 x) internal pure returns (bytes32 hi, bytes32 lo) {
        hi = bytes32(uint256(x) >> 128);
        lo = bytes32(uint256(x) & type(uint128).max);
    }
}
