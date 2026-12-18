// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @title RFC 6962 / RFC 9162 Merkle tree proofs over SHA-256 (precompile 0x02)
/// @notice leaf = SHA-256(0x00 || entry), node = SHA-256(0x01 || left || right).
///         Inclusion: RFC 9162 section 2.1.3.2. Consistency: RFC 9162 section 2.1.4.2.
///         Proof lengths must be exact; the expected length is checked before any hashing.
library RFC6962 {
    /// SHA-256 of the empty string: the root of the empty tree
    bytes32 internal constant EMPTY_ROOT = 0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855;

    function leafHash(bytes32 entry) internal view returns (bytes32 h) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore8(ptr, 0x00)
            mstore(add(ptr, 1), entry)
            if iszero(staticcall(gas(), 0x02, ptr, 33, 0x00, 0x20)) { revert(0, 0) }
            h := mload(0x00)
        }
    }

    function nodeHash(bytes32 left, bytes32 right) internal view returns (bytes32 h) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore8(ptr, 0x01)
            mstore(add(ptr, 1), left)
            mstore(add(ptr, 33), right)
            if iszero(staticcall(gas(), 0x02, ptr, 65, 0x00, 0x20)) { revert(0, 0) }
            h := mload(0x00)
        }
    }

    /// @notice Length of the inclusion proof of leaf `index` in a tree of `size` leaves (index < size).
    function inclusionProofLength(uint256 index, uint256 size) internal pure returns (uint256) {
        uint256 inner = _bitLength(index ^ (size - 1));
        return inner + _popCount(index >> inner);
    }

    /// @notice Length of the consistency proof between sizes 0 < size1 <= size2.
    function consistencyProofLength(uint256 size1, uint256 size2) internal pure returns (uint256) {
        if (size1 == size2) return 0;
        uint256 inner = _bitLength((size1 - 1) ^ (size2 - 1));
        uint256 border = _popCount((size1 - 1) >> inner);
        uint256 shift = _trailingZeros(size1);
        uint256 start = (size1 & (size1 - 1)) == 0 ? 0 : 1;
        return start + (inner - shift) + border;
    }

    /// @notice RFC 9162 section 2.1.3.2. False for index >= size (so always false for size 0).
    function verifyInclusion(uint256 index, uint256 size, bytes32 leaf, bytes32[] calldata path, bytes32 root)
        internal
        view
        returns (bool)
    {
        if (index >= size) return false;
        if (path.length != inclusionProofLength(index, size)) return false;
        uint256 fn = index;
        uint256 sn = size - 1;
        bytes32 r = leaf;
        for (uint256 i = 0; i < path.length; i++) {
            if (sn == 0) return false;
            if (fn & 1 == 1 || fn == sn) {
                r = nodeHash(path[i], r);
                if (fn & 1 == 0) {
                    while (fn & 1 == 0 && fn != 0) {
                        fn >>= 1;
                        sn >>= 1;
                    }
                }
            } else {
                r = nodeHash(r, path[i]);
            }
            fn >>= 1;
            sn >>= 1;
        }
        return sn == 0 && r == root;
    }

    /// @notice RFC 9162 section 2.1.4.2 for 0 < size1 <= size2. size1 == 0 returns false (a proof from
    ///         the empty tree is not defined; callers handle an empty previous tree themselves).
    function verifyConsistency(
        uint256 size1,
        uint256 size2,
        bytes32 root1,
        bytes32 root2,
        bytes32[] calldata proof
    ) internal view returns (bool) {
        if (size1 == 0 || size1 > size2) return false;
        if (size1 == size2) return proof.length == 0 && root1 == root2;
        if (proof.length != consistencyProofLength(size1, size2)) return false;
        bool pow2 = (size1 & (size1 - 1)) == 0;
        uint256 fn = size1 - 1;
        uint256 sn = size2 - 1;
        while (fn & 1 == 1) {
            fn >>= 1;
            sn >>= 1;
        }
        // when size1 is a power of two, root1 is the implicit first element of the proof
        bytes32 fr = pow2 ? root1 : proof[0];
        bytes32 sr = fr;
        for (uint256 i = pow2 ? 0 : 1; i < proof.length; i++) {
            bytes32 c = proof[i];
            if (sn == 0) return false;
            if (fn & 1 == 1 || fn == sn) {
                fr = nodeHash(c, fr);
                sr = nodeHash(c, sr);
                if (fn & 1 == 0) {
                    while (fn & 1 == 0 && fn != 0) {
                        fn >>= 1;
                        sn >>= 1;
                    }
                }
            } else {
                sr = nodeHash(sr, c);
            }
            fn >>= 1;
            sn >>= 1;
        }
        return sn == 0 && fr == root1 && sr == root2;
    }

    function _bitLength(uint256 x) private pure returns (uint256 n) {
        while (x != 0) {
            x >>= 1;
            n++;
        }
    }

    function _popCount(uint256 x) private pure returns (uint256 n) {
        while (x != 0) {
            n += x & 1;
            x >>= 1;
        }
    }

    function _trailingZeros(uint256 x) private pure returns (uint256 n) {
        // x != 0 for every caller
        while (x & 1 == 0) {
            x >>= 1;
            n++;
        }
    }
}
