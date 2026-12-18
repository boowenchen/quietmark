// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Vm} from "forge-std/Vm.sol";

/// @dev Loads fixtures/sol/heads/mock.json: two trees H and F sharing their first 300 leaves, witness-signed
///      heads of both at 19 sizes, and consistency proofs for every pair of sizes in each tree.
contract MockHeads {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    struct Tree {
        bytes32[] roots;
        bytes32[] nonces;
        bytes[] sigs;
        uint256[] proofOff;
        uint256[] proofLen;
        bytes32[] proofHashes;
        uint256[] incHead;
        uint256[] incIndex;
        bytes32[] incEntry;
        uint256[] incOff;
        uint256[] incLen;
        bytes32[] incHashes;
        bytes32[] uRoots;
        uint256[] uOff;
        uint256[] uLen;
        bytes32[] uHashes;
    }

    string public origin;
    bytes32 public witnessKey;
    bytes32 public otherKey;
    uint256 public forkAt;
    uint256[] internal _sizes;
    uint256[] internal _unsigned;
    Tree internal _h;
    Tree internal _f;
    string internal _json;

    constructor() {
        _json = vm.readFile("../fixtures/sol/heads/mock.json");
        origin = vm.parseJsonString(_json, ".origin");
        witnessKey = vm.parseJsonBytes32(_json, ".witnessKey");
        otherKey = vm.parseJsonBytes32(_json, ".otherKey");
        forkAt = vm.parseJsonUint(_json, ".forkAt");
        _sizes = vm.parseJsonUintArray(_json, ".sizes");
        _unsigned = vm.parseJsonUintArray(_json, ".unsignedSizes");
        _load(_h, ".H");
        _load(_f, ".F");
    }

    function _load(Tree storage t, string memory k) private {
        t.roots = vm.parseJsonBytes32Array(_json, string.concat(k, ".roots"));
        t.nonces = vm.parseJsonBytes32Array(_json, string.concat(k, ".nonces"));
        t.sigs = vm.parseJsonBytesArray(_json, string.concat(k, ".sigs"));
        t.proofOff = vm.parseJsonUintArray(_json, string.concat(k, ".proofOff"));
        t.proofLen = vm.parseJsonUintArray(_json, string.concat(k, ".proofLen"));
        t.proofHashes = vm.parseJsonBytes32Array(_json, string.concat(k, ".proofHashes"));
        t.incHead = vm.parseJsonUintArray(_json, string.concat(k, ".inc.head"));
        t.incIndex = vm.parseJsonUintArray(_json, string.concat(k, ".inc.index"));
        t.incEntry = vm.parseJsonBytes32Array(_json, string.concat(k, ".inc.entry"));
        t.incOff = vm.parseJsonUintArray(_json, string.concat(k, ".inc.off"));
        t.incLen = vm.parseJsonUintArray(_json, string.concat(k, ".inc.len"));
        t.incHashes = vm.parseJsonBytes32Array(_json, string.concat(k, ".incHashes"));
        t.uRoots = vm.parseJsonBytes32Array(_json, string.concat(k, ".unsigned.roots"));
        t.uOff = vm.parseJsonUintArray(_json, string.concat(k, ".unsigned.proofOff"));
        t.uLen = vm.parseJsonUintArray(_json, string.concat(k, ".unsigned.proofLen"));
        t.uHashes = vm.parseJsonBytes32Array(_json, string.concat(k, ".unsigned.proofHashes"));
    }

    function unsignedCount() external view returns (uint256) {
        return _unsigned.length;
    }

    function unsignedSize(uint256 u) external view returns (uint64) {
        return uint64(_unsigned[u]);
    }

    function unsignedRoot(bool fork, uint256 u) external view returns (bytes32) {
        return _tree(fork).uRoots[u];
    }

    /// consistency proof from signed size index i to unsigned size index u (empty if not smaller)
    function unsignedProof(bool fork, uint256 i, uint256 u) external view returns (bytes32[] memory p) {
        Tree storage t = _tree(fork);
        uint256 k = i * _unsigned.length + u;
        p = new bytes32[](t.uLen[k]);
        for (uint256 x = 0; x < p.length; x++) p[x] = t.uHashes[t.uOff[k] + x];
    }

    function isSigned(uint64 s, bytes32 r) external view returns (bool) {
        for (uint256 i = 0; i < _sizes.length; i++) {
            if (_sizes[i] == s) return _h.roots[i] == r || _f.roots[i] == r;
        }
        return false;
    }

    function _tree(bool fork) private view returns (Tree storage) {
        return fork ? _f : _h;
    }

    function count() external view returns (uint256) {
        return _sizes.length;
    }

    function size(uint256 i) external view returns (uint64) {
        return uint64(_sizes[i]);
    }

    function root(bool fork, uint256 i) external view returns (bytes32) {
        return _tree(fork).roots[i];
    }

    function nonce(bool fork, uint256 i) external view returns (bytes32) {
        return _tree(fork).nonces[i];
    }

    function sig(bool fork, uint256 i) external view returns (bytes memory) {
        return _tree(fork).sigs[i];
    }

    /// consistency proof from size index i to size index j (i < j) in tree H or F
    function proof(bool fork, uint256 i, uint256 j) external view returns (bytes32[] memory p) {
        Tree storage t = _tree(fork);
        uint256 k = i * _sizes.length + j;
        p = new bytes32[](t.proofLen[k]);
        for (uint256 x = 0; x < p.length; x++) p[x] = t.proofHashes[t.proofOff[k] + x];
    }

    function incCount(bool fork) external view returns (uint256) {
        return _tree(fork).incHead.length;
    }

    function inclusion(bool fork, uint256 n)
        external
        view
        returns (uint256 headSizeIndex, uint256 index, bytes32 entry, bytes32[] memory path)
    {
        Tree storage t = _tree(fork);
        headSizeIndex = t.incHead[n];
        index = t.incIndex[n];
        entry = t.incEntry[n];
        path = new bytes32[](t.incLen[n]);
        for (uint256 x = 0; x < path.length; x++) path[x] = t.incHashes[t.incOff[n] + x];
    }

    function special(string calldata name)
        external
        view
        returns (uint64 s, bytes32 r, bytes32 n, bytes memory sg)
    {
        string memory k = string.concat(".", name);
        s = uint64(vm.parseJsonUint(_json, string.concat(k, ".size")));
        r = vm.parseJsonBytes32(_json, string.concat(k, ".root"));
        n = vm.parseJsonBytes32(_json, string.concat(k, ".nonce"));
        sg = vm.parseJsonBytes(_json, string.concat(k, ".sig"));
    }

    /// index of a size in the list (reverts if absent)
    function indexOf(uint64 s) external view returns (uint256) {
        for (uint256 i = 0; i < _sizes.length; i++) if (_sizes[i] == s) return i;
        revert("size not in fixture");
    }
}
