// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test, console2} from "forge-std/Test.sol";
import {WitnessedLogClient} from "../src/WitnessedLogClient.sol";
import {IWitnessedLogClient} from "../src/IWitnessedLogClient.sol";

/// @dev Production log, production witness key: initial checkpoint 17,024 (all leaves recomputed off-chain to the
///      witness-signed root), then the live witness head fetched later with a consistency proof built from the
///      public tiles (fixtures/sol/live/head-17076.json).
contract LiveHeadTest is Test {
    string constant ORIGIN = "api.agentsonintents.com/log";
    bytes32 constant KEY = 0x598165a18b588f504e159c0e2573d73983ae22bf15cf80d36902276d63a11101;
    bytes32 constant ROOT_17024 = 0x250bec8f33d7e8eded6c754c5f4fb5eadcf585db2c672056f688b2ce3f5e6bc2;
    string constant HEAD = "../fixtures/sol/live/head-17076.json";

    WitnessedLogClient c;
    string j;

    function setUp() public {
        c = new WitnessedLogClient(ORIGIN, KEY, 17024, ROOT_17024);
        j = vm.readFile(HEAD);
    }

    function _h(string memory key) internal view returns (bytes32) {
        return vm.parseBytes32(string.concat("0x", vm.parseJsonString(j, key)));
    }

    function _hs(string memory key) internal view returns (bytes32[] memory out) {
        string[] memory s = vm.parseJsonStringArray(j, key);
        out = new bytes32[](s.length);
        for (uint256 i = 0; i < s.length; i++) out[i] = vm.parseBytes32(string.concat("0x", s[i]));
    }

    function _head()
        internal
        view
        returns (uint64 size, bytes32 root, bytes32 nonce, bytes memory sig, bytes32[] memory proof)
    {
        size = uint64(vm.parseJsonUint(j, ".size"));
        root = _h(".root");
        nonce = _h(".nonce");
        sig = vm.parseBytes(string.concat("0x", vm.parseJsonString(j, ".witnessSig")));
        proof = _hs(".consistency.proof");
        assertEq(uint256(vm.parseJsonUint(j, ".consistency.size1")), 17024);
        assertEq(_h(".consistency.root1"), ROOT_17024);
    }

    function test_live_head_accepted_after_17024() public {
        (uint64 size, bytes32 root, bytes32 nonce, bytes memory sig, bytes32[] memory proof) = _head();
        // the rebuilt bytes equal the witness response payload
        bytes memory signed = bytes.concat("naa-checkpoint-witness/v1/response\n", bytes(vm.parseJsonString(j, ".payload")));
        assertEq(c.witnessMessage(nonce, size, root), signed);
        uint256 g = gasleft();
        uint256 idx = c.submitHead(size, root, nonce, sig, proof);
        console2.log("live submitHead 17024 ->", size, "gas", g - gasleft());
        assertEq(idx, 1);
        (uint64 s1, bytes32 r1,) = c.head(1);
        assertEq(s1, size);
        assertEq(r1, root);

        // inclusion of leaves added after 17,024 (and the last old one) against the new head
        for (uint256 i = 0; i < 4; i++) {
            string memory k = string.concat(".inclusion[", vm.toString(i), "]");
            uint256 index = vm.parseJsonUint(j, string.concat(k, ".index"));
            bytes32 entry = _h(string.concat(k, ".entry"));
            bytes32[] memory path = _hs(string.concat(k, ".path"));
            g = gasleft();
            assertTrue(c.verifyInclusion(1, index, entry, path), "live inclusion rejected");
            console2.log("verifyInclusion index", index, "depth", path.length);
            console2.log("  gas", g - gasleft());
            if (index >= 17024) assertFalse(c.verifyInclusion(0, index, entry, path)); // not in the old head
        }
    }

    function test_live_head_rejects_tampering() public {
        (uint64 size, bytes32 root, bytes32 nonce, bytes memory sig, bytes32[] memory proof) = _head();
        bytes32[] memory bad = new bytes32[](proof.length);
        for (uint256 i = 0; i < proof.length; i++) bad[i] = proof[i];
        bad[0] ^= bytes32(uint256(1));
        vm.expectRevert(IWitnessedLogClient.InvalidConsistencyProof.selector);
        c.submitHead(size, root, nonce, sig, bad);
        vm.expectRevert(IWitnessedLogClient.InvalidSignature.selector);
        c.submitHead(size + 1, root, nonce, sig, proof);
        vm.expectRevert(IWitnessedLogClient.InvalidSignature.selector);
        c.submitHead(size, root ^ bytes32(uint256(1)), nonce, sig, proof);
        assertEq(c.headCount(), 1);
    }

    /// verifyInclusion at depth 15 on the 17,024 head (index 0: path of 15 hashes)
    function test_gas_inclusion_depth15() public view {
        string memory v = vm.readFile("../fixtures/live/log-17024/vectors.json");
        bytes32 entry = vm.parseBytes32(string.concat("0x", vm.parseJsonString(v, ".inclusion[0].entry")));
        string[] memory ps = vm.parseJsonStringArray(v, ".inclusion[0].path");
        bytes32[] memory path = new bytes32[](ps.length);
        for (uint256 i = 0; i < ps.length; i++) path[i] = vm.parseBytes32(string.concat("0x", ps[i]));
        assertEq(path.length, 15);
        uint256 g = gasleft();
        bool ok = c.verifyInclusion(0, 0, entry, path);
        console2.log("verifyInclusion depth 15, call gas", g - gasleft());
        assertTrue(ok);
    }
}
