// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {PayloadHarness} from "./harness/RFC6962Harness.sol";

contract WitnessPayloadTest is Test {
    PayloadHarness h;

    function setUp() public {
        h = new PayloadHarness();
    }

    /// 250 messages built by a Python reference (json.dumps + base64.b64encode), byte for byte
    function test_matches_python_reference() public view {
        string memory j = vm.readFile("../fixtures/sol/payload/vectors.json");
        string[] memory origin = vm.parseJsonStringArray(j, ".origin");
        bytes32[] memory nonce = vm.parseJsonBytes32Array(j, ".nonce");
        uint256[] memory size = vm.parseJsonUintArray(j, ".size");
        bytes32[] memory root = vm.parseJsonBytes32Array(j, ".root");
        bytes[] memory msg_ = vm.parseJsonBytesArray(j, ".message");
        assertEq(origin.length, 250);
        for (uint256 i = 0; i < origin.length; i++) {
            assertTrue(h.isValidOrigin(bytes(origin[i])));
            assertEq(h.message(bytes(origin[i]), nonce[i], uint64(size[i]), root[i]), msg_[i]);
        }
    }

    /// the live witness head at size 17,024 is rebuilt byte for byte from (nonce, size, root)
    function test_rebuilds_live_payload() public view {
        bytes memory live = vm.parseJsonBytes(vm.readFile("../fixtures/sol/ed25519/live.json"), ".msg");
        bytes memory rebuilt = h.message(
            "api.agentsonintents.com/log",
            0x2729dd98fc0267d8e36d48c771862fe55fe6e2329f09e6326b1a584cf3baf0fa,
            17024,
            0x250bec8f33d7e8eded6c754c5f4fb5eadcf585db2c672056f688b2ce3f5e6bc2
        );
        assertEq(rebuilt, live);
        assertEq(rebuilt.length, 209);
    }

    /// second reference: Foundry's own encoders (Rust): vm.toString for hex and decimal, vm.toBase64
    function testFuzz_matches_cheatcode_encoders(bytes32 nonce, uint64 size, bytes32 root) public view {
        string memory nonceHex = vm.toString(nonce); // "0x" + 64 lowercase hex digits
        bytes memory nh = bytes(nonceHex);
        bytes memory bare = new bytes(64);
        for (uint256 i = 0; i < 64; i++) bare[i] = nh[i + 2];
        bytes memory expected = abi.encodePacked(
            "naa-checkpoint-witness/v1/response\n{\"nonce\":\"",
            bare,
            "\",\"checkpoint\":\"api.agentsonintents.com/log\\n",
            vm.toString(uint256(size)),
            "\\n",
            vm.toBase64(abi.encodePacked(root)),
            "\\n\"}"
        );
        assertEq(h.message("api.agentsonintents.com/log", nonce, size, root), expected);
    }

    function test_origin_rules() public view {
        assertFalse(h.isValidOrigin(""));
        assertFalse(h.isValidOrigin(new bytes(65)));
        assertFalse(h.isValidOrigin("a b")); // space
        assertFalse(h.isValidOrigin("a\"b"));
        assertFalse(h.isValidOrigin("a\\b"));
        assertFalse(h.isValidOrigin("a\nb"));
        assertFalse(h.isValidOrigin(hex"7f"));
        assertFalse(h.isValidOrigin(hex"c3a9")); // non-ASCII
        assertTrue(h.isValidOrigin("api.agentsonintents.com/log"));
        bytes memory max = new bytes(64);
        for (uint256 i = 0; i < 64; i++) max[i] = "z";
        assertTrue(h.isValidOrigin(max));
    }
}
