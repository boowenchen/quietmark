// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Script, console2} from "forge-std/Script.sol";
import {WitnessedLogClient} from "../src/WitnessedLogClient.sol";
import {Ed25519Harness} from "../test/harness/Ed25519Harness.sol";

/// @notice Local fork run only (anvil --fork-url <BSC testnet> --chain-id 97 --port 8611). Sends, as real
///         transactions on the fork: C1 deployment at the 17,024 checkpoint, submitHead with the live witness head
///         and its consistency proof, one Ed25519 verification of the live witness message (with and without
///         key decoding), and verifyInclusion at depth 15. Gas per transaction is read from the receipts.
/// @dev forge script script/LiveForkRun.s.sol --rpc-url http://127.0.0.1:8611 --broadcast --unlocked --sender <anvil account 0>
contract LiveForkRun is Script {
    string constant ORIGIN = "api.agentsonintents.com/log";
    bytes32 constant KEY = 0x598165a18b588f504e159c0e2573d73983ae22bf15cf80d36902276d63a11101;
    bytes32 constant ROOT_17024 = 0x250bec8f33d7e8eded6c754c5f4fb5eadcf585db2c672056f688b2ce3f5e6bc2;

    function _b32(string memory j, string memory key) internal pure returns (bytes32) {
        return vm.parseBytes32(string.concat("0x", vm.parseJsonString(j, key)));
    }

    function _b32s(string memory j, string memory key) internal pure returns (bytes32[] memory out) {
        string[] memory s = vm.parseJsonStringArray(j, key);
        out = new bytes32[](s.length);
        for (uint256 i = 0; i < s.length; i++) out[i] = vm.parseBytes32(string.concat("0x", s[i]));
    }

    struct In {
        uint64 size;
        bytes32 root;
        bytes32 nonce;
        bytes sig;
        bytes32[] proof;
        bytes msg17024;
        bytes sig17024;
        bytes32 entry0;
        bytes32[] path0;
    }

    function _load() internal view returns (In memory x) {
        string memory head = vm.readFile("../fixtures/sol/live/head-17076.json");
        string memory ed = vm.readFile("../fixtures/sol/ed25519/live.json");
        string memory v = vm.readFile("../fixtures/live/log-17024/vectors.json");
        x.size = uint64(vm.parseJsonUint(head, ".size"));
        x.root = _b32(head, ".root");
        x.nonce = _b32(head, ".nonce");
        x.sig = vm.parseBytes(string.concat("0x", vm.parseJsonString(head, ".witnessSig")));
        x.proof = _b32s(head, ".consistency.proof");
        x.msg17024 = vm.parseJsonBytes(ed, ".msg");
        x.sig17024 = vm.parseJsonBytes(ed, ".sig");
        x.entry0 = _b32(v, ".inclusion[0].entry");
        x.path0 = _b32s(v, ".inclusion[0].path");
    }

    function _verifyTxs(Ed25519Harness h, In memory x) internal {
        (bool ok, uint256 wx, uint256 wy) = h.decode(KEY);
        require(ok, "key");
        bytes memory sg = x.sig17024;
        bytes32 r;
        bytes32 s;
        assembly {
            r := mload(add(sg, 0x20))
            s := mload(add(sg, 0x40))
        }
        bytes memory d1 = abi.encodeCall(h.verifyPrepared, (KEY, wx, wy, r, s, x.msg17024));
        bytes memory d2 = abi.encodeCall(h.verify, (KEY, x.sig17024, x.msg17024));
        vm.startBroadcast();
        (bool s1, bytes memory o1) = address(h).call(d1); // tx 4
        (bool s2, bytes memory o2) = address(h).call(d2); // tx 5
        vm.stopBroadcast();
        require(s1 && abi.decode(o1, (bool)), "verifyPrepared");
        require(s2 && abi.decode(o2, (bool)), "verify");
    }

    function run() external {
        require(block.chainid == 97, "expects a chain-97 fork");
        In memory x = _load();
        vm.startBroadcast();
        WitnessedLogClient c = new WitnessedLogClient(ORIGIN, KEY, 17024, ROOT_17024); // tx 1
        uint256 idx = c.submitHead(x.size, x.root, x.nonce, x.sig, x.proof); // tx 2
        Ed25519Harness h = new Ed25519Harness(); // tx 3
        vm.stopBroadcast();
        _verifyTxs(h, x);
        bytes memory d3 = abi.encodeCall(c.verifyInclusion, (0, 0, x.entry0, x.path0));
        vm.startBroadcast();
        (bool s3, bytes memory o3) = address(c).call(d3); // tx 6
        vm.stopBroadcast();
        require(s3 && abi.decode(o3, (bool)), "verifyInclusion");
        require(idx == 1 && c.headCount() == 2, "head not appended");
        (uint64 hs, bytes32 hr, uint64 at) = c.head(1);
        require(hs == x.size && hr == x.root, "head mismatch");
        console2.log("C1", address(c));
        console2.log("Ed25519Harness", address(h));
        console2.log("head 1 size", hs, "acceptedAt", at);
        console2.logBytes32(hr);
        console2.log("consistency proof length", x.proof.length, "inclusion depth", x.path0.length);
    }
}
