// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Script, console2} from "forge-std/Script.sol";
import {WitnessedLogClient} from "../src/WitnessedLogClient.sol";

/// @notice Deploys C1. Defaults: production log origin and witness key, initial checkpoint at size 17,024
///         (verified off-chain: every leaf recomputed to the witness-signed root).
///         Override with C1_ORIGIN, C1_WITNESS_KEY, C1_INITIAL_SIZE, C1_INITIAL_ROOT.
///         Writes the address to C1_OUT (a JSON file path relative to contracts/) when that variable is set.
/// @dev forge script script/DeployC1.s.sol --rpc-url <rpc> --broadcast (signer flags as usual)
contract DeployC1 is Script {
    string internal constant ORIGIN = "api.agentsonintents.com/log";
    bytes32 internal constant WITNESS_KEY = 0x598165a18b588f504e159c0e2573d73983ae22bf15cf80d36902276d63a11101;
    uint256 internal constant INITIAL_SIZE = 17024;
    bytes32 internal constant INITIAL_ROOT = 0x250bec8f33d7e8eded6c754c5f4fb5eadcf585db2c672056f688b2ce3f5e6bc2;

    function run() external returns (WitnessedLogClient c) {
        string memory origin = vm.envOr("C1_ORIGIN", string(ORIGIN));
        bytes32 key = vm.envOr("C1_WITNESS_KEY", WITNESS_KEY);
        uint256 size = vm.envOr("C1_INITIAL_SIZE", INITIAL_SIZE);
        bytes32 root = vm.envOr("C1_INITIAL_ROOT", INITIAL_ROOT);
        require(size <= type(uint64).max, "size");
        vm.startBroadcast();
        c = new WitnessedLogClient(origin, key, uint64(size), root);
        vm.stopBroadcast();
        console2.log("WitnessedLogClient", address(c));
        console2.log("chainId", block.chainid);
        console2.log("initial size", size);
        console2.logBytes32(root);
        string memory out = vm.envOr("C1_OUT", string(""));
        if (bytes(out).length != 0) {
            string memory k = "c1";
            vm.serializeUint(k, "chainId", block.chainid);
            vm.serializeString(k, "origin", origin);
            vm.serializeBytes32(k, "witnessKey", key);
            vm.serializeUint(k, "initialSize", size);
            vm.serializeBytes32(k, "initialRoot", root);
            vm.writeJson(vm.serializeAddress(k, "address", address(c)), out);
        }
    }
}
