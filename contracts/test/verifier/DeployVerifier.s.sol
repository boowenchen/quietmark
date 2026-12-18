// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Script, console} from "forge-std/Script.sol";
import {HonkVerifier} from "../../src/verifier/HonkVerifier.sol";

/// Deploys the generated verifier. Its two external libraries (RelationsLib, ZKTranscriptLib)
/// are deployed and linked by forge automatically (CREATE2 through the deterministic deployer).
contract DeployVerifier is Script {
    function run() external returns (HonkVerifier verifier) {
        vm.startBroadcast();
        verifier = new HonkVerifier();
        vm.stopBroadcast();
        console.log("HonkVerifier", address(verifier));
    }
}
