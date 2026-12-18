// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Script, console2} from "forge-std/Script.sol";
import {WitnessedLogClient} from "../src/WitnessedLogClient.sol";
import {HonkVerifier} from "../src/verifier/HonkVerifier.sol";
import {QuietmarkRatings} from "../src/QuietmarkRatings.sol";
import {IERC8004Identity, IERC8004Reputation, IReceiptVerifier} from "../src/IQuietmarkRatings.sol";

/// @notice Deploys the full Quietmark BSC testnet stack:
///         1. C1 WitnessedLogClient (production origin, real NEAR witness key, verified 17,076 initial checkpoint)
///         2. C2 HonkVerifier (bb 6.0.0 --optimized, single contract, UltraHonk ZK keccak)
///         3. C3 QuietmarkRatings wired to C1, verifier, and official BSC testnet ERC-8004 registries.
///         Override defaults via env vars: C1_ORIGIN, C1_WITNESS_KEY, C1_INITIAL_SIZE, C1_INITIAL_ROOT,
///         ERC8004_IDENTITY, ERC8004_REPUTATION, DEPLOY_OUT.
/// @dev Dry-run on local chain-97 fork (port 8631):
///      forge script script/DeployQuietmark.s.sol --rpc-url http://127.0.0.1:8631
contract DeployQuietmark is Script {
    // Production constants (INTERFACES section 3 + verified live checkpoint 17,076 in fixtures/sol/live/head-17076.json)
    string internal constant ORIGIN = "api.agentsonintents.com/log";
    bytes32 internal constant WITNESS_KEY = 0x598165a18b588f504e159c0e2573d73983ae22bf15cf80d36902276d63a11101;
    uint256 internal constant INITIAL_SIZE = 17076;
    bytes32 internal constant INITIAL_ROOT = 0xa4a32bf14d1b942806f61248b79de2f2079eede6b286c8d53798eaaca8efd872;

    address internal constant CHAIN97_IDENTITY = 0x8004A818BFB912233c491871b3d84c89A494BD9e;
    address internal constant CHAIN97_REPUTATION = 0x8004B663056A597Dffe9eCcC1965A193B7388713;

    function run()
        external
        returns (WitnessedLogClient logClient, HonkVerifier verifier, QuietmarkRatings ratings)
    {
        string memory origin = vm.envOr("C1_ORIGIN", string(ORIGIN));
        bytes32 witnessKey = vm.envOr("C1_WITNESS_KEY", WITNESS_KEY);
        uint256 initialSize = vm.envOr("C1_INITIAL_SIZE", INITIAL_SIZE);
        bytes32 initialRoot = vm.envOr("C1_INITIAL_ROOT", INITIAL_ROOT);
        address identityAddr = vm.envOr("ERC8004_IDENTITY", CHAIN97_IDENTITY);
        address reputationAddr = vm.envOr("ERC8004_REPUTATION", CHAIN97_REPUTATION);

        require(initialSize <= type(uint64).max, "initialSize > uint64");
        require(identityAddr.code.length > 0, "identity registry has no code");
        require(reputationAddr.code.length > 0, "reputation registry has no code");

        vm.startBroadcast();
        // casting to 'uint64' is safe because we verified initialSize <= type(uint64).max above
        // forge-lint: disable-next-line(unsafe-typecast)
        logClient = new WitnessedLogClient(origin, witnessKey, uint64(initialSize), initialRoot);
        verifier = new HonkVerifier();
        ratings = new QuietmarkRatings(
            logClient,
            IReceiptVerifier(address(verifier)),
            IERC8004Identity(identityAddr),
            IERC8004Reputation(reputationAddr)
        );
        vm.stopBroadcast();

        console2.log("chainId", block.chainid);
        console2.log("WitnessedLogClient", address(logClient));
        console2.log("HonkVerifier", address(verifier));
        console2.log("QuietmarkRatings", address(ratings));
        console2.log("ERC8004 Identity", identityAddr);
        console2.log("ERC8004 Reputation", reputationAddr);
        console2.log("initialSize", initialSize);
        console2.logBytes32(initialRoot);

        string memory out = vm.envOr("DEPLOY_OUT", string(""));
        if (bytes(out).length != 0) {
            string memory k = "quietmark";
            vm.serializeUint(k, "chainId", block.chainid);
            vm.serializeString(k, "origin", origin);
            vm.serializeBytes32(k, "witnessKey", witnessKey);
            vm.serializeUint(k, "initialSize", initialSize);
            vm.serializeBytes32(k, "initialRoot", initialRoot);
            vm.serializeAddress(k, "logClient", address(logClient));
            vm.serializeAddress(k, "honkVerifier", address(verifier));
            vm.serializeAddress(k, "identityRegistry", identityAddr);
            vm.serializeAddress(k, "reputationRegistry", reputationAddr);
            vm.writeJson(vm.serializeAddress(k, "quietmarkRatings", address(ratings)), out);
        }
    }
}
