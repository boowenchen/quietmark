// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Test, console} from "forge-std/Test.sol";
import {HonkVerifier} from "../../src/verifier/HonkVerifier.sol";
import {ReceiptProofFixture as F} from "./ReceiptProofFixture.sol";
import {ReceiptPublicInputs} from "../../src/lib/ReceiptPublicInputs.sol";

contract HonkVerifierTest is Test {
    HonkVerifier internal verifier;

    uint256[5] internal MIN_UNITS = [uint256(10_000), 1_000_000, 10_000_000, 100_000_000, 1_000_000_000];

    function setUp() public {
        verifier = new HonkVerifier();
    }

    function accepts(bytes memory proof, bytes32[] memory inputs) internal view returns (bool) {
        try verifier.verify(proof, inputs) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    function test_PackMatchesProverLayout() public pure {
        bytes32[] memory packed = ReceiptPublicInputs.pack(F.ENTRY, F.R, F.CP, F.CPRICE, F.NULLIFIER, F.MIN_UNITS);
        bytes32[] memory fromProver = F.publicInputs();
        assertEq(packed.length, 11);
        for (uint256 i = 0; i < 11; i++) {
            assertEq(packed[i], fromProver[i]);
        }
    }

    function test_VerifiesRealProof() public view {
        bytes memory proof = F.proof();
        bytes32[] memory inputs = F.publicInputs();
        uint256 before = gasleft();
        bool ok = verifier.verify(proof, inputs);
        uint256 used = before - gasleft();
        assertTrue(ok);
        console.log("verify gas (in-test, excluding calldata and tx base)", used);
        console.log("proof bytes", proof.length);
    }

    function test_RejectsTamperedProof() public view {
        bytes memory good = F.proof();
        uint256[6] memory at = [uint256(0), 31, 64, good.length / 3, good.length / 2, good.length - 1];
        for (uint256 k = 0; k < at.length; k++) {
            bytes memory bad = bytes.concat(good);
            bad[at[k]] = bytes1(uint8(bad[at[k]]) ^ 0x01);
            assertFalse(accepts(bad, F.publicInputs()), "tampered proof accepted");
        }
    }

    function test_RejectsEachTamperedPublicInput() public view {
        bytes memory proof = F.proof();
        for (uint256 i = 0; i < 11; i++) {
            bytes32[] memory inputs = F.publicInputs();
            inputs[i] = bytes32(uint256(inputs[i]) ^ 1);
            assertFalse(accepts(proof, inputs), "tampered public input accepted");
        }
    }

    function test_RejectsOtherTiers() public view {
        bytes memory proof = F.proof();
        for (uint256 t = 0; t < 5; t++) {
            if (MIN_UNITS[t] == F.MIN_UNITS) continue;
            bytes32[] memory inputs = F.publicInputs();
            inputs[10] = bytes32(MIN_UNITS[t]);
            assertFalse(accepts(proof, inputs), "proof accepted for another tier");
        }
    }

    function test_RejectsNonZkProof() public view {
        assertTrue(F.proofNoZk().length != F.proof().length);
        assertFalse(accepts(F.proofNoZk(), F.publicInputs()), "non-ZK proof accepted");
    }

    function test_RejectsWrongInputCount() public view {
        bytes32[] memory full = F.publicInputs();
        bytes32[] memory short = new bytes32[](10);
        for (uint256 i = 0; i < 10; i++) {
            short[i] = full[i];
        }
        assertFalse(accepts(F.proof(), short));
        bytes32[] memory long = new bytes32[](12);
        for (uint256 i = 0; i < 11; i++) {
            long[i] = full[i];
        }
        assertFalse(accepts(F.proof(), long));
    }

    function test_RejectsTruncatedProof() public view {
        bytes memory good = F.proof();
        bytes memory bad = new bytes(good.length - 32);
        for (uint256 i = 0; i < bad.length; i++) {
            bad[i] = good[i];
        }
        assertFalse(accepts(bad, F.publicInputs()));
    }

    function test_RejectsUnreducedLimb() public view {
        // hi limb + 2^128 is the same value only if the circuit forgot the 128-bit bound.
        bytes32[] memory inputs = F.publicInputs();
        inputs[0] = bytes32(uint256(inputs[0]) + (1 << 128));
        assertFalse(accepts(F.proof(), inputs));
    }

    /// forge-config: default.fuzz.runs = 256
    function testFuzz_RejectsTamperedPublicInput(uint8 indexSeed, uint256 delta) public view {
        uint256 idx = indexSeed % 11;
        vm.assume(delta != 0);
        bytes32[] memory inputs = F.publicInputs();
        inputs[idx] = bytes32(uint256(inputs[idx]) ^ delta);
        assertFalse(accepts(F.proof(), inputs), "fuzzed tampered public input accepted");
    }
}
