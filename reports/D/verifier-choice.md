# Verifier Choice — bb 6.0.0 `--optimized` vs Default

## Decision

**Adopted: `bb write_solidity_verifier -t evm --optimized`** (generated from the committed verification key `packages/prover/circuit/quietmark_receipt.vk` with the same pinned Barretenberg `6.0.0`).

## Generation command

```sh
bb write_solidity_verifier -t evm --optimized \
  -k packages/prover/circuit/quietmark_receipt.vk \
  -o contracts/src/verifier/HonkVerifier.sol
```

Compiler settings: `solc 0.8.30`, `evm_version = "prague"`, optimizer on, `optimizer_runs = 200` (`contracts/foundry.toml`).

## Side-by-side comparison

| Metric | Default verifier (WO-B) | `--optimized` verifier (adopted) | Improvement |
|---|---:|---:|---|
| Contract topology | 3 contracts (HonkVerifier + `RelationsLib` + `ZKTranscriptLib`, requires library linking) | **1 contract** (no external libraries, zero linking) | Simpler deploy & tooling |
| Main runtime bytecode size | 18,799 B (+ 8,254 B + 6,089 B = 33,142 B total) | **17,136 B** (< 24,576 B EIP-170 cap) | −48.3% total code |
| Deploy gas (chain-97 Prague fork) | 7,268,981 (3 txs, WO-B) | **3,751,506** (1 tx, `e2e-local.log`) | −48.4% deploy gas |
| `verify` gas (in-test, excl. calldata/tx base) | 2,589,684 (`verifier-default-forge.txt`) | **745,973** (`verifier-optimized-forge.txt`) | **3.47x faster (−1,843,711 gas)** |
| `verify` gas inside `QuietmarkRatings.submit` | ~2,590,000 | **737,330** (total `submit` tx = **1,508,072** on chain-97 fork) | Saves ~1.85M gas per rating |
| WO-B 9 verifier tests | 9 / 9 PASS | **9 / 9 PASS** | Identical verdict |
| 256-run tampered public-inputs fuzz (`testFuzz_RejectsTamperedPublicInput`) | 256 / 256 PASS (μ: 483,034) | **256 / 256 PASS** (μ: 138,348) | Identical rejection, 3.49x lower gas |
| Non-ZK proof rejected (`test_RejectsNonZkProof`) | PASS | **PASS** | ZK flavour enforced |
| Unreduced limb (`hi + 2^128`) rejected | PASS | **PASS** | 128-bit limb bound enforced |

## Raw logs

- Default verifier run: `reports/D/verifier-default-forge.txt`
- `--optimized` verifier run: `reports/D/verifier-optimized-forge.txt`
- Real chain-97 Prague fork deploy & E2E submit: `reports/D/e2e-local.log`
