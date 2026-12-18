# WO-D — C3 `QuietmarkRatings` & Full-Flow Integration Report

Branch: `wo-d` (branched from `main` `3eeae45`).

## Deliverables

- **Verifier (`contracts/src/verifier/HonkVerifier.sol`)**: Adopted single-contract `bb 6.0.0 --optimized` UltraHonk ZK keccak verifier (`17,136 B`, no external libraries). Full benchmark and fuzz comparison in `reports/D/verifier-choice.md`.
- **C3 Contract**:
  - `contracts/src/IQuietmarkRatings.sol` (C3 interface, `IReceiptVerifier`, minimal ERC-8004 `IERC8004Identity` & `IERC8004Reputation`)
  - `contracts/src/QuietmarkRatings.sol` (SPEC §7: immutable config, invoice-key registry with `REVOKE_GRACE = 10 minutes` log-clock cutoff, EIP-712 with OpenZeppelin v5.7.0 `ECDSA` + `ReentrancyGuard`, `submit` steps 1–9 including `!logClient.frozen()`, primary rating storage & `payeeSummary` with distinct payers, gas-capped `try` mirror with `MIRROR_GAS = 350_000` and `MIRROR_RESERVE_GAS = 50_000`, no owner, no upgrade)
  - `contracts/src/lib/ReceiptPublicInputs.sol` (moved from `contracts/test/verifier/`)
- **Tests & Pre-generated Real Proofs**:
  - `fixtures/proofs/`: 6 pre-generated WO-C accept fixture proofs + `fork97-bundle.json` (5 receipts across 5 witnessed heads + equivocation head, proved with `qm-prove` / native `bb 6.0.0`) so `forge test` runs offline without needing `bb`.
  - `contracts/test/ratings/QuietmarkRatings.t.sol`: 24 unit, cross-language vector, real-proof, and THREAT-MODEL §4 attack tests.
  - `contracts/test/ratings/QuietmarkRatings.invariant.t.sol`: 3 stateful invariants (`invariant_nullifierAndJobSingleUse`, `invariant_noRatingWithoutEveryCheck`, `invariant_mirrorFailureNeverRevertsStoredRating`; 64 runs × 32 depth = 2,048 calls).
  - `contracts/test/ratings/QuietmarkRatingsFork.t.sol`: 6 fork tests against official chain-97 ERC-8004 registries on port `8631` (skips cleanly offline).
  - `contracts/test/verifier/HonkVerifier.t.sol`: 9 WO-B verifier tests + 256-run `testFuzz_RejectsTamperedPublicInput`.
- **SDK & Clean-Clone Fix**:
  - `packages/sdk/src/submit.ts` + `packages/sdk/test/submit.test.ts`: tile-based RFC 6962 inclusion path builder (`buildInclusionPathFromTiles`), `findHeadIndexForLeaf`, `findCutoffHeadIndex`, `buildSubmissionFromTiles`, `signInvoice`, `signPaidRating`, `signSubmissionRating`, `encodeSubmitCalldata`, and typed contract ABIs.
  - `packages/sdk/src/strict.ts`: enforces SPEC §6 bounds (`terms <= 768 B`, `opening <= 384 B`) with exact 768 B / 769 B unit tests.
  - `packages/prover/test/circuit.test.mjs`, `packages/prover/test/differential.test.mjs`, root `package.json` (`build:circuit` + running `.test.ts` and `.test.mjs`), regenerated `package-lock.json`.
- **Reproducible E2E & Testnet Deployment Script**:
  - `scripts/e2e-local.mjs`: one-command cross-platform (Windows & Linux) chain-97 fork E2E script (manages anvil on port `8631` by PID, deploys C1/Verifier/C3, registers two fresh official ERC-8004 identities, issues signed invoice, logs simulated transfer, generates real UltraHonk proof, submits to C3, verifies primary record & ERC-8004 `getSummary`).
  - `contracts/script/DeployQuietmark.s.sol`: BSC testnet deploy script (production C1 with real NEAR witness key `598165a1…1101` and verified `17,076` initial checkpoint, `--optimized` verifier, C3 wired to official chain-97 ERC-8004); dry-run verified on port `8631` fork (`reports/D/deploy-dryrun.log`).

## Measured Gas (BSC Testnet Chain-97 Prague Fork)

| Operation | Gas | Source |
|---|---:|---|
| Deploy C1 `WitnessedLogClient` | 3,029,297 | `reports/D/e2e-local.log` |
| Deploy C2 `HonkVerifier` (`--optimized`, 17,136 B) | 3,751,506 | `reports/D/e2e-local.log` |
| Deploy C3 `QuietmarkRatings` | 2,873,900 | `reports/D/e2e-local.log` |
| Full stack deploy script simulation (`DeployQuietmark.s.sol`, 17,076 checkpoint) | 12,551,309 | `reports/D/deploy-dryrun.log` |
| `C1.submitHead` (size 0 → 1) | 381,231 | `reports/D/e2e-local.log` |
| `C3.submit` real tx (full E2E, cold mirror to official ERC-8004, incl. 9.5 KB calldata) | **1,508,072** | `reports/D/e2e-local.log` |
| `C3.submit` in fork test #1 (cold mirror to official ERC-8004) | **1,526,129** | `reports/D/fork97-tests.log` |
| `C3.submit` in fork test #2 (warm mirror to official ERC-8004) | **1,398,742** | `reports/D/fork97-tests.log` |
| `HonkVerifier.verify` alone (in-test, excl. calldata/tx base) | **745,973** | `reports/D/verifier-optimized-forge.txt` |

## Reports & Raw Logs

- `reports/D/verifier-choice.md`, `verifier-default-forge.txt`, `verifier-optimized-forge.txt`
- `reports/D/forge-test.log` (offline full Foundry suite)
- `reports/D/fork97-tests.log` (chain-97 official ERC-8004 fork tests on port 8631)
- `reports/D/deploy-dryrun.log` (`DeployQuietmark.s.sol` fork simulation)
- `reports/D/e2e-local.log` (`node scripts/e2e-local.mjs` complete output)
- `reports/D/mutation.md`, `mutation-run.log` (12 / 12 mutations killed)
- `reports/D/static-analysis.md`, `slither.txt`, `forge-lint.txt` (0 High, 0 real Medium)

## Known Note on Pre-existing WO-C Fixture Reproducibility Test on Windows

In a worktree sitting beside `S3-near/verify/vectors/log-17024/`, `packages/mocklog/test/fixtures.test.ts` ("fixtures are reproducible") invokes `gen-fixtures.ts`, which copies `verify/vectors/log-17024/vectors.json` (CRLF on Windows) over git's LF checkout of `fixtures/live/log-17024/vectors.json`. In a clean standalone clone (without `../verify/vectors/log-17024`), `gen-fixtures.ts` skips that copy and the test passes. `packages/mocklog` is outside WO-D's assigned paths and was left untouched.
