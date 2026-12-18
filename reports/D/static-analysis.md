# Static Analysis — WO-D (`QuietmarkRatings.sol`, `IQuietmarkRatings.sol`, `ReceiptPublicInputs.sol`)

## Slither 0.11.6

Command (from `contracts/`):

```sh
slither src/QuietmarkRatings.sol \
  --compile-force-framework solc \
  --solc-remaps "@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/" \
  --filter-paths "lib/"
```

Raw output: `reports/D/slither.txt`.

Note on `HonkVerifier.sol`: `QuietmarkRatings.sol` depends only on the minimal `IReceiptVerifier` interface in `IQuietmarkRatings.sol`, decoupling it from the 6,215-line Barretenberg-generated Yul verifier (`src/verifier/HonkVerifier.sol`). Running Slither directly on `HonkVerifier.sol` exceeds Python's recursion limit during SSA conversion of Aztec's generated slab-memory Yul; `HonkVerifier.sol` is upstream generated code from pinned `bb 6.0.0` and is verified via the 9 WO-B tests + 256-run public-input fuzz (`reports/D/verifier-choice.md`).

### Findings & Dispositions (6 total; 0 High, 0 real Medium)

| Detector | Impact | Where | Count | Disposition |
|---|---|---|---:|---|
| `unused-return` | Medium | `QuietmarkRatings._checkRevocationCutoff` (`logClient.latestHead()`, `logClient.head(...)`) | 3 | **Accept (false positive).** Intentional tuple destructuring discarding unused `index` and `root` fields when only `size` and `acceptedAt` are needed for the log-clock cutoff check. |
| `reentrancy-benign` | Low | `QuietmarkRatings._mirrorRating` (`_ratings[ratingId].mirrored = true` after `reputation.giveFeedback`) | 1 | **Accept / mitigated.** `submit()` is guarded by OpenZeppelin v5.7.0 `ReentrancyGuard` (`nonReentrant`), and CEI is already enforced (`usedNullifier`, `usedJob`, and `_ratings.push` are all written before step 9's mirror call). `mirrored` is purely a post-mirror status bit for that unique `ratingId`. |
| `timestamp` | Low | `QuietmarkRatings._verifyRatingSignature` (`block.timestamp > s.deadline`) | 1 | **Accept.** Required by SPEC §7 step 7; signature deadlines are coarse (minutes/hours), well beyond validator timestamp skew. |
| `naming-convention` | Informational | `IWitnessedLogClient.WITNESS_KEY()` (WO-A interface) | 1 | **Accept (out of WO-D scope).** Inherited from WO-A's `IWitnessedLogClient.sol` per SPEC §5. |

Earlier run, fixed in WO-D:
- Added OpenZeppelin v5.7.0 `ReentrancyGuard` (`nonReentrant` on `submit`) to close reentrancy even under a hypothetical hostile UUPS upgrade of ERC-8004 ReputationRegistry (THREAT-MODEL §3); this also eliminated Slither's `reentrancy-events` finding.
- Renamed private cached domain separator immutables (`_CACHED_*` → `_cachedChainId`, `_cachedInvoiceDomainSeparator`, `_cachedRatingDomainSeparator`), eliminating all 3 `naming-convention` findings in `QuietmarkRatings.sol`.
- Decoupled `QuietmarkRatings.sol` from `HonkVerifier.sol` via `IReceiptVerifier` in `IQuietmarkRatings.sol`.

## `forge lint` (Foundry 1.8.6)

Command: `forge lint src/QuietmarkRatings.sol src/IQuietmarkRatings.sol src/lib/ReceiptPublicInputs.sol` → `reports/D/forge-lint.txt`.

| Lint | Where | Count | Disposition |
|---|---|---:|---|
| `reentrancy-no-eth` | `_mirrorRating` (`_ratings[ratingId].mirrored = true`) | 1 | **Accept.** `submit()` is `nonReentrant`; `mirrored` is a post-call status flag for an already-committed rating. |
| `reentrancy-events` | `emit PaidRating` (step 8) and `emit MirrorFailed` (step 9) | 3 | **Accept.** `submit()` is `nonReentrant`; `PaidRating` precedes the mirror call, and `MirrorFailed` must reflect the outcome of the `try` mirror call. |
| `block-timestamp` | `block.timestamp > s.deadline` | 1 | **Accept.** Required by SPEC §7 step 7. |
| `unused-return` | `_checkRevocationCutoff` tuple destructuring | 3 | **Accept.** Only `size` and `acceptedAt` are needed from C1 `head` / `latestHead`. |
| `unsafe-typecast` | `uint64(block.timestamp)`, `int128(uint128(rating))` | 0 | **Fixed** with inline safety justifications (`rating <= 100`, timestamps fit in `uint64`). |
