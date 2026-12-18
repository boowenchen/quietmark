# Mutation Testing — `QuietmarkRatings.sol`

Each mutation breaks one invariant or SPEC §7 check in `contracts/src/QuietmarkRatings.sol`, runs `forge test --match-path 'test/ratings/*'`, records every failing unit and invariant test, and restores the original source file verbatim.

| id | mutation | verdict | failing tests |
|---|---|---|---|
| M1 | Nullifier single-use check removed | **killed** | `test_nullifierSingleUse()`, `test_submissionCannotBeAlteredAndRecordsOnce()` |
| M2 | Job single-use check removed | **killed** | `test_jobSingleUse()` |
| M3 | Self-rating (`a == b`) check removed | **killed** | `test_selfRatingRejected()` |
| M4 | Same-owner check removed | **killed** | `test_sameOwnerRejected()` |
| M5 | C1 `frozen()` check removed | **killed** | `test_equivocationFreezes()`, `invariant_noRatingWithoutEveryCheck` |
| M6 | C1 `verifyInclusion` check removed | **killed** (after adding `test_invalidInclusionRejected` & invariant path-tamper; initially survived) | `test_invalidInclusionRejected()`, `invariant_noRatingWithoutEveryCheck` |
| M7 | Revoked invoice key cutoff check removed | **killed** | `test_notEarliestHeadRejected()`, `test_revokedKeyAfterCutoffRejected()`, `test_revokedKeyAtCutoffRejected()` |
| M8 | Non-earliest cutoff head check removed | **killed** | `test_notEarliestHeadRejected()` |
| M9 | ZK proof verification skipped | **killed** | `test_mirrorOutOfGasKeepsRating()`, `test_priceMismatchRejected()`, `test_wrongPayeeRejected()`, `invariant_noRatingWithoutEveryCheck` |
| M10 | Rating signer payee-exclusion check removed | **killed** | `test_selfRatingRejected()` |
| M11 | `tier >= minTier` check removed | **killed** | `test_boundsAndMalleabilityAndKeyManagement()` |
| M12 | Mirror `try/catch` removed (mirror failure reverts stored rating) | **killed** | `test_mirrorOutOfGasKeepsRating()`, `test_operatorApprovalOnlyBlocksMirror()`, `invariant_mirrorFailureNeverRevertsStoredRating` |

Summary: **12 / 12 killed (100%)**.
Note: M6 caught a genuine test-suite gap on the first pass (no test had submitted a valid ZK proof paired with a tampered Merkle inclusion path). Adding `test_invalidInclusionRejected()` in `QuietmarkRatings.t.sol` and tampered-path action in `QuietmarkRatings.invariant.t.sol` killed M6 in both unit and invariant suites.
Raw run log: `reports/D/mutation-run.log`.
