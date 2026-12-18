| id | mutation | file | suite result | failing tests | verdict |
|---|---|---|---|---|---|
| M1 | consistency proof not checked | `src/WitnessedLogClient.sol` | 41 passed, 5 failed | invariant_heads_consistent, test_fork_after_divergence_rejected_by_consistency, test_fork_before_divergence_then_equivocation_freezes, test_invalid_consistency_rejected, test_live_head_rejects_tampering | killed |
| M2 | witness signature not checked in submitHead | `src/WitnessedLogClient.sol` | 42 passed, 4 failed | invariant_heads_consistent, invariant_monotonic_and_signed, test_invalid_signatures_rejected, test_live_head_rejects_tampering, test_live_message_and_noop_resubmission | killed |
| M3 | S < L not checked | `src/lib/Ed25519.sol` | 43 passed, 3 failed | test_differential_vs_openssl, test_rejects_S_not_below_L, test_wycheproof_vectors | killed |
| M4 | small-order R accepted | `src/lib/Ed25519.sol` | 45 passed, 1 failed | test_weak_key_with_small_order_R_rejected | killed |
| M5 | public key subgroup check removed | `src/lib/Ed25519.sol` | 45 passed, 1 failed | test_rejects_mixed_order_key | killed |
| M6 | non-canonical public key y >= p accepted (reduced mod p) | `src/lib/Ed25519.sol` | 46 passed, 0 failed | - | survived (equivalent or redundant, as expected) |
| M6b | non-canonical y >= p accepted and subgroup check removed | `src/lib/Ed25519.sol` | 44 passed, 2 failed | test_rejects_bad_public_keys, test_rejects_mixed_order_key | killed |
| M7 | equal size with a different root accepted | `src/WitnessedLogClient.sol` | 45 passed, 1 failed | test_equal_size_different_root_rejected | killed |
| M8 | frozen not terminal for submitHead | `src/WitnessedLogClient.sol` | 44 passed, 2 failed | invariant_frozen_terminal, test_fork_before_divergence_then_equivocation_freezes | killed |
| M9 | inclusion index >= size not rejected up front | `src/lib/RFC6962.sol` | 43 passed, 3 failed | test_initial_empty_tree, test_size_zero_and_single_leaf | killed |
| M10 | JSON newline escape written as a raw newline | `src/lib/WitnessPayload.sol` | 27 passed, 19 failed | test_equal_size_different_root_rejected, test_equal_size_same_root_is_noop, test_fork_after_divergence_rejected_by_consistency, test_fork_before_divergence_then_equivocation_freezes, test_gas_mock, test_initial_empty_tree, test_invalid_consistency_rejected, test_live_head_accepted_after_17024 (+10 more) | killed |
| M11 | consistency: first root not compared | `src/lib/RFC6962.sol` | 41 passed, 5 failed | invariant_heads_consistent, test_fork_after_divergence_rejected_by_consistency, test_fork_before_divergence_then_equivocation_freezes, test_live_17024_vectors, test_random_consistency | killed |
| M12 | explicit inclusion length check removed (expected to survive: the RFC 9162 loop enforces the length) | `src/lib/RFC6962.sol` | 46 passed, 0 failed | - | survived (equivalent or redundant, as expected) |
| M13 | explicit consistency length check removed (expected to survive: the RFC 9162 loop enforces the length) | `src/lib/RFC6962.sol` | 46 passed, 0 failed | - | survived (equivalent or redundant, as expected) |

After restoring every file: 46 passed, 0 failed.
