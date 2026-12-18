# Differential: mock log vs official SDK 0.9.8

Reproduce: `npm run report:differential` (deterministic seed `quietmark/differential/v1`).

Logs generated: 1, 2, 7, 64, 100, 257, 300, 520 leaves (sizes cross the 256-leaf tile boundary and include a second-level tile).

## Valid receipts

- Checked: 534 (each at the final head or a random earlier head covering the leaf; heads verified by the official `fetchWitnessCheckpoint` with the pinned mock witness key)
- Accepted by `verifyReceipt`: 534 / 534
- Accepted by `verifyPaymentReceipt` (expected recipient, asset, amount, reference): 534 / 534

## Tampered inputs

- Checked: 5371; rejected by the official verifiers: 5371 / 5371

| Tamper | Checked | Rejected |
|---|---:|---:|
| terms: amount digit changed | 534 | 534 |
| opening: createdAt char changed | 534 | 534 |
| leaf_index + 1 | 534 | 534 |
| origin changed | 534 | 534 |
| expect: amount + 1 | 534 | 534 |
| expect: other reference | 534 | 534 |
| expect: other recipient | 534 | 534 |
| trusted root altered | 534 | 534 |
| salt base64 non-canonical | 534 | 534 |
| witness: signed by another key | 8 | 8 |
| witness: nonce replayed | 8 | 8 |
| witness: other origin | 8 | 8 |
| witness: payload altered | 8 | 8 |
| tile hashes corrupted | 533 | 533 |

Failures: 0
