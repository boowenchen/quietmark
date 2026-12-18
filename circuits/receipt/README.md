# Receipt circuit (C2)

Noir circuit for SPEC §6: from one NEAR Intents Agent API receipt held by the payer, it proves that the receipt's log entry is `entry`, that the receipt is a settled confidential `transfer` paying exactly the invoiced asset and amount (committed in `Cp`, `Cprice`) with the reference `sha256:hex(R)`, that the amount reaches the tier `minUnits`, and that `nullifier` is derived from the receipt's `resourceId`. The receipt stays on the prover's machine; only the 11 public inputs and the proof leave it.

| | |
|---|---|
| Toolchain | nargo / noirc 1.0.0, Barretenberg 6.0.0, UltraHonk with the zero-knowledge flavour and the keccak transcript (`bb -t evm`) |
| Dependency | `noir-lang/sha256` v0.3.0 (`sha256_var`), imported as `noir_sha256` |
| Public inputs | `entry_hi, entry_lo, R_hi, R_lo, Cp_hi, Cp_lo, Cprice_hi, Cprice_lo, nullifier_hi, nullifier_lo, minUnits` (each 32-byte value split into its first and last 16 bytes, big-endian) |
| Private inputs | `opening` (384 B buffer), `terms` (768 B buffer), `salt`, `price_salt`, and position hints (`created_len`, `resource_len`, `amount_len`, `asset_index`, `recipient_len`, `hash_present[6]`, `hash_len[6]`) |
| Size | see `reports/B/bench.md` |

## What the circuit accepts

A strict subset of what the official SDK accepts:

- `opening` is exactly `near-intents-agent-api/audit/v1\n{"action":"execute.receipt","createdAt":"<v1>","evidenceHash":"<64 lowercase hex>","resourceId":"<v2>","salt":"<s>"}` with `v1`, `v2` 1–64 bytes of printable ASCII without `"` or `\`, and `s` the canonical padded base64 of 32 bytes.
- `terms` (at most 768 bytes) is the transfer allowlist in sorted key order, without whitespace: `amount`, `asset`, `confidential` (the literal `true`), any of the six settlement-hash keys (at least one), `recipient`, `reference`, `type` (`"transfer"`); every string value non-empty printable ASCII without `"` or `\`.
- `amount` matches `[1-9][0-9]{0,37}`; `asset` is one of the five table ids; `recipient` is 1–64 bytes; `reference` is `sha256:` and 64 lowercase hex digits.
- `minUnits` is one of the five tier thresholds and `amount ≥ minUnits · 10^(decimals − 6)`.

Receipts the official SDK accepts but this circuit rejects: escapes (`\"`, `\uXXXX`) or non-ASCII bytes in any value; unsorted or duplicate keys; whitespace; amounts with more than 38 digits or a leading zero; assets outside the table; `createdAt`, `resourceId` or `recipient` longer than 64 bytes; terms longer than 768 bytes; any receipt type other than `transfer`; a transfer without `reference`.

Not checked here (checked elsewhere): the receipt's `origin`, `version` and `leaf_index`, and inclusion of `entry` in a witnessed log head (C1 and C3); the invoice and rating signatures and the uniqueness of the nullifier and job (C3).

## How the template is enforced

Because the 12 allowed keys must appear in strictly increasing order, a valid `terms` is that ordered list with the six settlement-hash keys optional. The circuit walks it with a cursor: every structural byte (keys, quotes, colons, commas, braces, `true`) is checked at its position; amount digits, the asset id, the recipient and the reference are read and checked; value lengths move the cursor. A second pass over every byte before the computed length requires printable ASCII other than `\`, and requires the number of `"` to equal the number the walk placed (22 plus 4 per settlement hash), so no value can contain a quote. The opening is walked the same way. Lengths and offsets are private hints; a wrong hint leaves the circuit unsatisfiable.

## Build, test, prove

nargo has no Windows build. `tools/` compiles with `noir_wasm` 1.0.0 (same compiler) on any OS and carries the native `bb` binary for the platform:

```sh
cd circuits/receipt/tools && npm ci && cd ..
node tools/compile.mjs .                         # -> target/quietmark_receipt.json
cd ../../packages/prover && npm ci
npm test                                         # accept/reject fixtures, hint tampering, differential vs strictCheck
node bin/qm-prove.mjs prove --in <bundle.json> --out <dir> --circuit ../../circuits/receipt/target/quietmark_receipt.json
```

On Linux, `nargo compile` and `scripts/bench.sh` (bb CLI) produce the same bytecode; `.github/workflows/circuit.yml` runs that path.
