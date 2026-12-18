# Deliberate breaks (tests must be able to fail)

Each row: a one-line break applied to the source, the test file run, and the result; each break was reverted afterwards (working tree clean).

| Break | Tests run | Result |
|---|---|---|
| tree node hash prefix `0x01` changed to `0x02` | `tree.test.ts` | 1 fail |
| witness checkpoint text loses its trailing newline | `differential.test.ts` | 1 fail |
| entry bundle written without the uint16 length prefix | `tree.test.ts` | 1 fail |
| `R`: `a` and `b` swapped in `abi.encode` | `encodings.test.ts` | 1 fail |
| `Cp`: the `0x00` separator removed | `encodings.test.ts` | 1 fail |
| reference checker: strictly-increasing-key rule removed | `fixtures.test.ts` | 1 fail |
| reference checker: tier threshold ignores decimals | `fixtures.test.ts` | 1 fail |
| EIP-712 invoice domain version `1` -> `2` | `encodings.test.ts` | 1 fail |
| mock log writes the salt as base64url without padding | `differential.test.ts` | 1 fail |
