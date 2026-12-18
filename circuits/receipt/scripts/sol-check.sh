#!/usr/bin/env bash
# Builds the generated HonkVerifier with a real proof, measures its deployed size under
# a few compiler settings, runs the verifier tests, and measures verify gas as a real
# transaction on a local anvil chain.
# Usage: circuits/receipt/scripts/sol-check.sh <bench-out-dir> <fixture.json> <report-dir> [check]
#   "check": fail if the committed contracts/src/verifier/HonkVerifier.sol differs from the generated one.
set -euo pipefail

OUT=$(realpath "$1")
FIX=$(realpath "$2")
REP=$(realpath -m "$3")
MODE=${4:-write}
ROOT=$(git rev-parse --show-toplevel)
mkdir -p "$REP"
cd "$ROOT/contracts"

if [ "$MODE" = check ]; then
  diff -q src/verifier/HonkVerifier.sol "$OUT/HonkVerifier.sol" \
    || { echo "committed HonkVerifier.sol differs from the one generated for this circuit"; exit 1; }
fi
cp "$OUT/HonkVerifier.sol" src/verifier/HonkVerifier.sol
node "$ROOT/packages/prover/scripts/sol-fixture.mjs" "$OUT" "$FIX" test/verifier/ReceiptProofFixture.sol
[ -d lib/forge-std ] || git clone -q --depth 1 --branch "${FORGE_STD:-v1.18.0}" https://github.com/foundry-rs/forge-std lib/forge-std

export FOUNDRY_EVM_VERSION=${FOUNDRY_EVM_VERSION:-cancun}
export FOUNDRY_OPTIMIZER=true
for runs in 200 1; do
  FOUNDRY_OPTIMIZER_RUNS=$runs forge build --sizes --skip test 2>&1 | grep -E "HonkVerifier|Contract|----" \
    | sed "s/^/optimizer runs=$runs: /" | tee -a "$REP/sizes.txt" || true
done
FOUNDRY_OPTIMIZER_RUNS=1 FOUNDRY_VIA_IR=true forge build --sizes --skip test 2>&1 | grep -E "HonkVerifier" \
  | sed "s/^/via-ir runs=1: /" | tee -a "$REP/sizes.txt" || true

export FOUNDRY_OPTIMIZER_RUNS=${QM_OPTIMIZER_RUNS:-200}
forge test --match-path 'test/verifier/*' -vv --gas-report 2>&1 | tee "$REP/forge-test.txt"
grep -q "Suite result: ok" "$REP/forge-test.txt"
if grep -q "FAIL" "$REP/forge-test.txt"; then exit 1; fi

# verify as a real transaction on anvil (well-known anvil test key 0; local chain only)
PK=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
RPC=http://127.0.0.1:8545
anvil --silent --code-size-limit 200000 --gas-limit 300000000 &
ANVIL_PID=$!
trap 'kill $ANVIL_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do cast block-number --rpc-url $RPC >/dev/null 2>&1 && break; sleep 0.2; done
forge script test/verifier/DeployVerifier.s.sol --rpc-url $RPC --private-key $PK --broadcast > "$REP/deploy.txt" 2>&1
RUN=broadcast/DeployVerifier.s.sol/31337/run-latest.json
ADDR=$(jq -r '.transactions[-1].contractAddress' "$RUN")
DEPLOY_GAS=$(jq -r '[.receipts[].gasUsed | tonumber] | add' "$RUN")
CODE_BYTES=0
for a in $(jq -r '.transactions[].contractAddress' "$RUN"); do
  b=$(( ($(cast code "$a" --rpc-url $RPC | wc -c) - 3) / 2 ))
  echo "deployed $a: $b bytes" | tee -a "$REP/summary.txt"
  CODE_BYTES=$((CODE_BYTES + b))
done
echo "anvil_deploy_gas_total=$DEPLOY_GAS" | tee -a "$REP/summary.txt"
PROOF=0x$(xxd -p "$OUT/zk/proof" | tr -d '\n')
INPUTS="[$(xxd -p -c 32 "$OUT/zk/public_inputs" | sed 's/^/0x/' | paste -sd, -)]"
RESULT=$(cast call "$ADDR" "verify(bytes,bytes32[])(bool)" "$PROOF" "$INPUTS" --rpc-url $RPC)
TX=$(cast send "$ADDR" "verify(bytes,bytes32[])" "$PROOF" "$INPUTS" --rpc-url $RPC --private-key $PK --json)
GAS=$(echo "$TX" | jq -r '.gasUsed' | xargs printf '%d')
STATUS=$(echo "$TX" | jq -r '.status')
{
  echo "anvil_deployed_code_bytes_total=$CODE_BYTES"
  echo "anvil_verify_call_result=$RESULT"
  echo "anvil_verify_tx_status=$STATUS"
  echo "anvil_verify_tx_gas_used=$GAS"
} | tee -a "$REP/summary.txt"
[ "$RESULT" = true ]
[ "$STATUS" = 0x1 ]
