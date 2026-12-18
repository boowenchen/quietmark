#!/usr/bin/env bash
# Compile, execute, count gates, prove (ZK and non-ZK, keccak), verify and write the
# Solidity verifier for one Noir package and one receipt fixture, recording time and
# peak memory of every step.
# Usage: circuits/receipt/scripts/bench.sh <package-dir> <fixture.json> <out-dir>
set -euo pipefail

PKG_DIR=$(realpath "$1")
FIXTURE=$(realpath "$2")
OUT=$(realpath -m "$3")
ROOT=$(git rev-parse --show-toplevel)
NAME=$(sed -n 's/^name *= *"\(.*\)"/\1/p' "$PKG_DIR/Nargo.toml")
mkdir -p "$OUT"

timed() { # timed <label> <cmd...>: runs cmd, saves GNU time output to $OUT/<label>.time
  local label=$1; shift
  /usr/bin/time -v -o "$OUT/$label.time" "$@"
  local wall rss
  wall=$(sed -n 's/^\s*Elapsed (wall clock) time (h:mm:ss or m:ss): //p' "$OUT/$label.time")
  rss=$(sed -n 's/^\s*Maximum resident set size (kbytes): //p' "$OUT/$label.time")
  echo "$label wall=$wall peak_rss_kb=$rss" | tee -a "$OUT/summary.txt"
}

node "$ROOT/packages/prover/scripts/prover-toml.mjs" "$FIXTURE" > "$PKG_DIR/Prover.toml"

cd "$PKG_DIR"
timed compile nargo compile --silence-warnings
timed execute nargo execute witness
ACIR="$PKG_DIR/target/$NAME.json"
WIT="$PKG_DIR/target/witness.gz"

bb gates -b "$ACIR" > "$OUT/gates.json"
cat "$OUT/gates.json"

timed prove_zk bb prove -t evm --write_vk -b "$ACIR" -w "$WIT" -o "$OUT/zk"
timed verify_zk bb verify -t evm -k "$OUT/zk/vk" -p "$OUT/zk/proof" -i "$OUT/zk/public_inputs"
timed prove_nozk bb prove -t evm-no-zk --write_vk -b "$ACIR" -w "$WIT" -o "$OUT/nozk"
timed verify_nozk bb verify -t evm-no-zk -k "$OUT/nozk/vk" -p "$OUT/nozk/proof" -i "$OUT/nozk/public_inputs"
bb write_solidity_verifier -t evm -k "$OUT/zk/vk" -o "$OUT/HonkVerifier.sol"

{
  echo "proof_zk_bytes=$(stat -c %s "$OUT/zk/proof")"
  echo "proof_nozk_bytes=$(stat -c %s "$OUT/nozk/proof")"
  echo "public_inputs_bytes=$(stat -c %s "$OUT/zk/public_inputs")"
  echo "vk_bytes=$(stat -c %s "$OUT/zk/vk")"
  echo "acir_sha256=$(sha256sum "$ACIR" | cut -d' ' -f1)"
  echo "vk_sha256=$(sha256sum "$OUT/zk/vk" | cut -d' ' -f1)"
} | tee -a "$OUT/summary.txt"
cp "$ACIR" "$OUT/"
