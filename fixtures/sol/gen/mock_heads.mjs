// Mock witnessed log for the C1 unit and invariant tests (Solidity-only vectors, team test key).
// Usage (from the repository root): node fixtures/sol/gen/mock_heads.mjs
// Output: fixtures/sol/heads/mock.json
//
// Two trees share their first 300 leaves: H (honest, 600 leaves) and F (a fork from leaf 300 on).
// The test witness key signs heads of both trees at every listed size, as an equivocating witness would.
// The key is derived from a public string: it is a test key, not a secret.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")), "..");
const sha = (...parts) => crypto.createHash("sha256").update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest();
const hx = (b) => "0x" + Buffer.from(b).toString("hex");
const PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");
const keyFromSeed = (seed) => crypto.createPrivateKey({ key: Buffer.concat([PKCS8, seed]), format: "der", type: "pkcs8" });
const pubOf = (sk) => crypto.createPublicKey(sk).export({ format: "der", type: "spki" }).subarray(12);

const ORIGIN = "mock.quietmark.test/log";
const witness = keyFromSeed(sha("quietmark/test-witness/v1"));
const other = keyFromSeed(sha("quietmark/test-witness/other"));
const FORK_AT = 300;
const N = 600;
const SIZES = [1, 2, 3, 5, 8, 13, 64, 100, 255, 256, 257, 300, 301, 333, 400, 511, 512, 513, 600];
// sizes the witness never signed (for "no head without a signature" checks)
const UNSIGNED = [4, 50, 299, 450, 550];

function makeTree(tag) {
  const entries = [];
  for (let i = 0; i < N; i++) entries.push(sha(`${i < FORK_AT ? "H" : tag}/entry/${i}`));
  const leaves = entries.map((e) => sha(Buffer.from([0]), e));
  const memo = new Map();
  const mth = (lo, hi) => {
    const key = lo * 100000 + hi;
    if (memo.has(key)) return memo.get(key);
    const n = hi - lo;
    let h;
    if (n === 0) h = sha("");
    else if (n === 1) h = leaves[lo];
    else {
      let k = 1;
      while (k * 2 < n) k *= 2;
      h = sha(Buffer.from([1]), mth(lo, lo + k), mth(lo + k, hi));
    }
    memo.set(key, h);
    return h;
  };
  const pathOf = (m, lo, hi) => {
    const n = hi - lo;
    if (n === 1) return [];
    let k = 1;
    while (k * 2 < n) k *= 2;
    return m < k ? [...pathOf(m, lo, lo + k), mth(lo + k, hi)] : [...pathOf(m - k, lo + k, hi), mth(lo, lo + k)];
  };
  const subproof = (m, lo, hi, b) => {
    const n = hi - lo;
    if (m === n) return b ? [] : [mth(lo, hi)];
    let k = 1;
    while (k * 2 < n) k *= 2;
    return m <= k
      ? [...subproof(m, lo, lo + k, b), mth(lo + k, hi)]
      : [...subproof(m - k, lo + k, hi, false), mth(lo, lo + k)];
  };
  return { entries, mth, pathOf, subproof };
}

// The message is built with JSON.stringify, independently of the Solidity rebuild.
const message = (nonce, size, rootHash) =>
  Buffer.from("naa-checkpoint-witness/v1/response\n" +
    JSON.stringify({ nonce: nonce.toString("hex"), checkpoint: `${ORIGIN}\n${size}\n${rootHash.toString("base64")}\n` }), "utf8");

const out = { source: "fixtures/sol/gen/mock_heads.mjs", origin: ORIGIN, witnessKey: hx(pubOf(witness)), otherKey: hx(pubOf(other)), forkAt: FORK_AT, sizes: SIZES, unsignedSizes: UNSIGNED };
for (const tag of ["H", "F"]) {
  const t = makeTree(tag);
  const roots = [], nonces = [], sigs = [], off = [], len = [], hashes = [];
  for (const s of SIZES) {
    const r = t.mth(0, s);
    const nonce = sha(`quietmark/test-nonce/${tag}/${s}`);
    roots.push(hx(r)); nonces.push(hx(nonce)); sigs.push(hx(crypto.sign(null, message(nonce, s, r), witness)));
  }
  for (let i = 0; i < SIZES.length; i++) for (let j = 0; j < SIZES.length; j++) {
    const p = i < j ? t.subproof(SIZES[i], 0, SIZES[j], true) : [];
    off.push(hashes.length); len.push(p.length); hashes.push(...p.map(hx));
  }
  // inclusion proofs for a few leaves at a few heads
  const inc = { head: [], index: [], entry: [], off: [], len: [] }, incHashes = [];
  for (const hi of [0, 4, 7, 10, 18]) for (const m of [0, SIZES[hi] - 1, Math.floor(SIZES[hi] / 3)]) {
    const p = t.pathOf(m, 0, SIZES[hi]);
    inc.head.push(hi); inc.index.push(m); inc.entry.push(hx(t.entries[m])); inc.off.push(incHashes.length); inc.len.push(p.length);
    incHashes.push(...p.map(hx));
  }
  // unsigned heads: roots and proofs from every signed size below them
  const uRoots = [], uOff = [], uLen = [], uHashes = [];
  for (const u of UNSIGNED) uRoots.push(hx(t.mth(0, u)));
  for (let i = 0; i < SIZES.length; i++) for (let k = 0; k < UNSIGNED.length; k++) {
    const p = SIZES[i] < UNSIGNED[k] ? t.subproof(SIZES[i], 0, UNSIGNED[k], true) : [];
    uOff.push(uHashes.length); uLen.push(p.length); uHashes.push(...p.map(hx));
  }
  out[tag] = { roots, nonces, sigs, proofOff: off, proofLen: len, proofHashes: hashes, inc, incHashes,
    unsigned: { roots: uRoots, proofOff: uOff, proofLen: uLen, proofHashes: uHashes } };
}
// a valid-looking head signed by another key, and an H head signed over a wrong origin
{
  const t = makeTree("H");
  const s = 8, r = t.mth(0, s), nonce = sha("quietmark/test-nonce/other/8");
  out.otherKeySig = { size: s, root: hx(r), nonce: hx(nonce), sig: hx(crypto.sign(null, message(nonce, s, r), other)) };
  const wrongOrigin = Buffer.from("naa-checkpoint-witness/v1/response\n" +
    JSON.stringify({ nonce: nonce.toString("hex"), checkpoint: `other.test/log\n${s}\n${r.toString("base64")}\n` }), "utf8");
  out.wrongOriginSig = { size: s, root: hx(r), nonce: hx(nonce), sig: hx(crypto.sign(null, wrongOrigin, witness)) };
  const req = Buffer.from("naa-checkpoint-witness/v1/request\n" +
    JSON.stringify({ nonce: nonce.toString("hex"), checkpoint: `${ORIGIN}\n${s}\n${r.toString("base64")}\n` }), "utf8");
  out.requestDirectionSig = { size: s, root: hx(r), nonce: hx(nonce), sig: hx(crypto.sign(null, req, witness)) };
}
fs.mkdirSync(path.join(root, "heads"), { recursive: true });
fs.writeFileSync(path.join(root, "heads", "mock.json"), JSON.stringify(out) + "\n");
console.log(`sizes ${SIZES.length}; H proof hashes ${out.H.proofHashes.length}; F proof hashes ${out.F.proofHashes.length}`);
