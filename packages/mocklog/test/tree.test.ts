import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { fromHex, leafHash, nodeHash, toHex } from "@quietmark/sdk";
import { MerkleTree, tileBytes, hashTilePath, entryBundlePath, parseTilePath } from "../src/index.ts";
import { Rng } from "../src/index.ts";

const ROOT = resolve(fileURLToPath(import.meta.url), "../../../..");
const LIVE = join(ROOT, "fixtures/live/log-17024");

// Independent RFC 9162 verifiers (section 2.1.3.2 and 2.1.4.2), separate from the tree code.
const lsb = (n: bigint) => n & 1n;
function verifyInclusion(index: number, size: number, leaf: Uint8Array, path: Uint8Array[], root: Uint8Array): boolean {
  if (index >= size) return false;
  let fn = BigInt(index), sn = BigInt(size - 1), r = leaf;
  for (const p of path) {
    if (sn === 0n) return false;
    if (lsb(fn) === 1n || fn === sn) {
      r = nodeHash(p, r);
      if (lsb(fn) === 0n) while (lsb(fn) === 0n && fn !== 0n) { fn >>= 1n; sn >>= 1n; }
    } else r = nodeHash(r, p);
    fn >>= 1n; sn >>= 1n;
  }
  return sn === 0n && toHex(r) === toHex(root);
}
function verifyConsistency(s1: number, s2: number, r1: Uint8Array, r2: Uint8Array, proof: Uint8Array[]): boolean {
  if (s1 === s2) return proof.length === 0 && toHex(r1) === toHex(r2);
  if (s1 > s2 || s1 === 0 || proof.length === 0) return false;
  const path = [...proof];
  if ((s1 & (s1 - 1)) === 0) path.unshift(r1);
  let fn = BigInt(s1 - 1), sn = BigInt(s2 - 1);
  while (lsb(fn) === 1n) { fn >>= 1n; sn >>= 1n; }
  let fr = path[0]!, sr = path[0]!;
  for (const c of path.slice(1)) {
    if (sn === 0n) return false;
    if (lsb(fn) === 1n || fn === sn) {
      fr = nodeHash(c, fr); sr = nodeHash(c, sr);
      if (lsb(fn) === 0n) while (lsb(fn) === 0n && fn !== 0n) { fn >>= 1n; sn >>= 1n; }
    } else sr = nodeHash(sr, c);
    fn >>= 1n; sn >>= 1n;
  }
  return sn === 0n && toHex(fr) === toHex(r1) && toHex(sr) === toHex(r2);
}

test("MerkleTree proofs verify with an independent RFC 9162 verifier for all sizes up to 70", () => {
  const rng = new Rng("tree");
  const t = new MerkleTree();
  for (let i = 0; i < 70; i++) t.append(rng.bytes(32));
  for (let n = 1; n <= 70; n++) {
    for (let i = 0; i < n; i++) assert.ok(verifyInclusion(i, n, t.leaves[i]!, t.inclusionProof(i, n), t.root(n)), `incl ${i}/${n}`);
    for (let m = 1; m <= n; m++) assert.ok(verifyConsistency(m, n, t.root(m), t.root(n), t.consistencyProof(m, n)), `cons ${m}/${n}`);
  }
});

test("verifiers can fail: tampered proofs are rejected", () => {
  const rng = new Rng("tree2");
  const t = new MerkleTree();
  for (let i = 0; i < 20; i++) t.append(rng.bytes(32));
  const p = t.inclusionProof(7);
  const bad = [...p]; bad[0] = new Uint8Array(32);
  assert.equal(verifyInclusion(7, 20, t.leaves[7]!, bad, t.root()), false);
  assert.equal(verifyInclusion(7, 20, t.leaves[7]!, p.slice(1), t.root()), false);
  const c = t.consistencyProof(5, 20);
  const badc = [...c]; badc[1] = new Uint8Array(32);
  assert.equal(verifyConsistency(5, 20, t.root(5), t.root(), badc), false);
});

test("live log 17,024: tree rebuilt from public entries gives the signed root; tiles are byte-identical", () => {
  const tree = new MerkleTree();
  const entries: Uint8Array[] = [];
  for (const name of readdirSync(join(LIVE, "tile/entries")).filter((n) => /^\d{3}$/.test(n)).sort()) {
    const b = new Uint8Array(readFileSync(join(LIVE, "tile/entries", name)));
    for (let o = 0; o < b.length; o += 34) { assert.equal(b[o], 0); assert.equal(b[o + 1], 32); entries.push(b.subarray(o + 2, o + 34)); tree.append(b.subarray(o + 2, o + 34)); }
  }
  const lastPartial = new Uint8Array(readFileSync(join(LIVE, "tile/entries/066.p.128")));
  for (let o = 0; o < lastPartial.length; o += 34) { entries.push(lastPartial.subarray(o + 2, o + 34)); tree.append(lastPartial.subarray(o + 2, o + 34)); }
  assert.equal(tree.size, 17024);
  const vectors = JSON.parse(readFileSync(join(LIVE, "vectors.json"), "utf8"));
  assert.equal(toHex(tree.root()), vectors.root);
  // level-0 tiles and partial tile
  let checked = 0;
  for (let i = 0; i < 66; i += 13) {
    const live = new Uint8Array(readFileSync(join(LIVE, hashTilePath(0, i))));
    assert.equal(toHex(tileBytes(tree, entries, hashTilePath(0, i))!), toHex(live)); checked++;
  }
  const part = new Uint8Array(readFileSync(join(LIVE, "tile/0/066.p.128")));
  assert.equal(toHex(tileBytes(tree, entries, hashTilePath(0, 66, 128))!), toHex(part));
  const lvl1 = join(LIVE, "tile", "1");
  for (const f of readdirSync(lvl1, { recursive: true }) as string[]) {
    
    const m = /^(\d{3})(?:\.p\.(\d+))?$/.exec(f);
    if (!m) continue;
    const live = new Uint8Array(readFileSync(join(lvl1, f)));
    const mine = tileBytes(tree, entries, hashTilePath(1, Number(m[1]), m[2] ? Number(m[2]) : 256));
    assert.equal(toHex(mine!), toHex(live), `level-1 tile ${f}`); checked++;
  }
  assert.equal(toHex(tileBytes(tree, entries, entryBundlePath(3))!), toHex(new Uint8Array(readFileSync(join(LIVE, "tile/entries/003")))));
  assert.ok(checked >= 6);
  // live proof vectors check out in the independent verifier and match my own proofs
  for (const v of vectors.inclusion) {
    assert.ok(verifyInclusion(v.index, vectors.size, fromHex(v.leaf), v.path.map(fromHex), fromHex(vectors.root)));
    assert.deepEqual(tree.inclusionProof(v.index).map(toHex), v.path);
  }
  for (const v of vectors.consistency) {
    const proof = v.proof.map(fromHex);
    assert.deepEqual(tree.consistencyProof(v.size1, v.size2).map(toHex), v.proof);
    assert.ok(verifyConsistency(v.size1, v.size2, tree.root(v.size1), tree.root(v.size2), proof));
  }
  assert.equal(toHex(leafHash(entries[0]!)), vectors.inclusion[0].leaf);
});

test("tile path helpers match the SDK grammar", () => {
  assert.equal(hashTilePath(0, 66, 128), "tile/0/066.p/128");
  assert.equal(hashTilePath(1, 1234), "tile/1/x001/234");
  assert.deepEqual(parseTilePath("tile/0/066.p/128"), { kind: "hashes", level: 0, index: 66, width: 128 });
  assert.equal(parseTilePath("tile/0/066.p/256"), undefined);
  assert.equal(parseTilePath("tile/0/66"), undefined);
});
