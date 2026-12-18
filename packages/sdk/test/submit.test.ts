import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { decodeFunctionData, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  QUIETMARK_RATINGS_ABI,
  buildInclusionPathFromTiles,
  buildSubmissionFromTiles,
  encodeSubmitCalldata,
  findCutoffHeadIndex,
  findHeadIndexForLeaf,
  signInvoice,
  signPaidRating,
  signSubmissionRating,
  strictCheck,
  toHex,
  utf8,
} from "../src/index.ts";

const ROOT = resolve(fileURLToPath(import.meta.url), "../../../..");

function fsTileReader(baseDir: string) {
  return async (path: string): Promise<Uint8Array | null> => {
    const full = join(baseDir, path);
    if (!existsSync(full)) return null;
    return new Uint8Array(readFileSync(full));
  };
}

test("buildInclusionPathFromTiles matches fixtures/inclusion for main mock log (size 73)", async () => {
  const readTile = fsTileReader(join(ROOT, "fixtures/logs/main"));
  for (const name of ["accept-asset0-t0", "accept-asset0-t2", "accept-max-length", "accept-exact-threshold-t1"]) {
    const inc = JSON.parse(readFileSync(join(ROOT, "fixtures/inclusion", `${name}.json`), "utf8"));
    const got = await buildInclusionPathFromTiles(readTile, inc.index, inc.size);
    assert.deepEqual(
      got,
      inc.path.map((h: string) => `0x${h}`),
      `path mismatch for ${name}`,
    );
  }
});

test("buildInclusionPathFromTiles matches multi-level tiles-300 and live 17,024-leaf log", async () => {
  // 1. Multi-level (level-0 + level-1) C2SP tiles in fixtures/logs/tiles-300 (size 300)
  const readTile300 = fsTileReader(join(ROOT, "fixtures/logs/tiles-300"));
  const head300 = JSON.parse(readFileSync(join(ROOT, "fixtures/heads/tiles-300-300.json"), "utf8"));
  for (const idx of [0, 127, 255, 256, 299]) {
    const path = await buildInclusionPathFromTiles(readTile300, idx, 300);
    // Verify the computed path recomputes the signed root of size 300
    const tileFile = idx < 256 ? "tile/0/000" : "tile/0/001.p/44";
    const tile = readFileSync(join(ROOT, "fixtures/logs/tiles-300", tileFile));
    const offset = (idx % 256) * 32;
    let acc: Uint8Array = new Uint8Array(tile.subarray(offset, offset + 32));
    // Recompute root with RFC 6962 inclusion verification
    let fn = idx;
    let sn = 299;
    const { nodeHash, fromHex } = await import("../src/index.ts");
    for (const sibHex of path) {
      const sib = fromHex(sibHex);
      if (sn === 0) throw new Error("unexpected extra path element");
      if ((fn & 1) === 1 || fn === sn) {
        acc = nodeHash(sib, acc);
        while ((fn & 1) === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        acc = nodeHash(acc, sib);
      }
      fn >>= 1;
      sn >>= 1;
    }
    assert.equal(sn, 0);
    assert.equal(toHex(acc), head300.root, `tiles-300 root mismatch at leaf ${idx}`);
  }

  // 2. Live 17,024-leaf log (note: live snapshot stores partial tiles with `.p.<w>` filename)
  const liveDir = join(ROOT, "fixtures/live/log-17024");
  const liveVec = JSON.parse(readFileSync(join(liveDir, "vectors.json"), "utf8"));
  const readLiveTile = async (p: string): Promise<Uint8Array | null> => {
    const direct = join(liveDir, p);
    if (existsSync(direct)) return new Uint8Array(readFileSync(direct));
    const dotted = join(liveDir, p.replace(/\.p\//, ".p."));
    if (existsSync(dotted)) return new Uint8Array(readFileSync(dotted));
    return null;
  };
  for (const item of liveVec.inclusion) {
    const idx = item.index ?? item.leafIndex;
    const got = await buildInclusionPathFromTiles(readLiveTile, idx, liveVec.size);
    assert.deepEqual(
      got,
      item.path.map((h: string) => `0x${h}`),
      `live 17024 path mismatch for leaf ${idx}`,
    );
  }
});

test("findHeadIndexForLeaf and findCutoffHeadIndex follow log-clock revocation rules", () => {
  const heads = [
    { size: 10n, root: `0x${"01".repeat(32)}` as Hex, acceptedAt: 1000n },
    { size: 20n, root: `0x${"02".repeat(32)}` as Hex, acceptedAt: 1500n },
    { size: 30n, root: `0x${"03".repeat(32)}` as Hex, acceptedAt: 1600n },
    { size: 40n, root: `0x${"04".repeat(32)}` as Hex, acceptedAt: 2200n },
  ];
  assert.equal(findHeadIndexForLeaf(heads, 15n, "earliest"), 1);
  assert.equal(findHeadIndexForLeaf(heads, 15n, "latest"), 3);
  assert.throws(() => findHeadIndexForLeaf(heads, 40n));

  // Revoked at 1000 -> graceEnd = 1600 -> earliest head with acceptedAt >= 1600 is index 2
  assert.equal(findCutoffHeadIndex(heads, 1000n), 2);
  // Revoked at 900 -> graceEnd = 1500 -> earliest is index 1
  assert.equal(findCutoffHeadIndex(heads, 900n), 1);
  // Revoked at 2000 -> graceEnd = 2600 -> no head reached graceEnd yet
  assert.equal(findCutoffHeadIndex(heads, 2000n), undefined);
});

test("signInvoice and signPaidRating match fixtures/vectors.json cross-language signatures", async () => {
  const vectors = JSON.parse(readFileSync(join(ROOT, "fixtures/vectors.json"), "utf8"));
  const invAccount = privateKeyToAccount(vectors.eip712.invoiceKey.privateKey as Hex);
  const ratAccount = privateKeyToAccount(vectors.eip712.ratingKey.privateKey as Hex);
  assert.equal(invAccount.address, vectors.eip712.invoiceKey.address);
  assert.equal(ratAccount.address, vectors.eip712.ratingKey.address);

  for (const c of vectors.eip712.cases) {
    const invMsg = {
      a: BigInt(c.invoice.message.a),
      b: BigInt(c.invoice.message.b),
      jobId: c.invoice.message.jobId as Hex,
      Cp: c.invoice.message.Cp as Hex,
      Cprice: c.invoice.message.Cprice as Hex,
      minTier: c.invoice.message.minTier as number,
      identityRegistry: c.invoice.message.identityRegistry as Hex,
    };
    const invSig = await signInvoice(invAccount, c.chainId, invMsg);
    assert.equal(invSig, c.invoice.signature, `invoice sig mismatch (${c.label})`);

    const ratMsg = {
      a: BigInt(c.rating.message.a),
      b: BigInt(c.rating.message.b),
      jobId: c.rating.message.jobId as Hex,
      invoiceDigest: c.rating.message.invoiceDigest as Hex,
      nullifier: c.rating.message.nullifier as Hex,
      tier: c.rating.message.tier as number,
      rating: c.rating.message.rating as number,
      deadline: BigInt(c.rating.message.deadline),
    };
    const ratSig = await signPaidRating(ratAccount, c.chainId, c.rating.verifyingContract as Hex, ratMsg);
    assert.equal(ratSig, c.rating.signature, `rating sig mismatch (${c.label})`);
  }
});

test("buildSubmissionFromTiles + signSubmissionRating + encodeSubmitCalldata round-trip", async () => {
  const fx = JSON.parse(readFileSync(join(ROOT, "fixtures/receipts/accept-asset0-t2.json"), "utf8"));
  const inc = JSON.parse(readFileSync(join(ROOT, "fixtures/inclusion/accept-asset0-t2.json"), "utf8"));
  const vectors = JSON.parse(readFileSync(join(ROOT, "fixtures/vectors.json"), "utf8"));
  const invAccount = privateKeyToAccount(vectors.eip712.invoiceKey.privateKey as Hex);
  const ratAccount = privateKeyToAccount(vectors.eip712.ratingKey.privateKey as Hex);
  const c3 = "0x5FbDB2315678afecb367f032d93F642f64180aa3" as Hex;

  const invoice = {
    a: BigInt(fx.context.a),
    b: BigInt(fx.context.b),
    jobId: `0x${fx.context.jobId}` as Hex,
    Cp: `0x${fx.public.Cp}` as Hex,
    Cprice: `0x${fx.public.Cprice}` as Hex,
    minTier: 1,
    identityRegistry: fx.context.identityRegistry as Hex,
  };
  const heads = [
    { size: 50n, root: `0x${"aa".repeat(32)}` as Hex, acceptedAt: 1000n },
    { size: 73n, root: `0x${vectors.mainLog.root}` as Hex, acceptedAt: 1700n },
  ];
  const submission = await buildSubmissionFromTiles({
    invoice,
    receipt: fx.receipt,
    tier: fx.context.tier,
    rating: 92,
    deadline: 1_900_000_000n,
    heads,
    readTile: fsTileReader(join(ROOT, "fixtures/logs/main")),
    invoiceKeyRevokedAt: 1050n, // graceEnd = 1650 -> earliest head is index 1 (acceptedAt 1700)
  });

  assert.equal(submission.headIndex, 1n);
  assert.equal(submission.cutoffHeadIndex, 1n);
  assert.equal(submission.leafIndex, BigInt(fx.receipt.leaf_index));
  assert.equal(submission.entry, `0x${fx.public.entry}`);
  assert.equal(submission.nullifier, `0x${fx.public.nullifier}`);
  assert.deepEqual(submission.path, inc.path.map((h: string) => `0x${h}`));

  const invSig = await signInvoice(invAccount, 97, invoice);
  const ratSig = await signSubmissionRating(ratAccount, 97, c3, invoice, submission);
  const fakeProof = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
  const calldata = encodeSubmitCalldata(submission, fakeProof, invSig, ratSig);

  const decoded = decodeFunctionData({ abi: QUIETMARK_RATINGS_ABI, data: calldata });
  assert.equal(decoded.functionName, "submit");
  assert.equal(decoded.args[0].a, submission.a);
  assert.equal(decoded.args[0].b, submission.b);
  assert.equal(decoded.args[0].cutoffHeadIndex, 1n);
  assert.equal(decoded.args[1], "0xdeadbeef");
  assert.equal(decoded.args[2], invSig);
  assert.equal(decoded.args[3], ratSig);
});

test("strictCheck rejects terms longer than 768 bytes and accepts exactly 768 bytes", () => {
  const base = JSON.parse(readFileSync(join(ROOT, "fixtures/receipts/accept-asset0-t0.json"), "utf8"));
  const baseObj = JSON.parse(base.receipt.terms) as Record<string, unknown>;
  const openPrefix = "near-intents-agent-api/audit/v1\n";
  const openObj = JSON.parse(base.receipt.opening.slice(openPrefix.length)) as Record<string, string>;

  const makeWithHashLen = (extraLen: number) => {
    const obj = { ...baseObj, intent_hash: "A".repeat(extraLen) };
    const terms = JSON.stringify(obj);
    const ev = toHex(sha256(utf8(terms)));
    const opening = `${openPrefix}${JSON.stringify({ ...openObj, evidenceHash: ev })}`;
    const entry = toHex(sha256(utf8(opening)));
    return {
      termsLen: utf8(terms).length,
      input: {
        opening,
        terms,
        private: base.private,
        public: { ...base.public, entry },
      },
    };
  };

  // Compute exact intent_hash length that gives 768 bytes vs 769 bytes
  const probe = makeWithHashLen(10);
  const deltaTo768 = 768 - probe.termsLen;
  const at768 = makeWithHashLen(10 + deltaTo768);
  const at769 = makeWithHashLen(10 + deltaTo768 + 1);
  assert.equal(at768.termsLen, 768);
  assert.equal(at769.termsLen, 769);

  const res768 = strictCheck(at768.input);
  assert.equal(res768.ok, true, `768-byte terms should pass: ${JSON.stringify(res768)}`);
  const res769 = strictCheck(at769.input);
  assert.equal(res769.ok, false);
  if (!res769.ok) {
    assert.match(res769.why, /768/);
  }
});
