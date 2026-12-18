import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { keccak256, toBytes, hashTypedData, type Hex } from "viem";
import {
  ASSETS, MIN_UNITS, REF_TAG, entryOf, leafHash, nodeHash, nullifierOf, packPublicInputs, payeeCommitment,
  priceCommitment, publicInputsBytes32, referenceHash, referenceString, thresholdAtomic, tierOf, toHex, fromHex,
  invoiceParts, invoiceDigest, paidRatingParts, paidRatingDigest, INVOICE_TYPEHASH, PAID_RATING_TYPEHASH,
  INVOICE_TYPE_STRING, PAID_RATING_TYPE_STRING,
} from "../src/index.ts";

const sha = (...parts: Uint8Array[]) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
};
const b = (s: string) => new TextEncoder().encode(s);
const z = Uint8Array.of(0);
const word = (v: bigint) => fromHex(v.toString(16).padStart(64, "0"));

test("entry, leaf, node follow RFC 6962 with node:crypto", () => {
  const e = entryOf("hello");
  assert.equal(toHex(e), createHash("sha256").update("hello").digest("hex"));
  assert.equal(toHex(leafHash(e)), toHex(sha(z, e)));
  const l = leafHash(e);
  assert.equal(toHex(nodeHash(l, l)), toHex(sha(Uint8Array.of(1), l, l)));
});

test("Cp, Cprice, nullifier match hand-built preimages", () => {
  const salt = new Uint8Array(32).fill(7);
  assert.equal(toHex(payeeCommitment("bob.near", salt)), toHex(sha(b("quietmark/payee/v1"), z, b("bob.near"), z, salt)));
  assert.equal(toHex(priceCommitment("asset", "1234", salt)), toHex(sha(b("quietmark/price/v1"), z, b("asset"), z, b("1234"), z, salt)));
  assert.equal(toHex(nullifierOf("op_x")), toHex(sha(b("quietmark/nullifier/v1"), z, b("op_x"))));
  assert.throws(() => payeeCommitment("x", new Uint8Array(31)));
});

test("R matches a hand-built abi.encode (six 32-byte words)", () => {
  const ctx = { chainId: 97, identityRegistry: "0x8004A818BFB912233c491871b3d84c89A494BD9e", a: "425255", b: "3319", jobId: "ab".repeat(32) };
  const pre = new Uint8Array(192);
  pre.set(fromHex(keccak256(toBytes("quietmark/ref/v1"))), 0);
  pre.set(word(97n), 32);
  pre.set(fromHex(ctx.identityRegistry.slice(2).toLowerCase().padStart(64, "0")), 64);
  pre.set(word(425255n), 96);
  pre.set(word(3319n), 128);
  pre.set(fromHex(ctx.jobId), 160);
  assert.equal(toHex(referenceHash(ctx)), toHex(sha(pre)));
  assert.equal(REF_TAG, keccak256(toBytes("quietmark/ref/v1")));
  const ref = referenceString(ctx);
  assert.equal(ref.length, 71);
  assert.match(ref, /^sha256:[0-9a-f]{64}$/);
  // a different field changes R
  assert.notEqual(referenceString({ ...ctx, b: "3320" }), ref);
  assert.notEqual(referenceString({ ...ctx, chainId: 56 }), ref);
});

test("golden values (also confirmed with Foundry cast and Python, see reports/C/crosscheck-cast.txt)", () => {
  const ctx = { chainId: 97, identityRegistry: "0x8004A818BFB912233c491871b3d84c89A494BD9e", a: "425255", b: "3319", jobId: "ab".repeat(32) };
  assert.equal(toHex(referenceHash(ctx)), "9d8f87b4c9db8965c0cba2eaa93e8fb4dc5657812faa7c63b82c837d08f4c380");
  assert.equal(INVOICE_TYPEHASH, keccak256(toBytes(INVOICE_TYPE_STRING)));
});

test("tier table and thresholds", () => {
  assert.deepEqual(MIN_UNITS, [10_000n, 1_000_000n, 10_000_000n, 100_000_000n, 1_000_000_000n]);
  assert.equal(thresholdAtomic(1, ASSETS[3]!.id), 1_000_000n); // 1 USDT, 6 decimals
  assert.equal(thresholdAtomic(1, ASSETS[0]!.id), 10n ** 18n); // 1 USDC, 18 decimals
  assert.equal(thresholdAtomic(0, ASSETS[0]!.id), 10n ** 16n);
  assert.equal(tierOf(ASSETS[3]!.id, 999_999n), 0);
  assert.equal(tierOf(ASSETS[3]!.id, 9_999n), -1);
  assert.equal(tierOf(ASSETS[3]!.id, 1_000_000_000n), 4);
  assert.equal(ASSETS.length, 5);
});

test("public inputs: 11 fields, hi/lo big-endian, order fixed", () => {
  const p = {
    entry: fromHex("00112233445566778899aabbccddeeff" + "ffeeddccbbaa99887766554433221100"),
    R: new Uint8Array(32).fill(1), Cp: new Uint8Array(32).fill(2), Cprice: new Uint8Array(32).fill(3),
    nullifier: new Uint8Array(32).fill(4), minUnits: 1_000_000n,
  };
  const f = packPublicInputs(p);
  assert.equal(f.length, 11);
  assert.equal(f[0], 0x00112233445566778899aabbccddeeffn);
  assert.equal(f[1], 0xffeeddccbbaa99887766554433221100n);
  assert.equal(f[2], 0x01010101010101010101010101010101n);
  assert.equal(f[10], 1_000_000n);
  const w = publicInputsBytes32(f);
  assert.equal(w[0], "0x0000000000000000000000000000000000112233445566778899aabbccddeeff");
  assert.equal(w[10], `0x${(1_000_000).toString(16).padStart(64, "0")}`);
  assert.throws(() => packPublicInputs({ ...p, minUnits: 1n << 64n }));
});

const inv = {
  a: 1n, b: 2n, jobId: `0x${"11".repeat(32)}` as Hex, Cp: `0x${"22".repeat(32)}` as Hex,
  Cprice: `0x${"33".repeat(32)}` as Hex, minTier: 1, identityRegistry: "0x8004A818BFB912233c491871b3d84c89A494BD9e" as Hex,
};

test("EIP-712 Invoice digest equals a hand-built keccak construction", () => {
  assert.equal(INVOICE_TYPEHASH, keccak256(toBytes(INVOICE_TYPE_STRING)));
  const typeHash = fromHex(INVOICE_TYPEHASH);
  const addrWord = fromHex(inv.identityRegistry.slice(2).toLowerCase().padStart(64, "0"));
  const structPre = new Uint8Array(32 * 8);
  [typeHash, word(inv.a), word(inv.b), fromHex(inv.jobId), fromHex(inv.Cp), fromHex(inv.Cprice), word(BigInt(inv.minTier)), addrWord]
    .forEach((w, i) => structPre.set(w, 32 * i));
  const structHash = keccak256(structPre);
  const dTypeHash = keccak256(toBytes("EIP712Domain(string name,string version,uint256 chainId)"));
  const dPre = new Uint8Array(32 * 4);
  [fromHex(dTypeHash), fromHex(keccak256(toBytes("Quietmark Invoice"))), fromHex(keccak256(toBytes("1"))), word(97n)].forEach((w, i) => dPre.set(w, 32 * i));
  const domainSep = keccak256(dPre);
  const pre = new Uint8Array(2 + 64);
  pre.set([0x19, 0x01]);
  pre.set(fromHex(domainSep), 2);
  pre.set(fromHex(structHash), 34);
  const digest = keccak256(pre);
  const parts = invoiceParts(97, inv);
  assert.equal(parts.structHash, structHash);
  assert.equal(parts.domainSeparator, domainSep);
  assert.equal(parts.digest, digest);
  assert.equal(invoiceDigest(97, inv), digest);
  assert.notEqual(invoiceDigest(56, inv), digest); // chain bound
  assert.notEqual(invoiceDigest(97, { ...inv, minTier: 2 }), digest);
});

test("EIP-712 PaidRating digest equals a hand-built construction and binds the contract", () => {
  assert.equal(PAID_RATING_TYPEHASH, keccak256(toBytes(PAID_RATING_TYPE_STRING)));
  const c3 = "0x5FbDB2315678afecb367f032d93F642f64180aa3" as Hex;
  const m = { a: 1n, b: 2n, jobId: inv.jobId, invoiceDigest: invoiceDigest(97, inv), nullifier: `0x${"44".repeat(32)}` as Hex, tier: 2, rating: 90, deadline: 1_800_000_000n };
  const sp = new Uint8Array(32 * 9);
  [fromHex(PAID_RATING_TYPEHASH), word(m.a), word(m.b), fromHex(m.jobId), fromHex(m.invoiceDigest), fromHex(m.nullifier), word(2n), word(90n), word(m.deadline)]
    .forEach((w, i) => sp.set(w, 32 * i));
  const structHash = keccak256(sp);
  const dTypeHash = keccak256(toBytes("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"));
  const dp = new Uint8Array(32 * 5);
  [fromHex(dTypeHash), fromHex(keccak256(toBytes("Quietmark"))), fromHex(keccak256(toBytes("1"))), word(97n), fromHex(c3.slice(2).toLowerCase().padStart(64, "0"))].forEach((w, i) => dp.set(w, 32 * i));
  const pre = new Uint8Array(66);
  pre.set([0x19, 0x01]);
  pre.set(fromHex(keccak256(dp)), 2);
  pre.set(fromHex(structHash), 34);
  assert.equal(paidRatingParts(97, c3, m).digest, keccak256(pre));
  assert.equal(paidRatingDigest(97, c3, m), keccak256(pre));
  assert.notEqual(paidRatingDigest(97, "0x0000000000000000000000000000000000000001", m), keccak256(pre));
  assert.equal(hashTypedData({ domain: { name: "x" }, types: { T: [{ name: "v", type: "uint256" }] }, primaryType: "T", message: { v: 1n } }).length, 66);
});
