// Generates the fixture set of INTERFACES section 4 (deterministic) under fixtures/.
// Run: node packages/mocklog/src/gen-fixtures.ts
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { base64 } from "@scure/base";
import { ASSETS, ORIGIN, WITNESS_KEY, toHex, referenceString } from "@quietmark/sdk";
import { MockLog } from "./log.ts";
import { MOCK_WITNESS, OTHER_WITNESS } from "./keys.ts";
import { officialTrustedCheckpoint, officialVerifyPayment } from "./official.ts";
import { Rng } from "./prng.ts";
import { type CaseFixture, type CaseSpec, buildCase, nonCanonicalSaltBase64 } from "./scenario.ts";
import { encodeOpening, encodeTerms, HASH_FIELDS, randomBase58Hash, randomResourceId, isoAt } from "./receipt.ts";
import { MerkleTree } from "./tree.ts";
import { witnessHead } from "./witness.ts";
import { buildVectors } from "./vectors.ts";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(here, "../../..");
const FIX = join(ROOT, "fixtures");
// S3-near sits beside quietmark/ (or two levels up when run from a worktree under wt/).
const S3 = [resolve(ROOT, ".."), resolve(ROOT, "../..")].find((d) => existsSync(join(d, "verify/vectors/log-17024"))) ?? resolve(ROOT, "..");
const LIVE_SRC = join(S3, "verify/vectors/log-17024");

function writeJson(rel: string, data: unknown) {
  const file = join(FIX, rel);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify(data, null, 2)}\n`);
}

interface Named {
  name: string;
  spec: CaseSpec;
  expect: "accept" | "reject";
  reason: string;
}

const longestAsset = ASSETS.reduce((a, b) => (b.id.length > a.id.length ? b : a));

const cases: Named[] = [];
const accept = (name: string, reason: string, spec: CaseSpec = {}) => cases.push({ name, spec, expect: "accept", reason });
const reject = (name: string, reason: string, spec: CaseSpec = {}) => cases.push({ name, spec, expect: "reject", reason });

// ---- accept
for (const a of ASSETS) {
  for (const tier of [0, 2, 4]) {
    accept(`accept-asset${a.index}-t${tier}`, `valid transfer, asset ${a.index} (${a.decimals} decimals), tier ${tier}`, { assetIndex: a.index, tier });
  }
}
for (let t = 0; t < 5; t++) {
  accept(`accept-exact-threshold-t${t}`, `amount equals the tier ${t} threshold exactly (18-decimal asset)`, { assetIndex: 0, tier: t, amount: "@threshold" });
  accept(`accept-exact-threshold-6dec-t${t}`, `amount equals the tier ${t} threshold exactly (6-decimal asset)`, { assetIndex: 3, tier: t, amount: "@threshold" });
}
accept("accept-max-length", "valid max-length transfer: 64-char recipient, longest asset id, 38-digit amount, all six settlement hashes", {
  assetIndex: longestAsset.index,
  tier: 4,
  amount: "9".repeat(38),
  recipient: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
  hashKeys: HASH_FIELDS,
});
accept("accept-max-opening", "valid receipt whose opening fields createdAt and resourceId are 64 characters each", {
  assetIndex: 3,
  tier: 1,
  createdAt: `2026-12-18T10:00:00.${"0".repeat(42)}Z`,
  resourceId: `op_${"A".repeat(61)}`,
});
accept("accept-min-length", "valid receipt with a 2-character recipient and a single settlement hash", { assetIndex: 3, tier: 0, recipient: "ab" });
accept("accept-amount-38-digits-18dec", "38-digit amount on an 18-decimal asset", { assetIndex: 1, tier: 4, amount: "1" + "0".repeat(37) });
accept("accept-named-recipient", "recipient is a dotted named account", { assetIndex: 2, tier: 1, recipient: "payee-agent.mock-near" });
for (const k of HASH_FIELDS) {
  accept(`accept-hash-${k}`, `settlement hash given only as ${k}`, { assetIndex: 3, tier: 0, hashKeys: [k] });
}
accept("accept-two-hashes", "two settlement hash fields", { assetIndex: 3, tier: 1, hashKeys: ["intent_hash", "tx_hash"] });

// ---- reject (rule broken; the official SDK's own verdict is recorded by the generator)
reject("reject-duplicate-key", "SPEC 6.4: keys strictly increasing; key `amount` appears twice", {
  assetIndex: 3, tier: 0,
  terms: (t) => encodeTerms(t).replace(`"amount":"${t.amount}",`, `"amount":"${t.amount}","amount":"${t.amount}",`),
});
reject("reject-unsorted-keys", "SPEC 6.4: keys strictly increasing; `asset` written before `amount`", {
  assetIndex: 3, tier: 0,
  terms: (t) => encodeTerms(t).replace(`"amount":"${t.amount}","asset":"${t.asset}"`, `"asset":"${t.asset}","amount":"${t.amount}"`),
});
reject("reject-escape-in-value", "SPEC 6.4: string values without backslash; `asset` written with a \\u escape that decodes to the same text", {
  assetIndex: 3, tier: 0,
  terms: (t) => encodeTerms(t).replace(`"${t.asset}"`, `"\\u006e${t.asset.slice(1)}"`),
});
reject("reject-empty-value", "SPEC 6.4: string values non-empty; `tx_hash` is empty", {
  assetIndex: 3, tier: 0, hashKeys: ["intent_hash"],
  terms: (t) => encodeTerms({ ...t, hashes: { ...t.hashes, tx_hash: "" } }),
});
reject("reject-extra-key", "SPEC 6.4: keys from the transfer allowlist; extra key `note`", {
  assetIndex: 3, tier: 0,
  terms: (t) => encodeTerms(t).replace(`"recipient"`, `"note":"x","recipient"`),
});
reject("reject-confidential-false", "SPEC 6.4: `confidential` is the literal true", {
  assetIndex: 3, tier: 0, terms: (t) => encodeTerms({ ...t, confidential: false }),
});
reject("reject-confidential-string", "SPEC 6.4: `confidential` is the literal true, not the string \"true\"", {
  assetIndex: 3, tier: 0,
  terms: (t) => encodeTerms(t).replace(`"confidential":true`, `"confidential":"true"`),
});
reject("reject-type-withdraw", "SPEC 6.4: `type` is \"transfer\"; receipt is a withdraw", {
  assetIndex: 3, tier: 0,
  terms: (t) => encodeTerms(t).replace(`"type":"transfer"`, `"type":"withdraw"`).replace(`"confidential"`, `"chain":"near","confidential"`),
});
reject("reject-no-settlement-hash", "SPEC 6.4: at least one settlement-hash key", {
  assetIndex: 3, tier: 0, hashKeys: [],
});
reject("reject-amount-39-digits", "SPEC 6.5: amount matches [1-9][0-9]{0,37}; 39 digits", {
  assetIndex: 1, tier: 0, amount: "1" + "0".repeat(38),
});
reject("reject-amount-leading-zero", "SPEC 6.5: no leading zero in amount", { assetIndex: 3, tier: 0, amount: "0100000" });
reject("reject-amount-non-digit", "SPEC 6.5: amount is decimal digits only (\"1e7\")", { assetIndex: 3, tier: 0, amount: "1e7" });
reject("reject-asset-not-in-table", "SPEC 6.6: asset equals one of the 5 constants", { assetIndex: 3, tier: 0,
  terms: (t) => encodeTerms({ ...t, asset: "nep141:usdc.near" }) });
reject("reject-below-tier-by-one-unit", "SPEC 6.6: n >= minUnits * 10^(decimals-6); one atomic unit short", {
  assetIndex: 3, tier: 2, amount: "@threshold-1",
});
reject("reject-below-tier-18dec", "SPEC 6.6: threshold scaled by 10^12 for 18 decimals; one atomic unit short", {
  assetIndex: 0, tier: 1, amount: "@threshold-1",
});
reject("reject-wrong-Cp", "SPEC 6.7: Cp recomputed from recipient and salt; wrong payee salt", {
  assetIndex: 3, tier: 0,
  tamperPrivate: (p) => { p.salt = "00".repeat(31) + "01"; },
});
reject("reject-wrong-Cprice", "SPEC 6.7: Cprice recomputed from asset, amount and priceSalt; wrong priceSalt", {
  assetIndex: 3, tier: 0,
  tamperPrivate: (p) => { p.priceSalt = "00".repeat(31) + "01"; },
});
reject("reject-wrong-R", "SPEC 6.8: terms.reference must equal sha256:hex(R); paid with another job's reference", {
  assetIndex: 3, tier: 0,
  reference: (_h, _c, rng) => `sha256:${toHex(rng.bytes(32))}`,
});
reject("reject-reference-uppercase", "SPEC 6.8: reference is lowercase hex", {
  assetIndex: 3, tier: 0,
  reference: (h) => `sha256:${h.slice(7).toUpperCase()}`,
});
reject("reject-reference-prefix", "SPEC 6.8: reference starts with `sha256:`", {
  assetIndex: 3, tier: 0, reference: (h) => `sha512:${h.slice(7)}`,
});
reject("reject-wrong-nullifier", "SPEC 6.9: nullifier = SHA-256(domain || 0x00 || resourceId); public nullifier is another resource's", {
  assetIndex: 3, tier: 0,
  tamperPublic: (p) => { p.nullifier = "11".repeat(32); },
});
reject("reject-wrong-entry", "SPEC 6.1: SHA-256(opening) == entry; public entry differs", {
  assetIndex: 3, tier: 0,
  tamperPublic: (p) => { p.entry = "22".repeat(32); },
});
reject("reject-noncanonical-salt-base64", "SPEC 6.2: salt is canonical padded base64 (last character's two low bits zero)", {
  assetIndex: 3, tier: 0,
  rawOpening: (terms, f) => {
    const good = encodeOpening(terms, f);
    return good.replace(base64.encode(f.salt), nonCanonicalSaltBase64(f.salt));
  },
});
reject("reject-whitespace-in-terms", "SPEC 6.4: terms is `{` k:v (`,` k:v)* `}` with no whitespace", {
  assetIndex: 3, tier: 0, terms: (t) => encodeTerms(t).replace("{", "{ "),
});
reject("reject-createdAt-escape", "SPEC 6.2: createdAt printable ASCII without quote or backslash", {
  assetIndex: 3, tier: 0, createdAt: '2026-12-18T10:00:00.000Z"x',
});
reject("reject-resourceId-65-chars", "SPEC 6.2: resourceId is 1-64 bytes", { assetIndex: 3, tier: 0, resourceId: `op_${"B".repeat(62)}` });
reject("reject-resourceId-empty", "SPEC 6.2: resourceId is 1-64 bytes; empty", { assetIndex: 3, tier: 0, resourceId: "" });
reject("reject-non-ascii-recipient", "SPEC 6.4: string values printable ASCII; recipient contains a non-ASCII character", {
  assetIndex: 3, tier: 0, recipient: "caf\u00e9",
});
reject("reject-evidence-hash-mismatch", "SPEC 6.3: evidenceHash = hex(SHA-256(terms)); opening commits to other terms", {
  assetIndex: 3, tier: 0, opening: { evidenceHash: "ab".repeat(32) },
});
reject("reject-wrong-action", "SPEC 6.2: action is execute.receipt", { assetIndex: 3, tier: 0, opening: { action: "execute.swap" } });
reject("reject-opening-extra-field", "SPEC 6.2: opening has exactly the five keys action, createdAt, evidenceHash, resourceId, salt", {
  assetIndex: 3, tier: 0,
  rawOpening: (terms, f) => {
    const good = encodeOpening(terms, f);
    return good.replace(`"resourceId"`, `"extra":"1","resourceId"`);
  },
});
reject("reject-opening-wrong-prefix", "SPEC 6.2: opening starts with the audit/v1 prefix line", {
  assetIndex: 3, tier: 0,
  rawOpening: (terms, f) => encodeOpening(terms, f).replace("audit/v1", "audit/v2"),
});
reject("reject-wrong-origin", "receipt origin is not the pinned log origin", {
  assetIndex: 3, tier: 0, tamperReceipt: (r) => { r.origin = "other.example/log"; },
});
reject("reject-leaf-index-off-by-one", "inclusion: leaf_index points at a different leaf", {
  assetIndex: 3, tier: 0, tamperReceipt: (r) => { r.leaf_index = String(Number(r.leaf_index) - 1); },
});
reject("reject-leaf-index-beyond-head", "inclusion: leaf_index not covered by the head", {
  assetIndex: 3, tier: 0, tamperReceipt: (r) => { r.leaf_index = "999999"; },
});
reject("reject-version-2", "receipt version must be 1", {
  assetIndex: 3, tier: 0, tamperReceipt: (r) => { (r as { version: number }).version = 2; },
});

async function main() {
  for (const d of ["receipts", "heads", "consistency", "inclusion", "logs", "live"]) rmSync(join(FIX, d), { recursive: true, force: true });
  mkdirSync(FIX, { recursive: true });
  const rng = new Rng("quietmark/fixtures/main/v1");
  const log = new MockLog();

  const built: { named: Named; fx: CaseFixture }[] = [];
  let n = 0;
  for (const named of cases) {
    const spec = { ...named.spec };
    const wantThreshold = spec.amount?.startsWith("@threshold");
    if (wantThreshold) {
      const minus = spec.amount === "@threshold-1";
      const probe = ASSETS[spec.assetIndex ?? 0]!;
      const { thresholdAtomic } = await import("@quietmark/sdk");
      const th = thresholdAtomic(spec.tier ?? 0, probe.id);
      spec.amount = (minus ? th - 1n : th).toString();
    }
    const fx = buildCase(log, rng, n++, spec);
    fx.expect = named.expect;
    fx.reason = named.reason;
    built.push({ named, fx });
  }

  // Heads of the final tree; official verification of every case from the payee's view.
  const finalSize = log.size;
  const trusted = await officialTrustedCheckpoint(log, MOCK_WITNESS.publicHex, finalSize);
  let sdkAccept = 0;
  for (const { named, fx } of built) {
    const verdict = await officialVerifyPayment(log, fx.receipt, trusted, {
      recipient: fx.private.recipient,
      asset: fx.private.asset,
      amount: fx.private.amount,
      reference: referenceString(fx.context),
    });
    fx.sdkVerdict = verdict.ok ? "accept" : "reject";
    if (!verdict.ok) fx.sdkError = verdict.error;
    if (verdict.ok) sdkAccept++;
    if (named.expect === "accept" && !verdict.ok) throw new Error(`${named.name}: official SDK rejected an accept fixture: ${verdict.error}`);
    writeJson(`receipts/${named.name}.json`, { ...fx, log: { name: "main", size: finalSize } });
  }

  // Inclusion fixtures at the final size (one per case) and at a few earlier sizes.
  const idx = (r: { receipt: { leaf_index: string } }) => Number(r.receipt.leaf_index);
  for (const { named, fx } of built) {
    const i = idx(fx);
    if (i < 0 || i >= finalSize) continue;
    const entry = log.entries[i]!;
    writeJson(`inclusion/${named.name}.json`, {
      size: finalSize, root: toHex(log.root()), index: i, entry: toHex(entry),
      leaf: toHex(log.tree.leaves[i]!), path: log.tree.inclusionProof(i).map(toHex),
    });
  }
  for (const size of [1, 2, 3, 7, 8, 9, 16, 33]) {
    for (const i of new Set([0, size - 1, Math.floor(size / 2)])) {
      writeJson(`inclusion/main-${i}-of-${size}.json`, {
        size, root: toHex(log.root(size)), index: i, entry: toHex(log.entries[i]!),
        leaf: toHex(log.tree.leaves[i]!), path: log.tree.inclusionProof(i, size).map(toHex),
      });
    }
  }
  // Bad inclusion vectors
  {
    const i = 5;
    const good = { size: finalSize, root: toHex(log.root()), index: i, entry: toHex(log.entries[i]!), leaf: toHex(log.tree.leaves[i]!), path: log.tree.inclusionProof(i).map(toHex) };
    writeJson("inclusion/bad-flipped-path-hash.json", { ...good, path: good.path.map((p, k) => (k === 1 ? `${p.slice(0, 63)}${p[63] === "0" ? "1" : "0"}` : p)), expect: "reject", reason: "one path hash altered" });
    writeJson("inclusion/bad-short-path.json", { ...good, path: good.path.slice(0, -1), expect: "reject", reason: "path one hash short" });
    writeJson("inclusion/bad-long-path.json", { ...good, path: [...good.path, "00".repeat(32)], expect: "reject", reason: "path one hash long" });
    writeJson("inclusion/bad-wrong-index.json", { ...good, index: i + 1, expect: "reject", reason: "index points at the neighbour leaf" });
    writeJson("inclusion/bad-index-equals-size.json", { ...good, index: finalSize, expect: "reject", reason: "index not below size" });
    writeJson("inclusion/bad-wrong-entry.json", { ...good, entry: "33".repeat(32), expect: "reject", reason: "entry is not the leaf's" });
  }

  // Heads and consistency over the main log.
  const nonce = (label: string) => toHex(new Rng(`nonce/${label}`).bytes(32));
  const sizes = [1, 2, 3, 5, 7, 8, 9, 16, 17, 32, 33, Math.floor(finalSize / 2), finalSize].filter((v, k, a) => v <= finalSize && a.indexOf(v) === k).sort((a, b) => a - b);
  for (const s of sizes) {
    const h = log.witness(nonce(`main-${s}`), s);
    writeJson(`heads/main-${s}.json`, { ...h.fixture, witnessKey: MOCK_WITNESS.publicHex, expect: "accept", reason: "valid head signed by the mock witness key" });
  }
  const pairs: [number, number][] = [];
  for (let k = 0; k < sizes.length; k++) for (let l = k; l < sizes.length; l++) pairs.push([sizes[k]!, sizes[l]!]);
  for (const [s1, s2] of pairs) {
    writeJson(`consistency/main-${s1}-${s2}.json`, {
      size1: s1, root1: toHex(log.root(s1)), size2: s2, root2: toHex(log.root(s2)),
      proof: log.tree.consistencyProof(s1, s2).map(toHex),
    });
  }
  {
    const s1 = 9, s2 = finalSize;
    const good = { size1: s1, root1: toHex(log.root(s1)), size2: s2, root2: toHex(log.root(s2)), proof: log.tree.consistencyProof(s1, s2).map(toHex) };
    writeJson("consistency/bad-flipped-proof-hash.json", { ...good, proof: good.proof.map((p, k) => (k === 0 ? `${p.slice(0, 63)}${p[63] === "0" ? "1" : "0"}` : p)), expect: "reject", reason: "one proof hash altered" });
    writeJson("consistency/bad-short-proof.json", { ...good, proof: good.proof.slice(0, -1), expect: "reject", reason: "proof one hash short" });
    writeJson("consistency/bad-long-proof.json", { ...good, proof: [...good.proof, "00".repeat(32)], expect: "reject", reason: "proof one hash long" });
    writeJson("consistency/bad-wrong-root1.json", { ...good, root1: "44".repeat(32), expect: "reject", reason: "old root is not the tree's" });
    writeJson("consistency/bad-wrong-root2.json", { ...good, root2: "55".repeat(32), expect: "reject", reason: "new root is not the tree's" });
    writeJson("consistency/bad-equal-size-with-proof.json", { size1: s1, root1: good.root1, size2: s1, root2: good.root1, proof: ["00".repeat(32)], expect: "reject", reason: "equal sizes need an empty proof" });
    writeJson("consistency/bad-size2-below-size1.json", { size1: s2, root1: good.root2, size2: s1, root2: good.root1, proof: good.proof, expect: "reject", reason: "size2 < size1" });
  }

  // Bad heads
  {
    const good = log.witness(nonce("bad-base"), 9).fixture;
    const base = { ...good, witnessKey: MOCK_WITNESS.publicHex };
    const flip = (hex: string, at: number) => hex.slice(0, at) + (hex[at] === "0" ? "1" : "0") + hex.slice(at + 1);
    writeJson("heads/bad-signature-bit.json", { ...base, witnessSig: flip(good.witnessSig, 10), expect: "reject", reason: "one signature bit flipped" });
    writeJson("heads/bad-wrong-key.json", { ...log.witness(nonce("bad-base"), 9, OTHER_WITNESS).fixture, witnessKey: MOCK_WITNESS.publicHex, expect: "reject", reason: "signed by a key other than the pinned witness key" });
    writeJson("heads/bad-payload-root-changed.json", { ...base, root: "66".repeat(32), expect: "reject", reason: "root field differs from the signed payload" });
    writeJson("heads/bad-payload-size-changed.json", { ...base, size: 10, expect: "reject", reason: "size field differs from the signed payload" });
    writeJson("heads/bad-payload-nonce-changed.json", { ...base, nonce: "77".repeat(32), expect: "reject", reason: "nonce field differs from the signed payload" });
    writeJson("heads/bad-payload-whitespace.json", { ...base, payload: good.payload.replace(",", ", "), expect: "reject", reason: "payload text differs from the signed bytes (added space)" });
    const otherOrigin = witnessHead("other.example/log", 9, log.root(9), nonce("bad-origin"), MOCK_WITNESS.secret);
    writeJson("heads/bad-other-origin.json", { ...otherOrigin.fixture, witnessKey: MOCK_WITNESS.publicHex, expect: "reject", reason: "validly signed head of another log origin; origin is fixed in the contract" });
  }

  // Equivocation: two witness-signed different roots at one size.
  {
    const fork = new MockLog();
    for (let k = 0; k < 8; k++) fork.appendEntry(log.entries[k]!);
    fork.appendEntry(new Uint8Array(32).fill(0xee));
    const a = log.witness(nonce("equiv-a"), 9).fixture;
    const b = fork.witness(nonce("equiv-b"), 9).fixture;
    writeJson("heads/equivocation-a.json", { ...a, witnessKey: MOCK_WITNESS.publicHex, expect: "accept", reason: "valid head; same size as equivocation-b with a different root" });
    writeJson("heads/equivocation-b.json", { ...b, witnessKey: MOCK_WITNESS.publicHex, expect: "accept", reason: "valid head; same size as equivocation-a with a different root" });
  }

  // Live head from the stored probe (not fetched now).
  {
    const probe = join(S3, "ref/probes/witness.json");
    if (existsSync(probe)) {
      const env = JSON.parse(readFileSync(probe, "utf8")) as { payload: string; signature: string };
      const inner = JSON.parse(env.payload) as { nonce: string; checkpoint: string };
      const [origin, size, root] = inner.checkpoint.split("\n");
      writeJson("heads/live-17024.json", {
        origin, size: Number(size), root: toHex(base64.decode(root!)), nonce: inner.nonce, payload: env.payload,
        witnessSig: toHex(base64.decode(env.signature)), witnessKey: WITNESS_KEY,
        expect: "accept", reason: "live witness head of api.agentsonintents.com/log, captured 2026-12-18",
      });
    }
  }

  // Logs on disk
  log.publish(join(FIX, "logs/main"), [Math.floor(finalSize / 2), finalSize]);
  {
    const big = new MockLog();
    const r2 = new Rng("quietmark/fixtures/tiles-300/v1");
    for (let k = 0; k < 300; k++) {
      const t = { recipient: toHex(r2.bytes(32)), asset: ASSETS[3]!.id, amount: String(1000000 + k), reference: `sha256:${toHex(r2.bytes(32))}`, hashes: { tx_hash: randomBase58Hash(r2) } };
      big.addTransfer(t, { createdAt: isoAt(Date.UTC(2026, 11, 18, 11), k * 1000 + 5), resourceId: randomResourceId(r2), salt: r2.bytes(32) });
    }
    big.publish(join(FIX, "logs/tiles-300"), [255, 256, 257, 300]);
    const h = big.witness(nonce("tiles-300"), 300);
    writeJson("heads/tiles-300-300.json", { ...h.fixture, witnessKey: MOCK_WITNESS.publicHex, expect: "accept", reason: "valid head of the 300-leaf log (second-level tile present)" });
  }

  // Live copy
  if (existsSync(LIVE_SRC)) cpSync(LIVE_SRC, join(FIX, "live/log-17024"), { recursive: true });

  writeJson("vectors.json", await buildVectors(log, built.map((b) => b.fx)));

  const accepted = built.filter((b) => b.named.expect === "accept").length;
  console.log(JSON.stringify({ cases: built.length, accept: accepted, reject: built.length - accepted, sdkAcceptsAmongRejects: sdkAccept - accepted, mainSize: finalSize }));
  void ORIGIN;
  void MerkleTree;
}

await main();

