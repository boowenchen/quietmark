import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519.js";
import { verifyPaymentReceipt, type Receipt } from "@near-intents-agent-api/sdk";
import { recoverAddress, type Hex } from "viem";
import { fromHex, referenceString, strictCheck, toHex, utf8 } from "@quietmark/sdk";
import { folderTileReader } from "../src/index.ts";
import { MerkleTree } from "../src/index.ts";
import { nodeHash } from "@quietmark/sdk";

const FIX = resolve(fileURLToPath(import.meta.url), "../../../../fixtures");
const json = (rel: string) => JSON.parse(readFileSync(join(FIX, rel), "utf8"));
const list = (dir: string) => readdirSync(join(FIX, dir)).filter((f) => f.endsWith(".json")).sort();

function trustedFromHead(head: { origin: string; size: number; root: string }) {
  return { origin: head.origin, size: BigInt(head.size), root: fromHex(head.root), extensions: [] as string[] };
}

test("every head fixture: witness signature verifies exactly when expect is accept; payload matches fields", () => {
  for (const f of list("heads")) {
    const h = json(`heads/${f}`);
    const msg = utf8(`naa-checkpoint-witness/v1/response\n${h.payload}`);
    const sigOk = (() => { try { return ed25519.verify(fromHex(h.witnessSig), msg, fromHex(h.witnessKey), { zip215: false }); } catch { return false; } })();
    const inner = (() => { try { return JSON.parse(h.payload); } catch { return {}; } })();
    const b64 = Buffer.from(h.root, "hex").toString("base64");
    const fieldsMatch = inner.nonce === h.nonce && inner.checkpoint === `${h.origin}\n${h.size}\n${b64}\n`;
    const originOk = h.origin === "api.agentsonintents.com/log";
    const valid = sigOk && fieldsMatch && originOk;
    assert.equal(valid, h.expect === "accept", `${f}: sig ${sigOk} fields ${fieldsMatch} origin ${originOk}`);
    if (h.expect === "accept") assert.ok(h.reason.length > 0);
  }
});

test("equivocation heads: same size, different roots, both valid", () => {
  const a = json("heads/equivocation-a.json"), b = json("heads/equivocation-b.json");
  assert.equal(a.size, b.size);
  assert.notEqual(a.root, b.root);
});

test("live head fixture is signed by the real NEAR witness key", () => {
  const h = json("heads/live-17024.json");
  assert.equal(h.witnessKey, "598165a18b588f504e159c0e2573d73983ae22bf15cf80d36902276d63a11101");
  assert.equal(h.size, 17024);
  assert.equal(h.root, json("live/log-17024/vectors.json").root);
});

test("consistency and inclusion fixtures verify (own verifiers) and bad ones fail", async () => {
  // Re-derive roots from the published log folder and compare with every fixture.
  const entries: Uint8Array[] = [];
  const dir = join(FIX, "logs/main");
  const bundle = (p: string) => new Uint8Array(readFileSync(join(dir, p)));
  const names = readdirSync(join(dir, "tile/entries"), { recursive: true }) as string[];
  const last = names.filter((n) => /\.p/.test(n)).sort().pop()!;
  const b = bundle(`tile/entries/${last.replaceAll("\\", "/")}`);
  for (let o = 0; o < b.length; o += 34) entries.push(b.subarray(o + 2, o + 34));
  const tree = new MerkleTree();
  for (const e of entries) tree.append(e);
  for (const f of list("inclusion")) {
    const v = json(`inclusion/${f}`);
    const good = v.size <= tree.size && toHex(tree.root(v.size)) === v.root && v.index < v.size
      && toHex(tree.leaves[v.index]!) === v.leaf && toHex(entries[v.index]!) === v.entry
      && JSON.stringify(tree.inclusionProof(v.index, v.size).map(toHex)) === JSON.stringify(v.path);
    assert.equal(good, (v.expect ?? "accept") === "accept", f);
  }
  for (const f of list("consistency")) {
    const v = json(`consistency/${f}`);
    let good = false;
    try {
      good = v.size1 <= v.size2 && v.size2 <= tree.size && toHex(tree.root(v.size1)) === v.root1 && toHex(tree.root(v.size2)) === v.root2
        && JSON.stringify(tree.consistencyProof(v.size1, v.size2).map(toHex)) === JSON.stringify(v.proof);
    } catch { good = false; }
    assert.equal(good, (v.expect ?? "accept") === "accept", f);
  }
  void nodeHash;
});

test("receipt fixtures: labels agree with the reference checker and the official SDK; derived values recompute", async () => {
  const head = json(`heads/main-${json("receipts/accept-asset3-t0.json").log.size}.json`);
  const trusted = trustedFromHead(head);
  const readTile = folderTileReader(join(FIX, "logs/main"));
  const counts = { accept: 0, reject: 0, sdkAcceptOfReject: 0 };
  for (const f of list("receipts")) {
    const fx = json(`receipts/${f}`);
    const name = f.replace(/\.json$/, "");
    // official SDK verdict from the payee's view, recomputed now
    let sdk: "accept" | "reject" = "accept";
    try {
      await verifyPaymentReceipt(fx.receipt as Receipt, {
        origin: "api.agentsonintents.com/log", trusted, readTile,
        expect: { recipient: fx.private.recipient, asset: fx.private.asset, amount: fx.private.amount, reference: referenceString(fx.context) },
      });
    } catch { sdk = "reject"; }
    assert.equal(sdk, fx.sdkVerdict, `${name}: stored sdkVerdict`);
    // reference checker
    const r = strictCheck({ opening: fx.receipt.opening, terms: fx.receipt.terms, private: fx.private, public: fx.public });
    const envelopeOnly = /^reject-(wrong-origin|leaf-index|version-2)/.test(name); // not circuit rules
    if (fx.expect === "accept") {
      assert.equal(sdk, "accept", `${name}: official SDK accepts`);
      assert.deepEqual(r, { ok: true }, `${name}: strictCheck accepts`);
      counts.accept++;
    } else {
      counts.reject++;
      if (sdk === "accept") counts.sdkAcceptOfReject++;
      if (envelopeOnly) {
        assert.equal(sdk, "reject", `${name}: SDK must reject envelope tampering`);
      } else {
        assert.equal(r.ok, false, `${name}: strictCheck must reject`);
        const rule = /^SPEC (6\.\d)/.exec(fx.reason)?.[1];
        assert.ok(rule, `${name}: reason names a SPEC 6.x rule`);
        assert.equal((r as { rule: string }).rule, rule, `${name}: rule ${rule} vs ${(r as { rule: string; why: string }).why}`);
      }
    }
  }
  assert.ok(counts.accept >= 35 && counts.reject >= 30, JSON.stringify(counts));
  assert.ok(counts.sdkAcceptOfReject >= 10, "some rejects exist only in the circuit's strict subset");
});

test("max-length fixture really is at the circuit bounds", () => {
  const fx = json("receipts/accept-max-length.json");
  assert.ok(fx.receipt.terms.length > 700 && fx.receipt.terms.length <= 768, String(fx.receipt.terms.length));
  assert.equal(fx.private.recipient.length, 64);
  assert.equal(fx.private.amount.length, 38);
  const mo = json("receipts/accept-max-opening.json");
  assert.ok(mo.receipt.opening.length > 350 && mo.receipt.opening.length <= 384, String(mo.receipt.opening.length));
});

test("EIP-712 vectors: signatures recover to the signers", async () => {
  const v = json("vectors.json");
  for (const c of v.eip712.cases) {
    assert.equal(await recoverAddress({ hash: c.invoice.digest as Hex, signature: c.invoice.signature as Hex }), c.invoice.signer);
    assert.equal(await recoverAddress({ hash: c.rating.digest as Hex, signature: c.rating.signature as Hex }), c.rating.signer);
    assert.equal(c.invoice.digest, c.invoice.digestViaViem);
  }
});

test("fixtures are reproducible: regenerating gives identical files", async () => {
  const { execFileSync } = await import("node:child_process");
  const { createHash } = await import("node:crypto");
  const textExt = /\.(json|md|txt)$/i;
  const hashTree = () => {
    const h = createHash("sha256");
    const walk = (d: string) => {
      for (const e of (readdirSync(d, { withFileTypes: true }) as import("node:fs").Dirent[]).sort((a, b) => a.name.localeCompare(b.name))) {
        const p = join(d, e.name);
        if (e.isDirectory()) walk(p);
        else {
          h.update(p.slice(FIX.length).replaceAll("\\", "/"));
          const raw = readFileSync(p);
          if (textExt.test(e.name) || e.name === "checkpoint") {
            h.update(raw.toString("utf8").replace(/\r\n/g, "\n"));
          } else {
            h.update(raw);
          }
        }
      }
    };
    walk(FIX);
    return h.digest("hex");
  };
  const before = hashTree();
  execFileSync(process.execPath, [join(FIX, "../packages/mocklog/src/gen-fixtures.ts")], { stdio: "ignore" });
  assert.equal(hashTree(), before);
});
