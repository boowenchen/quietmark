import { test } from "node:test";
import assert from "node:assert/strict";
import { fetchWitnessCheckpoint, verifyPaymentReceipt } from "@near-intents-agent-api/sdk";
import { ASSETS, ORIGIN, referenceString, verifyForPayee } from "@quietmark/sdk";
import { MockLog, MOCK_WITNESS, Rng, httpTileReader, isoAt, randomBase58Hash, randomResourceId, startMockLogServer, officialTrustedCheckpoint } from "../src/index.ts";
import { randomRecipient } from "../src/scenario.ts";

const ref = { chainId: 97, identityRegistry: "0x8004A818BFB912233c491871b3d84c89A494BD9e", a: "1", b: "2", jobId: "01".repeat(32) };

function fill(log: MockLog, n: number) {
  const rng = new Rng("log-test");
  const out = [];
  for (let i = 0; i < n; i++) {
    const t = { recipient: randomRecipient(rng), asset: ASSETS[3]!.id, amount: String(1000000 + i), reference: referenceString({ ...ref, a: String(i) }), hashes: { tx_hash: randomBase58Hash(rng) } };
    out.push({ t, receipt: log.addTransfer(t, { createdAt: isoAt(Date.UTC(2026, 11, 18), i * 10), resourceId: randomResourceId(rng), salt: rng.bytes(32) }) });
  }
  return out;
}

test("local HTTP server: official witness check over fetch stub-free HTTP is not possible (https only), tiles and verifyForPayee work", async () => {
  const log = new MockLog();
  const items = fill(log, 40);
  const { server, url } = await startMockLogServer(log, 8621);
  try {
    const nonce = "ab".repeat(32);
    const env = await (await fetch(`${url}/tee/witness?nonce=${nonce}`)).json();
    assert.equal(JSON.parse(env.payload).nonce, nonce);
    const trusted = await officialTrustedCheckpoint(log, MOCK_WITNESS.publicHex);
    const seen = new Set<string>();
    const it = items[17]!;
    const v = await verifyForPayee({
      receipt: it.receipt, expect: { recipient: it.t.recipient, asset: it.t.asset, amount: it.t.amount },
      ref: { ...ref, a: "17" }, trusted, readTile: httpTileReader(url), origin: ORIGIN, seen,
    });
    assert.equal(v.leafIndex, 17n);
    // the same correlation id is accepted once
    await assert.rejects(verifyForPayee({
      receipt: it.receipt, expect: { recipient: it.t.recipient, asset: it.t.asset, amount: it.t.amount },
      ref: { ...ref, a: "17" }, trusted, readTile: httpTileReader(url), seen,
    }), /already accepted/);
    // wrong reference context is refused
    await assert.rejects(verifyForPayee({
      receipt: it.receipt, expect: { recipient: it.t.recipient, asset: it.t.asset, amount: it.t.amount },
      ref: { ...ref, a: "18" }, trusted, readTile: httpTileReader(url),
    }));
    assert.equal((await fetch(`${url}/tile/0/009`)).status, 404);
    assert.equal((await fetch(`${url}/tee/witness?nonce=zz`)).status, 400);
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test("witness path of the official SDK: pinned key, nonce, origin all enforced", async () => {
  const log = new MockLog();
  fill(log, 5);
  const ok = await officialTrustedCheckpoint(log, MOCK_WITNESS.publicHex);
  assert.equal(ok.size, 5n);
  await assert.rejects(officialTrustedCheckpoint(log, "00".repeat(32)));
  await assert.rejects(officialTrustedCheckpoint(log, MOCK_WITNESS.publicHex, 5, "elsewhere/log"));
  void fetchWitnessCheckpoint; void verifyPaymentReceipt;
});

test("publish writes tiles that the reader accepts for partial and full sizes", async () => {
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { folderTileReader } = await import("../src/index.ts");
  const log = new MockLog();
  const items = fill(log, 300);
  const dir = mkdtempSync(join(tmpdir(), "qm-log-"));
  try {
    log.publish(dir, [255, 256, 300]);
    const trusted = await officialTrustedCheckpoint(log, MOCK_WITNESS.publicHex);
    for (const i of [0, 255, 256, 299]) {
      const it = items[i]!;
      await verifyForPayee({ receipt: it.receipt, expect: { recipient: it.t.recipient, asset: it.t.asset, amount: it.t.amount }, ref: { ...ref, a: String(i) }, trusted, readTile: folderTileReader(dir) });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
