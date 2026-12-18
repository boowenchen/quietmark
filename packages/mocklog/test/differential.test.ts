import { test } from "node:test";
import assert from "node:assert/strict";
import { runDifferential } from "../src/index.ts";

test("differential: official SDK accepts every generated receipt and rejects every tampered one", { timeout: 240000 }, async () => {
  const r = await runDifferential({ seed: "quietmark/differential/test", sizes: [1, 2, 9, 130, 300] });
  assert.deepEqual(r.failures, []);
  assert.equal(r.valid.verifyReceiptAccepted, r.valid.total);
  assert.equal(r.valid.verifyPaymentAccepted, r.valid.total);
  assert.ok(r.valid.total >= 200, String(r.valid.total));
  assert.equal(r.tampered.rejected, r.tampered.total);
  assert.ok(r.tampered.total >= 2000);
});
