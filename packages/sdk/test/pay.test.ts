import { test } from "node:test";
import assert from "node:assert/strict";
import { ASSETS, buildTransferRequest, payInvoice, referenceString, verifyForPayee } from "../src/index.ts";

const ref = { chainId: 97, identityRegistry: "0x8004A818BFB912233c491871b3d84c89A494BD9e", a: "10", b: "20", jobId: "cd".repeat(32) };
const invoice = { asset: ASSETS[3]!.id, amount: "2500000", recipient: "payee.mock" };

test("payInvoice sends exactly the invoiced transfer with the computed reference (stub)", async () => {
  const calls: unknown[][] = [];
  const stub = { transfer: async (...args: unknown[]) => { calls.push(args); return { ok: true }; } };
  const out = await payInvoice(stub as never, { agentId: "agent_1", invoice, ref, idempotencyKey: "job-key-0001" });
  assert.equal(calls.length, 1);
  assert.equal(calls[0]![0], "agent_1");
  assert.deepEqual(calls[0]![1], { asset: invoice.asset, amount: "2500000", recipient: "payee.mock", reference: referenceString(ref), confidential: true });
  assert.deepEqual(calls[0]![2], { idempotencyKey: "job-key-0001" });
  assert.deepEqual(out.result, { ok: true });
});

test("buildTransferRequest refuses amounts the circuit cannot take", () => {
  for (const amount of ["0", "01", "1e6", "", "1".repeat(39), "-5"]) {
    assert.throws(() => buildTransferRequest({ agentId: "a", invoice: { ...invoice, amount }, ref }), RangeError, amount);
  }
  assert.doesNotThrow(() => buildTransferRequest({ agentId: "a", invoice: { ...invoice, amount: "9".repeat(38) }, ref }));
});

test("verifyForPayee exported", () => {
  assert.equal(typeof verifyForPayee, "function");
});
