// Adapters to the official SDK (@near-intents-agent-api/sdk 0.9.8) for differential checks.
import {
  type Checkpoint,
  type Receipt,
  fetchWitnessCheckpoint,
  verifyPaymentReceipt,
  verifyReceipt,
} from "@near-intents-agent-api/sdk";
import type { MockLog } from "./log.ts";

/**
 * Run the official `fetchWitnessCheckpoint` (the real witness check: pinned key, nonce, origin) against the mock log.
 * The SDK insists on an HTTPS URL and global fetch, so fetch is replaced for the duration of the call.
 */
export async function officialTrustedCheckpoint(
  log: MockLog,
  witnessKeyHex: string,
  headSize = log.size,
  origin = log.origin,
): Promise<Checkpoint> {
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
    const nonce = url.searchParams.get("nonce") ?? "";
    return new Response(JSON.stringify(log.witness(nonce, headSize).envelope), { status: 200 });
  }) as typeof fetch;
  try {
    return await fetchWitnessCheckpoint("https://mock.invalid", origin, witnessKeyHex);
  } finally {
    globalThis.fetch = realFetch;
  }
}

export type Verdict = { ok: true } | { ok: false; error: string };

export async function officialVerifyReceipt(log: MockLog, receipt: Receipt, trusted: Checkpoint): Promise<Verdict> {
  try {
    await verifyReceipt(receipt, { origin: log.origin, trusted, readTile: log.readTile });
    return { ok: true };
  } catch (e) {
    return { ok: false, error: `${(e as Error).name}: ${(e as Error).message}` };
  }
}

export interface PayeeExpect {
  recipient: string;
  asset: string;
  amount: string;
  reference: string;
}

export async function officialVerifyPayment(
  log: MockLog,
  receipt: Receipt,
  trusted: Checkpoint,
  expect: PayeeExpect,
): Promise<Verdict> {
  try {
    await verifyPaymentReceipt(receipt, { origin: log.origin, trusted, readTile: log.readTile, expect });
    return { ok: true };
  } catch (e) {
    return { ok: false, error: `${(e as Error).name}: ${(e as Error).message}` };
  }
}
