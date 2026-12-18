// verifyForPayee: the payee's check, a thin wrapper around the official verifyPaymentReceipt.

import {
  type Checkpoint,
  type Receipt,
  type TileReader,
  fetchWitnessCheckpoint,
  verifyPaymentReceipt,
} from "@near-intents-agent-api/sdk";
import { type RefContext, referenceString } from "./encodings.ts";
import { ORIGIN, WITNESS_KEY } from "./constants.ts";

export interface VerifyForPayeeInput {
  receipt: Receipt;
  /** What B invoiced and expects to have received. */
  expect: { recipient: string; asset: string; amount: string };
  ref: RefContext;
  trusted: Checkpoint;
  readTile: TileReader;
  origin?: string;
  /** Correlation ids already accepted; the id of this receipt is added on success. */
  seen?: Set<string>;
}

export async function verifyForPayee(input: VerifyForPayeeInput) {
  const verified = await verifyPaymentReceipt(input.receipt, {
    origin: input.origin ?? ORIGIN,
    trusted: input.trusted,
    readTile: input.readTile,
    expect: { ...input.expect, reference: referenceString(input.ref) },
  });
  if (input.seen) {
    if (input.seen.has(verified.correlationId)) {
      throw new Error(`correlation id ${verified.correlationId} was already accepted`);
    }
    input.seen.add(verified.correlationId);
  }
  return verified;
}

/** Fetch and check a witness head with the pinned key (official code path; HTTPS only). */
export function fetchTrustedCheckpoint(api: string, origin = ORIGIN, witnessKey = WITNESS_KEY) {
  return fetchWitnessCheckpoint(api, origin, witnessKey);
}
