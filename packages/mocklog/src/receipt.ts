// Receipt, opening and terms encoding, as read from @near-intents-agent-api/sdk 0.9.8.
import { base58, base64 } from "@scure/base";
import { sha256 } from "@noble/hashes/sha2.js";
import { toHex, utf8 } from "@quietmark/sdk";
import type { Rng } from "./prng.ts";

export const OPENING_PREFIX = "near-intents-agent-api/audit/v1\n";
export const HASH_FIELDS = [
  "intent_hash",
  "transfer_intent_hash",
  "tx_hash",
  "destination_tx_hash",
  "settlement_tx_hash",
  "receipt_hash",
] as const;

export interface Receipt {
  version: 1;
  origin: string;
  leaf_index: string;
  opening: string;
  terms: string;
}

export interface TransferTerms {
  recipient: string;
  asset: string;
  amount: string;
  reference?: string;
  confidential?: boolean;
  /** Settlement hash fields to include (at least one for a settled transfer). */
  hashes: Partial<Record<(typeof HASH_FIELDS)[number], string>>;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** Canonical terms: JSON, keys in code-unit order, no whitespace. */
export function encodeTerms(t: TransferTerms): string {
  const o: Record<string, string | boolean> = {
    type: "transfer",
    asset: t.asset,
    amount: t.amount,
    recipient: t.recipient,
    confidential: t.confidential ?? true,
    ...t.hashes,
  } as Record<string, string | boolean>;
  if (t.reference !== undefined) o.reference = t.reference;
  const keys = Object.keys(o).sort(cmp);
  return JSON.stringify(Object.fromEntries(keys.map((k) => [k, o[k]])));
}

export interface OpeningFields {
  createdAt: string;
  resourceId: string;
  /** hex SHA-256 of the terms string; computed from `terms` when omitted */
  evidenceHash?: string;
  salt: Uint8Array;
  action?: string;
}

/** Opening bytes as a string: prefix + JSON of keys action, createdAt, evidenceHash, resourceId, salt. */
export function encodeOpening(terms: string, f: OpeningFields): string {
  const fields: Record<string, string> = {
    action: f.action ?? "execute.receipt",
    createdAt: f.createdAt,
    evidenceHash: f.evidenceHash ?? toHex(sha256(utf8(terms))),
    resourceId: f.resourceId,
    salt: base64.encode(f.salt),
  };
  const keys = Object.keys(fields).sort(cmp);
  return OPENING_PREFIX + JSON.stringify(Object.fromEntries(keys.map((k) => [k, fields[k]])));
}

export function entryOfOpening(opening: string): Uint8Array {
  return sha256(utf8(opening));
}

const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** `op_` + 43 base64url characters, as in the API schema. */
export function randomResourceId(rng: Rng): string {
  return `op_${rng.string(B64URL, 43)}`;
}

/** Base58 string of a random 32-byte hash (43 or 44 characters), as NEAR hashes appear. */
export function randomBase58Hash(rng: Rng): string {
  return base58.encode(rng.bytes(32));
}

/** ISO timestamp with milliseconds from a base time and an offset in ms. */
export function isoAt(baseMs: number, offsetMs: number): string {
  return new Date(baseMs + offsetMs).toISOString();
}
