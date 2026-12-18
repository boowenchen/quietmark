// Byte-level encodings shared by the prover, the fixture generator and the tests.
// Source of truth: workorders INTERFACES.md §3 and docs/SPEC.md §4, §6.
import { createHash } from 'node:crypto';
import { keccak_256 } from '@noble/hashes/sha3.js';

export const OPENING_PREFIX = 'near-intents-agent-api/audit/v1\n';
export const OPENING_MAX = 384;
export const TERMS_MAX = 768;
export const VALUE_MAX = 64; // createdAt, resourceId, recipient
export const AMOUNT_MAX = 38;
export const HASH_VALUE_MAX = 128;

// SPEC §7 asset table; index order is part of the circuit.
export const ASSETS = [
  { id: 'nep141:bnb-0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d.omdep.near', decimals: 18 },
  { id: 'nep141:bnb-0x55d398326f99059ff775485246999027b3197955.omdep.near', decimals: 18 },
  { id: 'nep141:17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1', decimals: 6 },
  { id: 'nep141:usdt.tether-token.near', decimals: 6 },
  { id: 'nep141:base-0x833589fcd6edb6e08f4c7c32d4f71b54bda02913.omft.near', decimals: 6 },
];

// minUnits per tier, in 10^-6 face units.
export const MIN_UNITS = [10_000n, 1_000_000n, 10_000_000n, 100_000_000n, 1_000_000_000n];

// Settlement-hash keys, in sorted order (they are the optional slots of the terms grammar).
export const HASH_KEYS = [
  'destination_tx_hash',
  'intent_hash',
  'receipt_hash',
  'settlement_tx_hash',
  'transfer_intent_hash',
  'tx_hash',
];

export const TERMS_KEYS = [
  'amount', 'asset', 'confidential', 'destination_tx_hash', 'intent_hash', 'receipt_hash',
  'recipient', 'reference', 'settlement_tx_hash', 'transfer_intent_hash', 'tx_hash', 'type',
];

const enc = new TextEncoder();
export const utf8 = (s) => enc.encode(s);

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export const sha256 = (bytes) => new Uint8Array(createHash('sha256').update(bytes).digest());
export const keccak256 = (bytes) => keccak_256(bytes);

export function toHex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

export function fromHex(hex) {
  const h = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (!/^([0-9a-fA-F]{2})*$/.test(h)) throw new Error(`not hex: ${hex}`);
  return new Uint8Array(Buffer.from(h, 'hex'));
}

function word(value) {
  // uint256 big-endian
  let v = BigInt(value);
  if (v < 0n || v >= 1n << 256n) throw new Error(`uint256 out of range: ${value}`);
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}

function addressWord(address) {
  const b = fromHex(address);
  if (b.length !== 20) throw new Error(`address must be 20 bytes: ${address}`);
  return concat(new Uint8Array(12), b);
}

function bytes32(hex) {
  const b = fromHex(hex);
  if (b.length !== 32) throw new Error(`bytes32 expected: ${hex}`);
  return b;
}

export const REF_TAG = keccak256(utf8('quietmark/ref/v1'));

// R = SHA-256(abi.encode(bytes32 REF_TAG, uint256 chainId, address identityRegistry, uint256 a, uint256 b, bytes32 jobId))
export function referenceHash({ chainId, identityRegistry, a, b, jobId }) {
  return sha256(concat(REF_TAG, word(chainId), addressWord(identityRegistry), word(a), word(b), bytes32(jobId)));
}

export const referenceString = (R) => `sha256:${toHex(R)}`;

export function payeeCommitment(recipient, saltHex) {
  return sha256(concat(utf8('quietmark/payee/v1'), [0], utf8(recipient), [0], bytes32(saltHex)));
}

export function priceCommitment(asset, amount, priceSaltHex) {
  return sha256(concat(utf8('quietmark/price/v1'), [0], utf8(asset), [0], utf8(amount), [0], bytes32(priceSaltHex)));
}

export function nullifierOf(resourceId) {
  return sha256(concat(utf8('quietmark/nullifier/v1'), [0], utf8(resourceId)));
}

// Same construction as the SDK's encodeAuditOpening (index.mjs ~2021-2030).
export function encodeOpening(fields, salt32) {
  if (salt32.length !== 32) throw new Error('audit salt must be 32 bytes');
  const ordered = [...Object.entries(fields), ['salt', Buffer.from(salt32).toString('base64')]]
    .sort(([l], [r]) => (l < r ? -1 : l > r ? 1 : 0));
  return `${OPENING_PREFIX}${JSON.stringify(Object.fromEntries(ordered))}`;
}

// Canonical terms: sorted keys, no whitespace.
export function encodeTerms(obj) {
  const ordered = Object.entries(obj).sort(([l], [r]) => (l < r ? -1 : l > r ? 1 : 0));
  return JSON.stringify(Object.fromEntries(ordered));
}

export function hiLo(bytes) {
  if (bytes.length !== 32) throw new Error('32 bytes expected');
  return [`0x${toHex(bytes.subarray(0, 16))}`, `0x${toHex(bytes.subarray(16))}`];
}

const pad32 = (h) => `0x${h.replace(/^0x/, '').padStart(64, '0')}`;

// The 11 public inputs in INTERFACES §3 order, as 0x-prefixed 32-byte hex strings.
export function publicInputs(pub) {
  const out = [];
  for (const k of ['entry', 'R', 'Cp', 'Cprice', 'nullifier']) {
    const [hi, lo] = hiLo(fromHex(pub[k]));
    out.push(pad32(hi), pad32(lo));
  }
  out.push(pad32(BigInt(pub.minUnits).toString(16)));
  return out;
}

// Public part of a fixture computed from its receipt, private and context parts.
export function derivePublic({ receipt, private: priv, context }) {
  const entry = sha256(utf8(receipt.opening));
  const R = referenceHash(context);
  const Cp = payeeCommitment(priv.recipient, priv.salt);
  const Cprice = priceCommitment(priv.asset, priv.amount, priv.priceSalt);
  const resourceId = openingResourceId(receipt.opening);
  const nullifier = nullifierOf(resourceId ?? '');
  return {
    entry: toHex(entry),
    R: toHex(R),
    Cp: toHex(Cp),
    Cprice: toHex(Cprice),
    nullifier: toHex(nullifier),
    minUnits: MIN_UNITS[context.tier].toString(),
  };
}

export function openingResourceId(opening) {
  try {
    const obj = JSON.parse(opening.slice(OPENING_PREFIX.length));
    return typeof obj.resourceId === 'string' ? obj.resourceId : null;
  } catch {
    const m = /"resourceId":"([^"]*)"/.exec(opening);
    return m ? m[1] : null;
  }
}
