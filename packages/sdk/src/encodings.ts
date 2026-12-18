// Byte definitions of INTERFACES.md section 3. Hex is lowercase without 0x unless stated.

import { sha256 } from "@noble/hashes/sha2.js";
import { encodeAbiParameters, keccak256, toBytes } from "viem";
import { concat, fromHex32, toHex, utf8 } from "./bytes.ts";
import { MIN_UNITS } from "./constants.ts";

const ZERO = Uint8Array.of(0);

/** `entry = SHA-256(opening_bytes)`. */
export function entryOf(opening: Uint8Array | string): Uint8Array {
  return sha256(typeof opening === "string" ? utf8(opening) : opening);
}

/** RFC 6962 leaf: `SHA-256(0x00 || entry)`. */
export function leafHash(entry: Uint8Array): Uint8Array {
  return sha256(concat(ZERO, entry));
}

/** RFC 6962 node: `SHA-256(0x01 || left || right)`. */
export function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(concat(Uint8Array.of(1), left, right));
}

/** `Cp = SHA-256("quietmark/payee/v1" || 0x00 || recipient || 0x00 || salt32)`. */
export function payeeCommitment(recipient: string, salt: Uint8Array): Uint8Array {
  if (salt.length !== 32) throw new RangeError("salt must be 32 bytes");
  return sha256(concat(utf8("quietmark/payee/v1"), ZERO, utf8(recipient), ZERO, salt));
}

/** `Cprice = SHA-256("quietmark/price/v1" || 0x00 || asset || 0x00 || amount_decimal_ascii || 0x00 || priceSalt32)`. */
export function priceCommitment(asset: string, amount: string, priceSalt: Uint8Array): Uint8Array {
  if (priceSalt.length !== 32) throw new RangeError("priceSalt must be 32 bytes");
  return sha256(
    concat(utf8("quietmark/price/v1"), ZERO, utf8(asset), ZERO, utf8(amount), ZERO, priceSalt),
  );
}

/** `nullifier = SHA-256("quietmark/nullifier/v1" || 0x00 || resourceId)`. */
export function nullifierOf(resourceId: string): Uint8Array {
  return sha256(concat(utf8("quietmark/nullifier/v1"), ZERO, utf8(resourceId)));
}

/** `REF_TAG = keccak256("quietmark/ref/v1")`. */
export const REF_TAG: string = keccak256(toBytes("quietmark/ref/v1"));

export interface RefContext {
  chainId: bigint | number;
  identityRegistry: string;
  a: bigint | string | number;
  b: bigint | string | number;
  /** 0x-prefixed or bare hex bytes32 */
  jobId: string;
}

function hex0x(h: string): `0x${string}` {
  return (h.startsWith("0x") ? h : `0x${h}`) as `0x${string}`;
}

/** `R = SHA-256(abi.encode(bytes32 REF_TAG, uint256 chainId, address identityRegistry, uint256 a, uint256 b, bytes32 jobId))`. */
export function referenceHash(ctx: RefContext): Uint8Array {
  fromHex32(ctx.jobId, "jobId");
  const encoded = encodeAbiParameters(
    [
      { type: "bytes32" },
      { type: "uint256" },
      { type: "address" },
      { type: "uint256" },
      { type: "uint256" },
      { type: "bytes32" },
    ],
    [
      REF_TAG as `0x${string}`,
      BigInt(ctx.chainId),
      ctx.identityRegistry as `0x${string}`,
      BigInt(ctx.a),
      BigInt(ctx.b),
      hex0x(ctx.jobId),
    ],
  );
  return sha256(toBytes(encoded));
}

/** `reference = "sha256:" || lowercase_hex(R)` (71 ASCII chars). */
export function referenceString(ctx: RefContext): string {
  return `sha256:${toHex(referenceHash(ctx))}`;
}

export function referenceFromR(R: Uint8Array): string {
  return `sha256:${toHex(R)}`;
}

/** Split a 32-byte value into 128-bit big-endian limbs [hi, lo]. */
export function limbs(x: Uint8Array): [bigint, bigint] {
  if (x.length !== 32) throw new RangeError("expected 32 bytes");
  return [BigInt(`0x${toHex(x.subarray(0, 16))}`), BigInt(`0x${toHex(x.subarray(16))}`)];
}

export interface PublicInputsIn {
  entry: Uint8Array;
  R: Uint8Array;
  Cp: Uint8Array;
  Cprice: Uint8Array;
  nullifier: Uint8Array;
  minUnits: bigint;
}

/**
 * Proof public inputs, 11 fields in this order:
 * entry_hi, entry_lo, R_hi, R_lo, Cp_hi, Cp_lo, Cprice_hi, Cprice_lo, nullifier_hi, nullifier_lo, minUnits.
 */
export function packPublicInputs(p: PublicInputsIn): bigint[] {
  if (p.minUnits < 0n || p.minUnits >= 1n << 64n) throw new RangeError("minUnits must be < 2^64");
  return [
    ...limbs(p.entry),
    ...limbs(p.R),
    ...limbs(p.Cp),
    ...limbs(p.Cprice),
    ...limbs(p.nullifier),
    p.minUnits,
  ];
}

/** Same fields as `bytes32` words (0x-prefixed, left-padded), as the Solidity verifier takes them. */
export function publicInputsBytes32(fields: bigint[]): string[] {
  return fields.map((f) => `0x${f.toString(16).padStart(64, "0")}`);
}

export function minUnitsForTier(tier: number): bigint {
  const v = MIN_UNITS[tier];
  if (v === undefined) throw new RangeError("tier must be 0..4");
  return v;
}
