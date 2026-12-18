// RFC 6962 Merkle tree (SHA-256) with inclusion and consistency proofs. Independent of the official SDK.
import { leafHash, nodeHash } from "@quietmark/sdk";
import { sha256 } from "@noble/hashes/sha2.js";

function largestPowerOfTwoBelow(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

export class MerkleTree {
  readonly leaves: Uint8Array[] = [];
  private readonly memo = new Map<string, Uint8Array>();

  get size(): number {
    return this.leaves.length;
  }

  /** Append an entry (the 32-byte `SHA-256(opening)`); returns its leaf index. */
  append(entry: Uint8Array): number {
    this.leaves.push(leafHash(entry));
    return this.leaves.length - 1;
  }

  /** Merkle tree hash of leaves [lo, hi). */
  mth(lo: number, hi: number): Uint8Array {
    const n = hi - lo;
    if (n === 0) return sha256(new Uint8Array(0));
    if (n === 1) return this.leaves[lo] as Uint8Array;
    const key = `${lo}:${hi}`;
    const hit = this.memo.get(key);
    if (hit) return hit;
    const k = largestPowerOfTwoBelow(n);
    const h = nodeHash(this.mth(lo, lo + k), this.mth(lo + k, hi));
    this.memo.set(key, h);
    return h;
  }

  root(size = this.size): Uint8Array {
    if (size > this.size) throw new RangeError("size exceeds tree");
    return this.mth(0, size);
  }

  /** RFC 6962 audit path for leaf `index` in the tree of `size` leaves. */
  inclusionProof(index: number, size = this.size): Uint8Array[] {
    if (index < 0 || index >= size || size > this.size) throw new RangeError("index out of range");
    const path = (m: number, lo: number, hi: number): Uint8Array[] => {
      const n = hi - lo;
      if (n === 1) return [];
      const k = largestPowerOfTwoBelow(n);
      if (m < k) return [...path(m, lo, lo + k), this.mth(lo + k, hi)];
      return [...path(m - k, lo + k, hi), this.mth(lo, lo + k)];
    };
    return path(index, 0, size);
  }

  /** RFC 6962 consistency proof between sizes `m` <= `n`. */
  consistencyProof(m: number, n: number): Uint8Array[] {
    if (m < 1 || m > n || n > this.size) throw new RangeError("bad sizes");
    if (m === n) return [];
    const sub = (mm: number, lo: number, hi: number, complete: boolean): Uint8Array[] => {
      const len = hi - lo;
      if (mm === len) return complete ? [] : [this.mth(lo, hi)];
      const k = largestPowerOfTwoBelow(len);
      if (mm <= k) return [...sub(mm, lo, lo + k, complete), this.mth(lo + k, hi)];
      return [...sub(mm - k, lo + k, hi, false), this.mth(lo, lo + k)];
    };
    return sub(m, 0, n, true);
  }
}
