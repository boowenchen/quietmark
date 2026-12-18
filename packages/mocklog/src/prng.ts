// Deterministic byte source for reproducible fixtures. Not for production use.
import { sha256 } from "@noble/hashes/sha2.js";

export class Rng {
  private counter = 0;
  private readonly label: Uint8Array;
  private buffer: Uint8Array = new Uint8Array(0);

  constructor(label: string) {
    this.label = new TextEncoder().encode(label);
  }

  bytes(n: number): Uint8Array {
    const out = new Uint8Array(n);
    let filled = 0;
    while (filled < n) {
      if (this.buffer.length === 0) {
        const c = new Uint8Array(this.label.length + 4);
        c.set(this.label);
        new DataView(c.buffer).setUint32(this.label.length, this.counter++);
        this.buffer = sha256(c);
      }
      const take = Math.min(this.buffer.length, n - filled);
      out.set(this.buffer.subarray(0, take), filled);
      this.buffer = this.buffer.subarray(take);
      filled += take;
    }
    return out;
  }

  /** Uniform integer in [0, max). */
  int(max: number): number {
    const b = this.bytes(4);
    return new DataView(b.buffer).getUint32(0) % max;
  }

  pick<T>(items: readonly T[]): T {
    const item = items[this.int(items.length)];
    if (item === undefined) throw new RangeError("empty list");
    return item;
  }

  /** Characters from an alphabet. */
  string(alphabet: string, length: number): string {
    let s = "";
    for (let i = 0; i < length; i++) s += alphabet[this.int(alphabet.length)];
    return s;
  }
}
