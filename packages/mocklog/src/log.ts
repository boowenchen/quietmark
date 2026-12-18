// The simulated transparency log: receipts in, tiles / checkpoint / witness heads out.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { toHex, utf8 } from "@quietmark/sdk";
import { MOCK_LOGKEY, MOCK_WITNESS, type TestKey } from "./keys.ts";
import { Rng } from "./prng.ts";
import {
  type OpeningFields,
  type Receipt,
  type TransferTerms,
  encodeOpening,
  encodeTerms,
  entryOfOpening,
} from "./receipt.ts";
import { checkpointNote, tileBytes, tilePathsAt } from "./tiles.ts";
import { MerkleTree } from "./tree.ts";
import { witnessHead } from "./witness.ts";

export const MOCK_ORIGIN = "api.agentsonintents.com/log";

export class MockLog {
  readonly origin: string;
  readonly tree = new MerkleTree();
  readonly entries: Uint8Array[] = [];
  readonly witnessKey: TestKey;
  readonly logKey: TestKey;

  constructor(opts: { origin?: string; witnessKey?: TestKey; logKey?: TestKey } = {}) {
    this.origin = opts.origin ?? MOCK_ORIGIN;
    this.witnessKey = opts.witnessKey ?? MOCK_WITNESS;
    this.logKey = opts.logKey ?? MOCK_LOGKEY;
  }

  get size(): number {
    return this.tree.size;
  }

  /** Append a raw 32-byte entry; returns the leaf index. */
  appendEntry(entry: Uint8Array): number {
    this.entries.push(entry);
    return this.tree.append(entry);
  }

  /** Append an opening string (receipt or any other leaf) and return its leaf index. */
  appendOpening(opening: string): number {
    return this.appendEntry(entryOfOpening(opening));
  }

  /** Log a transfer receipt; returns the receipt in the shape the API hands out. */
  addTransfer(terms: TransferTerms, opening: OpeningFields): Receipt {
    const termsString = encodeTerms(terms);
    return this.addRaw(termsString, opening);
  }

  /** Log arbitrary terms text (used for malformed or adversarial fixtures). */
  addRaw(termsString: string, opening: OpeningFields): Receipt {
    const openingString = encodeOpening(termsString, opening);
    const leaf = this.appendOpening(openingString);
    return {
      version: 1,
      origin: this.origin,
      leaf_index: String(leaf),
      opening: openingString,
      terms: termsString,
    };
  }

  root(size = this.size): Uint8Array {
    return this.tree.root(size);
  }

  /** In-memory tile reader with the same contract as the SDK's `logTileReader`. */
  readTile = async (path: string): Promise<Uint8Array | null> => tileBytes(this.tree, this.entries, path);

  /** Witness response for the head of `size` (default: current) with the caller's nonce. */
  witness(nonceHex: string, size = this.size, key: TestKey = this.witnessKey) {
    return witnessHead(this.origin, size, this.root(size), nonceHex, key.secret);
  }

  /** Write tiles for every size in `sizes` (partial tiles stay, as on the live log), plus `checkpoint` for the last. */
  publish(dir: string, sizes: number[] = [this.size]): string[] {
    const written: string[] = [];
    const put = (rel: string, data: Uint8Array | string) => {
      const file = join(dir, rel);
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, typeof data === "string" ? utf8(data) : data);
      written.push(rel);
    };
    for (const s of [...new Set(sizes)].sort((a, b) => a - b)) {
      // The tree at size s is a prefix of the current tree, so current tiles up to s are valid.
      for (const p of tilePathsAt(s)) {
        const bytes = tileBytes(this.tree, this.entries, p);
        if (!bytes) throw new Error(`tile ${p} unavailable`);
        put(p, bytes);
      }
    }
    const last = Math.max(...sizes);
    put("checkpoint", checkpointNote(this.origin, last, this.root(last), this.logKey));
    put("witness.pub", `${this.witnessKey.publicHex}\n`);
    put("log.pub", `${toHex(this.logKey.publicKey)}\n`);
    return written;
  }
}

export { Rng };
