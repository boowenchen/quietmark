// C2SP tlog-tiles layout: hash tiles (level 0..), entry bundles, checkpoint note.
import { ed25519 } from "@noble/curves/ed25519.js";
import { base64 } from "@scure/base";
import { sha256 } from "@noble/hashes/sha2.js";
import { concat, utf8 } from "@quietmark/sdk";
import type { MerkleTree } from "./tree.ts";
import { checkpointText } from "./witness.ts";
import { type TestKey } from "./keys.ts";

/** `NNN`, `xNNN/NNN`, ... with a `.p/<width>` suffix for partial tiles. */
export function indexPath(index: number, width: number): string {
  let path = String(index % 1000).padStart(3, "0");
  for (let rest = Math.floor(index / 1000); rest > 0; rest = Math.floor(rest / 1000)) {
    path = `x${String(rest % 1000).padStart(3, "0")}/${path}`;
  }
  return width === 256 ? path : `${path}.p/${width}`;
}

export const hashTilePath = (level: number, index: number, width = 256) =>
  `tile/${level}/${indexPath(index, width)}`;
export const entryBundlePath = (index: number, width = 256) => `tile/entries/${indexPath(index, width)}`;

const TILE_RE = /^tile\/(entries|0|[1-9]\d?)\/((?:x\d{3}\/){0,6}\d{3})(?:\.p\/([1-9]\d{0,2}))?$/;

export function parseTilePath(path: string):
  | { kind: "hashes"; level: number; index: number; width: number }
  | { kind: "entries"; index: number; width: number }
  | undefined {
  const m = TILE_RE.exec(path);
  if (!m) return undefined;
  const [, kind, digits, partial] = m;
  const index = Number((digits as string).replaceAll("x", "").replaceAll("/", ""));
  const width = partial === undefined ? 256 : Number(partial);
  if (partial !== undefined && width >= 256) return undefined;
  if (kind === "entries") {
    return entryBundlePath(index, width) === path ? { kind: "entries", index, width } : undefined;
  }
  const level = Number(kind);
  return hashTilePath(level, index, width) === path ? { kind: "hashes", level, index, width } : undefined;
}

/** Bytes of a tile at the log's current size, or null when it is not (yet) available. */
export function tileBytes(
  tree: MerkleTree,
  entries: Uint8Array[],
  path: string,
): Uint8Array | null {
  const t = parseTilePath(path);
  if (!t) return null;
  const first = t.index * 256;
  if (t.kind === "entries") {
    if (first + t.width > entries.length) return null;
    // tlog-tiles entry bundle: each entry is prefixed by its uint16 big-endian length (0x0020 here)
    return concat(...entries.slice(first, first + t.width).map((e) => concat(Uint8Array.of(0, e.length), e)));
  }
  const span = 2 ** (8 * t.level);
  if ((first + t.width) * span > tree.size) return null;
  const out: Uint8Array[] = [];
  for (let j = 0; j < t.width; j++) out.push(tree.mth((first + j) * span, (first + j + 1) * span));
  return concat(...out);
}

/** All tile paths that exist for a tree of `size` leaves (partial paths for the last tile of each row). */
export function tilePathsAt(size: number): string[] {
  const paths: string[] = [];
  for (let level = 0; Math.floor(size / 256 ** level) > 0 && level < 4; level++) {
    const row = Math.floor(size / 256 ** level);
    const full = Math.floor(row / 256);
    for (let i = 0; i < full; i++) paths.push(hashTilePath(level, i));
    if (row % 256) paths.push(hashTilePath(level, full, row % 256));
  }
  const full = Math.floor(size / 256);
  for (let i = 0; i < full; i++) paths.push(entryBundlePath(i));
  if (size % 256) paths.push(entryBundlePath(full, size % 256));
  return paths;
}

/** C2SP signed note for a checkpoint, one Ed25519 signature by the log key (name = origin). */
export function checkpointNote(origin: string, size: number, root: Uint8Array, key: TestKey): string {
  const text = checkpointText(origin, size, root);
  const keyId = sha256(concat(utf8(origin), Uint8Array.of(10, 1), key.publicKey)).subarray(0, 4);
  const sig = ed25519.sign(utf8(text), key.secret);
  return `${text}\n\u2014 ${origin} ${base64.encode(concat(keyId, sig))}\n`;
}
