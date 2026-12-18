import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";

const TEXT_ENCODER = new TextEncoder();
const WITNESS_DOMAIN_PREFIX = "naa-checkpoint-witness/v1/response\n";
const ZERO = Uint8Array.of(0x00);
const ONE = Uint8Array.of(0x01);

export const EMPTY_TREE_ROOT_HEX =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

export type TileReaderFn = (tilePath: string) => Promise<Uint8Array | null>;

export function utf8(s: string): Uint8Array {
  return TEXT_ENCODER.encode(s);
}

export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

export function fromHex(hex: string, label = "hex"): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error(`Invalid ${label}: expected even-length hex`);
  }
  return new Uint8Array(Buffer.from(clean, "hex"));
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function leafHash(entry: Uint8Array): Uint8Array {
  return sha256(concatBytes(ZERO, entry));
}

export function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(concatBytes(ONE, left, right));
}

export function largestPowerOfTwoBelow(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

export function tileIndexPath(index: number, width: number): string {
  let path = String(index % 1000).padStart(3, "0");
  for (let rest = Math.floor(index / 1000); rest > 0; rest = Math.floor(rest / 1000)) {
    path = `x${String(rest % 1000).padStart(3, "0")}/${path}`;
  }
  return width === 256 ? path : `${path}.p/${width}`;
}

export function merkleTreeHash(leaves: readonly Uint8Array[], lo = 0, hi = leaves.length): Uint8Array {
  const n = hi - lo;
  if (n === 0) return sha256(new Uint8Array(0));
  if (n === 1) return leaves[lo]!;
  const k = largestPowerOfTwoBelow(n);
  return nodeHash(merkleTreeHash(leaves, lo, lo + k), merkleTreeHash(leaves, lo + k, hi));
}

export function buildConsistencyProofFromLeaves(
  leaves: readonly Uint8Array[],
  size1: number,
  size2: number,
): Uint8Array[] {
  if (size1 === 0 || size1 === size2) return [];
  if (size1 < 0 || size2 < size1 || size2 > leaves.length) {
    throw new RangeError(`Invalid consistency bounds ${size1} -> ${size2}`);
  }
  function subproof(m: number, lo: number, hi: number, complete: boolean): Uint8Array[] {
    const n = hi - lo;
    if (m === n) return complete ? [] : [merkleTreeHash(leaves, lo, hi)];
    const k = largestPowerOfTwoBelow(n);
    if (m <= k) {
      return [...subproof(m, lo, lo + k, complete), merkleTreeHash(leaves, lo + k, hi)];
    }
    return [...subproof(m - k, lo + k, hi, false), merkleTreeHash(leaves, lo, lo + k)];
  }
  return subproof(size1, 0, size2, true);
}

/**
 * Builds an RFC 6962 consistency proof from `size1` to `size2` by reading public C2SP
 * hash tiles (`tile/<level>/<path>`) via `readTile`. Used in live relayer mode.
 */
export async function buildConsistencyProofFromTiles(
  readTile: TileReaderFn,
  size1: number,
  size2: number,
): Promise<Uint8Array[]> {
  if (size1 === 0 || size1 === size2) return [];
  if (!Number.isSafeInteger(size1) || !Number.isSafeInteger(size2) || size1 < 0 || size2 < size1) {
    throw new RangeError(`Invalid consistency bounds ${size1} -> ${size2}`);
  }

  const tileCache = new Map<string, Uint8Array>();
  const mthCache = new Map<string, Uint8Array>();

  async function readHashFromTile(level: number, hashIdx: number): Promise<Uint8Array> {
    const span = 256 ** level;
    const row = Math.floor(size2 / span);
    const tileIdx = Math.floor(hashIdx / 256);
    const offset = hashIdx % 256;
    const fullTiles = Math.floor(row / 256);
    const width = tileIdx < fullTiles ? 256 : row % 256;
    const path = `tile/${level}/${tileIndexPath(tileIdx, width)}`;
    let bytes = tileCache.get(path);
    if (!bytes) {
      const fetched = await readTile(path);
      if (!fetched) throw new Error(`Missing C2SP tile ${path}`);
      if (fetched.length !== width * 32) {
        throw new Error(`Unexpected tile length for ${path}: got ${fetched.length}, expected ${width * 32}`);
      }
      bytes = fetched;
      tileCache.set(path, bytes);
    }
    return bytes.subarray(offset * 32, offset * 32 + 32);
  }

  async function mth(lo: number, hi: number): Promise<Uint8Array> {
    const len = hi - lo;
    const key = `${lo}:${hi}`;
    const hit = mthCache.get(key);
    if (hit) return hit;

    if (len === 1) {
      const h = await readHashFromTile(0, lo);
      mthCache.set(key, h);
      return h;
    }
    for (let level = 1; level < 6; level++) {
      const span = 256 ** level;
      if (len === span && lo % span === 0) {
        const h = await readHashFromTile(level, lo / span);
        mthCache.set(key, h);
        return h;
      }
      if (span > len) break;
    }

    const k = largestPowerOfTwoBelow(len);
    const left = await mth(lo, lo + k);
    const right = await mth(lo + k, hi);
    const h = nodeHash(left, right);
    mthCache.set(key, h);
    return h;
  }

  async function subproof(m: number, lo: number, hi: number, complete: boolean): Promise<Uint8Array[]> {
    const n = hi - lo;
    if (m === n) return complete ? [] : [await mth(lo, hi)];
    const k = largestPowerOfTwoBelow(n);
    if (m <= k) {
      const sub = await subproof(m, lo, lo + k, complete);
      sub.push(await mth(lo + k, hi));
      return sub;
    }
    const sub = await subproof(m - k, lo + k, hi, false);
    sub.push(await mth(lo, lo + k));
    return sub;
  }

  return subproof(size1, 0, size2, true);
}

/** RFC 9162 §2.1.4.2 / RFC 6962 consistency proof verification (64-bit safe via BigInt). */
export function verifyConsistencyProof(
  size1: number | bigint,
  size2: number | bigint,
  root1: Uint8Array,
  root2: Uint8Array,
  proof: readonly Uint8Array[],
): boolean {
  const s1 = BigInt(size1);
  const s2 = BigInt(size2);
  if (s1 <= 0n || s2 < s1) return false;
  if (s1 === s2) return proof.length === 0 && bytesEqual(root1, root2);
  if (proof.length === 0) return false;

  let fn = s1 - 1n;
  let sn = s2 - 1n;
  while ((fn & 1n) === 1n) {
    fn >>= 1n;
    sn >>= 1n;
  }

  let fr: Uint8Array;
  let sr: Uint8Array;
  let idx = 0;

  if (fn === 0n) {
    fr = root1;
    sr = root1;
  } else {
    fr = proof[0]!;
    sr = proof[0]!;
    idx = 1;
  }

  for (; idx < proof.length; idx++) {
    const c = proof[idx]!;
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      while ((fn & 1n) === 0n && fn !== 0n) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else {
      sr = nodeHash(sr, c);
    }
    fn >>= 1n;
    sn >>= 1n;
  }

  return sn === 0n && bytesEqual(fr, root1) && bytesEqual(sr, root2);
}

/** RFC 6962 / RFC 9162 inclusion proof verification (64-bit safe via BigInt). */
export function verifyInclusionProof(
  leafIndex: number | bigint,
  treeSize: number | bigint,
  entry: Uint8Array,
  root: Uint8Array,
  path: readonly Uint8Array[],
): boolean {
  const idx = BigInt(leafIndex);
  const size = BigInt(treeSize);
  if (idx < 0n || size <= 0n || idx >= size) return false;
  let fn = idx;
  let sn = size - 1n;
  let r = leafHash(entry);

  for (const p of path) {
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      r = nodeHash(p, r);
      while ((fn & 1n) === 0n && fn !== 0n) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else {
      r = nodeHash(r, p);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  return sn === 0n && bytesEqual(r, root);
}

/** Strict Ed25519 verification matching C1 & official SDK (`zip215: false`). */
export function verifyEd25519Strict(
  message: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  if (signature.length !== 64 || publicKey.length !== 32) return false;
  // Reject all-zero S (matches C1 Ed25519.verifyPrepared sv == 0 rejection)
  let sNonZero = 0;
  for (let i = 32; i < 64; i++) sNonZero |= signature[i]!;
  if (sNonZero === 0) return false;
  try {
    return ed25519.verify(signature, message, publicKey, { zip215: false });
  } catch {
    return false;
  }
}

export interface WitnessResponseEnvelope {
  readonly payload: string;
  readonly signature: string;
}

export interface VerifiedWitnessHead {
  readonly origin: string;
  readonly size: number;
  readonly root: string; // lowercase 64 hex chars (no 0x)
  readonly nonce: string; // lowercase 64 hex chars (no 0x)
  readonly witnessSig: string; // lowercase 128 hex chars (no 0x)
  readonly payload: string;
}

/** Rebuilds canonical witness payload per SPEC §4 / §5. */
export function buildWitnessPayload(
  origin: string,
  size: number,
  rootHex: string,
  nonceHex: string,
): string {
  const rootB64 = Buffer.from(fromHex(rootHex, "root")).toString("base64");
  const checkpoint = `${origin}\\n${size}\\n${rootB64}\\n`;
  return `{"nonce":"${nonceHex.toLowerCase()}","checkpoint":"${checkpoint}"}`;
}

/** Verifies a witness signature directly over `(origin, size, root, nonce)` as C1 does on chain. */
export function verifyWitnessSignatureFields(params: {
  origin: string;
  witnessKeyHex: string;
  size: number;
  rootHex: string;
  nonceHex: string;
  witnessSigHex: string;
}): boolean {
  try {
    const cleanRoot = params.rootHex.replace(/^0x/i, "").toLowerCase();
    const cleanNonce = params.nonceHex.replace(/^0x/i, "").toLowerCase();
    const cleanSig = params.witnessSigHex.replace(/^0x/i, "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(cleanRoot) || !/^[0-9a-f]{64}$/.test(cleanNonce) || !/^[0-9a-f]{128}$/.test(cleanSig)) {
      return false;
    }
    const payload = buildWitnessPayload(params.origin, params.size, cleanRoot, cleanNonce);
    return verifyEd25519Strict(
      utf8(`${WITNESS_DOMAIN_PREFIX}${payload}`),
      fromHex(cleanSig, "witnessSig"),
      fromHex(params.witnessKeyHex, "witnessKey"),
    );
  } catch {
    return false;
  }
}

export function verifyWitnessResponse(
  envelope: WitnessResponseEnvelope,
  expectedOrigin: string,
  witnessKeyHex: string,
  expectedNonce?: string,
): VerifiedWitnessHead {
  const sig = new Uint8Array(Buffer.from(envelope.signature, "base64"));
  const pub = fromHex(witnessKeyHex, "witnessKey");
  const message = utf8(`${WITNESS_DOMAIN_PREFIX}${envelope.payload}`);

  if (!verifyEd25519Strict(message, sig, pub)) {
    throw new Error("Witness Ed25519 signature verification failed");
  }

  const parsed = JSON.parse(envelope.payload) as {
    nonce?: unknown;
    checkpoint?: unknown;
  };
  if (typeof parsed.nonce !== "string" || !/^[0-9a-f]{64}$/.test(parsed.nonce)) {
    throw new Error("Witness payload nonce must be 64 lowercase hex characters");
  }
  if (expectedNonce && parsed.nonce !== expectedNonce.toLowerCase()) {
    throw new Error(`Witness nonce mismatch: expected ${expectedNonce}, got ${parsed.nonce}`);
  }
  if (typeof parsed.checkpoint !== "string") {
    throw new Error("Witness payload missing checkpoint string");
  }
  const lines = parsed.checkpoint.split("\n");
  if (lines.length !== 4 || lines[3] !== "") {
    throw new Error("Unexpected checkpoint line format");
  }
  const [origin, sizeText, rootB64] = lines as [string, string, string];
  if (origin !== expectedOrigin) {
    throw new Error(`Origin mismatch: expected ${expectedOrigin}, got ${origin}`);
  }
  if (!/^(0|[1-9][0-9]*)$/.test(sizeText)) {
    throw new Error(`Invalid checkpoint size: ${sizeText}`);
  }
  const size = Number(sizeText);
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new Error(`Unsafe checkpoint size: ${sizeText}`);
  }
  const rootBytes = new Uint8Array(Buffer.from(rootB64, "base64"));
  if (rootBytes.length !== 32 || Buffer.from(rootBytes).toString("base64") !== rootB64) {
    throw new Error("Checkpoint root is not canonical padded base64 of 32 bytes");
  }
  const rootHex = toHex(rootBytes);

  // Confirm exact canonical rebuild matches what C1 WitnessedLogClient verifies on chain
  const rebuilt = buildWitnessPayload(origin, size, rootHex, parsed.nonce);
  if (rebuilt !== envelope.payload) {
    throw new Error("Witness payload is not in canonical C1 rebuild format");
  }

  return {
    origin,
    size,
    root: rootHex,
    nonce: parsed.nonce,
    witnessSig: toHex(sig),
    payload: envelope.payload,
  };
}

export interface ParsedVKey {
  readonly name: string;
  readonly keyHashHex: string;
  readonly keyType: number; // 0x01 Ed25519, 0x04 C2SP cosignature/v1
  readonly publicKey: Uint8Array;
}

/** Parses and validates a C2SP signed-note verifier key (`<name>+<hash>+<base64(type||pub)>`). */
export function parseC2spVKey(vkey: string): ParsedVKey {
  const first = vkey.indexOf("+");
  const second = first >= 0 ? vkey.indexOf("+", first + 1) : -1;
  if (first <= 0 || second <= first + 1 || second >= vkey.length - 1) {
    throw new Error(`Invalid C2SP verifier key format: ${vkey}`);
  }
  const name = vkey.slice(0, first);
  const keyHashHex = vkey.slice(first + 1, second);
  const keyB64 = vkey.slice(second + 1);
  const raw = new Uint8Array(Buffer.from(keyB64, "base64"));
  if (raw.length !== 33 || Buffer.from(raw).toString("base64") !== keyB64) {
    throw new Error(`Expected canonical 33-byte typed key in ${vkey}`);
  }
  const computedHash = toHex(sha256(concatBytes(utf8(`${name}\n`), raw)).subarray(0, 4));
  if (computedHash !== keyHashHex.toLowerCase()) {
    throw new Error(`Key hash mismatch for ${name}: expected ${computedHash}, got ${keyHashHex}`);
  }
  return {
    name,
    keyHashHex: keyHashHex.toLowerCase(),
    keyType: raw[0]!,
    publicKey: raw.subarray(1),
  };
}

export interface VerifiedNoteResult {
  readonly origin: string;
  readonly size: number;
  readonly root: string;
  readonly logSigValid: boolean;
  readonly notaryCosigValid: boolean;
  readonly cosigTimestamp: number | null;
}

/** Verifies a C2SP signed note bearing both the log Ed25519 signature and notary cosignature/v1. */
export function verifySignedCheckpointNote(
  noteText: string,
  logVKeyText: string,
  notaryVKeyText: string,
): VerifiedNoteResult {
  const sepIdx = noteText.indexOf("\n\n");
  if (sepIdx < 0) {
    throw new Error("Signed note missing blank-line separator");
  }
  const body = noteText.slice(0, sepIdx);
  const sigBlock = noteText.slice(sepIdx + 2);
  const bodyLines = body.split("\n");
  if (bodyLines.length !== 3) {
    throw new Error(`Expected 3-line checkpoint body, got ${bodyLines.length}`);
  }
  const [origin, sizeText, rootB64] = bodyLines as [string, string, string];
  if (!/^(0|[1-9][0-9]*)$/.test(sizeText)) {
    throw new Error(`Invalid checkpoint size: ${sizeText}`);
  }
  const size = Number(sizeText);
  const rootBytes = new Uint8Array(Buffer.from(rootB64, "base64"));
  if (rootBytes.length !== 32 || Buffer.from(rootBytes).toString("base64") !== rootB64) {
    throw new Error("Checkpoint note root must be canonical padded base64 of 32 bytes");
  }

  const logKey = parseC2spVKey(logVKeyText);
  const notaryKey = parseC2spVKey(notaryVKeyText);
  if (logKey.keyType !== 0x01) {
    throw new Error(`Expected log key type 0x01, got 0x${logKey.keyType.toString(16)}`);
  }
  if (notaryKey.keyType !== 0x04) {
    throw new Error(`Expected notary cosigner key type 0x04, got 0x${notaryKey.keyType.toString(16)}`);
  }

  let logSigValid = false;
  let notaryCosigValid = false;
  let cosigTimestamp: number | null = null;

  const bodyBytes = utf8(`${body}\n`);
  const sigLines = sigBlock.split("\n").filter((l) => l.length > 0);
  for (const line of sigLines) {
    if (!line.startsWith("\u2014 ")) continue;
    const rest = line.slice(2);
    const sp = rest.lastIndexOf(" ");
    if (sp < 0) continue;
    const signerName = rest.slice(0, sp);
    const sigRaw = new Uint8Array(Buffer.from(rest.slice(sp + 1), "base64"));
    if (sigRaw.length < 4) continue;
    const keyHashHex = toHex(sigRaw.subarray(0, 4));
    const sigPayload = sigRaw.subarray(4);

    if (signerName === logKey.name && keyHashHex === logKey.keyHashHex && sigPayload.length === 64) {
      if (verifyEd25519Strict(bodyBytes, sigPayload, logKey.publicKey)) {
        logSigValid = true;
      }
    } else if (
      signerName === notaryKey.name &&
      keyHashHex === notaryKey.keyHashHex &&
      sigPayload.length === 72
    ) {
      const view = new DataView(sigPayload.buffer, sigPayload.byteOffset, 8);
      const ts = Number(view.getBigUint64(0, false));
      const edSig = sigPayload.subarray(8);
      const cosigMsg = utf8(`cosignature/v1\ntime ${ts}\n${body}\n`);
      if (verifyEd25519Strict(cosigMsg, edSig, notaryKey.publicKey)) {
        notaryCosigValid = true;
        cosigTimestamp = ts;
      }
    }
  }

  return {
    origin,
    size,
    root: toHex(rootBytes),
    logSigValid,
    notaryCosigValid,
    cosigTimestamp,
  };
}
