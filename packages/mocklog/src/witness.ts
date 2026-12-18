// Witness responses, byte-for-byte like the live /tee/witness endpoint.
import { ed25519 } from "@noble/curves/ed25519.js";
import { base64 } from "@scure/base";
import { toHex, utf8 } from "@quietmark/sdk";

export const WITNESS_PREFIX = "naa-checkpoint-witness/v1/response\n";

/** `"<origin>\n<size>\n<base64(root)>\n"` */
export function checkpointText(origin: string, size: number | bigint, root: Uint8Array): string {
  return `${origin}\n${size.toString()}\n${base64.encode(root)}\n`;
}

/** `{"nonce":"<hex64>","checkpoint":"..."}` with `\n` escaped by JSON.stringify. */
export function witnessPayload(nonceHex: string, checkpoint: string): string {
  return JSON.stringify({ nonce: nonceHex, checkpoint });
}

export interface WitnessEnvelope {
  payload: string;
  signature: string; // standard padded base64 of the 64-byte signature
}

export function signWitness(payload: string, secret: Uint8Array): WitnessEnvelope {
  const sig = ed25519.sign(utf8(WITNESS_PREFIX + payload), secret);
  return { payload, signature: base64.encode(sig) };
}

export function witnessHead(
  origin: string,
  size: number,
  root: Uint8Array,
  nonceHex: string,
  secret: Uint8Array,
) {
  const checkpoint = checkpointText(origin, size, root);
  const payload = witnessPayload(nonceHex, checkpoint);
  const env = signWitness(payload, secret);
  return {
    envelope: env,
    fixture: {
      origin,
      size,
      root: toHex(root),
      nonce: nonceHex,
      payload,
      witnessSig: toHex(base64.decode(env.signature)),
    },
  };
}
