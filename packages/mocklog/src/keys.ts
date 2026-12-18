// Public TEST keys for the simulated log. Derived from fixed labels so fixtures are reproducible.
// They are not secrets and must never be used for anything real.
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { toHex, utf8 } from "@quietmark/sdk";

export interface TestKey {
  secret: Uint8Array;
  publicKey: Uint8Array;
  publicHex: string;
}

export function testKey(label: string): TestKey {
  const secret = sha256(utf8(label));
  const publicKey = ed25519.getPublicKey(secret);
  return { secret, publicKey, publicHex: toHex(publicKey) };
}

export const MOCK_WITNESS_LABEL = "quietmark/mocklog/test-witness-key/v1";
export const MOCK_LOG_LABEL = "quietmark/mocklog/test-log-key/v1";
export const MOCK_WITNESS = testKey(MOCK_WITNESS_LABEL);
export const MOCK_LOGKEY = testKey(MOCK_LOG_LABEL);
/** A second witness key, to test "wrong witness key" rejections. */
export const OTHER_WITNESS = testKey("quietmark/mocklog/test-other-witness-key/v1");
