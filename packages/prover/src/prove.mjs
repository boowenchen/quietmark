// Proving and verifying on the payer's machine. The receipt, the salts and the witness stay
// local: nothing private is sent anywhere. Barretenberg fetches only the public CRS
// (structured reference string) the first time it needs it.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Barretenberg, UltraHonkBackend } from '@aztec-foundation/bb.js';
import { execute } from './execute.mjs';
import { circuitInputs } from './witness.mjs';
import { derivePublic, publicInputs, toHex } from './encode.mjs';

export const VERIFIER_TARGET = 'evm'; // keccak transcript, zero-knowledge (UltraHonk ZK)

// The public part to prove: the fixture's own `public` when present, else derived from it.
export function publicPart(bundle) {
  return bundle.public ?? derivePublic(bundle);
}

/**
 * Proves one receipt bundle `{receipt, private, context[, public]}`.
 * With `bbPath` the native `bb` binary is used; otherwise bb.js (WebAssembly).
 * Returns { proof: Uint8Array, publicInputs: string[11] (0x bytes32) }.
 */
export async function proveBundle(circuit, bundle, { bbPath, circuitFile, threads } = {}) {
  const pub = publicPart(bundle);
  const witness = await execute(circuit, circuitInputs({ ...bundle, public: pub }));
  const expected = publicInputs(pub);
  let proof;
  let pubOut;
  if (bbPath) {
    if (!circuitFile) throw new Error('circuitFile is required with bbPath');
    const dir = mkdtempSync(join(tmpdir(), 'qm-prove-'));
    try {
      writeFileSync(join(dir, 'witness.gz'), witness);
      // The verification key shipped next to the circuit (the one the Solidity verifier was
      // generated from); without it bb computes one while proving.
      const vkFile = circuitFile.replace(/\.json$/, '.vk');
      const vkArgs = existsSync(vkFile) ? ['-k', vkFile] : ['--write_vk'];
      const r = spawnSync(bbPath, ['prove', '-t', VERIFIER_TARGET, '-b', circuitFile, '-w', join(dir, 'witness.gz'), '-o', join(dir, 'out'), ...vkArgs], { encoding: 'utf8' });
      if (r.status !== 0) throw new Error(`bb prove failed: ${r.stderr || r.stdout}`);
      proof = new Uint8Array(readFileSync(join(dir, 'out', 'proof')));
      const raw = readFileSync(join(dir, 'out', 'public_inputs'));
      pubOut = Array.from({ length: raw.length / 32 }, (_, i) => `0x${toHex(raw.subarray(32 * i, 32 * i + 32))}`);
    } finally {
      rmSync(dir, { recursive: true, force: true }); // the witness is private
    }
  } else {
    const api = await Barretenberg.new(threads ? { threads } : {});
    try {
      const backend = new UltraHonkBackend(circuit.bytecode, api);
      const data = await backend.generateProof(witness, { verifierTarget: VERIFIER_TARGET });
      proof = data.proof;
      pubOut = data.publicInputs.map((x) => `0x${BigInt(x).toString(16).padStart(64, '0')}`);
    } finally {
      await api.destroy();
    }
  }
  if (pubOut.length !== expected.length || pubOut.some((v, i) => v !== expected[i])) {
    throw new Error(`public inputs from the prover differ from the expected ones:\n${pubOut.join('\n')}`);
  }
  return { proof, publicInputs: expected };
}

export async function verifyProof(circuit, { proof, publicInputs: pubs }) {
  const api = await Barretenberg.new({});
  try {
    const backend = new UltraHonkBackend(circuit.bytecode, api);
    return await backend.verifyProof({ proof, publicInputs: pubs }, { verifierTarget: VERIFIER_TARGET });
  } finally {
    await api.destroy();
  }
}
