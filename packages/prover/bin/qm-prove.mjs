#!/usr/bin/env node
// qm-prove: prove a NEAR Intents Agent API receipt for a Quietmark rating, locally.
//
//   qm-prove public  --in <bundle.json>
//       prints the 11 public inputs (bytes32, INTERFACES §3 order)
//   qm-prove prove   --in <bundle.json> --out <dir> [--circuit <file>] [--bb <native bb>] [--threads n]
//       writes <dir>/proof (raw bytes), <dir>/public_inputs (11 x 32 bytes), <dir>/proof.json
//   qm-prove verify  --proof <dir>/proof.json [--circuit <file>]
//       verifies off-chain with Barretenberg; exit code 0 when valid
//
// <bundle.json> is `{receipt, private, context}` as in the fixtures (INTERFACES §4); a `public`
// part, when present, is proved as given, otherwise it is computed from the bundle.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { fromHex, publicInputs } from '../src/encode.mjs';
import { proveBundle, publicPart, verifyProof, VERIFIER_TARGET } from '../src/prove.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const DEFAULT_CIRCUIT = join(HERE, '..', 'circuit', 'quietmark_receipt.json');

const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: {
    in: { type: 'string' },
    out: { type: 'string' },
    proof: { type: 'string' },
    circuit: { type: 'string', default: DEFAULT_CIRCUIT },
    bb: { type: 'string' },
    threads: { type: 'string' },
    fixture: { type: 'string' }, // alias of --in
  },
});
const cmd = positionals[0];
const circuitFile = resolve(values.circuit);
const loadCircuit = () => JSON.parse(readFileSync(circuitFile, 'utf8'));
const bundleFile = values.in ?? values.fixture;

function die(msg) {
  console.error(msg);
  process.exit(2);
}

if (cmd === 'public') {
  if (!bundleFile) die('--in <bundle.json> is required');
  const bundle = JSON.parse(readFileSync(bundleFile, 'utf8'));
  console.log(JSON.stringify(publicInputs(publicPart(bundle)), null, 2));
} else if (cmd === 'prove') {
  if (!bundleFile || !values.out) die('--in <bundle.json> and --out <dir> are required');
  const bundle = JSON.parse(readFileSync(bundleFile, 'utf8'));
  const circuit = loadCircuit();
  const t0 = Date.now();
  const { proof, publicInputs: pubs } = await proveBundle(circuit, bundle, {
    bbPath: values.bb, circuitFile, threads: values.threads ? Number(values.threads) : undefined,
  });
  const ms = Date.now() - t0;
  mkdirSync(values.out, { recursive: true });
  writeFileSync(join(values.out, 'proof'), proof);
  writeFileSync(join(values.out, 'public_inputs'), Buffer.concat(pubs.map((p) => Buffer.from(fromHex(p)))));
  const circuitHash = createHash('sha256').update(Buffer.from(circuit.bytecode, 'base64')).digest('hex');
  writeFileSync(join(values.out, 'proof.json'), `${JSON.stringify({
    verifierTarget: VERIFIER_TARGET,
    circuitBytecodeSha256: circuitHash,
    proof: `0x${Buffer.from(proof).toString('hex')}`,
    publicInputs: pubs,
  }, null, 2)}\n`);
  console.log(`proved in ${(ms / 1000).toFixed(1)} s with ${values.bb ? 'native bb' : 'bb.js'}: ${proof.length} B proof -> ${values.out}`);
} else if (cmd === 'verify') {
  if (!values.proof) die('--proof <proof.json> is required');
  const p = JSON.parse(readFileSync(values.proof, 'utf8'));
  const ok = await verifyProof(loadCircuit(), {
    proof: fromHex(p.proof),
    publicInputs: p.publicInputs,
  });
  console.log(ok ? 'valid' : 'INVALID');
  process.exit(ok ? 0 : 1);
} else {
  die('usage: qm-prove public|prove|verify ... (see the header of bin/qm-prove.mjs)');
}
