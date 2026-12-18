// The prover's encodings against the cross-language vectors in fixtures/vectors.json.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  hiLo, nullifierOf, payeeCommitment, priceCommitment, publicInputs, referenceHash, toHex, fromHex, REF_TAG,
} from '../src/encode.mjs';

const ROOT = resolve(fileURLToPath(import.meta.url), '../../../..');
const file = join(ROOT, 'fixtures/vectors.json');

test('encodings match fixtures/vectors.json', { skip: !existsSync(file) && 'fixtures/vectors.json not present' }, () => {
  const v = JSON.parse(readFileSync(file, 'utf8'));
  assert.equal(`0x${toHex(REF_TAG)}`, v.refTag.startsWith('0x') ? v.refTag : `0x${v.refTag}`);
  for (const r of v.reference) assert.equal(toHex(referenceHash(r)), r.R);
  for (const p of v.payee) assert.equal(toHex(payeeCommitment(p.recipient, p.salt)), p.Cp);
  for (const p of v.price) assert.equal(toHex(priceCommitment(p.asset, p.amount, p.priceSalt)), p.Cprice);
  for (const n of v.nullifier) assert.equal(toHex(nullifierOf(n.resourceId)), n.nullifier);
  const [hi, lo] = hiLo(fromHex(v.limbs.value));
  assert.equal(hi, `0x${v.limbs.hi}`);
  assert.equal(lo, `0x${v.limbs.lo}`);
  for (const p of v.publicInputs) {
    const ours = publicInputs(p.public);
    assert.deepEqual(ours.map((x) => BigInt(x).toString()), p.fieldsDecimal);
  }
});
