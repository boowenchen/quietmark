#!/usr/bin/env node
// Deterministic synthetic receipts for the circuit tests, in the fixture format of
// INTERFACES §4. Each reject case breaks exactly one rule and is named after it.
// Usage: node scripts/gen-synthetic.mjs <out-dir>
import { mkdirSync, writeFileSync, readdirSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import {
  ASSETS, MIN_UNITS, encodeOpening, encodeTerms, payeeCommitment, priceCommitment,
  nullifierOf, referenceHash, referenceString, sha256, toHex, utf8, derivePublic, TERMS_MAX,
} from '../src/encode.mjs';

const outDir = process.argv[2];
if (!outDir) {
  console.error('usage: gen-synthetic.mjs <out-dir>');
  process.exit(2);
}

// Seeded byte stream so the files are reproducible.
function stream(seed) {
  let counter = 0;
  return (n) => {
    const out = new Uint8Array(n);
    let filled = 0;
    while (filled < n) {
      const block = sha256(utf8(`${seed}/${counter++}`));
      const take = Math.min(32, n - filled);
      out.set(block.subarray(0, take), filled);
      filled += take;
    }
    return out;
  };
}

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const b58 = (rnd, n) => Array.from(rnd(n), (b) => B58[b % 58]).join('');
const hexs = (rnd, n) => toHex(rnd(Math.ceil(n / 2))).slice(0, n);

const IDENTITY = '0x8004A818BFB912233c491871b3d84c89A494BD9e';

// Build a fixture from parts; `mutate` hooks change one thing on purpose.
function build(name, o) {
  const rnd = stream(name);
  const context = {
    chainId: 97,
    identityRegistry: IDENTITY,
    a: o.a ?? '41',
    b: o.b ?? '42',
    jobId: toHex(rnd(32)),
    tier: o.tier,
  };
  const asset = o.asset ?? ASSETS[o.assetIndex].id;
  const recipient = o.recipient ?? `${b58(rnd, 12).toLowerCase()}.near`;
  const R = referenceHash(context);
  const termsObj = {
    amount: o.amount,
    asset,
    confidential: true,
    recipient,
    reference: referenceString(R),
    type: 'transfer',
    ...(o.hashes ?? { intent_hash: b58(rnd, 44) }),
  };
  let terms = o.rawTerms ? o.rawTerms(termsObj) : encodeTerms(termsObj);
  if (o.fill) terms = o.fill(terms, termsObj);
  const createdAt = o.createdAt ?? '2026-12-18T12:34:56.789Z';
  const resourceId = o.resourceId ?? `op_${b58(rnd, 22)}`;
  const openingFields = {
    action: 'execute.receipt',
    createdAt,
    evidenceHash: toHex(sha256(utf8(o.evidenceTerms ?? terms))),
    resourceId,
    ...(o.openingExtra ?? {}),
  };
  let opening = encodeOpening(openingFields, rnd(32));
  if (o.mutateOpening) opening = o.mutateOpening(opening);
  const fixture = {
    receipt: { version: 1, origin: 'mock.quietmark.test/log', leaf_index: '7', opening, terms },
    private: {
      recipient,
      salt: toHex(rnd(32)),
      priceSalt: toHex(rnd(32)),
      asset,
      amount: o.amount,
    },
    context,
    public: null,
    expect: o.expect,
    reason: o.reason,
  };
  fixture.public = derivePublic(fixture);
  if (o.mutatePublic) o.mutatePublic(fixture.public, fixture, rnd);
  if (o.expectError) fixture.expectError = o.expectError;
  return { name, fixture };
}

// Pads the settlement hashes so the terms are exactly TERMS_MAX bytes.
function fillTo768(terms, obj) {
  const missing = TERMS_MAX - utf8(terms).length;
  if (missing < 0) throw new Error('terms already too long');
  obj.transfer_intent_hash += 'x'.repeat(missing);
  return encodeTerms(obj);
}

const rndFor = (s) => stream(s);
const allHashes = (seed) => {
  const r = rndFor(seed);
  return {
    destination_tx_hash: `0x${hexs(r, 64)}`,
    intent_hash: b58(r, 44),
    receipt_hash: b58(r, 44),
    settlement_tx_hash: `0x${hexs(r, 64)}`,
    transfer_intent_hash: b58(r, 44),
    tx_hash: b58(r, 44),
  };
};

const base = { assetIndex: 2, amount: '1000000', tier: 1 };

const cases = [
  // ---- accept ----
  build('accept-max-length', {
    assetIndex: 2, amount: '9'.repeat(38), tier: 4,
    createdAt: `2026-12-18T12:34:56.789Z${'~'.repeat(40)}`,
    resourceId: `op_${'R'.repeat(61)}`,
    recipient: `${'r'.repeat(59)}.near`,
    hashes: allHashes('max'),
    fill: fillTo768,
    expect: 'accept', reason: 'maximum lengths: opening values 64 B, terms 768 B, amount 38 digits, longest asset id, all six settlement hashes',
  }),
  build('accept-near-usdc-t1-boundary', {
    ...base, expect: 'accept', reason: 'NEAR USDC (6 decimals), amount exactly at tier 1',
  }),
  build('accept-bsc-usdt-t2-boundary', {
    assetIndex: 1, amount: '10000000000000000000', tier: 2,
    expect: 'accept', reason: 'BSC USDT (18 decimals), amount exactly at tier 2',
  }),
  build('accept-bsc-usdc-t4-boundary', {
    assetIndex: 0, amount: '1000000000000000000000', tier: 4,
    hashes: { tx_hash: '0x1111111111111111111111111111111111111111111111111111111111111111' },
    expect: 'accept', reason: 'BSC USDC (18 decimals), amount exactly at tier 4, tx_hash only',
  }),
  build('accept-minimal-lengths', {
    assetIndex: 3, amount: '10000', tier: 0, createdAt: '1', resourceId: 'x', recipient: 'a',
    hashes: { tx_hash: 'z' },
    expect: 'accept', reason: 'one-byte createdAt, resourceId, recipient and settlement hash; NEAR USDT at tier 0',
  }),
  build('accept-base-usdc-three-hashes', {
    assetIndex: 4, amount: '123456789012', tier: 3,
    hashes: { destination_tx_hash: '0xabc', receipt_hash: 'Rh1', settlement_tx_hash: 'S9' },
    expect: 'accept', reason: 'Base USDC, above tier 3, three settlement hashes',
  }),
  build('accept-higher-amount-lower-tier', {
    assetIndex: 2, amount: '250000000', tier: 1,
    expect: 'accept', reason: 'amount above the claimed tier (a payer may claim a lower tier)',
  }),

  // ---- reject: terms grammar ----
  build('reject-duplicate-key', {
    ...base, hashes: { intent_hash: 'AAA', tx_hash: 'BBB' },
    rawTerms: (t) => encodeTerms(t).replace('"intent_hash":"AAA"', '"intent_hash":"AAA","intent_hash":"CCC"'),
    expect: 'reject', reason: 'duplicate key', expectError: 'terms',
  }),
  build('reject-unsorted-keys', {
    ...base,
    rawTerms: (t) => JSON.stringify({ type: t.type, ...Object.fromEntries(Object.entries(t).filter(([k]) => k !== 'type').sort()) }),
    expect: 'reject', reason: 'unsorted keys', expectError: 'terms',
  }),
  build('reject-escape', {
    ...base, recipient: 'ali"ce.near',
    expect: 'reject', reason: 'escape in a value (\\")', expectError: 'terms',
  }),
  build('reject-unicode-escape', {
    ...base,
    rawTerms: (t) => encodeTerms(t).replace(`"recipient":"${t.recipient}"`, `"recipient":"\\u0061${t.recipient}"`),
    expect: 'reject', reason: 'escape in a value (\\u0061)', expectError: 'terms',
  }),
  build('reject-empty-value', {
    ...base, hashes: { intent_hash: '', tx_hash: 'T1' },
    expect: 'reject', reason: 'empty value', expectError: 'terms',
  }),
  build('reject-extra-key', {
    ...base, rawTerms: (t) => encodeTerms({ ...t, memo: 'hello' }),
    expect: 'reject', reason: 'extra key (memo)', expectError: 'terms',
  }),
  build('reject-confidential-false', {
    ...base, rawTerms: (t) => encodeTerms({ ...t, confidential: false }),
    expect: 'reject', reason: 'confidential:false', expectError: 'terms',
  }),
  build('reject-confidential-string', {
    ...base, rawTerms: (t) => encodeTerms({ ...t, confidential: 'true' }),
    expect: 'reject', reason: 'confidential is the string "true", not the literal', expectError: 'terms',
  }),
  build('reject-type-not-transfer', {
    ...base, rawTerms: (t) => encodeTerms({ ...t, type: 'withdraw' }),
    expect: 'reject', reason: 'type not transfer', expectError: 'terms',
  }),
  build('reject-no-settlement-hash', {
    ...base, hashes: {},
    expect: 'reject', reason: 'no settlement hash', expectError: 'settlement',
  }),
  build('reject-whitespace', {
    ...base, rawTerms: (t) => encodeTerms(t).replace('"amount":"', '"amount": "'),
    expect: 'reject', reason: 'whitespace in terms', expectError: 'terms',
  }),
  build('reject-recipient-65-bytes', {
    ...base, recipient: `${'q'.repeat(60)}.near`,
    expect: 'reject', reason: 'recipient longer than 64 bytes', expectError: 'length',
  }),

  // ---- reject: amount and asset ----
  build('reject-amount-39-digits', {
    assetIndex: 2, amount: `1${'0'.repeat(38)}`, tier: 4,
    expect: 'reject', reason: 'amount 39 digits', expectError: 'length',
  }),
  build('reject-amount-leading-zero', {
    ...base, amount: '01000000',
    expect: 'reject', reason: 'leading zero', expectError: 'amount',
  }),
  build('reject-wrong-asset', {
    ...base, asset: 'nep141:wrap.near',
    expect: 'reject', reason: 'wrong asset (not in the table)', expectError: 'asset',
  }),
  build('reject-below-tier-6dec', {
    ...base, amount: '999999',
    expect: 'reject', reason: 'amount below tier by one unit (6 decimals)', expectError: 'tier',
  }),
  build('reject-below-tier-18dec', {
    assetIndex: 1, amount: '999999999999999999', tier: 1,
    expect: 'reject', reason: 'amount below tier by one unit (18 decimals)', expectError: 'tier',
  }),

  // ---- reject: public inputs ----
  build('reject-wrong-Cp', {
    ...base, mutatePublic: (p, f, r) => { p.Cp = toHex(payeeCommitment(f.private.recipient, toHex(r(32)))); },
    expect: 'reject', reason: 'wrong Cp', expectError: 'Cp:',
  }),
  build('reject-wrong-Cp-recipient', {
    ...base, mutatePublic: (p, f) => { p.Cp = toHex(payeeCommitment('other.near', f.private.salt)); },
    expect: 'reject', reason: 'wrong Cp (other recipient, same salt)', expectError: 'Cp:',
  }),
  build('reject-wrong-Cprice', {
    ...base, mutatePublic: (p, f) => { p.Cprice = toHex(priceCommitment(f.private.asset, '1000001', f.private.priceSalt)); },
    expect: 'reject', reason: 'wrong Cprice (other amount)', expectError: 'Cprice',
  }),
  build('reject-wrong-R', {
    ...base, mutatePublic: (p, f) => { p.R = toHex(referenceHash({ ...f.context, jobId: '00'.repeat(32) })); },
    expect: 'reject', reason: 'wrong R (other job)', expectError: 'reference',
  }),
  build('reject-wrong-nullifier', {
    ...base, mutatePublic: (p) => { p.nullifier = toHex(nullifierOf('op_other')); },
    expect: 'reject', reason: 'wrong nullifier', expectError: 'nullifier',
  }),
  build('reject-wrong-entry', {
    ...base, mutatePublic: (p) => { p.entry = `${p.entry.slice(0, 63)}${p.entry[63] === '0' ? '1' : '0'}`; },
    expect: 'reject', reason: 'wrong entry', expectError: 'entry',
  }),
  build('reject-min-units-above-tier', {
    ...base, mutatePublic: (p) => { p.minUnits = MIN_UNITS[2].toString(); },
    expect: 'reject', reason: 'claimed tier above the amount', expectError: 'tier',
  }),
  build('reject-reference-uppercase', {
    ...base, rawTerms: (t) => encodeTerms({ ...t, reference: `sha256:${t.reference.slice(7).toUpperCase()}` }),
    expect: 'reject', reason: 'reference hex not lowercase', expectError: 'reference',
  }),

  // ---- reject: opening ----
  build('reject-noncanonical-salt-base64', {
    ...base,
    mutateOpening: (op) => op.replace(/"salt":"([A-Za-z0-9+/]{42})([A-Za-z0-9+/])="/, (m, head, last) => {
      const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
      return `"salt":"${head}${alpha[alpha.indexOf(last) | 1]}="`;
    }),
    expect: 'reject', reason: 'non-canonical salt base64 (low bits of the last character set)', expectError: 'salt',
  }),
  build('reject-evidence-mismatch', {
    ...base, evidenceTerms: '{"other":"terms"}',
    expect: 'reject', reason: 'evidenceHash is not SHA-256 of the terms', expectError: 'evidence',
  }),
  build('reject-opening-escape', {
    ...base, createdAt: '2026-12-18"T12',
    expect: 'reject', reason: 'escape in an opening value', expectError: 'opening',
  }),
  build('reject-opening-extra-field', {
    ...base, openingExtra: { extra: 'x' },
    expect: 'reject', reason: 'opening has an extra field', expectError: 'opening',
  }),
  build('reject-resource-id-65-bytes', {
    ...base, resourceId: `op_${'r'.repeat(62)}`,
    expect: 'reject', reason: 'resourceId longer than 64 bytes', expectError: 'length',
  }),
];

mkdirSync(outDir, { recursive: true });
for (const f of readdirSync(outDir)) if (f.endsWith('.json')) unlinkSync(join(outDir, f));
for (const { name, fixture } of cases) {
  writeFileSync(join(outDir, `${name}.json`), `${JSON.stringify(fixture, null, 2)}\n`);
}
console.log(`wrote ${cases.length} fixtures to ${outDir}`);
