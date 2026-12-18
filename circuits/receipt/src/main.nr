// Quietmark receipt circuit (SPEC §6).
//
// Proves, for one NEAR Intents Agent API receipt held privately by the payer:
//   1. SHA-256(opening) == entry
//   2. opening = prefix ‖ {"action":"execute.receipt","createdAt":"<v1>","evidenceHash":"<64 hex>",
//      "resourceId":"<v2>","salt":"<canonical base64 of 32 bytes>"}
//   3. evidenceHash = lowercase hex of SHA-256(terms)
//   4. terms = {k:v,...}: keys strictly increasing, from the transfer allowlist, string values
//      non-empty printable ASCII without '"' or '\', confidential the literal true,
//      type "transfer", at least one settlement-hash key
//   5. amount matches [1-9][0-9]{0,37}, parsed into n
//   6. asset is one of the 5 table ids and n >= minUnits * 10^(decimals - 6)
//   7. Cp and Cprice recomputed from terms.recipient, terms.asset, terms.amount and the salts
//   8. terms.reference == "sha256:" ‖ lowercase hex(R)
//   9. nullifier == SHA-256("quietmark/nullifier/v1" ‖ 0x00 ‖ resourceId)
//
// Because the allowlist is a fixed set of 12 keys and keys must strictly increase, a valid
// terms string is the allowlist in sorted order with the six settlement-hash keys optional.
// The circuit walks that template with a cursor: every structural byte (keys, quotes, colons,
// commas, braces, `true`) is checked at its position, and the value lengths move the cursor.
// A separate pass over every byte before the computed length checks that all of them are
// printable ASCII other than '\', and that the number of '"' is exactly the number the walk
// placed, so no value contains a quote. The private offsets and lengths are therefore only
// hints: any other hint makes the circuit unsatisfiable. Bytes past the computed lengths are
// not hashed and not constrained.
//
// Public inputs (INTERFACES §3, this order): entry, R, Cp, Cprice, nullifier as hi/lo 128-bit
// big-endian limbs (hi first), then minUnits.
use noir_sha256::sha256_var;

global OPENING_MAX: u32 = 384;
global TERMS_MAX: u32 = 768;
global VALUE_MAX: u32 = 64; // createdAt, resourceId, recipient
global AMOUNT_MAX: u32 = 38;
global ASSET_W: u32 = 71; // longest asset id

// ---- opening template ----
global OPENING_HEAD: [u8; 73] =
    "near-intents-agent-api/audit/v1\n{\"action\":\"execute.receipt\",\"createdAt\":\"".as_bytes();
global OPENING_EVIDENCE: [u8; 18] = "\",\"evidenceHash\":\"".as_bytes();
global OPENING_RESOURCE: [u8; 16] = "\",\"resourceId\":\"".as_bytes();
global OPENING_SALT: [u8; 10] = "\",\"salt\":\"".as_bytes();
global OPENING_TAIL: [u8; 2] = "\"}".as_bytes();
// opening length = 73 + |createdAt| + 18 + 64 + 16 + |resourceId| + 10 + 44 + 2
global OPENING_FIXED: u32 = 227;

// ---- terms template (keys in sorted order) ----
global T_AMOUNT: [u8; 11] = "{\"amount\":\"".as_bytes();
global T_ASSET: [u8; 10] = ",\"asset\":\"".as_bytes();
global T_CONFIDENTIAL: [u8; 20] = ",\"confidential\":true".as_bytes();
global T_DESTINATION: [u8; 24] = ",\"destination_tx_hash\":\"".as_bytes();
global T_INTENT: [u8; 16] = ",\"intent_hash\":\"".as_bytes();
global T_RECEIPT: [u8; 17] = ",\"receipt_hash\":\"".as_bytes();
global T_RECIPIENT: [u8; 14] = ",\"recipient\":\"".as_bytes();
global T_REFERENCE: [u8; 21] = ",\"reference\":\"sha256:".as_bytes();
global T_SETTLEMENT: [u8; 23] = ",\"settlement_tx_hash\":\"".as_bytes();
global T_TRANSFER_INTENT: [u8; 25] = ",\"transfer_intent_hash\":\"".as_bytes();
global T_TX: [u8; 12] = ",\"tx_hash\":\"".as_bytes();
global T_TYPE: [u8; 19] = ",\"type\":\"transfer\"}".as_bytes();

// ---- asset table (SPEC §7), ids padded to 71 bytes ----
global ASSET_LEN: [u32; 5] = [64, 64, 71, 29, 64];
global ASSET_IDS: [u8; 355] = asset_table();
// 10^(decimals - 6): 18-decimal assets scale minUnits by 10^12, 6-decimal assets by 1
global ASSET_SCALE: [u128; 5] = [1000000000000, 1000000000000, 1, 1, 1];
global MIN_UNITS: [Field; 5] = [10000, 1000000, 10000000, 100000000, 1000000000];

global HEX: [u8; 16] = "0123456789abcdef".as_bytes();
// base64 characters whose 6-bit value has its two low bits zero (valid last character of 32 bytes)
global B64_LAST: [u8; 16] = "AEIMQUYcgkosw048".as_bytes();

comptime fn asset_table() -> [u8; 355] {
    let ids = [
        "nep141:bnb-0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d.omdep.near0000000".as_bytes(),
        "nep141:bnb-0x55d398326f99059ff775485246999027b3197955.omdep.near0000000".as_bytes(),
        "nep141:17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1".as_bytes(),
        "nep141:usdt.tether-token.near000000000000000000000000000000000000000000".as_bytes(),
        "nep141:base-0x833589fcd6edb6e08f4c7c32d4f71b54bda02913.omft.near0000000".as_bytes(),
    ];
    let mut out = [0; 355];
    for i in 0..5 {
        for j in 0..71 {
            out[i * 71 + j] = ids[i][j];
        }
    }
    out
}

// ---------------------------------------------------------------- helpers

fn printable(c: u8) -> bool {
    (c >= 32) & (c <= 126) & (c != 34) & (c != 92)
}

fn is_b64(c: u8) -> bool {
    ((c >= 65) & (c <= 90)) | ((c >= 97) & (c <= 122)) | ((c >= 48) & (c <= 57)) | (c == 43) | (c == 47)
}

fn pack(h: [u8; 32]) -> (Field, Field) {
    let mut hi: Field = 0;
    let mut lo: Field = 0;
    for i in 0..16 {
        hi = hi * 256 + h[i] as Field;
        lo = lo * 256 + h[16 + i] as Field;
    }
    (hi, lo)
}

// Checks `lit` at `pos` when `on`; returns the cursor after it (unchanged when off).
fn expect_lit<let N: u32, let K: u32>(s: [u8; N], pos: u32, lit: [u8; K], on: bool) -> u32 {
    for j in 0..K {
        let idx = if on { pos + j } else { 0 };
        assert(!on | (s[idx] == lit[j]), "terms: structure");
    }
    if on {
        pos + K
    } else {
        pos
    }
}

// A string value of `len` bytes (at least one) at `pos`, followed by its closing quote. The bytes
// themselves are covered by the byte pass in `main`. Returns the cursor after the quote.
fn string_value<let N: u32>(s: [u8; N], pos: u32, len: u32, on: bool) -> u32 {
    assert(!on | (len >= 1), "terms: empty value");
    assert(on | (len == 0), "terms: absent value has a length");
    let q = if on { pos + len } else { 0 };
    assert(!on | (s[q] == 34), "terms: closing quote");
    if on {
        pos + len + 1
    } else {
        pos
    }
}

// An optional settlement-hash slot.
fn hash_slot<let K: u32>(t: [u8; TERMS_MAX], pos: u32, key: [u8; K], present: bool, len: u32) -> u32 {
    let p = expect_lit(t, pos, key, present);
    string_value(t, p, len, present)
}

// ---------------------------------------------------------------- statement

fn main(
    opening: [u8; OPENING_MAX],
    created_len: u32,
    resource_len: u32,
    terms: [u8; TERMS_MAX],
    amount_len: u32,
    asset_index: u32,
    recipient_len: u32,
    hash_present: [bool; 6],
    hash_len: [u32; 6],
    salt: [u8; 32],
    price_salt: [u8; 32],
    entry_hi: pub Field,
    entry_lo: pub Field,
    r_hi: pub Field,
    r_lo: pub Field,
    cp_hi: pub Field,
    cp_lo: pub Field,
    cprice_hi: pub Field,
    cprice_lo: pub Field,
    nullifier_hi: pub Field,
    nullifier_lo: pub Field,
    min_units: pub Field,
) {
    // ---- 4, 5, 6, 8: terms walk ----
    assert((amount_len >= 1) & (amount_len <= AMOUNT_MAX), "amount: length");
    assert(asset_index < 5, "asset: index");
    for i in 0..11 {
        assert(terms[i] == T_AMOUNT[i], "terms: structure");
    }
    // 5. amount: [1-9][0-9]{0,37} at offset 11, parsed into n
    assert((terms[11] >= 49) & (terms[11] <= 57), "amount: first digit");
    let mut n: u128 = 0;
    let mut amount = [0; AMOUNT_MAX];
    for j in 0..AMOUNT_MAX {
        let c = terms[11 + j];
        if j < amount_len {
            assert((c >= 48) & (c <= 57), "amount: digit");
            n = n * 10 + (c - 48) as u128;
            amount[j] = c;
        }
    }
    assert(terms[11 + amount_len] == 34, "terms: closing quote");
    let mut pos = 12 + amount_len;

    // 6. asset: exactly one of the table ids
    pos = expect_lit(terms, pos, T_ASSET, true);
    let alen = ASSET_LEN[asset_index];
    for j in 0..ASSET_W {
        let active = j < alen;
        let idx = if active { pos + j } else { 0 };
        assert(!active | (terms[idx] == ASSET_IDS[asset_index * ASSET_W + j]), "asset: not in table");
    }
    assert(terms[pos + alen] == 34, "asset: not in table");
    pos += alen + 1;

    pos = expect_lit(terms, pos, T_CONFIDENTIAL, true);
    pos = hash_slot(terms, pos, T_DESTINATION, hash_present[0], hash_len[0]);
    pos = hash_slot(terms, pos, T_INTENT, hash_present[1], hash_len[1]);
    pos = hash_slot(terms, pos, T_RECEIPT, hash_present[2], hash_len[2]);

    pos = expect_lit(terms, pos, T_RECIPIENT, true);
    assert((recipient_len >= 1) & (recipient_len <= VALUE_MAX), "recipient: length");
    let mut recipient = [0; VALUE_MAX];
    for j in 0..VALUE_MAX {
        let active = j < recipient_len;
        let idx = if active { pos + j } else { 0 };
        recipient[j] = if active { terms[idx] } else { 0 };
    }
    pos = string_value(terms, pos, recipient_len, true);

    // 8. reference = "sha256:" ‖ lowercase hex(R)
    pos = expect_lit(terms, pos, T_REFERENCE, true);
    let r_bytes_hi: [u8; 16] = r_hi.to_be_bytes();
    let r_bytes_lo: [u8; 16] = r_lo.to_be_bytes();
    for i in 0..16 {
        assert(terms[pos + 2 * i] == HEX[(r_bytes_hi[i] >> 4) as u32], "reference: R");
        assert(terms[pos + 2 * i + 1] == HEX[(r_bytes_hi[i] & 15) as u32], "reference: R");
        assert(terms[pos + 32 + 2 * i] == HEX[(r_bytes_lo[i] >> 4) as u32], "reference: R");
        assert(terms[pos + 33 + 2 * i] == HEX[(r_bytes_lo[i] & 15) as u32], "reference: R");
    }
    assert(terms[pos + 64] == 34, "reference: R");
    pos += 65;

    pos = hash_slot(terms, pos, T_SETTLEMENT, hash_present[3], hash_len[3]);
    pos = hash_slot(terms, pos, T_TRANSFER_INTENT, hash_present[4], hash_len[4]);
    pos = hash_slot(terms, pos, T_TX, hash_present[5], hash_len[5]);
    pos = expect_lit(terms, pos, T_TYPE, true);
    let terms_len = pos;
    assert(terms_len <= TERMS_MAX, "terms: length");
    let mut present_hashes: u32 = 0;
    for k in 0..6 {
        present_hashes += hash_present[k] as u32;
    }
    assert(present_hashes >= 1, "settlement: no settlement hash");

    // Byte pass: every byte before terms_len is printable ASCII other than '\', and the only
    // quotes are the ones the walk placed: 4 per string pair (amount, asset, recipient,
    // reference, type and each settlement hash) and 2 for "confidential".
    let mut quotes: u32 = 0;
    for i in 0..TERMS_MAX {
        if i < terms_len {
            let c = terms[i];
            assert((c >= 32) & (c <= 126) & (c != 92), "terms: value byte");
            quotes += (c == 34) as u32;
        }
    }
    assert(quotes == 22 + 4 * present_hashes, "terms: quote inside a value");

    // 6. tier: minUnits is a tier threshold and n >= minUnits * 10^(decimals - 6)
    assert(
        (min_units - MIN_UNITS[0]) * (min_units - MIN_UNITS[1]) * (min_units - MIN_UNITS[2])
            * (min_units - MIN_UNITS[3])
            * (min_units - MIN_UNITS[4])
            == 0,
        "tier: minUnits",
    );
    min_units.assert_max_bit_size::<64>();
    assert(n >= (min_units as u128) * ASSET_SCALE[asset_index], "tier: amount below tier");

    // 3. evidence
    let evidence = sha256_var(terms, terms_len);

    // ---- 1, 2, 3, 9: opening walk ----
    assert((created_len >= 1) & (created_len <= VALUE_MAX), "opening: createdAt length");
    assert((resource_len >= 1) & (resource_len <= VALUE_MAX), "opening: resourceId length");
    for i in 0..73 {
        assert(opening[i] == OPENING_HEAD[i], "opening: structure");
    }
    for j in 0..VALUE_MAX {
        assert(!(j < created_len) | printable(opening[73 + j]), "opening: createdAt byte");
    }
    let mut p = 73 + created_len;
    for j in 0..18 {
        assert(opening[p + j] == OPENING_EVIDENCE[j], "opening: structure");
    }
    p += 18;
    for i in 0..32 {
        assert(opening[p + 2 * i] == HEX[(evidence[i] >> 4) as u32], "evidence: hash");
        assert(opening[p + 2 * i + 1] == HEX[(evidence[i] & 15) as u32], "evidence: hash");
    }
    p += 64;
    for j in 0..16 {
        assert(opening[p + j] == OPENING_RESOURCE[j], "opening: structure");
    }
    p += 16;
    let mut resource_id = [0; VALUE_MAX];
    for j in 0..VALUE_MAX {
        let active = j < resource_len;
        let idx = if active { p + j } else { 0 };
        let c = opening[idx];
        assert(!active | printable(c), "opening: resourceId byte");
        resource_id[j] = if active { c } else { 0 };
    }
    p += resource_len;
    for j in 0..10 {
        assert(opening[p + j] == OPENING_SALT[j], "opening: structure");
    }
    p += 10;
    // salt: 43 base64 characters, the last with its two low bits zero, then '='
    for j in 0..42 {
        assert(is_b64(opening[p + j]), "salt: base64");
    }
    let last = opening[p + 42];
    let mut last_ok = false;
    for k in 0..16 {
        last_ok |= last == B64_LAST[k];
    }
    assert(last_ok, "salt: not canonical");
    assert(opening[p + 43] == 61, "salt: not canonical");
    p += 44;
    for j in 0..2 {
        assert(opening[p + j] == OPENING_TAIL[j], "opening: structure");
    }
    let opening_len = p + 2;
    assert(opening_len == OPENING_FIXED + created_len + resource_len);

    // 1. entry
    let (e_hi, e_lo) = pack(sha256_var(opening, opening_len));
    assert((e_hi == entry_hi) & (e_lo == entry_lo), "entry: mismatch");

    // 9. nullifier = SHA-256("quietmark/nullifier/v1" ‖ 0x00 ‖ resourceId)
    let mut nmsg = [0; 23 + VALUE_MAX];
    let nprefix = "quietmark/nullifier/v1".as_bytes();
    for i in 0..22 {
        nmsg[i] = nprefix[i];
    }
    for j in 0..VALUE_MAX {
        nmsg[23 + j] = resource_id[j];
    }
    let (n_hi, n_lo) = pack(sha256_var(nmsg, 23 + resource_len));
    assert((n_hi == nullifier_hi) & (n_lo == nullifier_lo), "nullifier: mismatch");

    // 7. Cp = SHA-256("quietmark/payee/v1" ‖ 0x00 ‖ recipient ‖ 0x00 ‖ salt)
    let mut pmsg = [0; 52 + VALUE_MAX];
    let pprefix = "quietmark/payee/v1".as_bytes();
    for i in 0..18 {
        pmsg[i] = pprefix[i];
    }
    for j in 0..VALUE_MAX {
        pmsg[19 + j] = recipient[j];
    }
    pmsg[19 + recipient_len] = 0;
    for k in 0..32 {
        pmsg[20 + recipient_len + k] = salt[k];
    }
    let (c_hi, c_lo) = pack(sha256_var(pmsg, 52 + recipient_len));
    assert((c_hi == cp_hi) & (c_lo == cp_lo), "Cp: mismatch");

    // 7. Cprice = SHA-256("quietmark/price/v1" ‖ 0x00 ‖ asset ‖ 0x00 ‖ amount ‖ 0x00 ‖ priceSalt)
    let mut qmsg = [0; 53 + ASSET_W + AMOUNT_MAX];
    let qprefix = "quietmark/price/v1".as_bytes();
    for i in 0..18 {
        qmsg[i] = qprefix[i];
    }
    for j in 0..ASSET_W {
        qmsg[19 + j] = if j < alen {
            ASSET_IDS[asset_index * ASSET_W + j]
        } else {
            0
        };
    }
    qmsg[19 + alen] = 0;
    for j in 0..AMOUNT_MAX {
        qmsg[20 + alen + j] = amount[j];
    }
    qmsg[20 + alen + amount_len] = 0;
    for k in 0..32 {
        qmsg[21 + alen + amount_len + k] = price_salt[k];
    }
    let (q_hi, q_lo) = pack(sha256_var(qmsg, 53 + alen + amount_len));
    assert((q_hi == cprice_hi) & (q_lo == cprice_lo), "Cprice: mismatch");
}
