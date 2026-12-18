// Size benchmark for the receipt circuit (WO-B step 2).
//
// Same inputs and the same heavy parts as the full circuit: all five SHA-256
// preimages at their maximum lengths (opening 384 B, terms 768 B, Cp, Cprice,
// nullifier), the evidenceHash and reference hex checks, a byte-class scan of
// both strings, the amount parse and the commitment preimages assembled at
// variable offsets. The key-by-key grammar walk of the full circuit is
// replaced here by a plain byte scan.
use noir_sha256::sha256_var;

global OPENING_MAX: u32 = 384;
global TERMS_MAX: u32 = 768;
global ASSET_W: u32 = 71;
global ASSET_LEN: [u32; 5] = [64, 64, 71, 29, 64];
global ASSET_IDS: [u8; 355] = concat_assets();
global HEX: [u8; 16] = "0123456789abcdef".as_bytes();

comptime fn concat_assets() -> [u8; 355] {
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

fn pack(h: [u8; 32]) -> (Field, Field) {
    let mut hi: Field = 0;
    let mut lo: Field = 0;
    for i in 0..16 {
        hi = hi * 256 + h[i] as Field;
        lo = lo * 256 + h[16 + i] as Field;
    }
    (hi, lo)
}

fn printable(c: u8) -> bool {
    (c >= 32) & (c <= 126) & (c != 34) & (c != 92)
}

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
    assert(created_len <= 64);
    assert(resource_len <= 64);
    assert(amount_len <= 38);
    assert(recipient_len <= 64);
    assert(asset_index < 5);
    let alen = ASSET_LEN[asset_index];

    // Lengths implied by the layout (same formulas as the full circuit).
    let opening_len = 227 + created_len + resource_len;
    let mut terms_len = 336 - 38 - 71 - 64 + amount_len + alen + recipient_len;
    let key_len = [19, 11, 12, 18, 20, 7];
    for k in 0..6 {
        assert(hash_len[k] <= 128);
        if hash_present[k] {
            terms_len += key_len[k] + 6 + hash_len[k];
        }
    }
    assert(terms_len <= TERMS_MAX);

    // 1. entry
    let entry = sha256_var(opening, opening_len);
    let (e_hi, e_lo) = pack(entry);
    assert(e_hi == entry_hi);
    assert(e_lo == entry_lo);

    // byte-class scans over both strings
    for i in 0..OPENING_MAX {
        if i < opening_len {
            let c = opening[i];
            assert((c >= 10) & (c <= 126));
        }
    }
    for i in 0..TERMS_MAX {
        if i < terms_len {
            let c = terms[i];
            assert((c >= 32) & (c <= 126) & (c != 92));
        }
    }

    // 3. evidenceHash = hex(SHA-256(terms)) at its variable offset in the opening
    let evidence = sha256_var(terms, terms_len);
    let ev_at = 73 + created_len + 18;
    for i in 0..32 {
        assert(opening[ev_at + 2 * i] == HEX[(evidence[i] >> 4) as u32]);
        assert(opening[ev_at + 2 * i + 1] == HEX[(evidence[i] & 15) as u32]);
    }

    // resourceId at its variable offset
    let rid_at = 73 + created_len + 18 + 64 + 16;
    let mut nmsg = [0; 87];
    let nprefix = "quietmark/nullifier/v1".as_bytes();
    for i in 0..22 {
        nmsg[i] = nprefix[i];
    }
    for j in 0..64 {
        if j < resource_len {
            let c = opening[rid_at + j];
            assert(printable(c));
            nmsg[23 + j] = c;
        }
    }
    let nul = sha256_var(nmsg, 23 + resource_len);
    let (n_hi, n_lo) = pack(nul);
    assert(n_hi == nullifier_hi);
    assert(n_lo == nullifier_lo);

    // 5. amount at offset 11, parsed into u128
    let mut n: u128 = 0;
    for j in 0..38 {
        if j < amount_len {
            let c = terms[11 + j];
            assert((c >= 48) & (c <= 57));
            n = n * 10 + (c - 48) as u128;
        }
    }
    assert(terms[11] != 48);

    // 6. asset at a variable offset, equal to the selected constant
    let asset_at = 11 + amount_len + 11;
    for j in 0..71 {
        if j < alen {
            assert(terms[asset_at + j] == ASSET_IDS[asset_index * ASSET_W + j]);
        }
    }
    min_units.assert_max_bit_size::<64>();
    let scale: u128 = if asset_index < 2 { 1000000000000 } else { 1 };
    assert(n >= (min_units as u128) * scale);

    // 7. Cp and Cprice preimages
    let mut before_recipient = 0;
    for k in 0..3 {
        if hash_present[k] {
            before_recipient += key_len[k] + 6 + hash_len[k];
        }
    }
    let recipient_at = asset_at + alen + 1 + 20 + before_recipient + 14;
    let mut pmsg = [0; 116];
    let pprefix = "quietmark/payee/v1".as_bytes();
    for i in 0..18 {
        pmsg[i] = pprefix[i];
    }
    for j in 0..64 {
        if j < recipient_len {
            pmsg[19 + j] = terms[recipient_at + j];
        }
    }
    pmsg[19 + recipient_len] = 0;
    for k in 0..32 {
        pmsg[20 + recipient_len + k] = salt[k];
    }
    let cp = sha256_var(pmsg, 52 + recipient_len);
    let (c_hi, c_lo) = pack(cp);
    assert(c_hi == cp_hi);
    assert(c_lo == cp_lo);

    let mut qmsg = [0; 162];
    let qprefix = "quietmark/price/v1".as_bytes();
    for i in 0..18 {
        qmsg[i] = qprefix[i];
    }
    for j in 0..71 {
        if j < alen {
            qmsg[19 + j] = ASSET_IDS[asset_index * ASSET_W + j];
        }
    }
    qmsg[19 + alen] = 0;
    for j in 0..38 {
        if j < amount_len {
            qmsg[20 + alen + j] = terms[11 + j];
        }
    }
    qmsg[20 + alen + amount_len] = 0;
    for k in 0..32 {
        qmsg[21 + alen + amount_len + k] = price_salt[k];
    }
    let cpr = sha256_var(qmsg, 53 + alen + amount_len);
    let (q_hi, q_lo) = pack(cpr);
    assert(q_hi == cprice_hi);
    assert(q_lo == cprice_lo);

    // 8. reference = "sha256:" ‖ hex(R)
    let ref_at = recipient_at + recipient_len + 1 + 14;
    let rb_hi: [u8; 16] = r_hi.to_be_bytes();
    let rb_lo: [u8; 16] = r_lo.to_be_bytes();
    for i in 0..16 {
        assert(terms[ref_at + 7 + 2 * i] == HEX[(rb_hi[i] >> 4) as u32]);
        assert(terms[ref_at + 8 + 2 * i] == HEX[(rb_hi[i] & 15) as u32]);
        assert(terms[ref_at + 39 + 2 * i] == HEX[(rb_lo[i] >> 4) as u32]);
        assert(terms[ref_at + 40 + 2 * i] == HEX[(rb_lo[i] & 15) as u32]);
    }
}
