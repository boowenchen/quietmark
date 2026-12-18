"""Random RFC 6962 trees (sizes 1..5,000) with inclusion and consistency proofs, for contracts/test/RFC6962.t.sol.

Proofs come from the RFC 6962 section 2.1 definitions (MTH, PATH, SUBPROOF), the same recursive form as the
log-17024 check script; the Solidity library implements the RFC 9162 verification algorithms instead.
Usage (from the repository root): python fixtures/sol/gen/merkle_vectors.py
Output: fixtures/sol/merkle/random.json (flat arrays; deterministic, seed below).
"""
import hashlib
import json
import os
import random

SEED = 6962
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


class Tree:
    def __init__(self, leaves):
        self.leaves = leaves
        self.memo = {}

    def mth(self, lo, hi):
        """RFC 6962 MTH(D[lo:hi])"""
        key = (lo, hi)
        if key in self.memo:
            return self.memo[key]
        n = hi - lo
        if n == 0:
            h = sha(b"")
        elif n == 1:
            h = self.leaves[lo]
        else:
            k = 1
            while k * 2 < n:
                k *= 2
            h = sha(b"\x01" + self.mth(lo, lo + k) + self.mth(lo + k, hi))
        self.memo[key] = h
        return h

    def path(self, m, lo, hi):
        """RFC 6962 PATH(m, D[lo:hi])"""
        n = hi - lo
        if n == 1:
            return []
        k = 1
        while k * 2 < n:
            k *= 2
        if m < k:
            return self.path(m, lo, lo + k) + [self.mth(lo + k, hi)]
        return self.path(m - k, lo + k, hi) + [self.mth(lo, lo + k)]

    def subproof(self, m, lo, hi, b):
        """RFC 6962 SUBPROOF(m, D[lo:hi], b)"""
        n = hi - lo
        if m == n:
            return [] if b else [self.mth(lo, hi)]
        k = 1
        while k * 2 < n:
            k *= 2
        if m <= k:
            return self.subproof(m, lo, lo + k, b) + [self.mth(lo + k, hi)]
        return self.subproof(m - k, lo + k, hi, False) + [self.mth(lo, lo + k)]


def main():
    rnd = random.Random(SEED)
    inc = {"index": [], "size": [], "entry": [], "root": [], "off": [], "len": []}
    con = {"size1": [], "size2": [], "root1": [], "root2": [], "off": [], "len": []}
    ihashes, chashes = [], []

    sizes = list(range(1, 65)) + [127, 128, 129, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 4095, 4096, 4097, 5000]
    sizes += sorted(rnd.sample(range(65, 5000), 24))
    for n in sizes:
        entries = [rnd.randbytes(32) for _ in range(n)]
        t = Tree([sha(b"\x00" + e) for e in entries])
        root = t.mth(0, n)
        if n <= 32:
            idx = list(range(n))
            ms = list(range(1, n + 1))
        else:
            idx = sorted({0, 1, n - 1, n - 2, n // 2, rnd.randrange(n), rnd.randrange(n)})
            p2 = 1
            while p2 * 2 < n:
                p2 *= 2
            ms = sorted({1, 2, 3, p2, p2 + 1, n - 1, n, rnd.randrange(1, n), rnd.randrange(1, n)})
        for m in idx:
            pth = t.path(m, 0, n)
            inc["index"].append(m); inc["size"].append(n); inc["entry"].append("0x" + entries[m].hex())
            inc["root"].append("0x" + root.hex()); inc["off"].append(len(ihashes)); inc["len"].append(len(pth))
            ihashes += ["0x" + h.hex() for h in pth]
        for m in ms:
            prf = t.subproof(m, 0, n, True) if m < n else []
            con["size1"].append(m); con["size2"].append(n)
            con["root1"].append("0x" + t.mth(0, m).hex()); con["root2"].append("0x" + root.hex())
            con["off"].append(len(chashes)); con["len"].append(len(prf))
            chashes += ["0x" + h.hex() for h in prf]

    out = {
        "source": f"fixtures/sol/gen/merkle_vectors.py, seed {SEED}, {len(sizes)} tree sizes from 1 to 5000",
        "inc": inc, "incHashes": ihashes, "con": con, "conHashes": chashes,
    }
    os.makedirs(os.path.join(ROOT, "merkle"), exist_ok=True)
    with open(os.path.join(ROOT, "merkle", "random.json"), "w", newline="\n") as f:
        json.dump(out, f, separators=(",", ":"))
        f.write("\n")
    print(f"sizes {len(sizes)}, inclusion {len(inc['index'])} ({len(ihashes)} hashes), "
          f"consistency {len(con['size1'])} ({len(chashes)} hashes)")


if __name__ == "__main__":
    main()
