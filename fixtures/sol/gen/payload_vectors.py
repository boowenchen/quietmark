"""Reference witness messages for contracts/test/WitnessPayload.t.sol.

The reference builds the payload with a JSON serializer (json.dumps) and base64.b64encode, not by string
concatenation, so the Solidity rebuild is compared against an independent encoder.
Usage (from the repository root): python fixtures/sol/gen/payload_vectors.py
Output: fixtures/sol/payload/vectors.json (deterministic, seed below).
"""
import base64
import json
import os
import random

SEED = 35
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
PREFIX = "naa-checkpoint-witness/v1/response\n"
ORIGINS = [
    "api.agentsonintents.com/log",
    "mock.quietmark.test/log",
    "a",
    "x" * 31 + "/",
    "y" * 32,
    "z" * 33,
    "!#$%&'()*+,-./0123456789:;<=>?@[]^_`{|}~" + "Q" * 24,  # 64 bytes, every allowed punctuation
]


def message(origin, nonce, size, root):
    checkpoint = f"{origin}\n{size}\n{base64.b64encode(root).decode()}\n"
    payload = json.dumps({"nonce": nonce.hex(), "checkpoint": checkpoint}, separators=(",", ":"), ensure_ascii=True)
    return (PREFIX + payload).encode()


def main():
    rnd = random.Random(SEED)
    sizes = [0, 1, 9, 10, 99, 100, 17024, 17076, 2**32 - 1, 2**32, 2**63, 2**64 - 1]
    sizes += [10**k - 1 for k in range(1, 20)] + [10**k for k in range(1, 20)]
    sizes += [rnd.randrange(2**64) >> rnd.randrange(64) for _ in range(200)]
    v = {"origin": [], "nonce": [], "size": [], "root": [], "message": []}
    for i, size in enumerate(sizes):
        origin = ORIGINS[i % len(ORIGINS)]
        nonce, root = rnd.randbytes(32), rnd.randbytes(32)
        if i == 0:
            nonce, root = bytes(32), bytes(32)
        if i == 1:
            nonce, root = b"\xff" * 32, b"\xff" * 32
        assert len(origin.encode()) <= 64
        v["origin"].append(origin); v["nonce"].append("0x" + nonce.hex()); v["size"].append(size)
        v["root"].append("0x" + root.hex()); v["message"].append("0x" + message(origin, nonce, size, root).hex())
    # the live head at size 17,024 must come out byte for byte
    live = json.load(open(os.path.join(ROOT, "live", "witness-17024.json")))
    p = json.loads(live["payload"])
    cp = p["checkpoint"].split("\n")
    rebuilt = message(cp[0], bytes.fromhex(p["nonce"]), int(cp[1]), base64.b64decode(cp[2]))
    assert rebuilt == (PREFIX + live["payload"]).encode(), "reference does not rebuild the live payload"
    out = {"source": f"fixtures/sol/gen/payload_vectors.py, seed {SEED}; json.dumps + base64.b64encode", **v}
    os.makedirs(os.path.join(ROOT, "payload"), exist_ok=True)
    with open(os.path.join(ROOT, "payload", "vectors.json"), "w", newline="\n") as f:
        json.dump(out, f, indent=0)
        f.write("\n")
    print(f"{len(sizes)} vectors; live payload rebuilt by the reference")


if __name__ == "__main__":
    main()
