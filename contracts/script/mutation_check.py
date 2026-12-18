"""Deliberate-break checks: apply one mutation at a time, run the whole test suite, record which tests fail,
then restore the file from git. Every mutation except the last two must make at least one test fail.

Usage (from contracts/, clean working tree): python script/mutation_check.py [out.md]
"""
import re
import shutil
import subprocess
import sys

MUTATIONS = [
    ("M1", "src/WitnessedLogClient.sol", "consistency proof not checked",
     "} else if (!RFC6962.verifyConsistency(latest.size, size, latest.root, root, consistencyProof)) {",
     "} else if (false && !RFC6962.verifyConsistency(latest.size, size, latest.root, root, consistencyProof)) {"),
    ("M2", "src/WitnessedLogClient.sol", "witness signature not checked in submitHead",
     "if (!_witnessSigned(size, root, nonce, witnessSig)) revert InvalidSignature();",
     "if (false && !_witnessSigned(size, root, nonce, witnessSig)) revert InvalidSignature();"),
    ("M3", "src/lib/Ed25519.sol", "S < L not checked",
     "if (sv == 0 || sv >= n) return false;", "if (sv == 0) return false;"),
    ("M4", "src/lib/Ed25519.sol", "small-order R accepted",
     "if ((ry & MASK255) >= p || isSmallOrderY(ry & MASK255)) return false;",
     "if ((ry & MASK255) >= p) return false;"),
    ("M5", "src/lib/Ed25519.sol", "public key subgroup check removed",
     "if (zz != 0) return (false, 0, 0);", "if (false && zz != 0) return (false, 0, 0);"),
    ("M6", "src/lib/Ed25519.sol", "non-canonical public key y >= p accepted (reduced mod p)",
     "uint256 y = v & MASK255;", "uint256 y = (v & MASK255) % p;"),
    ("M6b", "src/lib/Ed25519.sol", "non-canonical y >= p accepted and subgroup check removed",
     [("uint256 y = v & MASK255;", "uint256 y = (v & MASK255) % p;"),
      ("if (zz != 0) return (false, 0, 0);", "if (false && zz != 0) return (false, 0, 0);")], None),
    ("M7", "src/WitnessedLogClient.sol", "equal size with a different root accepted",
     "if (root != latest.root) revert RootMismatch();", ""),
    ("M8", "src/WitnessedLogClient.sol", "frozen not terminal for submitHead",
     "        if (frozen) revert Frozen();\n        index = _heads.length - 1;", "        index = _heads.length - 1;"),
    ("M9", "src/lib/RFC6962.sol", "inclusion index >= size not rejected up front",
     "if (index >= size) return false;\n        if (path.length", "if (path.length"),
    ("M10", "src/lib/WitnessPayload.sol", "JSON newline escape written as a raw newline",
     'mstore(p, "\\\\n")\n            p := add(p, 2)\n            // size', 'mstore(p, "\\n ")\n            p := add(p, 2)\n            // size'),
    ("M11", "src/lib/RFC6962.sol", "consistency: first root not compared",
     "return sn == 0 && fr == root1 && sr == root2;", "return sn == 0 && sr == root2;"),
    ("M12", "src/lib/RFC6962.sol", "explicit inclusion length check removed (expected to survive: the RFC 9162 loop enforces the length)",
     "if (path.length != inclusionProofLength(index, size)) return false;", ""),
    ("M13", "src/lib/RFC6962.sol", "explicit consistency length check removed (expected to survive: the RFC 9162 loop enforces the length)",
     "if (proof.length != consistencyProofLength(size1, size2)) return false;", "if (proof.length == 0) return false;"),
]
# M6: every y in [p, 2^255) reduces to y' in [0, 18]; each on-curve y' there is small-order or mixed-order, which
# the small-order and subgroup checks reject, so no input can tell M6 apart (M6b removes the subgroup check too).
EXPECTED_SURVIVORS = {"M6", "M12", "M13"}


def run_tests():
    # no replay of failures recorded under an earlier mutation
    shutil.rmtree("cache/invariant", ignore_errors=True)
    shutil.rmtree("cache/fuzz", ignore_errors=True)
    p = subprocess.run(["forge", "test"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    failed = sorted(set(re.findall(r"\[FAIL[^\]]*\]\s+(\w+)", out)))
    m = re.search(r"(\d+) tests passed, (\d+) failed", out)
    summary = f"{m.group(1)} passed, {m.group(2)} failed" if m else ("compile error" if "Compiler run failed" in out else "no summary")
    return summary, failed


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else None
    if subprocess.run(["git", "diff", "--quiet", "--", "src"]).returncode != 0:
        sys.exit("src/ has uncommitted changes; commit or stash first")
    lines = ["| id | mutation | file | suite result | failing tests | verdict |", "|---|---|---|---|---|---|"]
    ok = True
    for mid, path, what, old, new in MUTATIONS:
        src = open(path, encoding="utf-8", newline="").read()
        edits = old if isinstance(old, list) else [(old, new)]
        mutated = src
        for o, n in edits:
            if mutated.count(o) != 1:
                sys.exit(f"{mid}: pattern found {mutated.count(o)} times in {path}")
            mutated = mutated.replace(o, n)
        try:
            open(path, "w", encoding="utf-8", newline="").write(mutated)
            summary, failed = run_tests()
        finally:
            subprocess.run(["git", "checkout", "--", path], check=True)
        killed = bool(failed) or summary == "compile error"
        if mid in EXPECTED_SURVIVORS:
            verdict = "survived (equivalent or redundant, as expected)" if not killed else "killed"
        else:
            verdict = "killed" if killed else "SURVIVED"
            ok &= killed
        shown = ", ".join(failed[:8]) + (f" (+{len(failed) - 8} more)" if len(failed) > 8 else "")
        lines.append(f"| {mid} | {what} | `{path}` | {summary} | {shown or '-'} | {verdict} |")
        print(lines[-1], flush=True)
    summary, failed = run_tests()
    lines.append(f"\nAfter restoring every file: {summary}.")
    print(lines[-1])
    if out_path:
        open(out_path, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")
    sys.exit(0 if ok and not failed else 1)


if __name__ == "__main__":
    main()
