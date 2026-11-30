import json, math, random, sys, zlib
from pathlib import Path
import numpy as np
from self_improving_text_cipher import Cipher

def entropy(b):
    c = np.bincount(np.frombuffer(b, np.uint8), minlength=256).astype(float); p = c / c.sum()
    return float(-(p[p>0] * np.log2(p[p>0])).sum())

def npcr_uaci(plain, c, trials=64):
    rng = random.Random(0); c0 = c.encrypt(plain); D = S = T = 0
    for _ in range(trials):
        a = bytearray(plain); a[rng.randrange(len(a))] ^= 1 << rng.randrange(8)
        c1 = c.encrypt(bytes(a)); x = np.frombuffer(c0, np.uint8); y = np.frombuffer(c1, np.uint8)
        D += int((x != y).sum()); S += int(np.abs(x.astype(int) - y.astype(int)).sum()); T += len(x)
    return 100.0*D/T, 100.0*S/(255.0*T)

def main(folder, quick=False):
    files = sorted(p for p in Path(folder).rglob("*.txt") if p.is_file())
    print(f"Evaluating {len(files)} files...")
    rows = []
    for p in files:
        b = p.read_bytes(); c = Cipher("pw", mode="adaptive"); ct = c.encrypt(b)
        if c.decrypt(ct) != b: print(f"FAILED: {p.name}"); continue
        n, u = npcr_uaci(b[:2048], c, trials=16 if quick else 64)
        rows.append({"file": p.name, "H_C": round(entropy(ct), 4), "NPCR": round(n, 2), "UACI": round(u, 2), "EDR": 100})
        print(f"  {p.name:30s} H={rows[-1]['H_C']:.3f} NPCR={rows[-1]['NPCR']:.2f}%")
    Path("results.json").write_text(json.dumps(rows, indent=2))

if __name__ == "__main__":
    main(sys.argv[1], "--quick" in sys.argv)
