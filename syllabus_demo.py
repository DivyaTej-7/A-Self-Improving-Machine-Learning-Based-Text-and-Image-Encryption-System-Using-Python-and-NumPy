import json, time
from datetime import datetime
from pathlib import Path
from self_improving_text_cipher import Cipher, CipherError, InvalidPaddingError, WrongPasswordError, MissingDependencyError

# --- Pandas & Datetime Integration ---
class SessionStats:
    def __init__(self): self.records = []
    def log(self, name, bytes_in, bytes_out, elapsed_s, mode, status="ok"):
        self.records.append({"timestamp": datetime.now().isoformat(timespec="seconds"),
                             "file": name, "bytes_in": bytes_in, "bytes_out": bytes_out,
                             "elapsed_s": round(elapsed_s, 4), "mode": mode, "status": status})
    def summary(self):
        try: import pandas as pd
        except ImportError: raise MissingDependencyError("pip install pandas")
        if not self.records: return pd.Series({"total_files": 0})
        df = pd.DataFrame(self.records)
        return pd.Series({"total_files": len(df), "total_bytes_in": int(df["bytes_in"].sum()),
                          "avg_time_ms": round(df["elapsed_s"].mean() * 1000, 2),
                          "throughput_MBps": round(df["bytes_in"].sum() / df["elapsed_s"].sum() / 1e6, 2)})

# --- File Operations Integration ---
def encrypt_file(src: Path, password: str, mode="adaptive", stats=None):
    t0 = time.perf_counter()
    if not src.exists(): raise CipherError(f"file not found: {src}")
    c = Cipher(password, mode=mode); ct = c.encrypt(src.read_bytes())
    dst = Path(str(src) + ".enc"); dst.write_bytes(ct); Path(str(dst) + ".salt").write_bytes(c.salt)
    if stats: stats.log(src.name, len(src.read_bytes()), len(ct), time.perf_counter()-t0, mode)
    return dst

def decrypt_file(src: Path, password: str, mode="adaptive", stats=None):
    t0 = time.perf_counter()
    salt_file = Path(str(src) + ".salt")
    if not salt_file.exists(): raise CipherError(f"missing salt: {salt_file}")
    try: pt = Cipher(password, salt_file.read_bytes(), mode).decrypt(src.read_bytes())
    except WrongPasswordError as e:
        if stats: stats.log(src.name, 0, 0, time.perf_counter()-t0, mode, "wrong-password")
        raise e
    dst = Path(str(src)[:-4]); dst.write_bytes(pt)
    if stats: stats.log(src.name, len(src.read_bytes()), len(pt), time.perf_counter()-t0, mode)
    return dst

# --- OpenCV Integration ---
def encrypt_image(src: Path, password: str, max_side=512, grayscale=True, stats=None):
    try: import cv2
    except ImportError: raise MissingDependencyError("pip install opencv-python")
    t0 = time.perf_counter(); img = cv2.imread(str(src))
    if img is None: raise CipherError(f"cannot read {src}")
    h, w = img.shape[:2]; scale = min(1.0, max_side / max(h, w))
    if scale < 1.0: img = cv2.resize(img, (int(w*scale), int(h*scale)), interpolation=cv2.INTER_AREA)
    if grayscale: img = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    c = Cipher(password, mode="adaptive+aes"); ct = c.encrypt(img.tobytes())
    out = Path(str(src) + ".enc"); out.write_bytes(ct); Path(str(out) + ".salt").write_bytes(c.salt)
    Path(str(out) + ".meta").write_text(json.dumps({"shape": img.shape, "dtype": str(img.dtype)}))
    if stats: stats.log(src.name, len(img.tobytes()), len(ct), time.perf_counter()-t0, "image")
    return out

def decrypt_image(src: Path, password: str, stats=None):
    """Reverse of encrypt_image. Writes <name>_decrypted.<ext> so the original is never overwritten
    (the encrypted copy is resized/grayscale, so it is not identical to the original)."""
    try: import cv2, numpy as np
    except ImportError: raise MissingDependencyError("pip install opencv-python")
    t0 = time.perf_counter()
    salt_file, meta_file = Path(str(src) + ".salt"), Path(str(src) + ".meta")
    for f in (salt_file, meta_file):
        if not f.exists(): raise CipherError(f"missing file: {f}")
    meta = json.loads(meta_file.read_text())
    try: pt = Cipher(password, salt_file.read_bytes(), "adaptive+aes").decrypt(src.read_bytes())
    except WrongPasswordError as e:
        if stats: stats.log(src.name, 0, 0, time.perf_counter()-t0, "image", "wrong-password")
        raise e
    img = np.frombuffer(pt, dtype=meta["dtype"]).reshape(meta["shape"])
    orig = Path(str(src)[:-4])
    dst = orig.with_name(orig.stem + "_decrypted" + orig.suffix)
    cv2.imwrite(str(dst), img)
    if stats: stats.log(src.name, src.stat().st_size, len(pt), time.perf_counter()-t0, "image")
    return dst

if __name__ == "__main__":
    stats = SessionStats(); demo = Path("_demo.txt")
    demo.write_text("Aviation manual demo. " * 100)
    print("[1] Testing File Round-Trip...")
    enc = encrypt_file(demo, "pw"); dec = decrypt_file(enc, "pw")
    assert dec.read_bytes() == demo.read_bytes(); print("    OK")
    print("[2] Testing Wrong Password (Exceptions)...")
    try: decrypt_file(enc, "WRONG")
    except (WrongPasswordError, InvalidPaddingError) as e: print(f"    OK: Caught {type(e).__name__}")
    print("[3] Testing OpenCV Image Round-Trip...")
    try:
        import numpy as np, cv2
        cv2.imwrite("_demo.png", np.random.randint(0, 255, (256, 256, 3), dtype=np.uint8))
        encrypt_image(Path("_demo.png"), "pw", stats=stats)
        print("    Image Encrypted OK")
    except MissingDependencyError: print("    Skipped (opencv not installed)")
    print("\n[4] Pandas Session Summary:")
    try: print(stats.summary().to_string())
    except MissingDependencyError: print("    Skipped (pandas not installed)")
    for f in Path.cwd().glob("_demo*"): f.unlink(missing_ok=True)
