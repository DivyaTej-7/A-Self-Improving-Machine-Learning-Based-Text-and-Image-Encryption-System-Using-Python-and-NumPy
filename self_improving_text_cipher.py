import hashlib, hmac, secrets, time
from typing import Tuple
import numpy as np

MIN_ROUNDS, MAX_ROUNDS, BLOCK_SIZE, GROUP_BLOCKS = 4, 24, 32, 32

# --- Diffusion steps (each can be switched off to reproduce the earlier versions) ---
MIX_BLOCK   = True   # Step 1: prefix-XOR across the 32 bytes of a block, every round
MIX_GROUP   = True   # Step 2: backward cumulative add across the blocks of a group
MIX_MESSAGE = True   # Step 3: backward then forward cumulative add across the whole message

# --- Exceptions (Syllabus Concept) ---
class CipherError(Exception): pass
class InvalidPaddingError(CipherError): pass
class WrongPasswordError(CipherError): pass
class UnsupportedModeError(CipherError): pass
class MissingDependencyError(CipherError): pass

def _expand_key(password: str, salt: bytes, rounds: int = 64) -> np.ndarray:
    return np.frombuffer(hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds, dklen=256), dtype=np.uint8)

def _sbox_from_key(key: np.ndarray) -> np.ndarray:
    s = np.arange(256, dtype=np.uint8); j = 0
    for i in range(255, 0, -1):
        j = (j + int(key[i % len(key)]) + i) & 0xFF
        s[i], s[j] = s[j], s[i]
    return s

def _inverse_sbox(sbox: np.ndarray) -> np.ndarray:
    inv = np.zeros(256, dtype=np.uint8); inv[sbox] = np.arange(256, dtype=np.uint8)
    return inv

def _make_round_keys(ks: np.ndarray, rounds: int) -> np.ndarray:
    out = np.zeros((rounds, BLOCK_SIZE), dtype=np.uint8); kb = ks.tobytes()
    for r in range(rounds):
        out[r] = np.frombuffer(hmac.new(kb, r.to_bytes(4, "big"), hashlib.sha256).digest(), dtype=np.uint8)
    return out

def _init_chain(ks: np.ndarray) -> np.ndarray:
    return np.frombuffer(hashlib.sha256(ks.tobytes()).digest(), dtype=np.uint8).copy()

# --- reversible mixing helpers (all arithmetic is on uint8, so it wraps mod 256) ---
def _prefix_xor(a):            # forward XOR across axis 1
    return np.bitwise_xor.accumulate(a, axis=1)
def _undo_prefix_xor(a):
    out = a.copy(); out[:, 1:] = a[:, 1:] ^ a[:, :-1]; return out
def _back_add(a):              # y[j] = a[j] + a[j+1] + ... + a[last]  (mod 256)
    return np.cumsum(a[::-1], axis=0, dtype=np.uint8)[::-1]
def _undo_back_add(a):
    out = a.copy(); out[:-1] = a[:-1] - a[1:]; return out
def _fwd_add(a):               # y[j] = a[0] + ... + a[j]  (mod 256)
    return np.cumsum(a, axis=0, dtype=np.uint8)
def _undo_fwd_add(a):
    out = a.copy(); out[1:] = a[1:] - a[:-1]; return out

class _OnlineDetector:
    __slots__ = ("w", "b", "lr")
    def __init__(self, lr: float = 0.05):
        self.w = np.zeros(3); self.b = 0.0; self.lr = lr
    @staticmethod
    def _feat(block):
        n = len(block); p = np.bincount(block, minlength=256).astype(float) / max(n, 1)
        nz = p[p > 0]; ent = float(-(nz * np.log2(nz)).sum()) / 8.0
        mad = float(np.mean(np.abs(p - 1.0 / 256.0)))
        if n > 1:
            x = block.astype(float); x -= x.mean(); d = float((x * x).sum())
            corr = float((x[:-1] * x[1:]).sum() / d) if d > 0 else 0.0
        else: corr = 0.0
        return np.array([ent, mad, abs(corr)])
    def _sig(self, z): return 1.0 / (1.0 + np.exp(-np.clip(z, -20, 20)))
    def predict(self, block): return self._sig(float(np.dot(self.w, self._feat(block)) + self.b))
    def update(self, block, label=1):
        x = self._feat(block); err = self._sig(float(np.dot(self.w, x) + self.b)) - label
        self.w -= self.lr * err * x; self.b -= self.lr * err
    def rounds(self, chain, lo=MIN_ROUNDS, hi=MAX_ROUNDS):
        return int(np.clip(round(lo + self.predict(chain) * (hi - lo)), lo, hi))

def _pad(data, bs=BLOCK_SIZE):
    n = bs - (len(data) % bs); return data + bytes([n]) * n

def _unpad(data):
    if not data: raise InvalidPaddingError("empty data")
    n = data[-1]
    if n == 0 or n > len(data) or data[-n:] != bytes([n]) * n: raise InvalidPaddingError("invalid padding")
    return data[:-n]

def _get_aesgcm():
    try: from cryptography.hazmat.primitives.ciphers.aead import AESGCM; return AESGCM
    except ImportError: raise MissingDependencyError("pip install cryptography")

def _aes_encrypt(plain: bytes, key: bytes) -> bytes:
    nonce = secrets.token_bytes(12); return nonce + _get_aesgcm()(key).encrypt(nonce, plain, None)

def _aes_decrypt(wrapped: bytes, key: bytes) -> bytes:
    if len(wrapped) < 13: raise WrongPasswordError("AES ciphertext too short")
    try: return _get_aesgcm()(key).decrypt(wrapped[:12], wrapped[12:], None)
    except Exception as e: raise WrongPasswordError(f"AES auth failed: {e}")

def _encrypt_adaptive(plain, sbox, rks, iv):
    padded = _pad(plain); n = len(padded) // BLOCK_SIZE
    batch = np.frombuffer(padded, dtype=np.uint8).reshape(n, BLOCK_SIZE).copy()
    ct = np.empty_like(batch); det = _OnlineDetector(); chain = iv.copy()
    for g in range(0, n, GROUP_BLOCKS):
        end = min(g + GROUP_BLOCKS, n); sub = batch[g:end].copy()
        r = det.rounds(chain); det.update(chain, 0)
        for k in range(r):
            rk = rks[k]; sub = np.roll(sbox[sub], int(rk[0]) % BLOCK_SIZE, axis=1) ^ rk
            if MIX_BLOCK: sub = _prefix_xor(sub)
        if MIX_GROUP: sub = _back_add(sub)
        chunk = np.bitwise_xor.accumulate(sub, axis=0) ^ chain
        chain = chunk[-1].copy(); ct[g:end] = chunk
    if MIX_MESSAGE: ct = _fwd_add(_back_add(ct))
    return ct.tobytes()

def _decrypt_adaptive(ct, sbox, inv, rks, iv):
    if len(ct) == 0 or len(ct) % BLOCK_SIZE: raise InvalidPaddingError("bad ciphertext length")
    n = len(ct) // BLOCK_SIZE; batch = np.frombuffer(ct, dtype=np.uint8).reshape(n, BLOCK_SIZE).copy()
    if MIX_MESSAGE: batch = _undo_back_add(_undo_fwd_add(batch))
    pt = np.empty_like(batch); det = _OnlineDetector(); chain = iv.copy()
    for g in range(0, n, GROUP_BLOCKS):
        end = min(g + GROUP_BLOCKS, n); sub = batch[g:end].copy()
        r = det.rounds(chain); det.update(chain, 0)
        prev = np.empty_like(sub); prev[0] = chain; prev[1:] = sub[:-1]
        unchain = sub ^ prev
        if MIX_GROUP: unchain = _undo_back_add(unchain)
        for k in range(r - 1, -1, -1):
            rk = rks[k]
            if MIX_BLOCK: unchain = _undo_prefix_xor(unchain)
            unchain = inv[np.roll(unchain ^ rk, -(int(rk[0]) % BLOCK_SIZE), axis=1)]
        chain = sub[-1].copy(); pt[g:end] = unchain
    return _unpad(pt.tobytes())

class Cipher:
    def __init__(self, password: str, salt: bytes = b"", mode: str = "adaptive"):
        if mode not in ("adaptive", "aes", "adaptive+aes"): raise UnsupportedModeError(mode)
        self.salt = salt if salt else secrets.token_bytes(16); self.mode = mode
        self.ks = _expand_key(password, self.salt); self.sbox = _sbox_from_key(self.ks)
        self.inv = _inverse_sbox(self.sbox); self.rks = _make_round_keys(self.ks, MAX_ROUNDS)
        self.iv = _init_chain(self.ks); self.aes_key = bytes(self.ks[32:64])
    def encrypt(self, plain: bytes) -> bytes:
        if self.mode == "aes": return _aes_encrypt(plain, self.aes_key)
        ct = _encrypt_adaptive(plain, self.sbox, self.rks, self.iv)
        if self.mode == "adaptive+aes": ct = _aes_encrypt(ct, self.aes_key)
        return ct
    def decrypt(self, ct: bytes) -> bytes:
        if self.mode == "aes": return _aes_decrypt(ct, self.aes_key)
        if self.mode == "adaptive+aes": ct = _aes_decrypt(ct, self.aes_key)
        return _decrypt_adaptive(ct, self.sbox, self.inv, self.rks, self.iv)

def encrypt_bytes_fast(plain, password, salt=b"", mode="adaptive"):
    c = Cipher(password, salt, mode); return c.encrypt(plain), c.salt
def decrypt_bytes_fast(ct, password, salt, mode="adaptive"):
    return Cipher(password, salt, mode).decrypt(ct)

if __name__ == "__main__":
    msg = "The quick brown fox jumps over the lazy dog. " * 20
    for mode in ("adaptive", "aes", "adaptive+aes"):
        try:
            c = Cipher("pw", mode=mode); ct = c.encrypt(msg.encode()); pt = c.decrypt(ct)
            assert pt.decode() == msg; print(f"{mode:15s}  OK")
        except MissingDependencyError: print(f"{mode:15s}  SKIPPED (pip install cryptography)")
