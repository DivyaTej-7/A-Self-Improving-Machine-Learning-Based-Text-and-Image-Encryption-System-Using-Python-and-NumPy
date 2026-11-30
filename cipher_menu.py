from pathlib import Path
from self_improving_text_cipher import CipherError, MissingDependencyError
from syllabus_demo import SessionStats, encrypt_file, decrypt_file, encrypt_image, decrypt_image

IMG_EXT = (".png", ".jpg", ".jpeg")
NOT_PLAIN = (".py", ".pyc", ".enc", ".salt", ".meta", ".json")

def list_files(op):
    """Encrypt -> plain files. Decrypt -> *.enc files (the ones the old menu was hiding)."""
    cwd = Path.cwd(); out = []
    for p in sorted(cwd.rglob("*")):
        if not p.is_file() or "__pycache__" in p.relative_to(cwd).parts: continue
        name = p.name.lower()
        if op == "2" and name.endswith(".enc"): out.append(p)
        elif op == "1" and not name.endswith(NOT_PLAIN): out.append(p)
    return out

def main():
    stats = SessionStats()
    op = input("[1] Encrypt [2] Decrypt: ").strip()
    if op not in ("1", "2"): print("Error: enter 1 or 2."); return
    files = list_files(op)
    if not files: print("No files found."); return
    print("\n--- Files ---")
    for i, p in enumerate(files, 1): print(f"[{i}] {p.relative_to(Path.cwd())}")
    try:
        raw = input("\nEnter numbers (e.g., 1,3) or 'all': ").lower().strip()
        chosen = files if raw == "all" else [files[int(x) - 1] for x in raw.split(",") if x.strip().isdigit()]
        if not chosen: print("Nothing selected."); return
        pw = input("Password: ")
    except (IndexError, ValueError) as e:
        print(f"Error: invalid selection ({e})"); return
    for p in chosen:
        try:
            if op == "1":
                if p.suffix.lower() in IMG_EXT: encrypt_image(p, pw, stats=stats)
                else: encrypt_file(p, pw, stats=stats)
            else:
                if Path(str(p) + ".meta").exists(): decrypt_image(p, pw, stats=stats)
                else: decrypt_file(p, pw, stats=stats)
            print(f"OK: {p.name}")
        except Exception as e:
            print(f"FAILED: {p.name}: {e}")
    print(stats.summary().to_string())

if __name__ == "__main__": main()
