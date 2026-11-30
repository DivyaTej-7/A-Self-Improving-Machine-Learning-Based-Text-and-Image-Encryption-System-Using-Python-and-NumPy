import fitz, re, json, sys, unicodedata
from pathlib import Path

def clean_pdf(pdf_path, out_dir, manifest):
    doc = fitz.open(pdf_path); txt = []
    for page in doc:
        blocks = page.get_text("blocks"); xs = sorted(b[0] for b in blocks)
        mid = (min(xs) + max(xs)) / 2 if xs else 0
        left = [b for b in blocks if (b[0]+b[2])/2 < mid]; right = [b for b in blocks if (b[0]+b[2])/2 >= mid]
        left.sort(key=lambda b: (b[1], b[0])); right.sort(key=lambda b: (b[1], b[0]))
        order = left + right if len(right) > 2 else sorted(blocks, key=lambda b: (b[1], b[0]))
        txt.append("\n".join(b[4] for b in order))
    text = unicodedata.normalize("NFC", "\n".join(txt))
    text = re.sub(r"\.{4,}", "...", re.sub(r"\n{3,}", "\n\n", text))
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / (pdf_path.stem + ".txt")).write_text(text, encoding="utf-8")
    manifest.append({"file": pdf_path.name, "chars": len(text)})

if __name__ == "__main__":
    src, dst = Path(sys.argv[1]), Path(sys.argv[2]); man = []
    for pdf in src.rglob("*.pdf"): 
        clean_pdf(pdf, dst, man); print(f"Extracted {pdf.name}")
    (dst / "manifest.json").write_text(json.dumps(man, indent=2))
