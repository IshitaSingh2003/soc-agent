"""Fail if anything that looks like an API key is in the repository. Run before every push:  python scripts/check_secrets.py"""
import pathlib, re, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]
SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", ".vercel", ".pytest_cache"}
PATTERNS = [re.compile(p) for p in (r"gsk_[A-Za-z0-9]{20,}", r"sk-[A-Za-z0-9_\-]{20,}", r"hf_[A-Za-z0-9]{30,}", r"ghp_[A-Za-z0-9]{30,}", r"AKIA[0-9A-Z]{16}")]
bad = []
for f in ROOT.rglob("*"):
    if not f.is_file() or SKIP & set(f.relative_to(ROOT).parts) or f.suffix in {".png", ".jpg", ".ico"}: continue
    if f.name == ".env":
        bad.append(f"{f.relative_to(ROOT)}: a local .env exists (fine locally, it is git-ignored; never upload it)")
        continue
    try: text = f.read_text(errors="ignore")
    except OSError: continue
    for p in PATTERNS:
        if p.search(text): bad.append(f"{f.relative_to(ROOT)}: matches {p.pattern}")
if bad:
    print("Possible secrets found:"); print("\n".join(" - " + b for b in bad)); sys.exit(1)
print("No key-like strings found.")
