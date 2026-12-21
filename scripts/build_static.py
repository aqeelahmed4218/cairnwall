"""Copy only the static console into dist/ for static hosting (Netlify drag-and-drop or Git deploys).

    python scripts/build_static.py

The engine (server/, engine/, bin/) is NOT included: a static host cannot run a WAF. On static
hosting the console shows the simulated demo, and the Live Engine pages say no engine is connected.
"""

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"

HEADERS = """/*
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
  Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
  X-Robots-Tag: noindex
/js/*
  Cache-Control: public, max-age=0, must-revalidate
/css/*
  Cache-Control: public, max-age=0, must-revalidate
"""


def main():
    if DIST.exists():
        shutil.rmtree(DIST)
    DIST.mkdir()
    shutil.copy2(ROOT / "index.html", DIST / "index.html")
    for d in ("css", "js", "assets"):
        shutil.copytree(ROOT / d, DIST / d)
    (DIST / "_headers").write_text(HEADERS, encoding="utf-8")
    n = sum(1 for _ in DIST.rglob("*") if _.is_file())
    print(f"dist/ ready ({n} files). Drag this folder onto https://app.netlify.com/drop")


if __name__ == "__main__":
    main()
