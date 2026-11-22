"""Render docs/trust-layer/REPORT.md to docs/trust-layer/Agent-Trust-Layer-Report.pdf.

    pip install markdown==3.7
    python tools/render_report.py [--chrome PATH]

Markdown to styled HTML (python-markdown with tables and fenced code), then a headless Chrome or
Edge prints it to PDF. The HTML is written next to the PDF only temporarily.
"""

from __future__ import annotations

import argparse
import html
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import markdown

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "docs" / "trust-layer" / "REPORT.md"
OUT = ROOT / "docs" / "trust-layer" / "Agent-Trust-Layer-Report.pdf"

CSS = """
@page { size: A4; margin: 18mm 16mm 18mm 16mm; }
body { font-family: "Segoe UI", "Helvetica Neue", Arial, sans-serif; font-size: 10.2pt; line-height: 1.45;
       color: #1d2330; }
h1 { font-size: 21pt; line-height: 1.2; margin: 0 0 6pt; color: #0f2a4a; }
h2 { font-size: 14pt; margin: 18pt 0 6pt; color: #0f2a4a; border-bottom: 1.2pt solid #c9d3e0; padding-bottom: 2pt;
     page-break-after: avoid; }
h3 { font-size: 11.5pt; margin: 12pt 0 4pt; color: #1f4d7a; page-break-after: avoid; }
p, li { orphans: 3; widows: 3; }
ul { padding-left: 16pt; margin: 4pt 0 8pt; }
li { margin: 2pt 0; }
code { font-family: Consolas, "Cascadia Mono", monospace; font-size: 8.8pt; background: #eef2f7; padding: 0 2pt;
       border-radius: 2pt; }
pre { background: #eef2f7; padding: 7pt 9pt; border-radius: 3pt; font-size: 8.6pt; line-height: 1.35;
      page-break-inside: avoid; }
pre code { background: none; padding: 0; }
table { border-collapse: collapse; width: 100%; margin: 6pt 0 10pt; font-size: 9pt; page-break-inside: auto; }
tr { page-break-inside: avoid; }
th { background: #0f2a4a; color: #fff; text-align: left; font-weight: 600; }
th, td { border: 0.6pt solid #c9d3e0; padding: 3.5pt 5pt; vertical-align: top; }
tr:nth-child(even) td { background: #f6f8fb; }
.cover { border-left: 4pt solid #1f4d7a; padding: 2pt 0 2pt 10pt; margin-bottom: 12pt; color: #3a4558; }
"""


def find_browser(explicit: str | None) -> str:
    candidates = [explicit] if explicit else []
    candidates += [shutil.which(n) for n in ("google-chrome", "chromium", "chromium-browser", "chrome", "msedge")]
    candidates += [r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                   r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"]
    for c in candidates:
        if c and Path(c).exists():
            return c
    sys.exit("no Chrome or Edge found; pass --chrome PATH")


def build_html() -> str:
    text = SRC.read_text(encoding="utf-8")
    title_line, _, rest = text.partition("\n")
    title = title_line.lstrip("# ").strip()
    first_para, _, body = rest.strip().partition("\n\n")
    content = markdown.markdown(body, extensions=["tables", "fenced_code", "sane_lists"])
    lead = markdown.markdown(first_para)
    return (f"<!doctype html><html><head><meta charset='utf-8'><title>{html.escape(title)}</title>"
            f"<style>{CSS}</style></head><body><h1>{html.escape(title)}</h1><div class='cover'>{lead}</div>{content}</body></html>")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--chrome")
    a = ap.parse_args()
    browser = find_browser(a.chrome)
    with tempfile.TemporaryDirectory() as d:
        page = Path(d) / "report.html"
        page.write_text(build_html(), encoding="utf-8")
        cmd = [browser, "--headless=new", "--disable-gpu", "--no-pdf-header-footer", f"--user-data-dir={d}/profile",
               f"--print-to-pdf={OUT}", page.as_uri()]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if r.returncode != 0 or not OUT.exists() or OUT.stat().st_size < 10_000:
        print(r.stdout, r.stderr, file=sys.stderr)
        return 1
    print(f"wrote {OUT.relative_to(ROOT)} ({OUT.stat().st_size // 1024} KiB)")
    return 0


if __name__ == "__main__":
    os.chdir(ROOT)
    sys.exit(main())
