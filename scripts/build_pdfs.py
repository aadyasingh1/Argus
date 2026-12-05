"""Render the submission documents to A4 PDFs (11 pt body text) with headless Chrome.

  uv run python scripts/build_pdfs.py [chrome-binary]

Uses markdown-it-py, which is installed with the kit's dependencies (through rich), and a local Chrome.
Prints the page count of each PDF. Output: docs/argus/*.pdf
"""

import re
import subprocess
import sys
import tempfile
from pathlib import Path

from markdown_it import MarkdownIt

DOCS = Path(__file__).resolve().parent.parent / "docs" / "argus"
CHROME = sys.argv[1] if len(sys.argv) > 1 else "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
FILES = ["proposal", "security-evaluation", "submission-index", "threat-model", "architecture"]
CSS = """
@page { size: A4; margin: 16mm 15mm; }
body { font-family: Helvetica, Arial, sans-serif; font-size: 11pt; line-height: 1.3; }
h1 { font-size: 16pt; margin: 0 0 6pt; } h2 { font-size: 13pt; margin: 10pt 0 4pt; } h3 { font-size: 11.5pt; }
p, li { margin: 3pt 0; } table { border-collapse: collapse; width: 100%; margin: 4pt 0; font-size: 11pt; }
th, td { border: 1px solid #999; padding: 2pt 4pt; vertical-align: top; text-align: left; }
code, pre { font-family: Menlo, Consolas, monospace; font-size: 10pt; } pre { white-space: pre-wrap; }
img { max-width: 100%; }
"""


def render(name: str, out_dir: Path) -> int:
    html = MarkdownIt("commonmark").enable("table").render((DOCS / f"{name}.md").read_text())
    page = out_dir / f"{name}.html"
    page.write_text(f"<!doctype html><meta charset=utf-8><base href='{DOCS.as_uri()}/'><style>{CSS}</style>{html}")
    pdf = DOCS / f"{name}.pdf"
    subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-first-run", f"--user-data-dir={out_dir}/profile",
                    "--no-pdf-header-footer", f"--print-to-pdf={pdf}", page.as_uri()],
                   check=True, capture_output=True, timeout=120)
    return len(re.findall(rb"/Type\s*/Page[^s]", pdf.read_bytes()))


with tempfile.TemporaryDirectory() as tmp:
    for name in FILES:
        print(f"{name}.pdf: {render(name, Path(tmp))} pages")
