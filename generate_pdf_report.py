"""
SecureCode AI — High-Quality Presentation Dossier PDF Generator.

Transforms PROJECT_PRESENTATION_REPORT.md into a publication-grade PDF
using Edge Chromium with professional typesetting and print CSS.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from markdown_it import MarkdownIt

EDGE_PATH = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
SOURCE_MD = Path("PROJECT_PRESENTATION_REPORT.md")
OUTPUT_HTML = Path("SecureCode_AI_Presentation_Report.html")
OUTPUT_PDF = Path("SecureCode_AI_Project_Presentation_Report.pdf")
ARTIFACT_PDF = Path(r"C:\Users\RED\.gemini\antigravity\brain\00ef7fdd-3f50-4c2e-97a4-39a4ac3384eb\SecureCode_AI_Project_Presentation_Report.pdf")

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SecureCode AI — Technical Report & Presentation Dossier</title>
<style>
  @page {
    size: A4 portrait;
    margin: 16mm 14mm 16mm 14mm;
    @bottom-right {
      content: "Page " counter(page);
      font-size: 8pt;
      color: #64748b;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    @bottom-left {
      content: "SecureCode AI — Technical Dossier & Defense Guide";
      font-size: 8pt;
      color: #64748b;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
  }

  *, *::before, *::after {
    box-sizing: border-box;
  }

  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    font-size: 9.5pt;
    line-height: 1.55;
    color: #1e293b;
    background-color: #ffffff;
    margin: 0;
    padding: 0;
  }

  /* Cover Banner */
  .cover-banner {
    border-bottom: 2px solid #0f172a;
    padding-bottom: 14px;
    margin-bottom: 22px;
  }
  .cover-tag {
    display: inline-block;
    font-size: 7.5pt;
    font-family: "Consolas", "Courier New", monospace;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: #0284c7;
    background: #e0f2fe;
    border: 1px solid #bae6fd;
    padding: 2px 7px;
    border-radius: 4px;
    margin-bottom: 8px;
  }
  .cover-title {
    font-size: 20pt;
    font-weight: 800;
    color: #0f172a;
    line-height: 1.2;
    margin: 0 0 6px 0;
    letter-spacing: -0.02em;
  }
  .cover-subtitle {
    font-size: 10pt;
    color: #475569;
    margin: 0 0 10px 0;
    font-weight: 500;
  }
  .cover-meta {
    font-size: 8pt;
    color: #64748b;
    font-family: "Consolas", monospace;
    display: flex;
    gap: 16px;
    flex-wrap: wrap;
    border-top: 1px dashed #cbd5e1;
    padding-top: 8px;
  }

  /* Typography */
  h1 {
    display: none; /* Managed by cover-banner */
  }
  h2 {
    font-size: 13pt;
    font-weight: 700;
    color: #0f172a;
    margin-top: 22px;
    margin-bottom: 8px;
    border-bottom: 1.5px solid #e2e8f0;
    padding-bottom: 4px;
    letter-spacing: -0.01em;
    page-break-after: avoid;
    break-after: avoid;
  }
  h3 {
    font-size: 10.5pt;
    font-weight: 700;
    color: #1e293b;
    margin-top: 14px;
    margin-bottom: 6px;
    page-break-after: avoid;
    break-after: avoid;
  }
  h4 {
    font-size: 9.5pt;
    font-weight: 700;
    color: #0f172a;
    margin-top: 14px;
    margin-bottom: 5px;
    padding-left: 8px;
    border-left: 3px solid #0284c7;
    page-break-after: avoid;
    break-after: avoid;
  }
  p {
    margin-top: 0;
    margin-bottom: 8px;
  }

  /* Tables */
  table {
    width: 100%;
    border-collapse: collapse;
    margin: 10px 0 16px 0;
    font-size: 8.2pt;
    page-break-inside: avoid;
    break-inside: avoid;
  }
  thead {
    display: table-header-group;
  }
  tr {
    page-break-inside: avoid;
    break-inside: avoid;
  }
  th, td {
    padding: 5px 8px;
    text-align: left;
    border: 1px solid #cbd5e1;
    vertical-align: top;
  }
  th {
    background-color: #f1f5f9;
    color: #0f172a;
    font-weight: 700;
    font-size: 7.8pt;
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }
  tr:nth-child(even) td {
    background-color: #f8fafc;
  }

  /* Code & Monospace */
  code {
    font-family: "Consolas", "Courier New", monospace;
    font-size: 8.2pt;
    background-color: #f1f5f9;
    border: 1px solid #e2e8f0;
    padding: 1px 4px;
    border-radius: 3px;
    color: #0f172a;
  }
  pre {
    background-color: #0b1120;
    color: #f1f5f9;
    padding: 8px 11px;
    border-radius: 5px;
    font-family: "Consolas", "Courier New", monospace;
    font-size: 7.4pt;
    line-height: 1.4;
    margin: 7px 0 12px 0;
    white-space: pre-wrap;
    word-break: break-all;
    border: 1px solid #1e293b;
    page-break-inside: avoid;
    break-inside: avoid;
  }
  pre code {
    background: none;
    border: none;
    padding: 0;
    color: inherit;
    font-size: inherit;
  }

  /* Blockquotes / Script Callouts & Answers */
  blockquote {
    border-left: 3.5px solid #0284c7;
    background-color: #f8fafc;
    padding: 8px 12px;
    margin: 6px 0 12px 0;
    font-size: 8.8pt;
    color: #1e293b;
    font-style: normal;
    border-radius: 0 4px 4px 0;
    page-break-inside: avoid;
    break-inside: avoid;
  }
  blockquote p {
    margin-bottom: 6px;
  }
  blockquote p:last-child {
    margin-bottom: 0;
  }

  /* Lists */
  ul, ol {
    margin: 4px 0 10px 0;
    padding-left: 20px;
  }
  li {
    margin-bottom: 3px;
  }

  /* Status Badges */
  .badge-pass {
    display: inline-block;
    padding: 1px 5px;
    border-radius: 3px;
    font-weight: 700;
    font-size: 7.5pt;
    background: #dcfce7;
    color: #15803d;
    border: 1px solid #86efac;
  }

  hr {
    border: 0;
    height: 1px;
    background: #e2e8f0;
    margin: 16px 0;
  }

  /* Section Break Logic */
  .slide-section {
    page-break-inside: avoid;
    break-inside: avoid;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 10px 14px;
    margin-bottom: 12px;
    background-color: #fafbfc;
  }
</style>
</head>
<body>

<div class="cover-banner">
  <div class="cover-tag">SecureCode AI — Technical Whitepaper & Defense Dossier</div>
  <div class="cover-title">SecureCode AI: Autonomous Vulnerability Detection, AST-Driven Remediation & 5D Quality Engine</div>
  <div class="cover-subtitle">Dual-Engine Static Analysis ∥ AI Semantic Reasoning ∥ Isolated Docker Exploitation ∥ Deterministic Search-and-Replace</div>
  <div class="cover-meta">
    <span><strong>Version:</strong> 1.0.0-phase6 (Hardened v1)</span>
    <span><strong>Release Date:</strong> October 2026</span>
    <span><strong>Target:</strong> Defense Presentation & Technical Evaluation</span>
    <span><strong>Compliance:</strong> OWASP Top 10 / MITRE CWE</span>
  </div>
</div>

__CONTENT__

</body>
</html>
"""


def generate_pdf():
    if not SOURCE_MD.exists():
        raise FileNotFoundError(f"{SOURCE_MD} not found")

    raw_md = SOURCE_MD.read_text(encoding="utf-8")

    # Render Markdown to HTML
    md_parser = MarkdownIt("commonmark").enable("table")
    content_html = md_parser.render(raw_md)

    # Wrap in styled template
    full_html = HTML_TEMPLATE.replace("__CONTENT__", content_html)
    OUTPUT_HTML.write_text(full_html, encoding="utf-8")
    print(f"Generated HTML template: {OUTPUT_HTML.resolve()}")

    # Compile with Edge Headless
    abs_html = str(OUTPUT_HTML.resolve())
    abs_pdf = str(OUTPUT_PDF.resolve())

    cmd = [
        EDGE_PATH,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--no-pdf-header-footer",
        f"--print-to-pdf={abs_pdf}",
        abs_html,
    ]

    print("Compiling PDF with Microsoft Edge headless print engine...")
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if res.returncode != 0:
        raise RuntimeError(f"Edge PDF generation failed (code {res.returncode}): {res.stderr}")

    if not OUTPUT_PDF.exists():
        raise FileNotFoundError("Edge finished but output PDF was not found.")

    pdf_size_kb = round(OUTPUT_PDF.stat().st_size / 1024, 1)
    print(f"SUCCESS: Created publication-grade PDF: {abs_pdf} ({pdf_size_kb} KB)")

    # Copy to artifacts directory
    if ARTIFACT_PDF.parent.exists():
        shutil.copyfile(OUTPUT_PDF, ARTIFACT_PDF)
        print(f"Copied PDF to artifacts directory: {ARTIFACT_PDF.resolve()}")


if __name__ == "__main__":
    generate_pdf()
