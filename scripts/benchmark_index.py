"""Generate benchmarks/<slug>.yml control indexes from the CIS PDFs.

Usage: python scripts/benchmark_index.py  (needs pdftotext; `make benchmark-index`)
"""

import re
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
BENCHMARKS = {
    "httpd-2.4-v2.4.0": "CIS_Apache_HTTP_Server_2.4_Benchmark_v2.4.0 PDF.pdf",
    "tomcat-9-v1.2.0": "CIS Apache Tomcat 9 Benchmark v1.2.0 PDF.pdf",
    "tomcat-10.1-v1.0.0": "CIS_Aparch_Tomcat_10.1_Benchmark_v1.0.0_PDF.pdf",
}

_HEADING = re.compile(r"^\f?\s*(?P<id>\d+(?:\.\d+)+) (?P<title>\S.*)$")
_ASSESSMENT = re.compile(r"\s*\((?P<kind>Automated|Manual)\)\s*$")
_LEVEL = re.compile(r"•\s*Level (?P<level>[12])\b")
# Page furniture that can fall inside a wrapped heading.
_FURNITURE = re.compile(r"^\s*(Page \d+|Internal Only - General)\s*$")


def controls(text):
    lines = text.splitlines()
    found = []
    for at, line in enumerate(lines):
        if line.strip() != "Profile Applicability:":
            continue
        heading = next(i for i in range(at - 1, -1, -1) if _HEADING.match(lines[i]))
        title = " ".join(
            part.strip()
            for part in lines[heading:at]
            if part.strip() and not _FURNITURE.match(part)
        )
        match = _HEADING.match(title)
        assessment = _ASSESSMENT.search(match["title"])
        levels = [
            int(m["level"]) for m in map(_LEVEL.search, lines[at + 1 : at + 8]) if m
        ]
        found.append(
            {
                "id": match["id"],
                "title": _ASSESSMENT.sub("", match["title"]),
                "section": int(match["id"].split(".")[0]),
                "level": min(levels),
                "automated": assessment["kind"] == "Automated",
            }
        )
    return found


def main():
    for slug, pdf in BENCHMARKS.items():
        text = subprocess.run(
            ["pdftotext", "-layout", str(ROOT / "benchmarks" / pdf), "-"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        out = ROOT / "benchmarks" / f"{slug}.yml"
        header = f"# Generated from {pdf} by scripts/benchmark_index.py.\n"
        out.write_text(header + yaml.safe_dump(controls(text), sort_keys=False))


if __name__ == "__main__":
    main()
