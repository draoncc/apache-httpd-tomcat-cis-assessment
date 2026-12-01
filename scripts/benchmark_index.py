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


# Section labels of a control body; `_FIELDS` are the ones indexed.
_LABEL = re.compile(
    r"^(?P<label>Description|Rationale|Impact|Audit|Remediation|Default Value"
    r"|References|CIS Controls|Additional Information):\s*(?P<rest>.*)$"
)
_FIELDS = {"Audit": "audit", "Default Value": "default"}


def _fields(body):
    """Audit and default value text from one control's body lines."""
    found, current = {}, None
    for raw in body:
        line = raw.lstrip("\f").rstrip()
        if _FURNITURE.match(line):
            continue
        label = _LABEL.match(line.strip())
        if label:
            current = _FIELDS.get(label["label"])
            if current:
                found[current] = [label["rest"]] if label["rest"] else []
            continue
        if current:
            found[current].append(line)
    return {
        key: re.sub(r"\n{3,}", "\n\n", "\n".join(text)).strip()
        for key, text in found.items()
    }


def controls(text):
    lines = text.splitlines()
    starts = [
        i for i, line in enumerate(lines) if line.strip() == "Profile Applicability:"
    ]
    found = []
    for n, at in enumerate(starts):
        heading = next(i for i in range(at - 1, -1, -1) if _HEADING.match(lines[i]))
        end = len(lines) if n + 1 == len(starts) else starts[n + 1]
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
            | _fields(lines[at:end])
        )
    return found


class _Dumper(yaml.SafeDumper):
    """Multi-line strings as `|` blocks, so audit text reads as in the PDF."""


def _str(dumper, value):
    style = "|" if "\n" in value else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style=style)


_Dumper.add_representer(str, _str)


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
        out.write_text(
            header
            + yaml.dump(
                controls(text),
                Dumper=_Dumper,
                sort_keys=False,
                allow_unicode=True,
                width=1000,
            )
        )


if __name__ == "__main__":
    main()
