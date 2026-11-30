import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

SUPPRESSION = re.compile(
    r"^\s*(skip_list|warn_list|ignore|extend-ignore|per-file-ignores)\s*[:=]"
    r"|#\s*noqa\b",
    re.MULTILINE,
)

# Each suppression is a design decision: the user approves it by adding
# (path, stripped line) here.
APPROVED: set[tuple[str, str]] = set()


def _tracked_files():
    out = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
    )
    this = Path(__file__).resolve().relative_to(ROOT).as_posix()
    return [f for f in out.stdout.splitlines() if f != this]


def test_lint_suppressions_are_approved():
    found = set()
    for rel in _tracked_files():
        try:
            text = (ROOT / rel).read_text()
        except (UnicodeDecodeError, IsADirectoryError):
            continue
        for match in SUPPRESSION.finditer(text):
            line = text[text.rfind("\n", 0, match.start()) + 1 :].split("\n")[0]
            found.add((rel, line.strip()))

    assert found - APPROVED == set()
