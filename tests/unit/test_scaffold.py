import subprocess
import sys
from importlib import metadata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _requirement_pins():
    """(name, version) per requirements.txt line, extras stripped."""
    lines = (ROOT / "requirements.txt").read_text().splitlines()
    reqs = [ln.split("#")[0].strip() for ln in lines]
    pins = [r.split("==") for r in reqs if r]
    return [(name.split("[")[0], version) for name, version in pins]


def test_requirements_pin_every_dev_shell_tool():
    pinned = {name for name, _ in _requirement_pins()}

    assert pinned >= {
        "ansible-core",
        "ansible-lint",
        "lxml",
        "molecule",
        "molecule-plugins",
        "pytest",
        "ruff",
    }


@pytest.mark.parametrize(("name", "version"), _requirement_pins())
def test_requirements_match_dev_shell(name, version):
    if name == "ruff":
        out = subprocess.run(["ruff", "--version"], capture_output=True, text=True)
        installed = out.stdout.split()[1]
    else:
        installed = metadata.version(name)

    assert installed == version


def test_python_matches_pin():
    pinned = (ROOT / ".python-version").read_text().strip()

    assert f"{sys.version_info.major}.{sys.version_info.minor}" == pinned
