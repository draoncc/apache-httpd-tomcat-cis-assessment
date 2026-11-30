import subprocess
from importlib import metadata
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
ROLES = ROOT / "collections/ansible_collections/local/cis_audit/roles"


@pytest.mark.parametrize(
    ("role", "prefix"),
    [("httpd_cis_audit", "httpd_cis_"), ("tomcat_cis_audit", "tomcat_cis_")],
)
def test_role_defaults_stay_in_namespace(role, prefix):
    defaults = yaml.safe_load((ROLES / role / "defaults/main.yml").read_text())

    assert defaults, f"{role} reserves no variables"
    assert [k for k in defaults if not k.startswith(prefix)] == []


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
