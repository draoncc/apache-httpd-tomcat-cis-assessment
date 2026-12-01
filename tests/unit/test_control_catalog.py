from pathlib import Path

import pytest
import yaml
from ansible_collections.local.cis_audit.plugins.plugin_utils import (
    httpd_controls,
    tomcat_controls,
)

ROOT = Path(__file__).resolve().parents[2]
ROLES = ROOT / "collections/ansible_collections/local/cis_audit/roles"
HTTPD_DEFAULTS = ROLES / "httpd_cis_audit/defaults/main"

# (role, benchmark index, controls evaluated against it)
CATALOGS = [
    ("httpd_cis_audit", "httpd-2.4-v2.4.0", httpd_controls.CONTROLS),
    ("tomcat_cis_audit", "tomcat-9-v1.2.0", tomcat_controls.TOMCAT_9),
    ("tomcat_cis_audit", "tomcat-10.1-v1.0.0", tomcat_controls.TOMCAT_10_1),
]
ROLE_NAMES = sorted({role for role, _, _ in CATALOGS})


def _index(name):
    path = ROOT / "benchmarks" / f"{name}.yml"
    return {c["id"]: c for c in yaml.safe_load(path.read_text())}


def _defaults_file(path):
    return yaml.safe_load(path.read_text())


def _defaults(role):
    """Role defaults: defaults/main.yml, or every file under defaults/main/."""
    directory = ROLES / role / "defaults/main"
    if not directory.is_dir():
        return _defaults_file(directory.with_suffix(".yml"))
    merged = {}
    for path in sorted(directory.glob("*.yml")):
        merged |= _defaults_file(path)
    return merged


def _toggles(role, prefix):
    prefix = f"{role}_{prefix}"
    defaults = _defaults(role)
    return {k[len(prefix) :]: v for k, v in defaults.items() if k.startswith(prefix)}


@pytest.mark.parametrize(("role", "index", "controls"), CATALOGS)
def test_controls_match_the_benchmark_index(role, index, controls):
    entries = _index(index)

    for control in controls:
        entry = entries.get(control.id, {})
        identity = {
            k: entry.get(k) for k in ("id", "title", "section", "level", "automated")
        }
        assert identity == {
            "id": control.id,
            "title": control.title,
            "section": control.section,
            "level": control.level,
            "automated": control.automated,
        }


@pytest.mark.parametrize("role", ROLE_NAMES)
def test_every_control_has_a_rule_toggle_default(role):
    ids = {c.id for r, _, controls in CATALOGS if r == role for c in controls}

    assert _toggles(role, "rule_") == {i.replace(".", "_"): True for i in ids}


def test_every_httpd_policy_threshold_has_a_role_default():
    defaults = _defaults("httpd_cis_audit")
    thresholds = httpd_controls.POLICY_DEFAULTS

    assert {k: defaults.get(f"httpd_cis_audit_{k}") for k in thresholds} == (thresholds)


@pytest.mark.parametrize("role", ROLE_NAMES)
def test_every_benchmark_section_has_a_toggle_default(role):
    sections = {
        str(c["section"]): True
        for r, index, _ in CATALOGS
        if r == role
        for c in _index(index).values()
    }

    assert _toggles(role, "section") == sections


@pytest.mark.parametrize(
    "module", httpd_controls.SECTIONS, ids=lambda m: m.__name__.split(".")[-1]
)
def test_section_keeps_its_controls_and_defaults_in_its_own_files(module):
    # Parallel section work edits only section<N>.py and section<N>.yml.
    number = int(module.__name__.rsplit("section", 1)[1])
    rules = {f"httpd_cis_audit_rule_{c.id.replace('.', '_')}" for c in module.CONTROLS}
    thresholds = {
        f"httpd_cis_audit_{k}" for k in getattr(module, "POLICY_DEFAULTS", {})
    }

    assert {c.section for c in module.CONTROLS} == {number}
    assert set(_defaults_file(HTTPD_DEFAULTS / f"section{number}.yml")) == (
        rules | thresholds
    )
