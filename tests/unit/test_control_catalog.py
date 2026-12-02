from pathlib import Path

import pytest
import yaml
from ansible_collections.local.cis_audit.plugins.plugin_utils import (
    httpd_controls,
    tomcat_controls,
)

ROOT = Path(__file__).resolve().parents[2]
ROLES = ROOT / "collections/ansible_collections/local/cis_audit/roles"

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


@pytest.mark.parametrize(
    ("role", "thresholds"),
    [
        ("httpd_cis_audit", httpd_controls.POLICY_DEFAULTS),
        ("tomcat_cis_audit", tomcat_controls.POLICY_DEFAULTS),
    ],
)
def test_every_policy_threshold_has_a_role_default(role, thresholds):
    defaults = _defaults(role)

    assert {k: defaults.get(f"{role}_{k}") for k in thresholds} == thresholds


@pytest.mark.parametrize("role", ROLE_NAMES)
def test_every_benchmark_section_has_a_toggle_default(role):
    sections = {
        str(c["section"]): True
        for r, index, _ in CATALOGS
        if r == role
        for c in _index(index).values()
    }

    assert _toggles(role, "section") == sections


def _section(role, module, controls, policy):
    name = f"{role.split('_')[0]}-{module.__name__.rsplit('.', 1)[1]}"
    return pytest.param(role, module, controls, policy, id=name)


# (role, section module, its controls in every benchmark, its policy)
SECTIONS = [
    *(
        _section("httpd_cis_audit", m, m.CONTROLS, getattr(m, "POLICY_DEFAULTS", {}))
        for m in httpd_controls.SECTIONS
    ),
    *(
        _section(
            "tomcat_cis_audit",
            m,
            m.TOMCAT_9 + m.TOMCAT_10_1,
            getattr(m, "POLICY_DEFAULTS", {}),
        )
        for m in tomcat_controls.SECTIONS
    ),
]


@pytest.mark.parametrize(("role", "module", "controls", "policy"), SECTIONS)
def test_section_keeps_its_controls_and_defaults_in_its_own_files(
    role, module, controls, policy
):
    # Parallel section work edits only section<N>.py and section<N>.yml.
    number = int(module.__name__.rsplit("section", 1)[1])
    rules = {f"{role}_rule_{c.id.replace('.', '_')}" for c in controls}
    thresholds = {f"{role}_{k}" for k in policy}
    defaults = ROLES / role / "defaults/main" / f"section{number}.yml"

    assert {c.section for c in controls} == {number}
    assert set(_defaults_file(defaults)) == rules | thresholds
