from pathlib import Path

import yaml
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_controls import (
    CONTROLS,
    POLICY_DEFAULTS,
)

ROOT = Path(__file__).resolve().parents[2]
HTTPD_INDEX = ROOT / "benchmarks" / "httpd-2.4-v2.4.0.yml"
HTTPD_DEFAULTS = (
    ROOT
    / "collections/ansible_collections/local/cis_audit/roles/httpd_cis_audit"
    / "defaults/main.yml"
)


def _index():
    return {c["id"]: c for c in yaml.safe_load(HTTPD_INDEX.read_text())}


def _toggles(prefix):
    prefix = f"httpd_cis_audit_{prefix}"
    defaults = yaml.safe_load(HTTPD_DEFAULTS.read_text())
    return {k[len(prefix) :]: v for k, v in defaults.items() if k.startswith(prefix)}


def test_httpd_controls_match_the_benchmark_index():
    index = _index()

    for control in CONTROLS:
        entry = index.get(control.id, {})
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


def test_every_httpd_control_has_a_rule_toggle_default():
    assert _toggles("rule_") == {c.id.replace(".", "_"): True for c in CONTROLS}


def test_every_httpd_policy_threshold_has_a_role_default():
    defaults = yaml.safe_load(HTTPD_DEFAULTS.read_text())

    assert {k: defaults.get(f"httpd_cis_audit_{k}") for k in POLICY_DEFAULTS} == (
        POLICY_DEFAULTS
    )


def test_every_httpd_benchmark_section_has_a_toggle_default():
    sections = {str(c["section"]): True for c in _index().values()}

    assert _toggles("section") == sections
