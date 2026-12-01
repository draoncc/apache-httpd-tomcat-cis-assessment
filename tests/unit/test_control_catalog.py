from pathlib import Path

import pytest
import yaml
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_controls import (
    CONTROLS,
    POLICY_DEFAULTS,
    SECTIONS,
)

ROOT = Path(__file__).resolve().parents[2]
HTTPD_INDEX = ROOT / "benchmarks" / "httpd-2.4-v2.4.0.yml"
HTTPD_DEFAULTS = (
    ROOT
    / "collections/ansible_collections/local/cis_audit/roles/httpd_cis_audit"
    / "defaults/main"
)


def _index():
    return {c["id"]: c for c in yaml.safe_load(HTTPD_INDEX.read_text())}


def _defaults_file(path):
    return yaml.safe_load(path.read_text())


def _defaults():
    merged = {}
    for path in sorted(HTTPD_DEFAULTS.glob("*.yml")):
        merged |= _defaults_file(path)
    return merged


def _toggles(prefix):
    prefix = f"httpd_cis_audit_{prefix}"
    return {k[len(prefix) :]: v for k, v in _defaults().items() if k.startswith(prefix)}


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
    defaults = _defaults()

    assert {k: defaults.get(f"httpd_cis_audit_{k}") for k in POLICY_DEFAULTS} == (
        POLICY_DEFAULTS
    )


def test_every_httpd_benchmark_section_has_a_toggle_default():
    sections = {str(c["section"]): True for c in _index().values()}

    assert _toggles("section") == sections


@pytest.mark.parametrize("module", SECTIONS, ids=lambda m: m.__name__.split(".")[-1])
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
