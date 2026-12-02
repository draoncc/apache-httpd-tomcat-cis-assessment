"""Tomcat policy thresholds: section defaults reach checks, role vars win."""

import pytest
from ansible_collections.local.cis_audit.plugins.filter import tomcat_cis_audit
from ansible_collections.local.cis_audit.plugins.plugin_utils import tomcat_audit
from ansible_collections.local.cis_audit.plugins.plugin_utils.report import (
    Control,
    Outcome,
)
from tomcat_bundle import RUN, control_record, instance_bundle, server_xml

# A fake section's thresholds: no real section takes policy yet.
DEFAULTS = {"probe_max": 10, "probe_protocols": ["TLSv1.2", "TLSv1.3"]}


def _probe(instance):
    return Outcome("PASS", dict(instance.policy), "policy as the check sees it")


PROBE = Control(
    id="99.1", title="Probe", level=1, automated=True, section=99, check=_probe
)


@pytest.fixture(autouse=True)
def fake_section(monkeypatch):
    """Every Tomcat 10.1 instance gets the probe; its section takes DEFAULTS."""
    monkeypatch.setattr(tomcat_audit, "POLICY_DEFAULTS", DEFAULTS)
    monkeypatch.setattr(tomcat_audit, "TOMCAT_10_1", (PROBE,))
    monkeypatch.setattr(tomcat_cis_audit, "POLICY_DEFAULTS", DEFAULTS)


def _policy_seen(report):
    return control_record(report, "99.1")["evidence"]


def test_section_policy_defaults_reach_the_check():
    report = tomcat_audit.evaluate(instance_bundle(server_xml()), {}, [], RUN)

    assert _policy_seen(report) == DEFAULTS


def test_role_var_overrides_the_default():
    policy = {"probe_max": 30, "rule_99_1": True}

    report = tomcat_audit.evaluate(instance_bundle(server_xml()), policy, [], RUN)

    assert _policy_seen(report) == DEFAULTS | {"probe_max": 30}


def test_report_filter_coerces_extra_var_strings():
    # `-e tomcat_cis_audit_probe_max=30` arrives as a string.
    policy = {"probe_max": "30", "probe_protocols": "TLSv1.3", "rule_99_1": "true"}

    report = tomcat_cis_audit.tomcat_report(
        instance_bundle(server_xml()), policy, [], RUN
    )

    assert _policy_seen(report) == {"probe_max": 30, "probe_protocols": ["TLSv1.3"]}


def test_policy_var_names_keep_profile_toggles_and_thresholds():
    names = [
        "tomcat_cis_audit_levels",
        "tomcat_cis_audit_section3",
        "tomcat_cis_audit_rule_3_1",
        "tomcat_cis_audit_probe_max",
        "tomcat_cis_audit_report",
        "tomcat_cis_audit_bundle",
        "tomcat_cis_audit_site_max",
        "httpd_cis_audit_probe_max",
    ]

    assert tomcat_cis_audit.tomcat_policy_var_names(names) == [
        "tomcat_cis_audit_levels",
        "tomcat_cis_audit_section3",
        "tomcat_cis_audit_rule_3_1",
        "tomcat_cis_audit_probe_max",
    ]


def test_unknown_threshold_like_vars_do_not_reach_the_check():
    policy = {"site_max": "not a number"}

    report = tomcat_cis_audit.tomcat_report(
        instance_bundle(server_xml()), policy, [], RUN
    )

    assert _policy_seen(report) == DEFAULTS
