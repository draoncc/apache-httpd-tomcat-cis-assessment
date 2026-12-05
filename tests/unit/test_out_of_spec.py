"""Hosts outside RHEL 8.10 / RHEL 10 with Python 3.12.x are flagged out of spec.

They are audited all the same; the flag says the results carry no guarantee.
"""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils import (
    httpd_audit,
    tomcat_audit,
)

RUN = {"run_id": "20261201T120000Z", "timestamp": "2026-12-01T12:00:00Z"}
IN_SPEC = {"distribution": "RedHat", "os_version": "8.10", "python_version": "3.12.8"}
EVALUATORS = [httpd_audit.evaluate, tomcat_audit.evaluate]
# The bundle schema each evaluator reads.
SCHEMA_VERSIONS = {httpd_audit.evaluate: 1, tomcat_audit.evaluate: 2}


def _bundle(evaluate, **host):
    """A host with nothing discovered: one NA record."""
    return {
        "schema_version": SCHEMA_VERSIONS[evaluate],
        "host": {"name": "web1", "os_family": "RedHat"} | IN_SPEC | host,
        "instances": [],
    }


@pytest.mark.parametrize("evaluate", EVALUATORS)
@pytest.mark.parametrize(
    "host",
    [
        {},
        {"os_version": "10.0"},
        {"os_version": "10.1", "python_version": "3.12.11"},
    ],
)
def test_in_spec_host_is_not_flagged(evaluate, host):
    report = evaluate(_bundle(evaluate, **host), {}, [], RUN)

    assert report["summary"]["out_of_spec_reasons"] == []
    assert [r["out_of_spec"] for r in report["records"]] == [False]


@pytest.mark.parametrize("evaluate", EVALUATORS)
@pytest.mark.parametrize(
    ("host", "reasons"),
    [
        ({"os_version": "8.9"}, ["os: RedHat 8.9"]),
        ({"os_version": "9.6"}, ["os: RedHat 9.6"]),
        ({"distribution": "CentOS", "os_version": "10"}, ["os: CentOS 10"]),
        ({"distribution": "Rocky", "os_version": "8.10"}, ["os: Rocky 8.10"]),
        ({"python_version": "3.6.8"}, ["python: 3.6.8"]),
        ({"python_version": "3.13.1"}, ["python: 3.13.1"]),
        (
            {"distribution": "Debian", "os_version": "12", "python_version": "3.11.2"},
            ["os: Debian 12", "python: 3.11.2"],
        ),
        (
            {"distribution": None, "os_version": None, "python_version": None},
            ["os: unknown unknown", "python: unknown"],
        ),
    ],
)
def test_out_of_spec_host_is_audited_and_flagged(evaluate, host, reasons):
    report = evaluate(_bundle(evaluate, **host), {}, [], RUN)

    assert report["summary"]["out_of_spec_reasons"] == reasons
    assert [(r["status"], r["out_of_spec"]) for r in report["records"]] == [
        ("NA", True)
    ]
