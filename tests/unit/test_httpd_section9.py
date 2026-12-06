"""CIS HTTPD 9.5/9.6: verdicts from RequestReadTimeout."""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    evaluate,
)
from records import verdict_of

RUN = {"run_id": "20261201T120000Z", "timestamp": "2026-12-01T12:00:00Z"}
CONF = "/etc/httpd/conf/httpd.conf"


def _ok(stdout):
    return {"rc": 0, "stdout": stdout, "stderr": ""}


def _bundle(config, loaded=True):
    modules = ["core_module"] + (["reqtimeout_module"] if loaded else [])
    listing = "Loaded Modules:\n" + "".join(f" {m} (shared)\n" for m in modules)
    return {
        "schema_version": 1,
        "host": {
            "name": "web1",
            "os_family": "RedHat",
            "distribution": "RedHat",
            "os_version": "10.1",
            "python_version": "3.12.11",
        },
        "instances": [
            {
                "name": "httpd.service",
                "unit": "httpd.service",
                "path": CONF,
                "running": True,
                "product_version": "2.4.62",
                "commands": {
                    "dump_includes": _ok(
                        f"Included configuration files:\n  (*) {CONF}\n"
                    ),
                    "modules": _ok(listing),
                },
                "files": {CONF: {"content": config}},
            }
        ],
    }


def _record(config, control_id, loaded=True):
    report = evaluate(_bundle(config, loaded), {}, [], RUN)
    [record] = [r for r in report["records"] if r["control_id"] == control_id]
    return record


@pytest.mark.parametrize(
    ("control_id", "config"),
    [
        ("9.5", "RequestReadTimeout header=20-40,MinRate=500\n"),
        ("9.5", "RequestReadTimeout header=30\n"),
        ("9.6", "RequestReadTimeout body=20,MinRate=500\n"),
        ("9.6", "RequestReadTimeout header=90 body=10-20\n"),
        ("9.5", "RequestReadTimeout body=90\n"),  # header unset: default 40
        ("9.5", ""),  # module defaults
        ("9.6", ""),
    ],
)
def test_timeout_within_policy_judged_pass(control_id, config):
    assert verdict_of(_record(config, control_id)) == ("MANUAL", "PASS")


@pytest.mark.parametrize(
    ("control_id", "config", "finding"),
    [
        ("9.5", "RequestReadTimeout header=20-60\n", "header timeout 60s exceeds 40s"),
        ("9.5", "RequestReadTimeout header=0\n", "header timeout 0 disables the limit"),
        ("9.6", "RequestReadTimeout body=30\n", "body timeout 30s exceeds 20s"),
        ("9.6", "RequestReadTimeout body=0\n", "body timeout 0 disables the limit"),
        # MinRate raises the limit with every byte read; no -max: no bound.
        (
            "9.5",
            "RequestReadTimeout header=20,MinRate=500\n",
            "header timeout 20s with MinRate and no maximum is unbounded",
        ),
    ],
)
def test_timeout_over_policy_judged_fail_naming_it(control_id, config, finding):
    record = _record(config, control_id)

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert finding in record["message"]
    assert f"{CONF}:1" in record["message"]


def test_any_occurrence_over_policy_fails():
    config = (
        "RequestReadTimeout header=20\n"
        "<VirtualHost *:80>\nRequestReadTimeout header=50\n</VirtualHost>\n"
    )

    assert verdict_of(_record(config, "9.5")) == ("MANUAL", "FAIL")


@pytest.mark.parametrize("control_id", ["9.5", "9.6"])
@pytest.mark.parametrize("config", ["", "RequestReadTimeout header=20 body=10\n"])
def test_module_not_loaded_judged_fail(control_id, config):
    record = _record(config, control_id, loaded=False)

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert "mod_reqtimeout is not loaded" in record["message"]


@pytest.mark.parametrize(
    ("control_id", "config"),
    [
        ("9.5", "RequestReadTimeout header=soon\n"),
        ("9.6", "RequestReadTimeout body=20-x\n"),
        ("9.5", "RequestReadTimeout header=\n"),
    ],
)
def test_unparseable_timeout_not_judged(control_id, config):
    record = _record(config, control_id)

    assert verdict_of(record) == ("MANUAL", None)
    assert "cannot parse" in record["message"]


def test_unparseable_other_phase_does_not_block_judgement():
    assert verdict_of(_record("RequestReadTimeout body=bad\n", "9.5")) == (
        "MANUAL",
        "PASS",
    )
