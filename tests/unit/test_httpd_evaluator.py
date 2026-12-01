import copy
import json
from pathlib import Path

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    evaluate,
)

FIXTURES = Path(__file__).parent / "fixtures" / "httpd"
RUN = {"run_id": "20261201T120000Z", "timestamp": "2026-12-01T12:00:00Z"}
CONF = "/etc/httpd/conf/httpd.conf"
INCLUDED = "/etc/httpd/conf.d/security.conf"


def _bundle(config, included=None):
    """Instance whose main config includes `included` at its line 2."""
    dump = f"Included configuration files:\n  (*) {CONF}\n"
    files = {CONF: {"content": config}}
    if included is not None:
        dump += f"    (2) {INCLUDED}\n"
        files[INCLUDED] = {"content": included}
    return {
        "schema_version": 1,
        "host": {"name": "web1", "os_family": "RedHat", "os_version": "9.6"},
        "instances": [
            {
                "name": "httpd.service",
                "unit": "httpd.service",
                "path": CONF,
                "running": True,
                "product_version": "2.4.62",
                "commands": {
                    "dump_includes": {
                        "rc": 0,
                        "stdout": dump,
                        "stderr": "",
                    }
                },
                "files": files,
            }
        ],
    }


def _record(report, control_id):
    [record] = [r for r in report["records"] if r["control_id"] == control_id]
    return record


def test_server_tokens_prod_passes():
    report = evaluate(_bundle("ServerTokens Prod\n"), {}, {}, RUN)

    assert _record(report, "8.1")["status"] == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "ServerTokens Prod\n",
        "ServerTokens ProductOnly\n",
        "servertokens prod\n",
        '  ServerTokens "Prod"\n',
        "ServerTokens Full\nServerTokens Prod\n",
    ],
)
def test_server_tokens_minimal_passes(config):
    report = evaluate(_bundle(config), {}, {}, RUN)

    assert _record(report, "8.1")["status"] == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "",
        "# ServerTokens Prod\n",
        "ServerTokens OS\n",
        "ServerTokens Prod\nServerTokens Full\n",
        "ServerTokens Production\n",
    ],
)
def test_server_tokens_not_minimal_fails(config):
    report = evaluate(_bundle(config), {}, {}, RUN)

    assert _record(report, "8.1")["status"] == "FAIL"


@pytest.mark.parametrize(
    ("config", "included", "status"),
    [
        ("Listen 80\nInclude conf.d/*.conf\n", "ServerTokens Prod\n", "PASS"),
        (
            "ServerTokens Full\nInclude conf.d/*.conf\n",
            "ServerTokens Prod\n",
            "PASS",
        ),
        (
            "Listen 80\nInclude conf.d/*.conf\nServerTokens Full\n",
            "ServerTokens Prod\n",
            "FAIL",
        ),
    ],
)
def test_server_tokens_follows_include_order(config, included, status):
    report = evaluate(_bundle(config, included), {}, {}, RUN)

    assert _record(report, "8.1")["status"] == status


def test_server_tokens_errors_when_included_file_missing():
    bundle = _bundle("Include conf.d/*.conf\n", "ServerTokens Prod\n")
    bundle["instances"][0]["files"][INCLUDED] = {"error": "Permission denied"}

    record = _record(evaluate(bundle, {}, {}, RUN), "8.1")

    assert record["status"] == "ERROR"
    assert "Permission denied" in record["message"]


def test_server_tokens_errors_when_includes_not_dumped():
    bundle = _bundle("ServerTokens Prod\n")
    bundle["instances"][0]["commands"]["dump_includes"] = {
        "rc": 1,
        "stdout": "",
        "stderr": "AH00526: Syntax error on line 1",
    }

    record = _record(evaluate(bundle, {}, {}, RUN), "8.1")

    assert record["status"] == "ERROR"
    assert "AH00526" in record["message"]


def test_record_carries_run_benchmark_and_instance_metadata():
    record = _record(evaluate(_bundle("ServerTokens Prod\n"), {}, {}, RUN), "8.1")

    assert set(record) == {
        "run_id",
        "timestamp",
        "playbook",
        "benchmark_title",
        "benchmark_version",
        "host",
        "os_family",
        "os_version",
        "instance",
        "instance_path",
        "running",
        "product_version",
        "benchmark_mismatch",
        "control_id",
        "title",
        "level",
        "automated",
        "status",
        "evidence",
        "waiver",
        "message",
    }
    assert record | {"evidence": None, "message": None} == {
        "run_id": "20261201T120000Z",
        "timestamp": "2026-12-01T12:00:00Z",
        "playbook": "httpd",
        "benchmark_title": "CIS Apache HTTP Server 2.4 Benchmark",
        "benchmark_version": "v2.4.0",
        "host": "web1",
        "os_family": "RedHat",
        "os_version": "9.6",
        "instance": "httpd.service",
        "instance_path": CONF,
        "running": True,
        "product_version": "2.4.62",
        "benchmark_mismatch": False,
        "control_id": "8.1",
        "title": "Ensure ServerTokens is Set to 'Prod' or 'ProductOnly'",
        "level": 1,
        "automated": True,
        "status": "PASS",
        "evidence": None,
        "waiver": None,
        "message": None,
    }


def test_evidence_locates_effective_server_tokens():
    bundle = _bundle("Include conf.d/*.conf\n", "Listen 80\nServerTokens OS\n")

    record = _record(evaluate(bundle, {}, {}, RUN), "8.1")

    assert record["evidence"] == {"ServerTokens": "OS", "file": INCLUDED, "line": 2}
    assert "OS" in record["message"]


def test_evidence_reports_default_when_server_tokens_unset():
    record = _record(evaluate(_bundle("Listen 80\n"), {}, {}, RUN), "8.1")

    assert record["evidence"] == {"ServerTokens": None, "default": "Full"}


def test_summary_counts_per_status_and_level():
    bundle = _bundle("ServerTokens Prod\n")
    second = _bundle("ServerTokens Full\n")["instances"][0] | {"name": "httpd-b"}
    bundle["instances"].append(second)

    summary = evaluate(bundle, {}, {}, RUN)["summary"]

    none = {"PASS": 0, "FAIL": 0, "MANUAL": 0, "NA": 0, "ERROR": 0, "WAIVED": 0}
    assert summary == {
        "status": none | {"PASS": 1, "FAIL": 1},
        "level": {"1": none | {"PASS": 1, "FAIL": 1}, "2": none},
    }


def test_host_without_instances_gets_one_na_record():
    bundle = _bundle("") | {"instances": []}

    report = evaluate(bundle, {}, {}, RUN)

    [record] = report["records"]
    assert record["status"] == "NA"
    assert record["host"] == "web1"
    assert record["instance"] is None
    assert report["summary"]["status"]["NA"] == 1


def _collected(name):
    """Bundle saved by Molecule (CIS_AUDIT_BUNDLE_DUMP_DIR)."""
    return json.loads((FIXTURES / f"{name}.json").read_text())


def test_collected_rocky9_default_config_fails():
    record = _record(evaluate(_collected("rocky9"), {}, {}, RUN), "8.1")

    assert record["status"] == "FAIL"
    assert record["evidence"] == {"ServerTokens": None, "default": "Full"}


def test_collected_rocky9_with_server_tokens_prod_passes():
    bundle = copy.deepcopy(_collected("rocky9"))
    welcome = bundle["instances"][0]["files"]["/etc/httpd/conf.d/welcome.conf"]
    welcome["content"] += "ServerTokens Prod\n"

    record = _record(evaluate(bundle, {}, {}, RUN), "8.1")

    assert record["status"] == "PASS"
    assert record["evidence"]["file"] == "/etc/httpd/conf.d/welcome.conf"


def test_report_carries_no_raw_config_content():
    report = evaluate(_collected("rocky9"), {}, {}, RUN)

    assert "ServerRoot" not in json.dumps(report)


def test_apostrophe_inside_a_word_is_not_a_quote():
    config = "ErrorDocument 403 Don't\nServerTokens Prod\n"

    record = _record(evaluate(_bundle(config), {}, {}, RUN), "8.1")

    assert record["status"] == "PASS"


def test_unsupported_bundle_schema_version_is_rejected():
    bundle = _bundle("ServerTokens Prod\n") | {"schema_version": 2}

    with pytest.raises(ValueError, match="schema_version 2"):
        evaluate(bundle, {}, {}, RUN)
