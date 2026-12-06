import copy
import datetime
import json

import pytest
from ansible_collections.local.cis_audit.plugins.filter.httpd_cis_audit import (
    httpd_policy_var_names,
    httpd_report,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    evaluate,
)
from collected import PLATFORMS, collected
from policy import only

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


def _records(report, control_id):
    return [r for r in report["records"] if r["control_id"] == control_id]


def _record(report, control_id):
    [record] = _records(report, control_id)
    return record


def test_server_tokens_prod_passes():
    report = evaluate(_bundle("ServerTokens Prod\n"), {}, [], RUN)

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
    report = evaluate(_bundle(config), {}, [], RUN)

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
    report = evaluate(_bundle(config), {}, [], RUN)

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
    report = evaluate(_bundle(config, included), {}, [], RUN)

    assert _record(report, "8.1")["status"] == status


def test_server_tokens_errors_when_included_file_missing():
    bundle = _bundle("Include conf.d/*.conf\n", "ServerTokens Prod\n")
    bundle["instances"][0]["files"][INCLUDED] = {"error": "Permission denied"}

    record = _record(evaluate(bundle, {}, [], RUN), "8.1")

    assert record["status"] == "ERROR"
    assert "Permission denied" in record["message"]


def test_server_tokens_errors_when_includes_not_dumped():
    bundle = _bundle("ServerTokens Prod\n")
    bundle["instances"][0]["commands"]["dump_includes"] = {
        "rc": 1,
        "stdout": "",
        "stderr": "AH00526: Syntax error on line 1",
    }

    record = _record(evaluate(bundle, {}, [], RUN), "8.1")

    assert record["status"] == "ERROR"
    assert "AH00526" in record["message"]


def test_record_carries_run_benchmark_and_instance_metadata():
    record = _record(evaluate(_bundle("ServerTokens Prod\n"), {}, [], RUN), "8.1")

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
        "out_of_spec",
        "control_id",
        "title",
        "level",
        "automated",
        "status",
        "verdict",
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
        "os_version": "10.1",
        "instance": "httpd.service",
        "instance_path": CONF,
        "running": True,
        "product_version": "2.4.62",
        "benchmark_mismatch": False,
        "out_of_spec": False,
        "control_id": "8.1",
        "title": "Ensure ServerTokens is Set to 'Prod' or 'ProductOnly'",
        "level": 1,
        "automated": True,
        "status": "PASS",
        "verdict": None,
        "evidence": None,
        "waiver": None,
        "message": None,
    }


def test_evidence_locates_effective_server_tokens():
    bundle = _bundle("Include conf.d/*.conf\n", "Listen 80\nServerTokens OS\n")

    record = _record(evaluate(bundle, {}, [], RUN), "8.1")

    assert record["evidence"] == {"ServerTokens": "OS", "file": INCLUDED, "line": 2}
    assert "OS" in record["message"]


def test_evidence_reports_default_when_server_tokens_unset():
    record = _record(evaluate(_bundle("Listen 80\n"), {}, [], RUN), "8.1")

    assert record["evidence"] == {"ServerTokens": None, "default": "Full"}


def test_summary_counts_per_status_and_level():
    bundle = _bundle("ServerTokens Prod\n")
    second = _bundle("ServerTokens Full\n")["instances"][0] | {"name": "httpd-b"}
    bundle["instances"].append(second)

    summary = evaluate(bundle, only("8.1", "8.4"), [], RUN)["summary"]

    none = {"PASS": 0, "FAIL": 0, "MANUAL": 0, "NA": 0, "ERROR": 0, "WAIVED": 0}
    assert summary == {
        "status": none | {"PASS": 3, "FAIL": 1},
        "level": {"1": none | {"PASS": 1, "FAIL": 1}, "2": none | {"PASS": 2}},
        "manual_verdict": {"PASS": 0, "FAIL": 0, "null": 0},
        "out_of_spec_reasons": [],
    }


TLS_VHOST = "<VirtualHost *:443>\n  SSLEngine on\n  SSLProtocol all\n</VirtualHost>\n"


def test_summary_counts_manual_records_by_verdict():
    # 7.4 FAIL (TLSv1 enabled), 7.6 and 7.7 PASS (defaults off), 7.9 null;
    # the waived 7.7 counts as WAIVED, not by its verdict.
    waivers = [{"7.7": {"justification": "x"}}]

    report = evaluate(
        _bundle(TLS_VHOST), only("7.9", "7.4", "7.6", "7.7"), waivers, RUN
    )

    summary = report["summary"]
    assert summary["status"]["MANUAL"] == 3
    assert summary["manual_verdict"] == {"PASS": 1, "FAIL": 1, "null": 1}


def test_host_without_instances_gets_one_na_record():
    bundle = _bundle("") | {"instances": []}

    report = evaluate(bundle, {}, [], RUN)

    [record] = report["records"]
    assert record["status"] == "NA"
    assert record["host"] == "web1"
    assert record["instance"] is None
    assert report["summary"]["status"]["NA"] == 1


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_default_config_fails(platform):
    record = _record(evaluate(collected(platform), {}, [], RUN), "8.1")

    assert record["status"] == "FAIL"
    assert record["evidence"] == {"ServerTokens": None, "default": "Full"}


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_with_server_tokens_prod_passes(platform):
    bundle = copy.deepcopy(collected(platform))
    welcome = bundle["instances"][0]["files"]["/etc/httpd/conf.d/welcome.conf"]
    # RHEL 8's welcome.conf has no trailing newline.
    welcome["content"] += "\nServerTokens Prod\n"

    record = _record(evaluate(bundle, {}, [], RUN), "8.1")

    assert record["status"] == "PASS"
    assert record["evidence"]["file"] == "/etc/httpd/conf.d/welcome.conf"


SECTIONS_8_TO_10 = (
    "8.1",
    "8.2",
    "8.3",
    "8.4",
    "9.1",
    "9.2",
    "9.3",
    "9.4",
    "9.5",
    "9.6",
    "10.1",
    "10.2",
    "10.3",
    "10.4",
)


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_default_config_sections_8_to_10(platform):
    report = evaluate(collected(platform), only(*SECTIONS_8_TO_10), [], RUN)

    statuses = {r["control_id"]: r["status"] for r in report["records"]}
    assert statuses == {
        "8.1": "FAIL",  # ServerTokens default Full
        "8.2": "PASS",
        "8.3": "MANUAL",
        "8.4": "PASS",
        "9.1": "FAIL",  # Timeout default 60
        "9.2": "PASS",
        "9.3": "PASS",
        "9.4": "PASS",
        "9.5": "MANUAL",
        "9.6": "MANUAL",
        "10.1": "FAIL",  # request limits not set
        "10.2": "FAIL",
        "10.3": "FAIL",
        "10.4": "FAIL",
    }


@pytest.mark.parametrize("platform", PLATFORMS)
def test_report_carries_no_raw_config_content(platform):
    report = evaluate(collected(platform, instance=None), {}, [], RUN)

    assert "ServerRoot" not in json.dumps(report)


def test_apostrophe_inside_a_word_is_not_a_quote():
    config = "ErrorDocument 403 Don't\nServerTokens Prod\n"

    record = _record(evaluate(_bundle(config), {}, [], RUN), "8.1")

    assert record["status"] == "PASS"


def test_unsupported_bundle_schema_version_is_rejected():
    bundle = _bundle("ServerTokens Prod\n") | {"schema_version": 2}

    with pytest.raises(ValueError, match="schema_version 2"):
        evaluate(bundle, {}, [], RUN)


WAIVER = {"justification": "Banner required by vendor", "expiration_date": "2027-06-30"}


def test_waived_control_reports_waived_with_justification_and_expiration():
    report = evaluate(_bundle("ServerTokens Full\n"), {}, [{"8.1": WAIVER}], RUN)

    record = _record(report, "8.1")
    assert record["status"] == "WAIVED"
    assert record["waiver"] == {
        "justification": "Banner required by vendor",
        "expiration_date": "2027-06-30",
        "run": True,
    }


def test_waiver_with_run_true_keeps_the_real_check_evidence():
    report = evaluate(_bundle("ServerTokens Full\n"), {}, [{"8.1": WAIVER}], RUN)

    record = _record(report, "8.1")
    assert record["evidence"] == {"ServerTokens": "Full", "file": CONF, "line": 1}
    assert "Full" in record["message"]


def test_waiver_with_run_false_skips_the_check():
    waiver = WAIVER | {"run": False}

    report = evaluate(_bundle("ServerTokens Full\n"), {}, [{"8.1": waiver}], RUN)

    record = _record(report, "8.1")
    assert record["status"] == "WAIVED"
    assert record["evidence"] is None
    assert record["message"] == "Waived; check not run"
    assert record["waiver"]["run"] is False


@pytest.mark.parametrize("expiration", ["2026-11-30", datetime.date(2026, 11, 30)])
def test_expired_waiver_is_ignored(expiration):
    waiver = WAIVER | {"expiration_date": expiration, "run": False}

    report = evaluate(_bundle("ServerTokens Full\n"), {}, [{"8.1": waiver}], RUN)

    record = _record(report, "8.1")
    assert record["status"] == "FAIL"
    assert record["waiver"] is None


@pytest.mark.parametrize("expiration", ["2026-12-01", datetime.date(2026, 12, 1)])
def test_waiver_holds_through_its_expiration_date(expiration):
    waiver = WAIVER | {"expiration_date": expiration}

    report = evaluate(_bundle("ServerTokens Full\n"), {}, [{"8.1": waiver}], RUN)

    record = _record(report, "8.1")
    assert record["status"] == "WAIVED"
    assert record["waiver"]["expiration_date"] == "2026-12-01"


def test_waiver_without_expiration_never_expires():
    waiver = {"justification": "Accepted risk"}

    report = evaluate(_bundle("ServerTokens Full\n"), {}, [{"8.1": waiver}], RUN)

    record = _record(report, "8.1")
    assert record["status"] == "WAIVED"
    assert record["waiver"]["expiration_date"] is None


def _two_instances():
    bundle = _bundle("ServerTokens Full\n")
    second = bundle["instances"][0] | {"name": "httpd-b.service"}
    bundle["instances"].append(second)
    return bundle


def test_instance_suffix_scopes_waiver_to_that_instance():
    waivers = [{"8.1@httpd-b.service": WAIVER}]

    report = evaluate(_two_instances(), {}, waivers, RUN)

    statuses = {r["instance"]: r["status"] for r in _records(report, "8.1")}
    assert statuses == {"httpd.service": "FAIL", "httpd-b.service": "WAIVED"}


def test_instance_waiver_takes_precedence_over_host_wide():
    scoped = {"justification": "Instance B only", "run": False}
    # Host-wide in a later file still loses to the instance-scoped one.
    waivers = [{"8.1@httpd-b.service": scoped}, {"8.1": WAIVER}]

    report = evaluate(_two_instances(), {}, waivers, RUN)

    justifications = {
        r["instance"]: r["waiver"]["justification"] for r in _records(report, "8.1")
    }
    assert justifications == {
        "httpd.service": "Banner required by vendor",
        "httpd-b.service": "Instance B only",
    }


RENEWED = {"justification": "Renewed", "expiration_date": "2028-01-31"}
EXPIRED = WAIVER | {"expiration_date": "2026-01-31"}


def test_expired_instance_waiver_falls_back_to_host_wide():
    waivers = [{"8.1@httpd.service": EXPIRED, "8.1": RENEWED}]

    record = _record(evaluate(_bundle("Listen 80\n"), {}, waivers, RUN), "8.1")

    assert record["waiver"]["justification"] == "Renewed"


@pytest.mark.parametrize(
    ("files", "status"),
    [
        ([{"8.1": EXPIRED}, {"8.1": RENEWED}], "WAIVED"),
        ([{"8.1": RENEWED}, {"8.1": EXPIRED}], "FAIL"),
    ],
)
def test_later_waiver_file_overrides_earlier(files, status):
    record = _record(evaluate(_bundle("Listen 80\n"), {}, files, RUN), "8.1")

    assert record["status"] == status


def test_unquoted_numeric_waiver_key_is_rejected():
    # YAML reads `2.10:` as the float 2.1, which would waive the wrong control.
    with pytest.raises(ValueError, match="quote"):
        evaluate(_bundle("Listen 80\n"), {}, [{2.10: WAIVER}], RUN)


@pytest.mark.parametrize(
    "entry",
    [
        None,
        "Accepted",
        {"justification": "x", "expiration_date": "next year"},
        {"justification": "x", "run": "false"},
    ],
)
def test_malformed_waiver_is_rejected_naming_its_key(entry):
    # Checked up front, even for controls no instance reaches.
    with pytest.raises(ValueError, match="9.9@other"):
        evaluate(_bundle("Listen 80\n"), {}, [{"9.9@other": entry}], RUN)


def test_summary_counts_waived():
    waivers = [{"8.1@httpd.service": WAIVER}]

    report = evaluate(_two_instances(), only("8.1"), waivers, RUN)

    none = {"PASS": 0, "FAIL": 0, "MANUAL": 0, "NA": 0, "ERROR": 0, "WAIVED": 0}
    assert report["summary"] == {
        "status": none | {"FAIL": 1, "WAIVED": 1},
        "level": {"1": none | {"FAIL": 1, "WAIVED": 1}, "2": none},
        "manual_verdict": {"PASS": 0, "FAIL": 0, "null": 0},
        "out_of_spec_reasons": [],
    }


@pytest.mark.parametrize(
    "config",
    ["", "FileETag None\n", "FileETag MTime Size\n", "FileETag -INode\n"],
)
def test_file_etag_without_inode_passes(config):
    report = evaluate(_bundle(config), {}, [], RUN)

    assert _record(report, "8.4")["status"] == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "FileETag All\n",
        "FileETag INode MTime\n",
        "FileETag +inode\n",
        "FileETag inode\nFileETag None\n",
    ],
)
def test_file_etag_with_inode_fails(config):
    record = _record(evaluate(_bundle(config), {}, [], RUN), "8.4")

    assert record["status"] == "FAIL"
    assert record["evidence"]["FileETag"][0]["line"] == 1


def test_file_etag_is_level_2_automated():
    record = _record(evaluate(_bundle(""), {}, [], RUN), "8.4")

    assert (record["level"], record["automated"]) == (2, True)


def _control_ids(report):
    return {r["control_id"] for r in report["records"]}


def _levels(report):
    return {r["level"] for r in report["records"]}


def test_level_1_profile_evaluates_only_level_1_controls():
    report = evaluate(_bundle(""), {"levels": [1]}, [], RUN)

    assert _levels(report) == {1}
    assert report["levels"] == [1]


def test_level_2_profile_evaluates_level_1_and_level_2_controls():
    report = evaluate(_bundle(""), {"levels": [1, 2]}, [], RUN)

    assert _levels(report) == {1, 2}
    assert report["levels"] == [1, 2]


def test_default_profile_is_level_2():
    report = evaluate(_bundle(""), {}, [], RUN)

    assert _levels(report) == {1, 2}
    assert report["levels"] == [1, 2]


def _sections(report):
    return {r["control_id"].split(".")[0] for r in report["records"]}


def test_section_toggled_off_has_no_records():
    report = evaluate(_bundle(""), {"section8": False}, [], RUN)

    assert "8" not in _sections(report)


def test_other_section_toggled_off_keeps_records():
    report = evaluate(_bundle(""), {"section9": False, "section8": True}, [], RUN)

    assert {"8.1", "8.4"} <= _control_ids(report)
    assert "9" not in _sections(report)


def test_control_toggled_off_has_no_record():
    report = evaluate(_bundle(""), {"rule_8_1": False}, [], RUN)

    assert "8.1" not in _control_ids(report)
    assert "8.4" in _control_ids(report)


@pytest.mark.parametrize(
    "config", ["", "ServerSignature Off\n", "serversignature off\n"]
)
def test_server_signature_off_passes(config):
    report = evaluate(_bundle(config), {}, [], RUN)

    assert _record(report, "8.2")["status"] == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "ServerSignature On\n",
        "ServerSignature EMail\n",
        # Scopes are flattened: a vhost turning it on fails.
        "ServerSignature Off\n<VirtualHost *:80>\nServerSignature On\n</VirtualHost>\n",
    ],
)
def test_server_signature_enabled_fails(config):
    record = _record(evaluate(_bundle(config), {}, [], RUN), "8.2")

    assert record["status"] == "FAIL"
    assert record["evidence"]["ServerSignature"][-1]["value"].lower() != "off"


@pytest.mark.parametrize("platform", PLATFORMS)
def test_icons_access_judged_fail_naming_it(platform):
    record = _record(evaluate(collected(platform), {}, [], RUN), "8.3")

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    autoindex = "/etc/httpd/conf.d/autoindex.conf"
    assert f"Alias /icons/ /usr/share/httpd/icons/ at {autoindex}:" in record["message"]
    alias, directory = record["evidence"]["icons_access"][:2]
    assert alias == {
        "directive": "Alias",
        "value": "/icons/ /usr/share/httpd/icons/",
        "file": autoindex,
        "line": alias["line"],
    }
    assert directory == {
        "directive": "<Directory",
        "value": "/usr/share/httpd/icons",
        "file": autoindex,
        "line": directory["line"],
        "denied": False,
    }


def test_container_granting_icons_access_judged_fail():
    report = evaluate(_bundle("<Location /icons>\n</Location>\n"), {}, [], RUN)

    record = _record(report, "8.3")
    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert f"<Location /icons> at {CONF}:1" in record["message"]


@pytest.mark.parametrize(
    "config",
    [
        "Alias /app /srv/app\n",
        "<Directory /usr/share/httpd/icons>\n  Require all denied\n</Directory>\n",
    ],
)
def test_no_icons_access_judged_pass(config):
    record = _record(evaluate(_bundle(config), {}, [], RUN), "8.3")

    assert (record["status"], record["verdict"]) == ("MANUAL", "PASS")


def test_icons_access_with_unreadable_config_not_judged():
    bundle = _bundle("Alias /icons/ /usr/share/httpd/icons/\n")
    bundle["instances"][0]["files"][CONF] = {"error": "Permission denied"}

    record = _record(evaluate(bundle, {}, [], RUN), "8.3")

    assert (record["status"], record["verdict"]) == ("ERROR", None)


@pytest.mark.parametrize(
    "config", ["Timeout 10\n", "Timeout 1\n", "TimeOut 5\n", "Timeout 10000ms\n"]
)
def test_timeout_within_limit_passes(config):
    report = evaluate(_bundle(config), {}, [], RUN)

    assert _record(report, "9.1")["status"] == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "",  # default 60
        "Timeout 11\n",
        "Timeout 0\n",
        "Timeout 10\n<VirtualHost *:80>\nTimeout 300\n</VirtualHost>\n",
    ],
)
def test_timeout_over_limit_fails(config):
    report = evaluate(_bundle(config), {}, [], RUN)

    assert _record(report, "9.1")["status"] == "FAIL"


def test_timeout_evidence_names_default_and_limit():
    record = _record(evaluate(_bundle(""), {}, [], RUN), "9.1")

    assert record["evidence"] == {"Timeout": [], "default": 60, "max": 10}


def test_timeout_limit_is_policy():
    report = evaluate(_bundle("Timeout 30\n"), {"timeout_max": 30}, [], RUN)

    assert _record(report, "9.1")["status"] == "PASS"


def test_unparseable_timeout_errors():
    record = _record(evaluate(_bundle("Timeout soon\n"), {}, [], RUN), "9.1")

    assert record["status"] == "ERROR"
    assert "soon" in record["message"]


@pytest.mark.parametrize("config", ["", "KeepAlive On\n", "keepalive on\n"])
def test_keepalive_enabled_passes(config):
    report = evaluate(_bundle(config), {}, [], RUN)

    assert _record(report, "9.2")["status"] == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "KeepAlive Off\n",
        "KeepAlive On\n<VirtualHost *:80>\nKeepAlive Off\n</VirtualHost>\n",
    ],
)
def test_keepalive_disabled_fails(config):
    record = _record(evaluate(_bundle(config), {}, [], RUN), "9.2")

    assert record["status"] == "FAIL"
    assert record["evidence"]["KeepAlive"][0]["value"] == "Off"


@pytest.mark.parametrize(
    "config",
    ["", "MaxKeepAliveRequests 100\n", "MaxKeepAliveRequests 500\n"],
)
def test_max_keepalive_requests_at_least_minimum_passes(config):
    report = evaluate(_bundle(config), {}, [], RUN)

    assert _record(report, "9.3")["status"] == "PASS"


def test_max_keepalive_requests_unlimited_passes():
    record = _record(evaluate(_bundle("MaxKeepAliveRequests 0\n"), {}, [], RUN), "9.3")

    assert record["status"] == "PASS"
    assert "unlimited" in record["message"]


@pytest.mark.parametrize(
    ("config", "policy"),
    [
        ("MaxKeepAliveRequests 99\n", {}),
        ("MaxKeepAliveRequests 100\n", {"max_keepalive_requests_min": 200}),
    ],
)
def test_max_keepalive_requests_below_minimum_fails(config, policy):
    report = evaluate(_bundle(config), policy, [], RUN)

    assert _record(report, "9.3")["status"] == "FAIL"


@pytest.mark.parametrize(
    "config",
    ["", "KeepAliveTimeout 15\n", "KeepAliveTimeout 15000ms\n"],
)
def test_keepalive_timeout_within_limit_passes(config):
    report = evaluate(_bundle(config), {}, [], RUN)

    assert _record(report, "9.4")["status"] == "PASS"


@pytest.mark.parametrize(
    ("config", "policy"),
    [
        ("KeepAliveTimeout 16\n", {}),
        ("KeepAliveTimeout 15001ms\n", {}),
        ("", {"keepalive_timeout_max": 4}),  # default 5
    ],
)
def test_keepalive_timeout_over_limit_fails(config, policy):
    report = evaluate(_bundle(config), policy, [], RUN)

    assert _record(report, "9.4")["status"] == "FAIL"


@pytest.mark.parametrize(("control_id", "limit"), [("9.5", 40), ("9.6", 20)])
def test_request_read_timeout_is_manual_with_module_and_directives(control_id, limit):
    bundle = copy.deepcopy(collected("rhel10"))
    conf = bundle["instances"][0]["files"][CONF]
    conf["content"] += "RequestReadTimeout header=20-40,MinRate=500 body=20\n"
    line = conf["content"].count("\n")

    record = _record(evaluate(bundle, {}, [], RUN), control_id)

    assert record["status"] == "MANUAL"
    assert record["evidence"] == {
        "RequestReadTimeout": [
            {"value": "header=20-40,MinRate=500 body=20", "file": CONF, "line": line}
        ],
        "reqtimeout_module": True,
        "max": limit,
    }


def _with_modules(bundle, *names):
    stdout = "Loaded Modules:\n" + "".join(f" {n} (static)\n" for n in names)
    bundle["instances"][0]["commands"]["modules"] = {
        "rc": 0,
        "stdout": stdout,
        "stderr": "",
    }
    return bundle


@pytest.mark.parametrize("control_id", ["9.5", "9.6"])
def test_request_read_timeout_sees_compiled_in_module(control_id):
    # Compiled in: no LoadModule, listed by httpd -M.
    bundle = _with_modules(_bundle(""), "core_module", "reqtimeout_module")

    record = _record(evaluate(bundle, {}, [], RUN), control_id)

    assert record["status"] == "MANUAL"
    assert record["evidence"]["reqtimeout_module"] is True
    assert "mod_reqtimeout is loaded" in record["message"]


@pytest.mark.parametrize("control_id", ["9.5", "9.6"])
def test_request_read_timeout_evidence_shows_module_not_loaded(control_id):
    # A LoadModule httpd never applies doesn't load the module.
    bundle = _with_modules(
        _bundle(
            "<IfModule !core_module>\nLoadModule reqtimeout_module m.so\n</IfModule>\n"
        ),
        "core_module",
    )

    record = _record(evaluate(bundle, {}, [], RUN), control_id)

    assert record["status"] == "MANUAL"
    assert record["evidence"]["reqtimeout_module"] is False
    assert "mod_reqtimeout is not loaded" in record["message"]


def test_request_read_timeout_limits_are_policy():
    policy = {"request_header_timeout_max": 30, "request_body_timeout_max": 10}

    report = evaluate(_with_modules(_bundle(""), "core_module"), policy, [], RUN)

    assert _record(report, "9.5")["evidence"]["max"] == 30
    assert _record(report, "9.6")["evidence"]["max"] == 10


REQUEST_LIMITS = [
    ("10.1", "LimitRequestLine", 8190),
    ("10.2", "LimitRequestFields", 100),
    ("10.3", "LimitRequestFieldSize", 8190),
    ("10.4", "LimitRequestBody", 102400),
]


@pytest.mark.parametrize(("control_id", "name", "limit"), REQUEST_LIMITS)
@pytest.mark.parametrize("offset", [0, -1])
def test_request_limit_within_limit_passes(control_id, name, limit, offset):
    report = evaluate(_bundle(f"{name} {limit + offset}\n"), {}, [], RUN)

    assert _record(report, control_id)["status"] == "PASS"


@pytest.mark.parametrize(("control_id", "name", "limit"), REQUEST_LIMITS)
def test_request_limit_over_limit_fails(control_id, name, limit):
    config = f"{name} {limit}\n<VirtualHost *:80>\n{name} {limit + 1}\n</VirtualHost>\n"

    record = _record(evaluate(_bundle(config), {}, [], RUN), control_id)

    assert record["status"] == "FAIL"
    assert record["evidence"][name] == [
        {"value": str(limit + 1), "file": CONF, "line": 3}
    ]


@pytest.mark.parametrize(("control_id", "name", "limit"), REQUEST_LIMITS)
def test_request_limit_not_set_fails(control_id, name, limit):
    # CIS audit requires the directive in the configuration, whatever the default.
    record = _record(evaluate(_bundle(""), {}, [], RUN), control_id)

    assert record["status"] == "FAIL"
    assert "not set" in record["message"]


@pytest.mark.parametrize("control_id", ["10.1", "10.2", "10.4"])
def test_request_limit_zero_fails(control_id):
    name = {c: n for c, n, _ in REQUEST_LIMITS}[control_id]

    report = evaluate(_bundle(f"{name} 0\n"), {}, [], RUN)

    assert _record(report, control_id)["status"] == "FAIL"


@pytest.mark.parametrize(
    ("value", "status"),
    [
        ("100K", "PASS"),  # 102400 bytes
        ("100k", "PASS"),
        ("102400B", "PASS"),
        ("102400b", "PASS"),
        ("101K", "FAIL"),
        ("1M", "FAIL"),
        ("1m", "FAIL"),
        ("1G", "FAIL"),
        ("1g", "FAIL"),
        ("0K", "FAIL"),
    ],
)
def test_request_body_limit_size_suffix_is_judged_in_bytes(value, status):
    # httpd 2.4.72+ reads LimitRequestBody with a b/k/m/g suffix (1024-based).
    bundle = _bundle(f"LimitRequestBody {value}\n")
    bundle["instances"][0]["product_version"] = "2.4.72"

    report = evaluate(bundle, {}, [], RUN)

    assert _record(report, "10.4")["status"] == status


@pytest.mark.parametrize("version", ["2.4.71", "2.4.62", "2.4.37", None])
def test_request_body_limit_size_suffix_before_2_4_72_is_an_error(version):
    # Up to 2.4.71 httpd refuses any trailing text ("LimitRequestBody
    # requires a non-negative integer."); unknown version: not assumed.
    bundle = _bundle("LimitRequestBody 100K\nLimitRequestBody 102400\n")
    bundle["instances"][0]["product_version"] = version

    record = _record(evaluate(bundle, {}, [], RUN), "10.4")

    assert record["status"] == "ERROR"
    assert "100K" in record["message"]


def test_request_body_limit_plain_integer_is_judged_on_any_version():
    bundle = _bundle("LimitRequestBody 102400\n")
    bundle["instances"][0]["product_version"] = None

    assert _record(evaluate(bundle, {}, [], RUN), "10.4")["status"] == "PASS"


@pytest.mark.parametrize(
    ("version", "default"),
    [
        ("2.4.37", 0),
        ("2.4.53", 0),  # unlimited up to 2.4.53
        ("2.4.54", 1073741824),  # 1 GiB from 2.4.54 (httpd CHANGES)
        ("2.4.62", 1073741824),
    ],
)
def test_request_body_default_follows_instance_version(version, default):
    bundle = _bundle("LimitRequestBody 102400\n")
    bundle["instances"][0]["product_version"] = version

    record = _record(evaluate(bundle, {}, [], RUN), "10.4")

    assert record["evidence"]["default"] == default


def test_request_body_default_unknown_without_instance_version():
    bundle = _bundle("")
    bundle["instances"][0]["product_version"] = None

    record = _record(evaluate(bundle, {}, [], RUN), "10.4")

    assert record["status"] == "FAIL"
    assert record["evidence"]["default"] is None
    assert "not set" in record["message"]


def test_report_filter_coerces_extra_var_strings():
    # `-e httpd_cis_audit_timeout_max=30` arrives as a string.
    policy = {"timeout_max": "30", "rule_9_1": "true", "section8": "false"}

    report = httpd_report(_bundle("Timeout 30\n"), policy, [], RUN)

    assert _record(report, "9.1")["status"] == "PASS"
    assert "8" not in _sections(report)


def test_policy_var_names_keep_profile_toggles_and_thresholds():
    names = [
        "httpd_cis_audit_levels",
        "httpd_cis_audit_section8",
        "httpd_cis_audit_rule_9_1",
        "httpd_cis_audit_timeout_max",
        "httpd_cis_audit_report",
        "httpd_cis_audit_bundle",
        "httpd_cis_audit_site_max",
    ]

    assert httpd_policy_var_names(names) == [
        "httpd_cis_audit_levels",
        "httpd_cis_audit_section8",
        "httpd_cis_audit_rule_9_1",
        "httpd_cis_audit_timeout_max",
    ]


def test_report_filter_ignores_unknown_threshold_like_vars():
    policy = {"site_max": "not a number"}

    report = httpd_report(_bundle(""), policy, [], RUN)

    assert _record(report, "9.1")["status"] == "FAIL"


@pytest.mark.parametrize(
    ("control_id", "config"),
    [
        ("9.3", "MaxKeepAliveRequests many\n"),
        ("9.4", "KeepAliveTimeout 5s\n"),
        ("10.1", "LimitRequestLine big\n"),
        ("10.2", "LimitRequestFields 1e2\n"),
        ("10.3", "LimitRequestFieldSize x\n"),
        ("10.4", "LimitRequestBody 100T\n"),  # unknown suffix
        ("10.4", "LimitRequestBody 100KB\n"),
        ("10.4", "LimitRequestBody K\n"),
    ],
)
def test_unparseable_numeric_value_errors(control_id, config):
    record = _record(evaluate(_bundle(config), {}, [], RUN), control_id)

    assert record["status"] == "ERROR"
    assert config.split()[1] in record["message"]


@pytest.mark.parametrize(
    ("control_id", "policy_key"),
    [
        ("10.1", "limit_request_line_max"),
        ("10.2", "limit_request_fields_max"),
        ("10.3", "limit_request_field_size_max"),
        ("10.4", "limit_request_body_max"),
    ],
)
def test_request_limits_are_policy(control_id, policy_key):
    name = {c: n for c, n, _ in REQUEST_LIMITS}[control_id]

    report = evaluate(_bundle(f"{name} 50\n"), {policy_key: 49}, [], RUN)

    assert _record(report, control_id)["status"] == "FAIL"


def test_host_without_instances_says_no_instances_discovered():
    bundle = _bundle("") | {"instances": []}

    [record] = evaluate(bundle, {}, [], RUN)["records"]

    assert record["message"] == "No instances discovered"


PRE = "/etc/httpd/pre.conf"
POST = "/etc/httpd/post.conf"


def _command_line_includes(pre, main, post):
    """Dump for `-C 'Include pre.conf'` and `-c 'Include post.conf'` args."""
    bundle = _bundle(main)
    instance = bundle["instances"][0]
    instance["commands"]["dump_includes"]["stdout"] = (
        "Included configuration files:\n"
        f"    (2) {PRE}\n"
        f"  (3) {CONF}\n"
        f"    (2) {INCLUDED}\n"
        f"    (1) {POST}\n"
    )
    instance["files"] |= {
        PRE: {"content": pre},
        INCLUDED: {"content": ""},
        POST: {"content": post},
    }
    return bundle


@pytest.mark.parametrize(
    ("pre", "main", "post", "status"),
    [
        ("ServerTokens Prod\n", "Listen 80\nInclude x\n", "", "PASS"),
        ("ServerTokens Prod\n", "Listen 80\nInclude x\nServerTokens OS\n", "", "FAIL"),
        ("", "ServerTokens OS\nInclude x\n", "ServerTokens Prod\n", "PASS"),
    ],
)
def test_command_line_includes_keep_effective_order(pre, main, post, status):
    report = evaluate(_command_line_includes(pre, main, post), {}, [], RUN)

    assert _record(report, "8.1")["status"] == status


def test_unreadable_file_is_error_for_insufficient_privilege():
    bundle = _bundle("Include conf.d/*.conf\n", "ServerTokens Prod\n")
    bundle["instances"][0]["files"][INCLUDED] = {
        "error": f"file is not readable: {INCLUDED}"
    }

    record = _record(evaluate(bundle, {}, [], RUN), "8.1")

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


def test_denied_dump_is_error_for_insufficient_privilege():
    bundle = _bundle("ServerTokens Prod\n")
    bundle["instances"][0]["commands"]["dump_includes"] = {
        "rc": 1,
        "stdout": "",
        "stderr": f"httpd: could not open document config file {CONF}: "
        "(13)Permission denied",
    }

    record = _record(evaluate(bundle, {}, [], RUN), "8.1")

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


def _access_log(report):
    """First access log of the main server (6.3 evidence)."""
    [context, *_] = _record(report, "6.3")["evidence"]["contexts"]
    return context["logs"][0]


def test_secret_named_directive_value_never_appears_in_the_report():
    config = (
        "AuthLDAPBindPassword hunter2\n"
        'CustomLog "|/usr/local/bin/ship --password hunter2" combined\n'
    )

    report = evaluate(_bundle(config), only("6.3"), [], RUN)

    assert "hunter2" not in json.dumps(report)
    assert _access_log(report)["target"] == "|/usr/local/bin/ship --password ***"


def test_url_credentials_are_masked_and_the_rest_of_the_url_kept():
    config = (
        'CustomLog "|/usr/bin/curl -T - https://alice:s3cret@logs.example.com/up"'
        " combined\n"
    )

    report = evaluate(_bundle(config), only("6.3"), [], RUN)

    assert "s3cret" not in json.dumps(report)
    assert (
        _access_log(report)["target"]
        == "|/usr/bin/curl -T - https://***@logs.example.com/up"
    )


@pytest.mark.parametrize(
    "extra",
    [
        "",
        # ProxyPass is named like a secret but maps URLs.
        "ProxyPass / http://backend.example.com/\n",
        # A user without a password is no secret.
        "ProxyPass /app http://alice@backend.example.com/app\n",
    ],
)
def test_non_secret_evidence_is_unchanged(extra):
    config = f'{extra}CustomLog "logs/access_log" "%h %l %u %t \\"%r\\" %>s %b"\n'

    report = evaluate(_bundle(config), only("6.3"), [], RUN)

    assert "***" not in json.dumps(report)
    assert _access_log(report)["target"] == "logs/access_log"


def _vetted(bundle, refused):
    [instance] = bundle["instances"]
    owner = "root" if refused is None else "alice"
    binary = {"path": "/srv/httpd", "owner": owner, "group": owner, "mode": "0755"}
    directory = {"path": "/srv", "owner": "root", "group": "root", "mode": "0755"}
    instance["binary_trust"] = {
        "binary": binary,
        "directories": [directory],
        "refused": refused,
    }
    return bundle


@pytest.mark.parametrize("platform", PLATFORMS)
def test_refused_binary_makes_every_control_error_naming_it(platform):
    refused = "/srv/httpd is owned by alice, not root"
    bundle = _vetted(copy.deepcopy(collected(platform)), refused)

    report = evaluate(bundle, {}, [], RUN)

    assert {r["status"] for r in report["records"]} == {"ERROR"}
    assert {r["message"] for r in report["records"]} == {
        f"Server binary not run: {refused}"
    }


def test_trusted_binary_is_audited():
    bundle = _vetted(_bundle("ServerTokens Prod\n"), None)

    assert _record(evaluate(bundle, {}, [], RUN), "8.1")["status"] == "PASS"
