"""CIS HTTPD sections 1-2: planning and installation, loaded modules."""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    evaluate,
)
from collected import PLATFORMS, collected

RUN = {"run_id": "20261201T120000Z", "timestamp": "2026-12-01T12:00:00Z"}
CONF = "/etc/httpd/conf/httpd.conf"
MINIMAL = ("core_module", "so_module", "http_module", "log_config_module")
BINARY = "/usr/sbin/httpd"
SIGNATURE_FORMAT = "%{RSAHEADER:pgpsig}\\n"
# As `rpm -q --qf '%{RSAHEADER:pgpsig}'` prints it for UBI 10's httpd-core.
RH_SIGNATURE = "RSA/SHA256, Wed Oct 21 07:52:46 2026, Key ID 199e2f91fd431d51"


def _modules_output(modules):
    return "Loaded Modules:\n" + "".join(f" {m} (shared)\n" for m in modules)


def _bundle(modules=MINIMAL):
    return {
        "schema_version": 1,
        "host": {
            "name": "web1",
            "os_family": "RedHat",
            "distribution": "RedHat",
            "os_version": "10.1",
            "python_version": "3.12.11",
            "commands": {
                "enabled_services": {
                    "rc": 0,
                    "stdout": "httpd.service enabled disabled\n"
                    "sshd.service enabled enabled\n",
                    "stderr": "",
                }
            },
        },
        "instances": [
            {
                "name": "httpd.service",
                "unit": "httpd.service",
                "path": CONF,
                "binary": "/usr/sbin/httpd",
                "running": True,
                "product_version": "2.4.62",
                "commands": {
                    "version": {
                        "rc": 0,
                        "stdout": "Server version: Apache/2.4.62 (Red Hat Enterprise Linux)\n"
                        "Server built:   Oct 14 2026 00:00:00\n",
                        "stderr": "",
                    },
                    "package": {
                        "argv": ["rpm", "-qf", "/usr/sbin/httpd"],
                        "rc": 0,
                        "stdout": "httpd-2.4.62-4.el10.x86_64\n",
                        "stderr": "",
                    },
                    "package_verify": {
                        "argv": ["rpm", "-V", "-f", "/usr/sbin/httpd"],
                        "rc": 0,
                        "stdout": "",
                        "stderr": "",
                    },
                    "package_signature": {
                        "argv": ["rpm", "-q", "--qf", SIGNATURE_FORMAT, "-f", BINARY],
                        "rc": 0,
                        "stdout": f"{RH_SIGNATURE}\n",
                        "stderr": "",
                    },
                    "dump_includes": {
                        "rc": 0,
                        "stdout": f"Included configuration files:\n  (*) {CONF}\n",
                        "stderr": "",
                    },
                    "modules": {
                        "rc": 0,
                        "stdout": _modules_output(modules),
                        "stderr": "Syntax OK\n",
                    },
                },
                "files": {CONF: {"content": "Listen 80\n"}},
            }
        ],
    }


def _record(report, control_id):
    [record] = [r for r in report["records"] if r["control_id"] == control_id]
    return record


def test_log_config_loaded_passes():
    record = _record(evaluate(_bundle(), {}, [], RUN), "2.2")

    assert record["status"] == "PASS"


def test_log_config_not_loaded_fails():
    modules = [m for m in MINIMAL if m != "log_config_module"]

    record = _record(evaluate(_bundle(modules), {}, [], RUN), "2.2")

    assert record["status"] == "FAIL"
    assert "log_config_module" in record["message"]


# Per the CIS audit greps of `httpd -M`.
DISALLOWED = [
    ("2.3", "dav_module"),
    ("2.3", "dav_fs_module"),
    ("2.3", "dav_lock_module"),
    ("2.4", "status_module"),
    ("2.5", "autoindex_module"),
    ("2.6", "proxy_module"),
    ("2.6", "proxy_http_module"),
    ("2.6", "proxy_fcgi_module"),
    ("2.7", "userdir_module"),
    ("2.8", "info_module"),
    ("2.9", "auth_basic_module"),
    ("2.9", "auth_digest_module"),
]


@pytest.mark.parametrize("control_id", sorted({c for c, _ in DISALLOWED}))
def test_minimal_modules_pass_disabled_module_controls(control_id):
    record = _record(evaluate(_bundle(), {}, [], RUN), control_id)

    assert record["status"] == "PASS"


@pytest.mark.parametrize(("control_id", "module"), DISALLOWED)
def test_loaded_disallowed_module_fails(control_id, module):
    report = evaluate(_bundle([*MINIMAL, module]), {}, [], RUN)

    record = _record(report, control_id)
    assert record["status"] == "FAIL"
    assert record["evidence"]["disallowed"] == [module]
    assert module in record["message"]


@pytest.mark.parametrize(
    "module",
    # Neighbours of the disallowed names that the CIS greps don't match.
    ["authz_core_module", "authn_file_module", "lbmethod_byrequests_module"],
)
def test_unrelated_modules_pass_disabled_module_controls(module):
    report = evaluate(_bundle([*MINIMAL, module]), {}, [], RUN)

    statuses = {r["control_id"]: r["status"] for r in report["records"]}
    assert {statuses[c] for c, _ in DISALLOWED} == {"PASS"}


def test_allowed_module_passes_and_is_reported():
    policy = {"allowed_modules": ["proxy_module", "proxy_http_module"]}
    bundle = _bundle([*MINIMAL, "proxy_module", "proxy_http_module"])

    record = _record(evaluate(bundle, policy, [], RUN), "2.6")

    assert record["status"] == "PASS"
    assert record["evidence"]["allowed"] == ["proxy_module", "proxy_http_module"]


def test_required_modules_policy_overrides_default():
    policy = {"required_modules": ["log_config_module", "logio_module"]}

    record = _record(evaluate(_bundle(), policy, [], RUN), "2.2")

    assert record["status"] == "FAIL"
    assert record["evidence"]["missing"] == ["logio_module"]


def test_manual_controls_report_manual():
    report = evaluate(_bundle(), {}, [], RUN)

    for control_id in ("1.1", "1.2", "1.3", "2.1"):
        assert _record(report, control_id)["status"] == "MANUAL"


def test_enabled_services_are_evidence_for_multi_use_review():
    record = _record(evaluate(_bundle(), {}, [], RUN), "1.2")

    assert record["evidence"] == {"enabled_services": ["httpd.service", "sshd.service"]}


def test_multi_use_review_errors_without_enabled_services():
    bundle = _bundle()
    bundle["host"]["commands"]["enabled_services"] = {
        "rc": 1,
        "stdout": "",
        "stderr": "Failed to connect to bus",
    }

    record = _record(evaluate(bundle, {}, [], RUN), "1.2")

    assert record["status"] == "ERROR"
    assert "Failed to connect to bus" in record["message"]


def test_binary_origin_is_evidence_for_installation_review():
    record = _record(evaluate(_bundle(), {}, [], RUN), "1.3")

    assert record["evidence"] == {
        "binary": "/usr/sbin/httpd",
        "server_version": "Apache/2.4.62 (Red Hat Enterprise Linux)",
        "package_query": "rpm -qf /usr/sbin/httpd",
        "package": "httpd-2.4.62-4.el10.x86_64",
        "verify": [],
        "signing_keys": ["199e2f91fd431d51"],
        "trusted_signing_keys": [
            "199e2f91fd431d51",
            "f76f66c3d4082792",
            "5054e4a45a6340b3",
            "fcd355b305707a62",
        ],
        "unjudged": None,
    }


def _with(command, **result):
    bundle = _bundle()
    bundle["instances"][0]["commands"][command] |= result
    return bundle


def test_clean_package_signed_by_red_hat_judged_pass():
    record = _record(evaluate(_bundle(), {}, [], RUN), "1.3")

    assert (record["status"], record["verdict"]) == ("MANUAL", "PASS")
    assert "199e2f91fd431d51" in record["message"]


def test_changed_config_files_alone_judged_pass():
    bundle = _with(
        "package_verify", rc=1, stdout="S.5....T.  c /etc/httpd/conf/httpd.conf\n"
    )

    record = _record(evaluate(bundle, {}, [], RUN), "1.3")

    assert (record["status"], record["verdict"]) == ("MANUAL", "PASS")


@pytest.mark.parametrize(
    ("command", "result", "named"),
    [
        (
            "package_verify",
            {"rc": 1, "stdout": "S.5....T.    /usr/sbin/httpd\n"},
            "S.5....T.    /usr/sbin/httpd",
        ),
        (
            "package_verify",
            {"rc": 1, "stdout": "missing     /usr/lib64/httpd/modules/mod_ssl.so\n"},
            "mod_ssl.so",
        ),
        ("package_signature", {"stdout": "(none)\n"}, "not signed"),
        (
            "package_signature",
            {"stdout": "RSA/SHA256, Mon 01 Jan 2026, Key ID 0123456789abcdef\n"},
            "untrusted key 0123456789abcdef",
        ),
        (
            "package",
            {"rc": 1, "stdout": "file /usr/sbin/httpd is not owned by any package\n"},
            "not owned",
        ),
    ],
)
def test_modified_unsigned_or_unowned_binary_judged_fail(command, result, named):
    record = _record(evaluate(_with(command, **result), {}, [], RUN), "1.3")

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert named in record["message"]


def test_trusted_signing_keys_are_policy():
    policy = {"package_signing_keys_trusted": ["0123456789ABCDEF"]}

    report = evaluate(_bundle(), policy, [], RUN)

    record = _record(report, "1.3")
    assert record["verdict"] == "FAIL"
    assert "untrusted key 199e2f91fd431d51" in record["message"]
    bundle = _with("package_signature", stdout="Key ID 0123456789abcdef\n")
    assert _record(evaluate(bundle, policy, [], RUN), "1.3")["verdict"] == "PASS"


@pytest.mark.parametrize(
    ("command", "result", "reason"),
    [
        ("package_verify", None, "not collected"),
        ("package_signature", None, "not collected"),
        ("package_verify", {"rc": None, "stdout": "", "stderr": "[Errno 2]"}, "Errno"),
        ("package_verify", {"rc": 1, "stdout": "", "stderr": "rpmdb: error"}, "rpmdb"),
        ("package_verify", {"rc": 1, "stdout": "Unsatisfied dependencies\n"}, "rpm -V"),
        ("package_signature", {"stdout": "garbage\n"}, "garbage"),
        ("package_signature", {"stdout": ""}, "printed nothing"),
    ],
)
def test_unusable_package_evidence_leaves_binary_unjudged(command, result, reason):
    bundle = _bundle()
    commands = bundle["instances"][0]["commands"]
    if result is None:
        del commands[command]
    else:
        commands[command] |= result

    record = _record(evaluate(bundle, {}, [], RUN), "1.3")

    assert (record["status"], record["verdict"]) == ("MANUAL", None)
    assert "can't judge" in record["message"]
    assert reason in record["message"]


def test_binary_outside_any_package_is_evidence_not_error():
    bundle = _bundle()
    bundle["instances"][0]["commands"]["package"] |= {
        "rc": 1,
        "stdout": "file /usr/sbin/httpd is not owned by any package\n",
    }

    record = _record(evaluate(bundle, {}, [], RUN), "1.3")

    assert record["status"] == "MANUAL"
    assert record["evidence"]["package"] is None
    assert "not owned" in record["message"]


@pytest.mark.parametrize(
    ("command", "result"),
    [
        ("package", None),
        ("package", {"rc": 0}),
        ("package", {"rc": 2, "stdout": "", "stderr": "rpm: no such file"}),
        ("version", {"rc": 0, "stdout": "garbage\n", "stderr": ""}),
    ],
)
def test_installation_review_errors_without_usable_evidence(command, result):
    bundle = _bundle()
    commands = bundle["instances"][0]["commands"]
    if result is None:
        del commands[command]
    else:
        commands[command] = result

    record = _record(evaluate(bundle, {}, [], RUN), "1.3")

    assert record["status"] == "ERROR"


def test_blank_lines_in_enabled_services_are_ignored():
    bundle = _bundle()
    bundle["host"]["commands"]["enabled_services"]["stdout"] += "\n  \n"

    record = _record(evaluate(bundle, {}, [], RUN), "1.2")

    assert record["evidence"] == {"enabled_services": ["httpd.service", "sshd.service"]}


def test_loaded_auth_and_ldap_modules_are_evidence_for_auth_review():
    modules = [*MINIMAL, "authn_file_module", "authz_core_module", "ldap_module"]
    modules.append("authnz_ldap_module")

    record = _record(evaluate(_bundle(modules), {}, [], RUN), "2.1")

    assert record["evidence"] == {
        "auth": ["authn_file_module", "authz_core_module", "authnz_ldap_module"],
        "ldap": ["ldap_module", "authnz_ldap_module"],
    }


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_default_modules(platform):
    report = evaluate(collected(platform), {}, [], RUN)

    assert _record(report, "2.2")["status"] == "PASS"
    assert "dav_module" in _record(report, "2.3")["evidence"]["disallowed"]
    assert _record(report, "2.3")["status"] == "FAIL"
    assert _record(report, "1.3")["evidence"]["package"].startswith("httpd")
    assert _record(report, "1.3")["verdict"] == "PASS"
    assert "auth_basic_module" in _record(report, "2.1")["evidence"]["auth"]


@pytest.mark.parametrize(
    ("modules", "message"),
    [
        (None, "not collected"),
        ({"rc": 1, "stdout": "", "stderr": "AH00526: Syntax error"}, "AH00526"),
        ({"rc": 0, "stdout": "garbage\n", "stderr": ""}, "Loaded Modules"),
    ],
)
def test_module_control_errors_without_usable_module_list(modules, message):
    bundle = _bundle()
    commands = bundle["instances"][0]["commands"]
    if modules is None:
        del commands["modules"]
    else:
        commands["modules"] = modules

    record = _record(evaluate(bundle, {}, [], RUN), "2.2")

    assert record["status"] == "ERROR"
    assert message in record["message"]
