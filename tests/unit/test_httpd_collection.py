"""Collection filters: registered task results in, evidence bundle out."""

from ansible_collections.local.cis_audit.plugins.filter.httpd_cis_audit import (
    httpd_audit_targets,
    httpd_cgi_evidence,
    httpd_host_commands,
    httpd_logging_evidence,
    httpd_package_evidence,
    httpd_permission_evidence,
    httpd_process_evidence,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    evaluate,
)
from test_httpd_section3 import RUN, RUN_CFG, _bundle, _failed, _ok

SECTION3 = ["passwd", "group", "shadow", "workers", "startup"]
SECTION3 += ["owners", "writable", "dirs"]
# What collection holds before the section 3 commands run.
RHEL = _bundle(login_defs=None, **dict.fromkeys(SECTION3))["instances"][0]
del RHEL["account"]


def test_service_account_derived_from_run_settings():
    targets = httpd_audit_targets(RHEL, "", "")

    assert targets["account"] == {"user": "apache", "group": "apache"}


def test_service_account_overrides_win():
    targets = httpd_audit_targets(RHEL, "webadm", "webadm")

    assert targets["account"] == {"user": "webadm", "group": "webadm"}
    assert targets["user_key"] == "webadm"


def test_numeric_user_is_looked_up_by_id():
    run_cfg = RUN_CFG.replace('name="apache" id=48', 'name="#48" id=48')
    instance = _bundle(run_cfg=_ok(run_cfg))["instances"][0]

    targets = httpd_audit_targets(instance, "", "")

    assert (targets["account"]["user"], targets["user_key"]) == ("#48", "48")


def test_unresolved_run_settings_leave_account_to_overrides():
    instance = _bundle(run_cfg=_failed("AH00526: Syntax error"))["instances"][0]

    assert httpd_audit_targets(instance, "", "")["account"] == {
        "user": None,
        "group": None,
    }
    assert httpd_audit_targets(instance, "apache", "apache")["server_root"] is None


def test_paths_to_list_come_from_run_settings_and_config():
    instance = _bundle("CoreDumpDirectory /var/core\n")["instances"][0]

    targets = httpd_audit_targets(instance, "", "")

    assert targets["server_root"] == "/etc/httpd"
    assert targets["writable_roots"] == ["/etc/httpd", "/var/www/html"]
    assert targets["runtime_directories"] == ["/var/core", "/etc/httpd/run"]


def _result(stdout, item=None, rc=0):
    result = {"cmd": ["x"], "rc": rc, "stdout": stdout, "stderr": ""}
    return result | ({"item": item} if item else {})


SKIPPED = {"skipped": True, "changed": False}


def _evidence(shadow):
    targets = httpd_audit_targets(RHEL, "", "")
    getent = {
        "results": [
            _result("apache:x:48:48::/:/sbin/nologin", {"db": "passwd"}),
            _result("apache:x:48:", {"db": "group"}),
            _result(shadow, {"db": "shadow"}),
        ]
    }
    login_defs = {"content": "VUlEX01JTiAxMDAwCg=="}  # "UID_MIN 1000\n"
    return httpd_permission_evidence(
        RHEL,
        targets,
        getent,
        SKIPPED,
        _result(""),
        _result(""),
        SKIPPED,
        login_defs,
        SKIPPED,
    )


def test_password_hash_never_reaches_the_bundle():
    evidence = _evidence("apache:!$6$salt$hash:20788::::::")

    assert "hash" not in str(evidence)
    assert evidence["commands"]["shadow"]["stdout"].startswith("apache:!REDACTED:")


def test_permission_evidence_feeds_the_evaluator():
    evidence = _evidence("apache:!!:20788::::::")

    assert evidence["account"] == {"user": "apache", "group": "apache"}
    assert evidence["commands"]["passwd"]["stdout"].startswith("apache:x:48")
    assert "workers" not in evidence["commands"]  # skipped: not running
    assert evidence["files"]["/etc/login.defs"] == {"content": "UID_MIN 1000\n"}


def test_startup_user_reaches_the_evaluator():
    targets = httpd_audit_targets(RHEL, "", "")
    stat = _result("webadm\twebadm\t700\td\ttmpfs\t/etc/httpd/run\n")
    startup = _result("webadm                 webadm\n")
    args = (RHEL, targets, {"results": []}, SKIPPED, SKIPPED, SKIPPED, stat, {})

    evidence = httpd_permission_evidence(*args, startup)

    report = evaluate({**_bundle(), "instances": [evidence]}, {}, [], RUN)
    [record] = [r for r in report["records"] if r["control_id"] == "3.9"]
    assert record["verdict"] == "PASS"
    assert "startup" not in httpd_permission_evidence(*args, SKIPPED)["commands"]


def test_runtime_directory_filesystem_type_reaches_the_evaluator():
    targets = httpd_audit_targets(RHEL, "", "")
    stat = _result("root\troot\t700\td\tnfs4\t/etc/httpd/run\n")
    getent = {"results": []}

    evidence = httpd_permission_evidence(
        RHEL, targets, getent, SKIPPED, SKIPPED, SKIPPED, stat, {"content": ""}, SKIPPED
    )

    report = evaluate({**_bundle(), "instances": [evidence]}, {}, [], RUN)
    [record] = [r for r in report["records"] if r["control_id"] == "3.9"]
    assert record["evidence"]["directory"]["fstype"] == "nfs4"


def test_failed_runtime_directory_stat_errors():
    targets = httpd_audit_targets(RHEL, "", "")
    failed = _result("", rc=1) | {"stderr": "find: unknown predicate"}

    evidence = httpd_permission_evidence(
        RHEL, targets, {"results": []}, SKIPPED, SKIPPED, SKIPPED, failed, {}, SKIPPED
    )

    report = evaluate({**_bundle(), "instances": [evidence]}, {}, [], RUN)
    records = [r for r in report["records"] if r["control_id"] in ("3.8", "3.9")]
    assert {(r["status"], r["verdict"]) for r in records} == {
        ("MANUAL", "PASS"),  # no lock file: nothing to stat
        ("ERROR", None),
    }


def test_log_files_to_resolve_come_from_the_config():
    config = "CustomLog /srv/access_log combined\n<VirtualHost *:80>\n"
    config += "  ErrorLog syslog:local1\n  CustomLog |/bin/logger combined\n"
    config += "</VirtualHost>\n"
    instance = _bundle(config)["instances"][0]

    targets = httpd_audit_targets(instance, "", "")

    assert targets["log_files"] == ["/etc/httpd/logs/error_log", "/srv/access_log"]


def test_unreadable_config_leaves_no_log_files_to_resolve():
    instance = _bundle(run_cfg=_failed("AH00526: Syntax error"))["instances"][0]

    assert httpd_audit_targets(instance, "", "")["log_files"] == []


def test_cgi_directories_to_list_come_from_the_config():
    config = 'ScriptAlias /cgi-bin/ "/var/www/cgi-bin/"\n'
    config += 'ScriptAliasMatch ^/app(.*) "/srv/app/cgi$1"\n'
    config += "Script PUT /put/handler\n"
    instance = _bundle(config)["instances"][0]

    targets = httpd_audit_targets(instance, "", "")

    assert targets["script_directories"] == [
        "/var/www/cgi-bin",
        "/srv/app/cgi",
        "/var/www/html/put",  # under the DocumentRoot
    ]


def test_unreadable_config_leaves_no_cgi_directories_to_list():
    instance = _bundle(run_cfg=_failed("AH00526: Syntax error"))["instances"][0]

    assert httpd_audit_targets(instance, "", "")["script_directories"] == []


def test_cgi_evidence_adds_the_cgi_sample_listing():
    instance = _bundle()["instances"][0]
    found = _result("root\troot\t755\tf\t/var/www/cgi-bin/printenv\n")

    evidence = httpd_cgi_evidence(instance, found)

    assert evidence["commands"]["cgi_samples"]["stdout"].endswith("/printenv\n")
    assert "cgi_samples" not in httpd_cgi_evidence(instance, SKIPPED)["commands"]


def test_process_evidence_adds_the_instance_processes():
    instance = _bundle()["instances"][0]
    found = _result("   1366 system_u:system_r:httpd_t:s0 httpd\n")

    evidence = httpd_process_evidence(instance, found)

    assert evidence["commands"]["processes"]["stdout"].endswith(" httpd\n")
    assert "processes" not in httpd_process_evidence(instance, SKIPPED)["commands"]


def test_logging_evidence_adds_resolved_log_paths_and_logrotate_files():
    instance = _bundle("CustomLog /srv/access_log combined\n")["instances"][0]
    realpath = _result("/var/log/httpd/error_log\n/srv/access_log\n")
    realpath["cmd"] = [
        "realpath",
        "-m",
        "--",
        "/etc/httpd/logs/error_log",
        "/srv/access_log",
    ]
    conf = {"item": "/etc/logrotate.conf", "content": "d2Vla2x5Cg=="}  # "weekly\n"
    denied = {
        "item": "/etc/logrotate.d/httpd",
        "failed": True,
        "msg": "file is not readable",
    }

    evidence = httpd_logging_evidence(instance, realpath, {"results": [conf, denied]})

    assert evidence["commands"]["log_paths"]["argv"][-1] == "/srv/access_log"
    assert evidence["files"]["/etc/logrotate.conf"] == {"content": "weekly\n"}
    assert evidence["files"]["/etc/logrotate.d/httpd"] == {
        "error": "file is not readable"
    }


def test_package_evidence_adds_verification_and_signature():
    verify = _result("S.5....T.  c /etc/httpd/conf/httpd.conf\n", rc=1)
    signature = _result("RSA/SHA256, Wed Oct 21 2026, Key ID 199e2f91fd431d51\n")

    evidence = httpd_package_evidence(RHEL, verify, signature)

    assert evidence["commands"]["package_verify"]["rc"] == 1
    assert evidence["commands"]["package_signature"]["stdout"].endswith("1d51\n")
    assert evidence["commands"].items() >= RHEL["commands"].items()


def test_package_evidence_without_rpm_has_no_rc():
    missing = {"cmd": "rpm", "rc": 2, "failed": True, "msg": "[Errno 2] No such file"}

    evidence = httpd_package_evidence(RHEL, missing, missing)

    assert evidence["commands"]["package_verify"]["rc"] is None
    assert "Errno 2" in evidence["commands"]["package_signature"]["stderr"]


def _not_started(key, argv):
    # ansible.builtin.command when the program is missing: errno as rc, the
    # command shell-quoted as one string.
    return {
        "item": {"key": key, "argv": argv},
        "cmd": " ".join(argv),
        "rc": 2,
        "failed": True,
        "stdout": "",
        "stderr": "",
        "msg": f"[Errno 2] No such file or directory: b'{argv[0]}'",
    }


def test_host_commands_that_could_not_run_keep_argv_as_a_list():
    looped = {
        "results": [
            _not_started("sestatus", ["sestatus"]),
            _not_started("getsebool", ["getsebool", "-a"]),
        ]
    }

    commands = httpd_host_commands(looped)

    assert commands["sestatus"]["argv"] == ["sestatus"]
    assert commands["getsebool"] == {
        "argv": ["getsebool", "-a"],
        "rc": None,
        "stdout": "",
        "stderr": "[Errno 2] No such file or directory: b'getsebool'",
    }
