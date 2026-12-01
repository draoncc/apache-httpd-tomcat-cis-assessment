"""Collection filters: registered task results in, evidence bundle out."""

from ansible_collections.local.cis_audit.plugins.filter.httpd_cis_audit import (
    httpd_audit_targets,
    httpd_permission_evidence,
)
from test_httpd_section3 import RUN_CFG, _bundle, _failed, _ok

SECTION3 = ["passwd", "group", "shadow", "workers", "owners", "writable", "dirs"]
# What collection holds before the section 3 commands run.
ROCKY = _bundle(login_defs=None, **dict.fromkeys(SECTION3))["instances"][0]
del ROCKY["account"]


def test_service_account_derived_from_run_settings():
    targets = httpd_audit_targets(ROCKY, "", "")

    assert targets["account"] == {"user": "apache", "group": "apache"}


def test_service_account_overrides_win():
    targets = httpd_audit_targets(ROCKY, "www-data", "www-data")

    assert targets["account"] == {"user": "www-data", "group": "www-data"}
    assert targets["user_key"] == "www-data"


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
    targets = httpd_audit_targets(ROCKY, "", "")
    getent = {
        "results": [
            _result("apache:x:48:48::/:/sbin/nologin", {"db": "passwd"}),
            _result("apache:x:48:", {"db": "group"}),
            _result(shadow, {"db": "shadow"}),
        ]
    }
    login_defs = {"content": "VUlEX01JTiAxMDAwCg=="}  # "UID_MIN 1000\n"
    return httpd_permission_evidence(
        ROCKY, targets, getent, SKIPPED, _result(""), _result(""), SKIPPED, login_defs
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
