"""CIS HTTPD section 6: logging, monitoring and maintenance."""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    evaluate,
)
from collected import PLATFORMS, collected

RUN = {"run_id": "20261201T120000Z", "timestamp": "2026-12-01T12:00:00Z"}
CONF = "/etc/httpd/conf/httpd.conf"


def _ok(stdout):
    return {"rc": 0, "stdout": stdout, "stderr": ""}


def _modules(*names):
    return _ok("Loaded Modules:\n" + "".join(f" {n} (shared)\n" for n in names))


def _bundle(config, files=None, **commands):
    dump = f"Included configuration files:\n  (*) {CONF}\n"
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
                "commands": {"dump_includes": _ok(dump)} | commands,
                "files": {CONF: {"content": config}} | (files or {}),
            }
        ],
    }


def _record(config, control_id, files=None, **commands):
    report = evaluate(_bundle(config, files, **commands), {}, [], RUN)
    [record] = [r for r in report["records"] if r["control_id"] == control_id]
    return record


ERROR_LOG = 'ErrorLog "logs/error_log"\n'


@pytest.mark.parametrize(
    "loglevel", ["notice core:info", "info", "debug", "notice core:debug"]
)
def test_verbose_enough_log_level_passes(loglevel):
    assert _record(f"{ERROR_LOG}LogLevel {loglevel}\n", "6.1")["status"] == "PASS"


@pytest.mark.parametrize(
    "loglevel", ["warn", "notice", "info core:notice", "notice core:info ssl:warn"]
)
def test_too_quiet_log_level_fails(loglevel):
    assert _record(f"{ERROR_LOG}LogLevel {loglevel}\n", "6.1")["status"] == "FAIL"


COMPLIANT = f"{ERROR_LOG}LogLevel notice core:info\n"
RECOMMENDED = {"level": "notice", "modules": {"core": "info"}}


def _vhost(*lines):
    body = "".join(f"  {line}\n" for line in lines)
    return f"<VirtualHost *:80>\n  ServerName a.example\n{body}</VirtualHost>\n"


def test_virtual_host_inherits_the_server_log_settings():
    assert _record(COMPLIANT + _vhost(), "6.1")["status"] == "PASS"


def test_server_log_level_set_after_a_virtual_host_still_applies_to_it():
    config = ERROR_LOG + _vhost() + "LogLevel notice core:info\n"

    assert _record(config, "6.1")["status"] == "PASS"


@pytest.mark.parametrize(
    "lines",
    [("LogLevel warn",), ("LogLevel core:notice",), ("ErrorLog /dev/null",)],
)
def test_one_non_compliant_virtual_host_fails(lines):
    record = _record(COMPLIANT + _vhost(*lines), "6.1")

    assert record["status"] == "FAIL"
    assert record["message"].startswith("<VirtualHost *:80>:")


def test_virtual_host_can_be_compliant_on_a_quiet_server():
    record = _record(ERROR_LOG + _vhost("LogLevel info"), "6.1")

    assert record["status"] == "FAIL"
    assert record["message"].startswith("server:")
    assert "<VirtualHost" not in record["message"]


def test_quieter_log_level_in_a_directory_fails():
    config = COMPLIANT + "<Directory /var/www>\n  LogLevel warn\n</Directory>\n"

    record = _record(config, "6.1")

    assert record["status"] == "FAIL"
    assert record["message"].startswith("<Directory /var/www>:")


def test_evidence_lists_each_context_with_its_error_log():
    record = _record(COMPLIANT + _vhost("ErrorLog syslog:local1"), "6.1")

    assert [
        (c["context"], c["ErrorLog"].get("directive"), c["LogLevel"])
        for c in record["evidence"]["contexts"]
    ] == [
        ("server", "ErrorLog logs/error_log", RECOMMENDED),
        ("<VirtualHost *:80>", "ErrorLog syslog:local1", RECOMMENDED),
    ]


def test_default_error_log_and_level_apply_when_unset():
    record = _record("", "6.1")

    assert record["status"] == "FAIL"
    [server] = record["evidence"]["contexts"]
    assert server["ErrorLog"] == {"default": "logs/error_log"}
    assert server["LogLevel"] == {"level": "warn", "modules": {}}


def test_unknown_log_level_is_an_error():
    assert _record(f"{ERROR_LOG}LogLevel chatty\n", "6.1")["status"] == "ERROR"


def test_syslog_error_logging_is_reviewed_per_context():
    config = "ErrorLog syslog:local1\n" + _vhost("ErrorLog logs/a_error_log")

    record = _record(config, "6.2")

    assert record["status"] == "MANUAL"
    assert [
        (c["context"], c["ErrorLog"]["directive"], c["syslog"])
        for c in record["evidence"]["contexts"]
    ] == [
        ("server", "ErrorLog syslog:local1", True),
        ("<VirtualHost *:80>", "ErrorLog logs/a_error_log", False),
    ]
    assert "1 of 2" in record["message"]


def test_virtual_host_inherits_syslog_error_logging():
    record = _record("ErrorLog syslog:local1\n" + _vhost(), "6.2")

    assert [c["syslog"] for c in record["evidence"]["contexts"]] == [True, True]


COMBINED = (
    'LogFormat "%h %l %u %t \\"%r\\" %>s %b \\"%{Referer}i\\" \\"%{User-Agent}i\\""'
    " combined\n"
)
COMMON = 'LogFormat "%h %l %u %t \\"%r\\" %>s %b" common\n'


def _access_logs(config):
    record = _record(config, "6.3")
    assert record["status"] == "MANUAL"
    return [
        (c["context"], [(log["target"], log["missing"]) for log in c["logs"]])
        for c in record["evidence"]["contexts"]
    ]


def test_access_log_with_every_cis_token_misses_none():
    config = COMBINED + 'CustomLog "logs/access_log" combined\n'

    assert _access_logs(config) == [("server", [("logs/access_log", [])])]


def test_access_log_format_may_be_written_inline():
    config = 'CustomLog logs/access_log "%h %l %u %t %r %>s %b %{referer}i"\n'

    assert _access_logs(config) == [
        ("server", [("logs/access_log", ["%{User-agent}i"])])
    ]


def test_forwarded_for_header_stands_in_for_the_remote_host():
    fmt = '"%{X-Forwarded-For}i %l %u %t %r %>s %b %{Referer}i %{User-agent}i"'

    assert _access_logs(f"CustomLog logs/access_log {fmt}\n") == [
        ("server", [("logs/access_log", [])])
    ]


def test_common_log_format_misses_referer_and_user_agent():
    config = COMBINED + COMMON + "CustomLog logs/access_log common\n"

    assert _access_logs(config) == [
        ("server", [("logs/access_log", ["%{Referer}i", "%{User-agent}i"])])
    ]


def test_virtual_host_with_own_access_log_does_not_inherit_the_servers():
    config = COMBINED + COMMON + "CustomLog logs/access_log combined\n"
    config += _vhost("CustomLog logs/a_access_log common") + _vhost()

    assert _access_logs(config) == [
        ("server", [("logs/access_log", [])]),
        (
            "<VirtualHost *:80>",
            [("logs/a_access_log", ["%{Referer}i", "%{User-agent}i"])],
        ),
        ("<VirtualHost *:80>", [("logs/access_log", [])]),
    ]


def test_virtual_host_log_format_overrides_the_servers_nickname():
    config = COMBINED + "CustomLog logs/access_log combined\n"
    config += _vhost('LogFormat "%h" combined')

    assert _access_logs(config)[1] == (
        "<VirtualHost *:80>",
        [
            (
                "logs/access_log",
                ["%l", "%u", "%t", "%r", "%>s", "%b", "%{Referer}i", "%{User-agent}i"],
            )
        ],
    )


def test_no_access_log_is_listed_empty():
    assert _access_logs(COMBINED) == [("server", [])]


RUN_CFG = _ok('ServerRoot: "/etc/httpd"\nMain DocumentRoot: "/var/www/html"\n')
LOGROTATE_CONF = (
    "# rotate log files weekly\nweekly\nrotate 4\ninclude /etc/logrotate.d\n"
)
HTTPD_ROTATE = """\
/var/log/httpd/*log {
    missingok
    sharedscripts
    postrotate
        /bin/systemctl reload httpd.service > /dev/null 2>/dev/null || true
    endscript
}
"""
LOGGING = (
    COMBINED
    + "ErrorLog logs/error_log\nCustomLog logs/access_log combined\n"
    + _vhost("CustomLog /srv/a/access_log combined", "ErrorLog syslog:local1")
    + _vhost('CustomLog "|/usr/sbin/rotatelogs /srv/b/access_log 86400" combined')
)


def _realpath(*pairs):
    argv = ["realpath", "-m", "--", *(path for path, _ in pairs)]
    stdout = "".join(f"{real}\n" for _, real in pairs)
    return {"argv": argv, "rc": 0, "stdout": stdout, "stderr": ""}


LOG_PATHS = _realpath(
    ("/etc/httpd/logs/error_log", "/var/log/httpd/error_log"),
    ("/etc/httpd/logs/access_log", "/var/log/httpd/access_log"),
    ("/srv/a/access_log", "/srv/a/access_log"),
)


def _rotation(config=LOGGING, rotate=HTTPD_ROTATE, conf=LOGROTATE_CONF, **commands):
    files = {"/etc/logrotate.conf": {"content": conf}}
    if rotate is not None:
        files["/etc/logrotate.d/httpd"] = {"content": rotate}
    commands = {"run_cfg": RUN_CFG, "log_paths": LOG_PATHS} | commands
    return _record(config, "6.4", files, **commands)


def test_log_rotation_matches_each_log_file_to_its_logrotate_rule():
    record = _rotation()

    assert record["status"] == "MANUAL"
    assert [
        (log["path"], log["realpath"], log["rotation"] and log["rotation"]["pattern"])
        for log in record["evidence"]["files"]
    ] == [
        (
            "/etc/httpd/logs/error_log",
            "/var/log/httpd/error_log",
            "/var/log/httpd/*log",
        ),
        (
            "/etc/httpd/logs/access_log",
            "/var/log/httpd/access_log",
            "/var/log/httpd/*log",
        ),
        ("/srv/a/access_log", "/srv/a/access_log", None),
    ]
    assert (
        "1 of 3 log file(s) match no logrotate rule: /srv/a/access_log"
        in record["message"]
    )


def test_log_rotation_matches_every_pattern_of_a_multi_line_stanza():
    rotate = '/srv/a/access_log\n"/srv/b/*log"\n' + HTTPD_ROTATE

    files = _rotation(rotate=rotate)["evidence"]["files"]

    assert [(f["path"], f["rotation"]["pattern"]) for f in files] == [
        ("/etc/httpd/logs/error_log", "/var/log/httpd/*log"),
        ("/etc/httpd/logs/access_log", "/var/log/httpd/*log"),
        ("/srv/a/access_log", "/srv/a/access_log"),
    ]
    assert files[2]["rotation"]["line"] == 1


def test_log_rotation_retention_comes_from_the_global_settings():
    [error_log, *_] = _rotation()["evidence"]["files"]

    assert error_log["rotation"] == {
        "file": "/etc/logrotate.d/httpd",
        "line": 1,
        "pattern": "/var/log/httpd/*log",
        "period": "weekly",
        "rotate": 4,
        "retention_days": 28,
    }


def test_log_rotation_rule_overrides_the_global_settings():
    rotate = HTTPD_ROTATE.replace("missingok", "monthly\n    rotate 3")

    [error_log, *_] = _rotation(rotate=rotate)["evidence"]["files"]

    assert (
        error_log["rotation"]["period"],
        error_log["rotation"]["retention_days"],
    ) == (
        "monthly",
        90,
    )


def test_log_rotation_flags_short_retention_against_policy():
    record = _rotation()

    assert record["evidence"]["retention_days_min"] == 91
    assert "2 keep less than 91 days: " in record["message"]


def test_log_rotation_lists_logs_that_are_not_files():
    record = _rotation()

    assert record["evidence"]["not_files"] == [
        {"context": "<VirtualHost *:80>", "directive": "ErrorLog syslog:local1"},
        {
            "context": "<VirtualHost *:80>",
            "directive": "CustomLog |/usr/sbin/rotatelogs /srv/b/access_log 86400 combined",
        },
    ]


def test_log_rotation_without_logrotate_config_is_an_error():
    files = {}
    record = _record(LOGGING, "6.4", files, run_cfg=RUN_CFG, log_paths=LOG_PATHS)

    assert record["status"] == "ERROR"


def test_log_rotation_with_unreadable_logrotate_config_is_an_error():
    files = {"/etc/logrotate.conf": {"error": "file is not readable"}}
    record = _record(LOGGING, "6.4", files, run_cfg=RUN_CFG, log_paths=LOG_PATHS)

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


def test_log_rotation_without_logrotate_installed_matches_no_log():
    files = {"/etc/logrotate.conf": {"error": "file not found: /etc/logrotate.conf"}}
    record = _record(LOGGING, "6.4", files, run_cfg=RUN_CFG, log_paths=LOG_PATHS)

    assert record["status"] == "MANUAL"
    assert [log["rotation"] for log in record["evidence"]["files"]] == [None] * 3
    assert "no /etc/logrotate.conf" in record["message"]


def test_log_rotation_without_resolved_log_paths_is_an_error():
    assert _rotation(log_paths=None)["status"] == "ERROR"


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_distro_httpd_logging(platform):
    report = evaluate(collected(platform), {}, [], RUN)
    records = {r["control_id"]: r for r in report["records"]}

    # RHEL ships LogLevel warn and its combined format.
    assert records["6.1"]["status"] == "FAIL"
    assert records["6.3"]["evidence"]["contexts"][0]["logs"][0]["missing"] == []
    [error_log] = [
        f
        for f in records["6.4"]["evidence"]["files"]
        if f["path"] == "/etc/httpd/logs/error_log"
    ]
    assert error_log["realpath"] == "/var/log/httpd/error_log"
    assert error_log["rotation"]["pattern"] == "/var/log/httpd/*log"
    # The default ErrorLog is a file; the packaged mod_ssl vhost logs in a format
    # without every token; the global `weekly`, `rotate 4` keeps 28 days.
    assert [records[c]["verdict"] for c in ("6.2", "6.3", "6.4")] == ["FAIL"] * 3


def test_patch_review_shows_the_version_and_package():
    package = _ok("httpd-2.4.62-4.el10.x86_64\n")

    record = _record("", "6.5", package=package)

    assert record["status"] == "MANUAL"
    assert record["evidence"] == {
        "product_version": "2.4.62",
        "package": "httpd-2.4.62-4.el10.x86_64",
    }


def test_patch_review_of_a_build_outside_any_package():
    package = {"rc": 1, "stdout": "", "stderr": "not owned by any package"}

    record = _record("", "6.5", package=package)

    assert record["status"] == "MANUAL"
    assert record["evidence"]["package"] is None


def test_loaded_mod_security_passes():
    modules = _modules("log_config_module", "security2_module")

    assert _record("", "6.6", modules=modules)["status"] == "PASS"


def test_missing_mod_security_fails():
    record = _record("", "6.6", modules=_modules("log_config_module"))

    assert record["status"] == "FAIL"
    assert record["evidence"] == {"security2_module": False}


def test_unlisted_modules_are_an_error():
    failed = {"rc": 1, "stdout": "", "stderr": "AH00526: Syntax error"}

    assert _record("", "6.6", modules=failed)["status"] == "ERROR"


def _verdict(record):
    return record["status"], record["verdict"]


def test_error_log_to_syslog_in_every_context_judged_pass():
    record = _record("ErrorLog syslog:local1\n" + _vhost(), "6.2")

    assert _verdict(record) == ("MANUAL", "PASS")
    assert record["message"].endswith("every context logs errors to syslog")


def test_error_log_to_a_file_judged_fail_naming_the_context():
    config = "ErrorLog syslog:local1\n" + _vhost("ErrorLog logs/a_error_log")

    record = _record(config, "6.2")

    assert _verdict(record) == ("MANUAL", "FAIL")
    assert record["message"].endswith(
        "1 of 2 context(s) don't log errors to syslog: <VirtualHost *:80>"
    )


def test_error_log_to_a_pipe_not_judged():
    record = _record('ErrorLog "|/usr/bin/logger -t httpd"\n', "6.2")

    assert _verdict(record) == ("MANUAL", None)
    assert "can't judge" in record["message"]


def test_access_logs_with_every_cis_token_judged_pass():
    record = _record(COMBINED + "CustomLog logs/access_log combined\n", "6.3")

    assert _verdict(record) == ("MANUAL", "PASS")
    assert record["message"].endswith("every context has an access log with CIS tokens")


def test_access_log_missing_tokens_judged_fail_naming_them():
    config = COMBINED + COMMON + "CustomLog logs/access_log common\n"

    record = _record(config, "6.3")

    assert _verdict(record) == ("MANUAL", "FAIL")
    assert record["message"].endswith(
        "server: logs/access_log lacks %{Referer}i, %{User-agent}i"
    )


def test_context_without_access_log_judged_fail_naming_it():
    record = _record(COMBINED, "6.3")

    assert _verdict(record) == ("MANUAL", "FAIL")
    assert record["message"].endswith("server: no access log")


def test_conditional_access_log_not_judged():
    config = COMBINED + "SetEnvIf Request_URI x skip\n"
    config += "CustomLog logs/access_log combined env=!skip\n"

    record = _record(config, "6.3")

    assert _verdict(record) == ("MANUAL", None)
    assert "can't judge" in record["message"]


LONG_ROTATE = HTTPD_ROTATE.replace("missingok", "rotate 13")
LOGGED = COMBINED + "ErrorLog logs/error_log\nCustomLog logs/access_log combined\n"
LOGGED_PATHS = _realpath(
    ("/etc/httpd/logs/error_log", "/var/log/httpd/error_log"),
    ("/etc/httpd/logs/access_log", "/var/log/httpd/access_log"),
)


def test_every_log_rotated_long_enough_judged_pass():
    record = _rotation(LOGGED, LONG_ROTATE, log_paths=LOGGED_PATHS)

    assert _verdict(record) == ("MANUAL", "PASS")
    assert record["message"].endswith("every log file keeps 91 days or more")


def test_unrotated_and_short_logs_judged_fail_naming_them():
    record = _rotation()

    assert _verdict(record) == ("MANUAL", "FAIL")
    assert record["message"].endswith(
        "1 of 3 log file(s) match no logrotate rule: /srv/a/access_log;"
        " 2 keep less than 91 days:"
        " /etc/httpd/logs/error_log, /etc/httpd/logs/access_log"
    )


def test_no_log_files_not_judged():
    record = _rotation("ErrorLog syslog:local1\n", log_paths=None)

    assert _verdict(record) == ("MANUAL", None)
    assert "can't judge" in record["message"]
