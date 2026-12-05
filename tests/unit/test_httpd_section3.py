"""CIS HTTPD section 3: principles, permissions, and ownership."""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    evaluate,
)
from collected import PLATFORMS, collected

RUN = {"run_id": "20261201T120000Z", "timestamp": "2026-12-01T12:00:00Z"}
CONF = "/etc/httpd/conf/httpd.conf"
RUN_CFG = """\
ServerRoot: "/etc/httpd"
Main DocumentRoot: "/var/www/html"
Main ErrorLog: "/etc/httpd/logs/error_log"
Mutex default: dir="/etc/httpd/run/" mechanism=default
Mutex proxy: using_defaults
PidFile: "/etc/httpd/run/httpd.pid"
Define: DUMP_RUN_CFG
User: name="apache" id=48
Group: name="apache" id=48
"""


def _ok(stdout=""):
    return {"rc": 0, "stdout": stdout, "stderr": ""}


def _failed(stderr, rc=1, stdout=""):
    return {"rc": rc, "stdout": stdout, "stderr": stderr}


# Compliant RHEL package install; tests override one piece of evidence.
COMMANDS = {
    "run_cfg": _ok(RUN_CFG),
    "passwd": _ok("apache:x:48:48:Apache:/usr/share/httpd:/sbin/nologin"),
    "group": _ok("apache:x:48:"),
    "shadow": _ok("apache:!!:20788::::::"),
    "workers": _ok("   48\n   48\n"),
    "startup": _ok("root                  root\n"),
    "owners": _ok(""),
    "writable": _ok(""),
    "dirs": _ok("root\tapache\t710\td\toverlay\t/etc/httpd/run\n"),
}


def _bundle(config="", login_defs="UID_MIN 1000\n", running=True, **commands):
    files = {CONF: {"content": config}}
    if login_defs is not None:
        files["/etc/login.defs"] = {"content": login_defs}
    merged = COMMANDS | {
        "dump_includes": _ok(f"Included configuration files:\n  (*) {CONF}\n")
    }
    merged |= commands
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
                "running": running,
                "product_version": "2.4.62",
                "account": {"user": "apache", "group": "apache"},
                "commands": {k: v for k, v in merged.items() if v is not None},
                "files": files,
            }
        ],
    }


def _record(bundle, control_id):
    report = evaluate(bundle, {}, [], RUN)
    [record] = [r for r in report["records"] if r["control_id"] == control_id]
    return record


def _status(bundle, control_id):
    return _record(bundle, control_id)["status"]


def test_non_root_system_account_passes():
    assert _status(_bundle(), "3.1") == "PASS"


def test_root_user_fails():
    run_cfg = RUN_CFG.replace('User: name="apache" id=48', 'User: name="root" id=0')

    record = _record(_bundle(run_cfg=_ok(run_cfg)), "3.1")

    assert record["status"] == "FAIL"
    assert "root" in record["message"]


@pytest.mark.parametrize(
    ("commands", "message"),
    [
        ({"passwd": _ok("apache:x:1001:48::/var/www:/sbin/nologin")}, "UID_MIN"),
        ({"passwd": _ok("daemon:x:2:48::/sbin:/sbin/nologin")}, "shared"),
        ({"passwd": _failed("", rc=2)}, "does not exist"),
        ({"group": _ok("apache:x:0:")}, "gid 0"),
        ({"passwd": _ok("apache:x:48:100::/:/sbin/nologin")}, "primary group"),
        ({"workers": _ok("   48\n    0\n")}, "worker"),
    ],
)
def test_account_not_a_dedicated_system_account_fails(commands, message):
    record = _record(_bundle(**commands), "3.1")

    assert record["status"] == "FAIL"
    assert message in record["message"]


def test_uid_min_is_read_from_login_defs():
    bundle = _bundle(
        login_defs="UID_MIN 500\n", passwd=_ok("apache:x:600:48::/:/sbin/nologin")
    )

    record = _record(bundle, "3.1")

    assert record["status"] == "FAIL"
    assert record["evidence"]["UID_MIN"] == 500


def test_missing_login_defs_means_default_uid_min():
    bundle = _bundle(login_defs=None)
    bundle["instances"][0]["files"]["/etc/login.defs"] = {
        "error": "file not found: /etc/login.defs"
    }

    record = _record(bundle, "3.1")

    assert record["status"] == "PASS"
    assert record["evidence"]["UID_MIN_source"] == "default"


def test_stopped_instance_is_judged_on_config_and_account():
    assert _status(_bundle(running=False, workers=None), "3.1") == "PASS"


def test_running_instance_without_worker_listing_errors():
    assert _status(_bundle(workers=None), "3.1") == "ERROR"


@pytest.mark.parametrize("control_id", ["3.1", "3.2", "3.3"])
def test_unknown_account_errors_with_run_settings_failure(control_id):
    bundle = _bundle(run_cfg=_failed("AH00543: httpd: bad user name apache"))
    bundle["instances"][0]["account"] = {"user": None, "group": None}

    record = _record(bundle, control_id)

    assert record["status"] == "ERROR"
    assert "AH00543" in record["message"]


@pytest.mark.parametrize("shell", ["/sbin/nologin", "/usr/sbin/nologin", "/dev/null"])
def test_invalid_shell_passes(shell):
    bundle = _bundle(passwd=_ok(f"apache:x:48:48:Apache:/var/www:{shell}"))

    record = _record(bundle, "3.2")

    assert record["status"] == "PASS"
    assert record["evidence"]["shell"] == shell


def test_login_shell_fails():
    bundle = _bundle(passwd=_ok("apache:x:48:48:Apache:/var/www:/bin/bash"))

    assert _status(bundle, "3.2") == "FAIL"


@pytest.mark.parametrize("password", ["!!", "!", "*", "!REDACTED", "*LK*"])
def test_locked_account_passes(password):
    bundle = _bundle(shadow=_ok(f"apache:{password}:20788::::::"))

    assert _status(bundle, "3.3") == "PASS"


@pytest.mark.parametrize("password", ["REDACTED", ""])
def test_account_with_usable_or_empty_password_fails(password):
    bundle = _bundle(shadow=_ok(f"apache:{password}:20788::::::"))

    assert _status(bundle, "3.3") == "FAIL"


def test_unreadable_shadow_entry_errors_insufficient_privilege():
    # getent shadow finds nothing without root, as for a missing entry.
    record = _record(_bundle(shadow=_failed("", rc=2)), "3.3")

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


def _listing(*entries):
    """`find -printf` lines: (owner, group, mode, type, path)."""
    return _ok("".join("\t".join(e) + "\n" for e in entries))


DENIED = "find: '/etc/httpd/secret': Permission denied"


def test_server_root_owned_by_root_passes():
    record = _record(_bundle(), "3.4")

    assert record["status"] == "PASS"
    assert record["evidence"]["server_root"] == "/etc/httpd"


def test_file_not_owned_by_root_fails():
    owners = _listing(("apache", "root", "644", "f", "/etc/httpd/conf/x.conf"))

    record = _record(_bundle(owners=owners), "3.4")

    assert record["status"] == "FAIL"
    assert record["evidence"]["entries"][0]["path"] == "/etc/httpd/conf/x.conf"


def test_wrong_group_alone_passes_ownership():
    owners = _listing(("root", "apache", "644", "f", "/etc/httpd/conf/x.conf"))

    assert _status(_bundle(owners=owners), "3.4") == "PASS"


def test_group_root_passes():
    assert _status(_bundle(), "3.5") == "PASS"


def test_file_with_non_root_group_fails():
    owners = _listing(("root", "apache", "644", "f", "/etc/httpd/conf/x.conf"))

    assert _status(_bundle(owners=owners), "3.5") == "FAIL"


def test_document_root_may_have_a_content_group():
    run_cfg = RUN_CFG.replace("/var/www/html", "/etc/httpd/htdocs")
    owners = _listing(("root", "webupdate", "775", "d", "/etc/httpd/htdocs/a"))

    assert _status(_bundle(run_cfg=_ok(run_cfg), owners=owners), "3.5") == "PASS"


@pytest.mark.parametrize("control_id", ["3.4", "3.5"])
def test_unreadable_server_root_errors_insufficient_privilege(control_id):
    record = _record(_bundle(owners=_failed(DENIED)), control_id)

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


@pytest.mark.parametrize("control_id", ["3.4", "3.5"])
def test_ownership_listing_not_collected_errors(control_id):
    assert _status(_bundle(owners=None), control_id) == "ERROR"


def test_many_offenders_are_capped_in_evidence():
    owners = _listing(
        *[("apache", "root", "644", "f", f"/etc/httpd/f{i}") for i in range(100)]
    )

    evidence = _record(_bundle(owners=owners), "3.4")["evidence"]

    assert evidence["count"] == 100
    assert len(evidence["entries"]) < 100


MANUAL = ["3.6", "3.7", "3.8", "3.9", "3.10", "3.11", "3.12", "3.13"]


@pytest.mark.parametrize("control_id", MANUAL)
def test_non_automatable_control_reports_manual_with_evidence(control_id):
    record = _record(_bundle(), control_id)

    assert (record["status"], record["automated"]) == ("MANUAL", False)
    assert record["evidence"]


def _writable(*entries):
    return {"writable": _listing(*entries)}


def test_other_writable_entries_are_listed():
    other = ("root", "root", "777", "d", "/var/www/html/upload")
    group = ("root", "root", "775", "d", "/etc/httpd/conf.d")

    record = _record(_bundle(**_writable(other, group)), "3.6")

    assert [e["path"] for e in record["evidence"]["entries"]] == [
        "/var/www/html/upload"
    ]
    assert "1 " in record["message"]


def test_broken_symlinks_are_not_write_access():
    link = ("root", "root", "777", "l", "/etc/httpd/modules/broken")

    assert _record(_bundle(**_writable(link)), "3.6")["evidence"]["count"] == 0


def test_group_writable_outside_document_root_is_listed():
    writable = _writable(
        ("root", "root", "775", "d", "/etc/httpd/conf.d"),
        ("root", "web", "775", "d", "/var/www/html/a"),
    )

    evidence = _record(_bundle(**writable), "3.11")["evidence"]

    assert [e["path"] for e in evidence["entries"]] == ["/etc/httpd/conf.d"]


def test_document_root_writable_by_apache_group_is_listed():
    writable = _writable(
        ("root", "apache", "775", "d", "/var/www/html/a"),
        ("root", "web", "775", "d", "/var/www/html/b"),
        ("root", "apache", "775", "d", "/etc/httpd/conf.d"),
    )

    evidence = _record(_bundle(**writable), "3.12")["evidence"]

    assert [e["path"] for e in evidence["entries"]] == ["/var/www/html/a"]


VHOST = "<VirtualHost *:80>\n  DocumentRoot /srv/site\n</VirtualHost>\n"


def test_virtual_host_document_roots_count():
    writable = _writable(("root", "apache", "775", "d", "/srv/site/a"))

    record = _record(_bundle(VHOST, **writable), "3.12")

    assert record["evidence"]["document_roots"] == ["/var/www/html", "/srv/site"]
    assert record["evidence"]["count"] == 1


@pytest.mark.parametrize("control_id", ["3.6", "3.11", "3.12"])
def test_unreadable_tree_errors_insufficient_privilege(control_id):
    record = _record(_bundle(writable=_failed(DENIED)), control_id)

    assert record["status"] == "ERROR"
    assert record["verdict"] is None
    assert "insufficient privilege" in record["message"]


@pytest.mark.parametrize("control_id", ["3.6", "3.11", "3.12"])
def test_no_writable_entries_judged_pass(control_id):
    record = _record(_bundle(), control_id)

    assert (record["status"], record["verdict"]) == ("MANUAL", "PASS")
    assert record["message"].endswith("; none found")


@pytest.mark.parametrize(
    ("control_id", "entry"),
    [
        ("3.6", ("root", "root", "777", "d", "/var/www/html/upload")),
        ("3.11", ("root", "root", "775", "d", "/etc/httpd/conf.d")),
        ("3.12", ("root", "apache", "775", "d", "/var/www/html/a")),
    ],
)
def test_writable_entries_judged_fail_naming_them(control_id, entry):
    record = _record(_bundle(**_writable(entry)), control_id)

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert record["message"].endswith(f"; 1 found: {entry[-1]}")


@pytest.mark.parametrize(("run", "verdict"), [(True, "FAIL"), (False, None)])
def test_waived_record_keeps_the_verdict_only_when_its_check_ran(run, verdict):
    waiver = {"3.6": {"justification": "Upload area", "run": run}}
    bundle = _bundle(**_writable(("root", "root", "777", "d", "/var/www/html/up")))

    report = evaluate(bundle, {}, [waiver], RUN)

    [record] = [r for r in report["records"] if r["control_id"] == "3.6"]
    assert (record["status"], record["verdict"]) == ("WAIVED", verdict)


def test_writable_entries_listed_beyond_the_cap_are_counted_in_the_message():
    entries = [("root", "root", "777", "f", f"/var/www/html/f{i}") for i in range(30)]

    record = _record(_bundle(**_writable(*entries)), "3.6")

    assert record["verdict"] == "FAIL"
    assert "; 30 found: /var/www/html/f0, " in record["message"]


def _dirs(*entries):
    """`find -printf` stat lines: (owner, group, mode, type, fstype, path)."""
    return _ok("".join("\t".join(e) + "\n" for e in entries))


def test_unset_core_dump_directory_reports_server_root_default():
    evidence = _record(_bundle(), "3.7")["evidence"]

    assert evidence == {"CoreDumpDirectory": None, "default": "/etc/httpd"}


def test_core_dump_directory_metadata_is_reported():
    dirs = _dirs(
        ("root", "apache", "710", "d", "overlay", "/etc/httpd/run"),
        ("root", "apache", "770", "d", "xfs", "/var/www/html/core"),
    )
    bundle = _bundle("CoreDumpDirectory /var/www/html/core\n", dirs=dirs)

    record = _record(bundle, "3.7")

    assert record["status"] == "MANUAL"
    assert record["evidence"]["CoreDumpDirectory"] == {
        "path": "/var/www/html/core",
        "owner": "root",
        "group": "apache",
        "mode": "0770",
        "type": "d",
        "fstype": "xfs",
        "in_document_root": True,
    }


def test_missing_runtime_directory_is_reported_missing():
    dirs = _failed(
        "find: '/var/core': No such file or directory",
        stdout=COMMANDS["dirs"]["stdout"],
    )

    record = _record(_bundle("CoreDumpDirectory /var/core\n", dirs=dirs), "3.7")

    assert record["evidence"]["CoreDumpDirectory"] == {
        "path": "/var/core",
        "missing": True,
    }


def test_without_lock_file_mutex_nothing_to_secure():
    assert _record(_bundle(), "3.8")["evidence"] == {"lock_directories": []}


def test_lock_file_mutex_directory_metadata_is_reported():
    run_cfg = RUN_CFG.replace("mechanism=default", "mechanism=fcntl")

    record = _record(_bundle(run_cfg=_ok(run_cfg)), "3.8")

    [lock] = record["evidence"]["lock_directories"]
    assert (lock["path"], lock["fstype"]) == ("/etc/httpd/run", "overlay")


def test_pid_file_directory_metadata_is_reported():
    evidence = _record(_bundle(), "3.9")["evidence"]

    assert evidence["PidFile"] == "/etc/httpd/run/httpd.pid"
    assert evidence["directory"]["mode"] == "0710"


def test_scoreboard_file_unset_uses_shared_memory():
    assert _record(_bundle(), "3.10")["evidence"] == {"ScoreBoardFile": None}


def test_scoreboard_file_directory_metadata_is_reported():
    run_cfg = RUN_CFG + 'ScoreBoardFile: "/etc/httpd/run/sb"\n'

    evidence = _record(_bundle(run_cfg=_ok(run_cfg)), "3.10")["evidence"]

    assert evidence["directory"]["path"] == "/etc/httpd/run"


def test_unreadable_runtime_directory_errors_insufficient_privilege():
    record = _record(_bundle(dirs=_failed(DENIED)), "3.9")

    assert record["status"] == "ERROR"
    assert record["verdict"] is None
    assert "insufficient privilege" in record["message"]


SECURE_RUN = ("root", "root", "700", "d", "tmpfs", "/etc/httpd/run")
LOCK = RUN_CFG.replace("mechanism=default", "mechanism=fcntl")
SCOREBOARD = RUN_CFG + 'ScoreBoardFile: "/etc/httpd/run/sb"\n'
CORE = "CoreDumpDirectory /var/core\n"
# Controls on lock/scoreboard directories, which must also be local.
LOCAL_RUNTIME = [
    pytest.param("3.8", LOCK, id="3.8"),
    pytest.param("3.10", SCOREBOARD, id="3.10"),
]
RUNTIME = [*LOCAL_RUNTIME, pytest.param("3.9", RUN_CFG, id="3.9")]


def _verdict(record):
    return record["status"], record["verdict"]


def test_unset_core_dump_directory_judged_pass():
    record = _record(_bundle(), "3.7")

    assert _verdict(record) == ("MANUAL", "PASS")
    assert "not set" in record["message"]


def test_secured_core_dump_directory_judged_pass():
    dirs = _dirs(SECURE_RUN, ("root", "apache", "750", "d", "xfs", "/var/core"))

    record = _record(_bundle(CORE, dirs=dirs), "3.7")

    assert _verdict(record) == ("MANUAL", "PASS")


@pytest.mark.parametrize(
    ("entry", "finding"),
    [
        (("apache", "apache", "750", "d", "xfs", "/var/core"), "owner apache"),
        (("root", "root", "750", "d", "xfs", "/var/core"), "group root"),
        (("root", "apache", "751", "d", "xfs", "/var/core"), "mode 0751"),
    ],
)
def test_insecure_core_dump_directory_judged_fail_naming_it(entry, finding):
    record = _record(_bundle(CORE, dirs=_dirs(SECURE_RUN, entry)), "3.7")

    assert _verdict(record) == ("MANUAL", "FAIL")
    assert f"/var/core: {finding}" in record["message"]


def test_core_dump_directory_in_document_root_judged_fail():
    dirs = _dirs(SECURE_RUN, ("root", "apache", "750", "d", "xfs", "/var/www/html/c"))

    record = _record(_bundle("CoreDumpDirectory /var/www/html/c\n", dirs=dirs), "3.7")

    assert _verdict(record) == ("MANUAL", "FAIL")
    assert "/var/www/html/c: inside a DocumentRoot" in record["message"]


def test_missing_core_dump_directory_not_judged():
    dirs = _failed(
        "find: '/var/core': No such file or directory",
        stdout=COMMANDS["dirs"]["stdout"],
    )

    record = _record(_bundle(CORE, dirs=dirs), "3.7")

    assert _verdict(record) == ("MANUAL", None)
    assert "/var/core: does not exist" in record["message"]


@pytest.mark.parametrize("control_id", ["3.8", "3.10"])
def test_no_lock_or_scoreboard_file_judged_pass(control_id):
    record = _record(_bundle(), control_id)

    assert _verdict(record) == ("MANUAL", "PASS")
    assert record["message"].endswith("; not used")


@pytest.mark.parametrize(("control_id", "run_cfg"), RUNTIME)
def test_secured_runtime_directory_judged_pass(control_id, run_cfg):
    record = _record(_bundle(run_cfg=_ok(run_cfg), dirs=_dirs(SECURE_RUN)), control_id)

    assert _verdict(record) == ("MANUAL", "PASS")
    assert "/etc/httpd/run" in record["message"]


@pytest.mark.parametrize(("control_id", "run_cfg"), RUNTIME)
def test_runtime_directory_in_apache_group_judged_fail_naming_it(control_id, run_cfg):
    # The RHEL package's /run/httpd: root:apache 710.
    record = _record(_bundle(run_cfg=_ok(run_cfg)), control_id)

    assert _verdict(record) == ("MANUAL", "FAIL")
    assert "/etc/httpd/run: group apache" in record["message"]


@pytest.mark.parametrize(("control_id", "run_cfg"), RUNTIME)
def test_runtime_directory_owned_by_the_startup_user_judged_pass(control_id, run_cfg):
    dirs = _dirs(("webadm", "webadm", "700", "d", "tmpfs", "/etc/httpd/run"))
    startup = _ok("webadm                webadm\n")

    record = _record(
        _bundle(run_cfg=_ok(run_cfg), dirs=dirs, startup=startup), control_id
    )

    assert _verdict(record) == ("MANUAL", "PASS")
    assert record["evidence"]["startup"] == {"user": "webadm", "group": "webadm"}


@pytest.mark.parametrize(("control_id", "run_cfg"), RUNTIME)
def test_runtime_directory_owned_by_another_user_judged_fail(control_id, run_cfg):
    dirs = _dirs(("webadm", "webadm", "700", "d", "tmpfs", "/etc/httpd/run"))

    record = _record(_bundle(run_cfg=_ok(run_cfg), dirs=dirs), control_id)

    assert _verdict(record) == ("MANUAL", "FAIL")
    assert "/etc/httpd/run: owner webadm" in record["message"]


@pytest.mark.parametrize(("control_id", "run_cfg"), RUNTIME)
@pytest.mark.parametrize(
    "unknown",
    [
        pytest.param({"running": False, "startup": None}, id="stopped"),
        pytest.param({"startup": _failed("", rc=1)}, id="exited"),
    ],
)
def test_runtime_directory_owned_by_a_user_not_judged_without_startup_user(
    control_id, run_cfg, unknown
):
    dirs = _dirs(("webadm", "webadm", "700", "d", "tmpfs", "/etc/httpd/run"))

    record = _record(_bundle(run_cfg=_ok(run_cfg), dirs=dirs, **unknown), control_id)

    assert _verdict(record) == ("MANUAL", None)
    assert "/etc/httpd/run: owner webadm, startup user unknown" in record["message"]


@pytest.mark.parametrize(("control_id", "run_cfg"), RUNTIME)
def test_runtime_directory_writable_by_group_judged_fail(control_id, run_cfg):
    dirs = _dirs(("root", "root", "770", "d", "tmpfs", "/etc/httpd/run"))

    record = _record(_bundle(run_cfg=_ok(run_cfg), dirs=dirs), control_id)

    assert _verdict(record) == ("MANUAL", "FAIL")
    assert "mode 0770" in record["message"]


@pytest.mark.parametrize("control_id", ["3.8", "3.9", "3.10"])
def test_runtime_directory_in_document_root_judged_fail(control_id):
    run_cfg = SCOREBOARD.replace("/etc/httpd/run", "/var/www/html/run")
    run_cfg = run_cfg.replace("mechanism=default", "mechanism=flock")
    dirs = _dirs(("root", "root", "700", "d", "xfs", "/var/www/html/run"))

    record = _record(_bundle(run_cfg=_ok(run_cfg), dirs=dirs), control_id)

    assert _verdict(record) == ("MANUAL", "FAIL")
    assert "/var/www/html/run: inside a DocumentRoot" in record["message"]


@pytest.mark.parametrize(("control_id", "run_cfg"), LOCAL_RUNTIME)
def test_lock_or_scoreboard_directory_on_network_filesystem_judged_fail(
    control_id, run_cfg
):
    dirs = _dirs(("root", "root", "700", "d", "nfs4", "/etc/httpd/run"))

    record = _record(_bundle(run_cfg=_ok(run_cfg), dirs=dirs), control_id)

    assert _verdict(record) == ("MANUAL", "FAIL")
    assert "/etc/httpd/run: network filesystem nfs4" in record["message"]


def test_pid_file_directory_may_be_on_a_network_filesystem():
    dirs = _dirs(("root", "root", "700", "d", "nfs4", "/etc/httpd/run"))

    assert _record(_bundle(dirs=dirs), "3.9")["verdict"] == "PASS"


@pytest.mark.parametrize(("control_id", "run_cfg"), LOCAL_RUNTIME)
@pytest.mark.parametrize("fstype", [None, "unknown"])
def test_unknown_filesystem_type_not_judged(control_id, run_cfg, fstype):
    entry = ("root", "root", "700", "d", fstype, "/etc/httpd/run")
    dirs = _dirs(*[tuple(f for f in entry if f is not None)])

    record = _record(_bundle(run_cfg=_ok(run_cfg), dirs=dirs), control_id)

    assert _verdict(record) == ("MANUAL", None)
    assert "/etc/httpd/run: filesystem type unknown" in record["message"]


@pytest.mark.parametrize(("control_id", "run_cfg"), RUNTIME)
def test_missing_runtime_directory_not_judged(control_id, run_cfg):
    dirs = _failed("find: '/etc/httpd/run': No such file or directory")

    record = _record(_bundle(run_cfg=_ok(run_cfg), dirs=dirs), control_id)

    assert _verdict(record) == ("MANUAL", None)
    assert "/etc/httpd/run: does not exist" in record["message"]


def test_insecure_directory_fails_even_beside_a_missing_one():
    run_cfg = LOCK + 'Mutex rewrite-map: dir="/var/lock" mechanism=flock\n'
    dirs = _failed(
        "find: '/var/lock': No such file or directory",
        stdout="root\tapache\t710\td\ttmpfs\t/etc/httpd/run\n",
    )

    record = _record(_bundle(run_cfg=_ok(run_cfg), dirs=dirs), "3.8")

    assert _verdict(record) == ("MANUAL", "FAIL")
    assert "/var/lock: does not exist" in record["message"]


def test_pid_file_not_listed_errors():
    run_cfg = RUN_CFG.replace('PidFile: "/etc/httpd/run/httpd.pid"\n', "")

    assert _verdict(_record(_bundle(run_cfg=_ok(run_cfg)), "3.9")) == ("ERROR", None)


@pytest.mark.parametrize(
    ("control_id", "status"),
    [("3.1", "PASS"), ("3.2", "PASS"), ("3.3", "PASS"), ("3.4", "PASS")]
    + [("3.5", "PASS")]
    + [(c, "MANUAL") for c in MANUAL],
)
@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_package_install(platform, control_id, status):
    assert _status(collected(platform), control_id) == status


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_package_install_has_no_writable_entries(platform):
    report = evaluate(collected(platform), {}, [], RUN)

    verdicts = {r["control_id"]: r["verdict"] for r in report["records"]}
    assert [verdicts[c] for c in ("3.6", "3.11", "3.12")] == ["PASS"] * 3


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_package_install_runtime_directories(platform):
    # No CoreDumpDirectory, lock file or ScoreBoardFile; /run/httpd is
    # root:apache, not root:root.
    report = evaluate(collected(platform), {}, [], RUN)

    records = {r["control_id"]: r for r in report["records"]}
    verdicts = {c: records[c]["verdict"] for c in ("3.7", "3.8", "3.9", "3.10")}
    assert verdicts == {"3.7": "PASS", "3.8": "PASS", "3.9": "FAIL", "3.10": "PASS"}
    assert "/etc/httpd/run: group apache, not root" in records["3.9"]["message"]


@pytest.mark.parametrize(
    ("control_id", "commands"),
    [
        ("3.1", {"passwd": _ok("")}),
        ("3.1", {"passwd": _ok("apache:x:forty-eight:48::/:/sbin/nologin")}),
        ("3.2", {"passwd": _ok("apache:x:48")}),
        ("3.3", {"shadow": _ok("garbage")}),
        ("3.1", {"workers": _ok("   48\n  oops\n")}),
        ("3.4", {"owners": _ok("not a listing line\n")}),
        ("3.6", {"writable": _ok("root\troot\trwx\td\t/etc/httpd\n")}),
    ],
)
def test_unparseable_evidence_errors(control_id, commands):
    record = _record(_bundle(**commands), control_id)

    assert record["status"] == "ERROR"
    assert "unparseable" in record["message"]


def test_writable_application_directories_need_review_against_document_roots():
    evidence = _record(_bundle(VHOST), "3.13")["evidence"]

    assert evidence == {
        "document_roots": ["/var/www/html", "/srv/site"],
        "group": "apache",
    }
