"""CIS HTTPD sections 11 (SELinux) and 12 (AppArmor) on RHEL hosts."""

import pytest
from ansible_collections.local.cis_audit.plugins.filter.httpd_cis_audit import (
    httpd_host_commands,
    httpd_report,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    evaluate,
)
from collected import PLATFORMS, collected

RUN = {"run_id": "20261201T120000Z", "timestamp": "2026-12-01T12:00:00Z"}
CONF = "/etc/httpd/conf/httpd.conf"

SESTATUS_ENFORCING = """\
SELinux status:                 enabled
SELinuxfs mount:                /sys/fs/selinux
SELinux root directory:         /etc/selinux
Loaded policy name:             targeted
Current mode:                   enforcing
Mode from config file:          enforcing
Policy MLS status:              enabled
Policy deny_unknown status:     allowed
Memory protection checking:     actual (secure)
Max kernel policy version:      33
"""


def _ran(stdout, rc=0, stderr=""):
    return {"argv": [], "rc": rc, "stdout": stdout, "stderr": stderr}


def _bundle(**commands):
    return {
        "schema_version": 1,
        "host": {
            "name": "web1",
            "os_family": "RedHat",
            "distribution": "RedHat",
            "os_version": "10.1",
            "python_version": "3.12.11",
            "commands": commands,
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
                    "dump_includes": _ran(
                        f"Included configuration files:\n  (*) {CONF}\n"
                    )
                },
                "files": {CONF: {"content": ""}},
            }
        ],
    }


def _record(bundle, control_id, policy=None):
    [record] = [
        r
        for r in evaluate(bundle, policy or {}, [], RUN)["records"]
        if r["control_id"] == control_id
    ]
    return record


def test_selinux_enforcing_passes():
    record = _record(_bundle(sestatus=_ran(SESTATUS_ENFORCING)), "11.1")

    assert record["status"] == "PASS"
    assert record["evidence"] == {
        "SELinux status": "enabled",
        "Current mode": "enforcing",
        "Mode from config file": "enforcing",
    }


@pytest.mark.parametrize(
    "sestatus",
    [
        SESTATUS_ENFORCING.replace(
            "Current mode:                   enforcing", "Current mode: permissive"
        ),
        SESTATUS_ENFORCING.replace(
            "config file:          enforcing", "config file: permissive"
        ),
        "SELinux status:                 disabled\n",
    ],
)
def test_selinux_not_enforcing_fails(sestatus):
    record = _record(_bundle(sestatus=_ran(sestatus)), "11.1")

    assert record["status"] == "FAIL"


SELINUX_CONTROLS = ["11.1", "11.2", "11.3", "11.4"]
APPARMOR_CONTROLS = ["12.1", "12.2", "12.3"]


@pytest.mark.parametrize("control_id", APPARMOR_CONTROLS)
def test_apparmor_control_is_na_on_rhel(control_id):
    # RHEL ships SELinux, not AppArmor; no AppArmor evidence is collected.
    record = _record(_bundle(), control_id)

    assert record["status"] == "NA"
    assert record["message"] == "AppArmor does not apply to RHEL hosts"


@pytest.mark.parametrize("control_id", SELINUX_CONTROLS)
def test_selinux_control_without_collected_evidence_errors(control_id):
    record = _record(_bundle(), control_id)

    assert record["status"] == "ERROR"
    assert "not collected" in record["message"]


@pytest.mark.parametrize(
    ("control_id", "command"),
    [("11.3", "semodule_list"), ("11.4", "getsebool")],
)
def test_selinux_control_with_failed_command_errors(control_id, command):
    failed = _ran("", rc=1, stderr="Permission denied")

    record = _record(_bundle(**{command: failed}), control_id)

    assert record["status"] == "ERROR"
    assert "Permission denied" in record["message"]


MODULES = "abrt\naccountsd\napache\nbase\n"


@pytest.mark.parametrize(
    ("modules", "status", "permissive"),
    [
        (MODULES, "PASS", []),
        (MODULES + "permissive_sshd_t\n", "PASS", ["permissive_sshd_t"]),
        (MODULES + "permissive_httpd_t\n", "FAIL", ["permissive_httpd_t"]),
    ],
)
def test_httpd_t_permissive_module_fails(modules, status, permissive):
    record = _record(_bundle(semodule_list=_ran(modules)), "11.3")

    assert record["status"] == status
    assert record["evidence"] == {"permissive_modules": permissive}


def test_empty_module_list_errors():
    # A loaded policy always has modules: no output means no usable evidence.
    record = _record(_bundle(semodule_list=_ran("")), "11.3")

    assert record["status"] == "ERROR"
    assert "no modules" in record["message"]


# `ps -o pid=,label=,comm= -p <master> --ppid <master>`: this instance only.
PS_SELINUX = """\
   1366 system_u:system_r:httpd_t:s0                httpd
   1368 system_u:system_r:unconfined_service_t:s0   httpd
"""


def _processes(stdout, rc=0, running=True):
    bundle = _bundle()
    [instance] = bundle["instances"]
    instance["running"] = running
    if stdout is not None:
        instance["commands"]["processes"] = _ran(stdout, rc=rc)
    return bundle


def test_httpd_process_contexts_are_manual_with_evidence():
    record = _record(_processes(PS_SELINUX), "11.2")

    assert record["status"] == "MANUAL"
    assert record["evidence"] == {
        "processes": [
            {"pid": 1366, "comm": "httpd", "label": "system_u:system_r:httpd_t:s0"},
            {
                "pid": 1368,
                "comm": "httpd",
                "label": "system_u:system_r:unconfined_service_t:s0",
            },
        ]
    }
    assert "httpd_t" in record["message"]


PS_CONFINED = """\
   1366 system_u:system_r:httpd_t:s0 httpd
   1367 system_u:system_r:httpd_t:s0 httpd
"""


def test_every_apache_process_in_httpd_t_is_judged_pass():
    record = _record(_processes(PS_CONFINED), "11.2")

    assert (record["status"], record["verdict"]) == ("MANUAL", "PASS")
    assert "all 2 Apache processes run in httpd_t" in record["message"]


def test_apache_process_outside_httpd_t_is_judged_fail_naming_it():
    record = _record(_processes(PS_SELINUX), "11.2")

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert "1 not in httpd_t: 1368 (unconfined_service_t)" in record["message"]


def test_other_apache_processes_on_the_host_are_not_judged():
    # Another instance's unconfined httpd is in the host-wide ps, not in
    # this instance's processes.
    bundle = _processes(PS_CONFINED)
    bundle["host"]["commands"]["ps"] = _ran(
        "   2001 httpd           system_u:system_r:unconfined_service_t:s0\n"
    )

    record = _record(bundle, "11.2")

    assert (record["status"], record["verdict"]) == ("MANUAL", "PASS")
    assert [p["pid"] for p in record["evidence"]["processes"]] == [1366, 1367]


@pytest.mark.parametrize(
    "bundle",
    [
        pytest.param(_processes(None, running=False), id="stopped"),
        pytest.param(_processes("", rc=1), id="exited"),
    ],
)
def test_no_apache_process_is_no_verdict(bundle):
    record = _record(bundle, "11.2")

    assert (record["status"], record["verdict"]) == ("MANUAL", None)
    assert "no Apache processes" in record["message"]


def test_running_instance_without_its_processes_errors():
    record = _record(_processes(None), "11.2")

    assert (record["status"], record["verdict"]) == ("ERROR", None)


PS_UNLABELED = """\
    210 kernel httpd
    211 -      httpd
"""


def test_processes_without_an_selinux_context_are_no_verdict_not_fail():
    # SELinux off, or a container on a host without it: nothing to judge.
    record = _record(_processes(PS_UNLABELED), "11.2")

    assert (record["status"], record["verdict"]) == ("MANUAL", None)
    assert "no SELinux context: 210 (kernel), 211 (-)" in record["message"]


GETSEBOOL = """\
antivirus_can_scan_system --> on
httpd_builtin_scripting --> on
httpd_can_network_connect --> off
httpd_enable_cgi --> on
httpd_tty_comm --> off
"""


def test_enabled_httpd_booleans_are_manual_with_evidence():
    record = _record(_bundle(getsebool=_ran(GETSEBOOL)), "11.4")

    assert record["status"] == "MANUAL"
    assert record["evidence"] == {
        "enabled_booleans": ["httpd_builtin_scripting", "httpd_enable_cgi"],
        "allowed_booleans": None,
    }


def test_booleans_without_an_allowed_policy_are_no_verdict():
    record = _record(_bundle(getsebool=_ran(GETSEBOOL)), "11.4")

    assert (record["status"], record["verdict"]) == ("MANUAL", None)
    assert "no allowed-boolean policy" in record["message"]


def test_only_allowed_booleans_enabled_is_judged_pass():
    policy = {
        "selinux_booleans_allowed": ["httpd_builtin_scripting", "httpd_enable_cgi"]
    }

    record = _record(_bundle(getsebool=_ran(GETSEBOOL)), "11.4", policy)

    assert (record["status"], record["verdict"]) == ("MANUAL", "PASS")
    assert record["evidence"]["allowed_booleans"] == policy["selinux_booleans_allowed"]


def test_enabled_boolean_outside_policy_is_judged_fail_naming_it():
    policy = {"selinux_booleans_allowed": ["httpd_builtin_scripting"]}

    record = _record(_bundle(getsebool=_ran(GETSEBOOL)), "11.4", policy)

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert "1 enabled but not allowed: httpd_enable_cgi" in record["message"]


def test_allowed_booleans_from_an_extra_var_string_are_a_list():
    # `-e httpd_cis_audit_selinux_booleans_allowed=a,b` arrives as a string.
    policy = {"selinux_booleans_allowed": "httpd_builtin_scripting, httpd_enable_cgi"}

    report = httpd_report(_bundle(getsebool=_ran(GETSEBOOL)), policy, [], RUN)

    [record] = [r for r in report["records"] if r["control_id"] == "11.4"]
    assert record["verdict"] == "PASS"
    assert record["evidence"]["allowed_booleans"] == [
        "httpd_builtin_scripting",
        "httpd_enable_cgi",
    ]


def _not_installed(command):
    return {
        "argv": [command],
        "rc": None,
        "stdout": "",
        "stderr": f"[Errno 2] No such file or directory: b'{command}'",
    }


@pytest.mark.parametrize(
    ("commands", "message"),
    [
        ({}, "not collected"),
        ({"sestatus": _not_installed("sestatus")}, "No such file"),
        ({"sestatus": _ran("", rc=1, stderr="Permission denied")}, "Permission"),
        ({"sestatus": _ran("unexpected\n")}, "SELinux status"),
    ],
)
def test_selinux_status_without_usable_evidence_errors(commands, message):
    record = _record(_bundle(**commands), "11.1")

    assert record["status"] == "ERROR"
    assert message in record["message"]


def test_selinux_status_error_shows_the_command_that_could_not_run_as_typed():
    # ansible.builtin.command when sestatus is missing: errno as rc, the
    # command as one string.
    missing = {
        "item": {"key": "sestatus", "argv": ["sestatus"]},
        "cmd": "sestatus",
        "rc": 2,
        "failed": True,
        "stdout": "",
        "stderr": "",
        "msg": "[Errno 2] No such file or directory: b'sestatus'",
    }
    commands = httpd_host_commands({"results": [missing]})

    record = _record(_bundle(**commands), "11.1")

    assert record["status"] == "ERROR"
    assert record["message"] == (
        "sestatus could not run: [Errno 2] No such file or directory: b'sestatus'"
    )


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_container_selinux_records_have_no_verdict(platform):
    # A container shows no SELinux process contexts and lacks getsebool.
    report = evaluate(collected(platform), {}, [], RUN)

    records = {r["control_id"]: r for r in report["records"]}
    assert (records["11.2"]["status"], records["11.2"]["verdict"]) == (
        "MANUAL",
        None,
    )
    assert "no SELinux context" in records["11.2"]["message"]
    assert (records["11.4"]["status"], records["11.4"]["verdict"]) == ("ERROR", None)
