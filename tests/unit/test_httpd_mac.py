"""CIS HTTPD sections 11 (SELinux) and 12 (AppArmor) on RHEL hosts."""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    evaluate,
)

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


def _record(bundle, control_id):
    [record] = [
        r
        for r in evaluate(bundle, {}, [], RUN)["records"]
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
    [("11.2", "ps"), ("11.3", "semodule_list"), ("11.4", "getsebool")],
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


PS_SELINUX = """\
      1 systemd         system_u:system_r:init_t:s0
    812 sshd            system_u:system_r:sshd_t:s0-s0:c0.c1023
   1366 httpd           system_u:system_r:httpd_t:s0
   1368 httpd           system_u:system_r:unconfined_service_t:s0
"""


def test_httpd_process_contexts_are_manual_with_evidence():
    record = _record(_bundle(ps=_ran(PS_SELINUX)), "11.2")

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
        "enabled_booleans": ["httpd_builtin_scripting", "httpd_enable_cgi"]
    }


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
