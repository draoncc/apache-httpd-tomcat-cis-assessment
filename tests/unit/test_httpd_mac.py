"""CIS HTTPD sections 11 (SELinux) and 12 (AppArmor), from host-wide evidence."""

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


def _bundle(os_family="RedHat", binary="/usr/sbin/httpd", **commands):
    return {
        "schema_version": 1,
        "host": {
            "name": "web1",
            "os_family": os_family,
            "os_version": "9.6",
            "commands": commands,
        },
        "instances": [
            {
                "name": "httpd.service",
                "unit": "httpd.service",
                "path": CONF,
                "binary": binary,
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


@pytest.mark.parametrize(
    ("os_family", "control_id"),
    [(f, c) for f in ("Debian", "Suse", "Gentoo") for c in SELINUX_CONTROLS]
    + [(f, c) for f in ("RedHat", "Gentoo") for c in APPARMOR_CONTROLS],
)
def test_mac_control_is_na_where_its_mac_system_does_not_apply(os_family, control_id):
    record = _record(_bundle(os_family), control_id)

    assert record["status"] == "NA"
    assert os_family in record["message"]


@pytest.mark.parametrize(
    ("os_family", "control_id"),
    [("RedHat", c) for c in SELINUX_CONTROLS]
    + [(f, c) for f in ("Debian", "Suse") for c in APPARMOR_CONTROLS],
)
def test_mac_control_without_collected_evidence_errors(os_family, control_id):
    record = _record(_bundle(os_family), control_id)

    assert record["status"] == "ERROR"
    assert "not collected" in record["message"]


@pytest.mark.parametrize(
    ("os_family", "control_id", "command"),
    [
        ("RedHat", "11.2", "ps"),
        ("RedHat", "11.3", "semodule_list"),
        ("RedHat", "11.4", "getsebool"),
        ("Debian", "12.2", "aa_status"),
        ("Debian", "12.3", "ps"),
    ],
)
def test_mac_control_with_failed_command_errors(os_family, control_id, command):
    failed = _ran("", rc=1, stderr="Permission denied")

    record = _record(_bundle(os_family, **{command: failed}), control_id)

    assert record["status"] == "ERROR"
    assert "Permission denied" in record["message"]


MODULES = "abrt\naccountsd\napache\nbase\n"


@pytest.mark.parametrize(
    ("modules", "status", "permissive"),
    [
        (MODULES, "PASS", []),
        (MODULES + "permissive_sshd_t\n", "PASS", ["permissive_sshd_t"]),
        (MODULES + "permissive_httpd_t\n", "FAIL", ["permissive_httpd_t"]),
        # semodule on RHEL 7 prints a version column.
        ("apache\t2.7.1\npermissive_httpd_t\t1.0\n", "FAIL", ["permissive_httpd_t"]),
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
    ("aa_enabled", "status"),
    [
        (_ran(""), "PASS"),
        (_ran("", rc=1), "FAIL"),
        # CIS: aa-status not found means AppArmor is not installed.
        (_not_installed("aa-status"), "FAIL"),
    ],
)
def test_apparmor_enabled(aa_enabled, status):
    record = _record(_bundle("Debian", aa_enabled=aa_enabled), "12.1")

    assert record["status"] == status
    assert record["evidence"] == {
        "aa-status --enabled": {
            "rc": aa_enabled["rc"],
            "stderr": aa_enabled["stderr"],
        }
    }


def test_apparmor_enabled_without_privilege_errors():
    aa_enabled = _ran("", rc=4, stderr="You do not have enough privilege")

    record = _record(_bundle("Debian", aa_enabled=aa_enabled), "12.1")

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


def _ps_apparmor(*labels):
    lines = ["      1 systemd         unconfined"]
    lines += [
        f"   {1899 + i} apache2         {label}" for i, label in enumerate(labels)
    ]
    return _ran("\n".join(lines) + "\n")


ENFORCE = "/usr/sbin/apache2 (enforce)"


@pytest.mark.parametrize(
    ("labels", "status"),
    [
        ([ENFORCE, ENFORCE], "PASS"),
        ([ENFORCE, "/usr/sbin/apache2 (complain)"], "FAIL"),
        ([ENFORCE, "/usr/sbin/apache2//HANDLING_UNTRUSTED_INPUT (complain)"], "FAIL"),
        (["unconfined"], "FAIL"),
    ],
)
def test_apache_processes_confined_in_enforce_mode(labels, status):
    bundle = _bundle("Debian", "/usr/sbin/apache2", ps=_ps_apparmor(*labels))

    record = _record(bundle, "12.3")

    assert record["status"] == status
    assert [p["label"] for p in record["evidence"]["processes"]] == labels


def test_apache_confinement_without_running_processes_errors():
    bundle = _bundle("Debian", "/usr/sbin/apache2", ps=_ps_apparmor())

    record = _record(bundle, "12.3")

    assert record["status"] == "ERROR"
    assert "no running Apache processes" in record["message"]


AA_STATUS = """\
apparmor module is loaded.
5 profiles are loaded.
4 profiles are in enforce mode.
   /usr/sbin/apache2
   /usr/sbin/apache2//DEFAULT_URI
   /usr/sbin/apache2//HANDLING_UNTRUSTED_INPUT
   nvidia_modprobe
1 profiles are in complain mode.
   /usr/sbin/apache2//phpsysinfo
0 profiles are in kill mode.
0 profiles are in unconfined mode.
2 processes have profiles defined.
2 processes are in enforce mode.
   /usr/sbin/apache2 (1899)
   /usr/sbin/apache2 (1902)
0 processes are in complain mode.
"""


def test_apache_apparmor_profiles_are_manual_with_evidence():
    record = _record(_bundle("Debian", aa_status=_ran(AA_STATUS)), "12.2")

    assert record["status"] == "MANUAL"
    assert record["evidence"] == {
        "profiles": [
            {"name": "/usr/sbin/apache2", "mode": "enforce"},
            {"name": "/usr/sbin/apache2//DEFAULT_URI", "mode": "enforce"},
            {"name": "/usr/sbin/apache2//HANDLING_UNTRUSTED_INPUT", "mode": "enforce"},
            {"name": "/usr/sbin/apache2//phpsysinfo", "mode": "complain"},
        ]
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
