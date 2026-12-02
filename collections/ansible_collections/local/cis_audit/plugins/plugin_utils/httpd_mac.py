"""CIS HTTPD sections 11 (SELinux, from host-wide evidence) and 12 (AppArmor).

Targets are RHEL (DESIGN.md): SELinux applies; AppArmor never does and is
NA without evidence.
"""

import posixpath

from . import httpd_config
from .report import EvidenceError, Outcome


def _stdout(instance, key):
    return httpd_config.command(instance.host.get("commands", {}), key)["stdout"]


def _fields(text):
    """`Key:   value` lines, as printed by sestatus."""
    pairs = (line.split(":", 1) for line in text.splitlines() if ":" in line)
    return {key.strip(): value.strip() for key, value in pairs}


def selinux_enforcing(instance):
    fields = _fields(_stdout(instance, "sestatus"))
    keys = ("SELinux status", "Current mode", "Mode from config file")
    evidence = {key: fields.get(key) for key in keys}
    if evidence["SELinux status"] is None:
        raise EvidenceError("sestatus printed no SELinux status")
    if evidence["SELinux status"] != "enabled":
        return Outcome("FAIL", evidence, "SELinux is disabled")
    modes = (evidence["Current mode"], evidence["Mode from config file"])
    if modes != ("enforcing", "enforcing"):
        return Outcome(
            "FAIL",
            evidence,
            "SELinux current mode is {}, configured mode is {}; "
            "both must be enforcing".format(*modes),
        )
    return Outcome("PASS", evidence, "SELinux is enforcing")


def _apache_processes(instance):
    """Apache processes from `ps -e -o pid=,comm=,label=`.

    Matched by command name, so instances sharing a binary share processes.
    """
    names = {"httpd", posixpath.basename(instance.evidence.get("binary") or "")}
    processes = []
    for line in _stdout(instance, "ps").splitlines():
        fields = line.split(None, 2)
        if len(fields) == 3 and fields[1] in names:
            processes.append(
                {"pid": int(fields[0]), "comm": fields[1], "label": fields[2]}
            )
    return processes


def httpd_process_contexts(instance):
    evidence = {"processes": _apache_processes(instance)}
    return Outcome(
        "MANUAL",
        evidence,
        "Review that every Apache process runs in the httpd_t context",
    )


def httpd_t_not_permissive(instance):
    lines = _stdout(instance, "semodule_list").splitlines()
    modules = [line.split()[0] for line in lines if line.strip()]
    if not modules:
        raise EvidenceError("semodule -l listed no modules")
    evidence = {
        "permissive_modules": [m for m in modules if m.startswith("permissive_")]
    }
    if "permissive_httpd_t" in modules:
        return Outcome("FAIL", evidence, "httpd_t is a permissive domain")
    return Outcome("PASS", evidence, "httpd_t is not a permissive domain")


def apparmor_not_applicable(instance):
    return Outcome("NA", None, "AppArmor does not apply to RHEL hosts")


def httpd_booleans(instance):
    # getsebool -a: `name --> on`
    pairs = (
        line.split(" --> ") for line in _stdout(instance, "getsebool").splitlines()
    )
    enabled = [
        p[0]
        for p in pairs
        if len(p) == 2 and p[0].startswith("httpd_") and p[1] == "on"
    ]
    return Outcome(
        "MANUAL",
        {"enabled_booleans": enabled},
        "Review that only the necessary httpd SELinux booleans are enabled",
    )
