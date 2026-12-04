"""CIS HTTPD sections 11 (SELinux, from host-wide evidence) and 12 (AppArmor).

Targets are RHEL (DESIGN.md): SELinux applies; AppArmor never does and is
NA without evidence.
"""

import posixpath

from . import httpd_config
from .report import EvidenceError, Outcome, manual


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


def _judge_process_contexts(evidence):
    processes = evidence["processes"]
    if not processes:
        return None, "no Apache processes are running"
    # An SELinux context is user:role:type[:level].
    fields = {p["pid"]: p["label"].split(":") for p in processes}
    unlabeled = [f"{pid} ({':'.join(f)})" for pid, f in fields.items() if len(f) < 3]
    if unlabeled:
        return None, f"no SELinux context: {', '.join(unlabeled)}"
    types = {pid: f[2] for pid, f in fields.items()}
    outside = [f"{pid} ({t})" for pid, t in types.items() if t != "httpd_t"]
    if outside:
        return "FAIL", f"{len(outside)} not in httpd_t: {', '.join(outside)}"
    return "PASS", f"all {len(processes)} Apache processes run in httpd_t"


httpd_process_contexts = manual(
    "Review that every Apache process runs in the httpd_t context",
    lambda instance: {"processes": _apache_processes(instance)},
    _judge_process_contexts,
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


def _enabled_booleans(instance):
    # getsebool -a: `name --> on`
    pairs = (
        line.split(" --> ") for line in _stdout(instance, "getsebool").splitlines()
    )
    return {
        "enabled_booleans": [
            p[0]
            for p in pairs
            if len(p) == 2 and p[0].startswith("httpd_") and p[1] == "on"
        ],
        "allowed_booleans": _names(instance.policy["selinux_booleans_allowed"]),
    }


def _names(value):
    """A list policy whose default is unset (None): coerce_policy can't type
    it, so an extra var's comma-separated string is split here."""
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    return value


def _judge_booleans(evidence):
    allowed = evidence["allowed_booleans"]
    if allowed is None:
        return None, "no allowed-boolean policy is set"
    extra = [b for b in evidence["enabled_booleans"] if b not in allowed]
    if extra:
        return "FAIL", f"{len(extra)} enabled but not allowed: {', '.join(extra)}"
    return "PASS", "every enabled httpd boolean is allowed"


httpd_booleans = manual(
    "Review that only the necessary httpd SELinux booleans are enabled",
    _enabled_booleans,
    _judge_booleans,
)
