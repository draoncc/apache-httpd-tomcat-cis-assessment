"""CIS HTTPD sections 11 (SELinux) and 12 (AppArmor), from host-wide evidence."""

import functools
import posixpath
import re

from .report import EvidenceError, Outcome

# The MAC system each OS family ships; the other one's controls are NA.
MAC_SYSTEMS = {"RedHat": "SELinux", "Debian": "AppArmor", "Suse": "AppArmor"}


def _applies_to(system):
    def decorate(check):
        @functools.wraps(check)
        def wrapper(instance):
            family = instance.host.get("os_family")
            if MAC_SYSTEMS.get(family) != system:
                return Outcome("NA", None, f"{system} does not apply to {family} hosts")
            return check(instance)

        return wrapper

    return decorate


def _stdout(instance, key):
    result = instance.host_command(key)
    if result.get("rc") != 0:
        raise EvidenceError(
            f"{key} exited {result.get('rc')}: {result.get('stderr', '').strip()}"
        )
    return result["stdout"]


def _fields(text):
    """`Key:   value` lines, as printed by sestatus."""
    pairs = (line.split(":", 1) for line in text.splitlines() if ":" in line)
    return {key.strip(): value.strip() for key, value in pairs}


@_applies_to("SELinux")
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
    names = {
        "httpd",
        "apache2",
        posixpath.basename(instance.evidence.get("binary") or ""),
    }
    processes = []
    for line in _stdout(instance, "ps").splitlines():
        fields = line.split(None, 2)
        if len(fields) == 3 and fields[1] in names:
            processes.append(
                {"pid": int(fields[0]), "comm": fields[1], "label": fields[2]}
            )
    return processes


@_applies_to("SELinux")
def httpd_process_contexts(instance):
    evidence = {"processes": _apache_processes(instance)}
    return Outcome(
        "MANUAL",
        evidence,
        "Review that every Apache process runs in the httpd_t context",
    )


@_applies_to("SELinux")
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


@_applies_to("AppArmor")
def apparmor_enabled(instance):
    # aa-status exit codes: 0 enabled, 1 disabled, 2 no policy loaded,
    # 3 no control files, 4 insufficient privilege, 42 internal error.
    result = instance.host_command("aa_enabled")
    rc, stderr = result.get("rc"), result.get("stderr", "")
    evidence = {"aa-status --enabled": {"rc": rc, "stderr": stderr}}
    if rc == 0:
        return Outcome("PASS", evidence, "AppArmor is enabled")
    if rc is None and "No such file or directory" in stderr:
        return Outcome(
            "FAIL", evidence, "aa-status not found: AppArmor is not installed"
        )
    if rc == 4:
        raise EvidenceError(f"aa-status: insufficient privilege: {stderr.strip()}")
    if rc in (1, 2, 3):
        return Outcome(
            "FAIL", evidence, f"AppArmor is not enabled (aa-status exited {rc})"
        )
    raise EvidenceError(f"aa-status --enabled exited {rc}: {stderr.strip()}")


_PROFILE_MODE = re.compile(r"^\d+ profiles are in (?P<mode>\S+) mode\.$")


@_applies_to("AppArmor")
def apache_profiles(instance):
    # aa-status lists profiles indented under `N profiles are in <mode> mode.`
    profiles, mode = [], None
    for line in _stdout(instance, "aa_status").splitlines():
        if not line.startswith(" "):
            found = _PROFILE_MODE.match(line.strip())
            mode = found["mode"] if found else None
        elif mode and re.search(r"apache2|httpd", line):
            profiles.append({"name": line.strip(), "mode": mode})
    return Outcome(
        "MANUAL",
        {"profiles": profiles},
        "Review the Apache AppArmor profile (e.g. /etc/apparmor.d/usr.sbin.apache2) "
        "and its includes for least privilege",
    )


@_applies_to("AppArmor")
def apache_enforce_mode(instance):
    # ps shows the AppArmor label: `<profile> (<mode>)` or `unconfined`.
    processes = _apache_processes(instance)
    if not processes:
        raise EvidenceError("no running Apache processes to check confinement of")
    evidence = {"processes": processes}
    loose = [p for p in processes if not p["label"].endswith(" (enforce)")]
    if loose:
        pids = ", ".join(str(p["pid"]) for p in loose)
        return Outcome("FAIL", evidence, f"Apache processes not enforced: {pids}")
    return Outcome("PASS", evidence, "Apache processes are confined in enforce mode")


@_applies_to("SELinux")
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
