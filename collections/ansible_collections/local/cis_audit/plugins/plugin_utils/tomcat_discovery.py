"""Tomcat instance discovery from systemd units and processes.

Pure functions over read-only command output; the role runs the commands.
"""

import posixpath
import re
import shlex

_BOOTSTRAP = "org.apache.catalina.startup.Bootstrap"
# Scripts in $CATALINA_HOME/bin that start the JVM.
_LAUNCHERS = ("catalina.sh", "startup.sh")
_ENVIRONMENT = ("CATALINA_BASE", "CATALINA_HOME")
_EXEC_ARGV = re.compile(r"argv\[\]=(?P<argv>.*?) ; ignore_errors=")
_RUNNING = ("active", "reloading")


def _units(show):
    """Property dicts per unit from `systemctl show` output."""
    for block in show.split("\n\n"):
        props = dict(ln.split("=", 1) for ln in block.splitlines() if "=" in ln)
        if "Id" in props:
            yield props


def _exec_start(value):
    found = _EXEC_ARGV.search(value or "")
    return found["argv"].split() if found else []


def _environment(value):
    """CATALINA_BASE / CATALINA_HOME from a unit's Environment property."""
    pairs = (item.split("=", 1) for item in shlex.split(value or "") if "=" in item)
    return {key: val for key, val in pairs if key in _ENVIRONMENT}


def _runs_tomcat(argv, environment):
    return bool(
        environment
        or _BOOTSTRAP in argv
        or (argv and posixpath.basename(argv[0]) in _LAUNCHERS)
    )


def _jvms(ps):
    """(pid, argv) of Tomcat JVMs."""
    for line in ps.splitlines():
        fields = line.split(None, 1)
        if len(fields) == 2 and _BOOTSTRAP in fields[1].split():
            yield int(fields[0]), fields[1].split()


def candidates(show, ps):
    """Candidate instances: Tomcat units, then Tomcat JVMs outside them.

    `show` is `systemctl show --property=Id,ActiveState,MainPID,ExecStart,
    Environment <units>`; `ps` is `ps -e -ww -o pid=,args=`.
    """
    found = []
    for props in _units(show):
        argv = _exec_start(props.get("ExecStart"))
        environment = _environment(props.get("Environment"))
        if not _runs_tomcat(argv, environment):
            continue
        found.append(
            {
                "unit": props["Id"],
                "running": props.get("ActiveState") in _RUNNING,
                "pid": int(props.get("MainPID") or 0) or None,
                "exec": argv,
                "environment": environment,
            }
        )
    claimed = {c["pid"] for c in found}
    for pid, argv in _jvms(ps):
        if pid not in claimed:
            found.append(
                {
                    "unit": None,
                    "running": True,
                    "pid": pid,
                    "exec": argv,
                    "environment": {},
                }
            )
    return found


def _properties(argv):
    """-Dcatalina.base / -Dcatalina.home values among JVM arguments."""
    found = {}
    for arg in argv:
        for key in ("base", "home"):
            if arg.startswith(f"-Dcatalina.{key}="):
                found.setdefault(key, arg.split("=", 1)[1])
    return found


def catalina_paths(candidate, cmdline):
    """CATALINA_BASE / CATALINA_HOME of a candidate.

    From the running JVM's arguments (`cmdline`, decoded argv or None), else
    the unit's Environment, else JVM arguments in its ExecStart, else the
    install its launcher script belongs to (<home>/bin/catalina.sh).
    """
    jvm = _properties(cmdline or [])
    environment = candidate["environment"]
    exec_start = _properties(candidate["exec"])
    argv = candidate["exec"]
    launcher_home = (
        posixpath.dirname(posixpath.dirname(argv[0]))
        if argv and posixpath.basename(argv[0]) in _LAUNCHERS
        else None
    )
    base = jvm.get("base") or environment.get("CATALINA_BASE") or exec_start.get("base")
    home = (
        jvm.get("home")
        or environment.get("CATALINA_HOME")
        or exec_start.get("home")
        or launcher_home
        or base
    )
    # A home without a base: Tomcat defaults CATALINA_BASE to CATALINA_HOME.
    return {"base": base or home, "home": home}


def instance_name(candidate, base):
    """Unit, else CATALINA_BASE, else the JVM's pid."""
    return candidate["unit"] or base or f"pid {candidate['pid']}"
