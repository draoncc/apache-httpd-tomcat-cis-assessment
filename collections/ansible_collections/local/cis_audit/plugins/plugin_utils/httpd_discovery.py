"""HTTPD instance discovery from systemd units and processes.

Pure functions over read-only command output; the role runs the commands.
"""

import posixpath
import re

_SERVER = "httpd"
# Launcher script that starts the httpd beside it.
_LAUNCHER = "apachectl"
_EXEC_ARGV = re.compile(r"argv\[\]=(?P<argv>.*?) ; ignore_errors=")
_RUNNING = ("active", "reloading")


def _is_server(path):
    return posixpath.basename(path) == _SERVER


def _is_launcher(path):
    return posixpath.basename(path) == _LAUNCHER


def _units(show):
    """Property dicts per unit from `systemctl show` output."""
    for block in show.split("\n\n"):
        props = dict(ln.split("=", 1) for ln in block.splitlines() if "=" in ln)
        if "Id" in props:
            yield props


def _exec_start(value):
    found = _EXEC_ARGV.search(value or "")
    return found["argv"].split() if found else []


def _masters(ps):
    """(pid, argv) of server processes whose parent is not a server process."""
    procs = []
    for line in ps.splitlines():
        fields = line.split(None, 2)
        if len(fields) == 3 and _is_server(fields[2].split()[0]):
            procs.append((int(fields[0]), int(fields[1]), fields[2].split()))
    pids = {pid for pid, _, _ in procs}
    return [(pid, argv) for pid, ppid, argv in procs if ppid not in pids]


def candidates(show, ps):
    """Candidate instances: HTTPD units, then server masters outside them.

    `show` is `systemctl show --property=Id,ActiveState,MainPID,ExecStart
    <units>`; `ps` is `ps -e -o pid=,ppid=,args=`.
    """
    found = []
    for props in _units(show):
        argv = _exec_start(props.get("ExecStart"))
        if not argv or not (_is_server(argv[0]) or _is_launcher(argv[0])):
            continue
        # A master in any unit state (activating, reloading, ...) is the
        # unit's, so it is never also listed as a process of its own.
        pid = int(props.get("MainPID") or 0) or None
        found.append(
            {
                "unit": props["Id"],
                "running": props.get("ActiveState") in _RUNNING,
                "pid": pid,
                "exec": argv,
            }
        )
    claimed = {c["pid"] for c in found}
    for pid, argv in _masters(ps):
        if pid not in claimed:
            found.append({"unit": None, "running": True, "pid": pid, "exec": argv})
    return found


def launch_siblings(candidate):
    """Binaries to look for beside a launcher script (stopped units only)."""
    argv = candidate["exec"]
    if candidate["pid"] or not argv or not _is_launcher(argv[0]):
        return []
    return [posixpath.join(posixpath.dirname(argv[0]), "httpd")]


def _drop_signal(args):
    """Arguments without `-k <signal>`: we only ever add -V, -M or -t."""
    out, skip = [], False
    for arg in args:
        if skip:
            skip = False
        elif arg == "-k":
            skip = True
        else:
            out.append(arg)
    return out


def option(args, flag):
    """Value of a `-d`/`-f` style option, separate or attached, or None."""
    value = None
    for i, arg in enumerate(args):
        if arg == flag and i + 1 < len(args):
            value = args[i + 1]
        elif arg.startswith(flag) and len(arg) > len(flag):
            value = arg[len(flag) :]
    return value


def launch(candidate, cmdline, exe, siblings):
    """How to run this instance's server binary for -V, -M and -t.

    `cmdline` is the master's /proc/<pid>/cmdline as decoded argv (or None),
    `exe` its /proc/<pid>/exe link target (or None), `siblings` existing
    sibling binaries of a launcher script.
    """
    if cmdline:
        binary = cmdline[0] if posixpath.isabs(cmdline[0]) else exe or cmdline[0]
        args = cmdline[1:]
    elif candidate["exec"] and _is_server(candidate["exec"][0]):
        binary = candidate["exec"][0]
        # Unexpanded $VARS ($OPTIONS from /etc/sysconfig/httpd) are skipped.
        args = [a for a in candidate["exec"][1:] if "$" not in a]
    else:
        binary = siblings[0] if siblings else None
        args = []
    args = _drop_signal(args)
    return {"binary": binary, "args": args, "argv": [binary, *args]}


# Group- or other-writable.
_WRITABLE = 0o022
_STICKY = 0o1000


def _untrusted(file):
    """Why a file (or directory) a non-root user could change is untrusted.
    A sticky directory (/tmp) is: others may own entries in it."""
    if "error" in file:
        return f"{file['path']}: {file['error']}"
    if file["owner"] != "root":
        return f"{file['path']} is owned by {file['owner']}, not root"
    mode = int(file["mode"], 8)
    if mode & _WRITABLE:
        return f"{file['path']} is group- or other-writable (mode {file['mode']})"
    if mode & _STICKY:
        return f"{file['path']} has the sticky bit set (mode {file['mode']})"
    return None


def trust(launch, binary, directories):
    """Launch with its server binary vetted before anything runs it.

    `binary` is the resolved (symlink-free) binary's {path, owner, group,
    mode}, or {path, error} when it could not be read; None when there is
    no binary. `directories` are the same of every directory above it, up
    to /. The resolved binary is what runs. `trust.refused` says why it
    must not run, else None.
    """
    if binary is None:
        refused = "no server binary found"
    else:
        refused = next(
            filter(None, (_untrusted(f) for f in [binary, *directories])), None
        )
        path = binary["path"]
        launch = launch | {"binary": path, "argv": [path, *launch["args"]]}
    return launch | {
        "trust": {"binary": binary, "directories": directories, "refused": refused}
    }


def config_path(args, httpd_root, server_config_file):
    """Main config: -f (or the compiled default) under -d (or HTTPD_ROOT);
    None when neither args nor `httpd -V` say."""
    config = option(args, "-f") or server_config_file
    root = option(args, "-d") or httpd_root
    if not config or not (root or posixpath.isabs(config)):
        return None
    return posixpath.join(root or "/", config)


def instance_name(candidate, config):
    """Unit, else config path, else the master's pid."""
    return candidate["unit"] or config or f"pid {candidate['pid']}"
