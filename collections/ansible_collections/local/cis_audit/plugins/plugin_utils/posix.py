"""Accounts and file metadata collected from a target with read-only commands."""

import posixpath
import re
import shlex
from dataclasses import dataclass

from .report import EvidenceError

_FIND_ERROR = re.compile(r"^find: [‘'](?P<path>.*)[’']: (?P<reason>.+)$")
_UID_MIN = re.compile(r"^\s*UID_MIN\s+(?P<value>\d+)", re.MULTILINE)
DEFAULT_UID_MIN = 1000


def privilege(reason):
    """Reason for unreadable evidence, marked when it is for lack of privilege."""
    # slurp says "file is not readable"; httpd says "(13)Permission denied".
    if "not readable" in reason or "Permission denied" in reason:
        return f"insufficient privilege: {reason}"
    return reason


def command_record(result):
    """Bundle record of one `ansible.builtin.command` result: `argv` (a
    list), `rc`, `stdout`, `stderr`.

    A command that could not start (e.g. not installed) has the errno as rc,
    the reason only in msg and `cmd` as one shell-quoted string: report rc
    null, the reason as stderr, and `cmd` split back into its argv.
    """
    argv = result.get("cmd")
    if isinstance(argv, str):
        argv = shlex.split(argv)
    if result.get("msg", "").startswith("[Errno"):
        return {"argv": argv, "rc": None, "stdout": "", "stderr": result["msg"]}
    return {
        "argv": argv,
        "rc": result.get("rc"),
        "stdout": result.get("stdout", ""),
        "stderr": result.get("stderr") or result.get("msg", ""),
    }


def started(result):
    """`result`; EvidenceError naming the command as typed when it could not
    start (rc null, see `command_record`)."""
    if result.get("rc") is None:
        argv = " ".join(result.get("argv") or [])
        raise EvidenceError(f"{argv} could not run: {result.get('stderr', '').strip()}")
    return result


# Field count and numeric fields per getent database.
_GETENT = {"passwd": (7, (2, 3)), "group": (4, (2,)), "shadow": (9, ())}


def getent(result, db):
    """Fields of a `getent <db> <key>` entry, or None when there is none."""
    what = f"getent {db}"
    if result is None:
        raise EvidenceError(f"{what} was not collected")
    if started(result).get("rc") == 2:  # key not found
        return None
    if result.get("rc") != 0:
        raise EvidenceError(
            f"{what} exited {result.get('rc')}: {result.get('stderr', '').strip()}"
        )
    line = next(iter(result.get("stdout", "").splitlines()), "")
    fields = line.split(":")
    count, numeric = _GETENT[db]
    if len(fields) != count or not all(fields[i].isdigit() for i in numeric):
        raise EvidenceError(f"{what}: unparseable entry {line!r}")
    return fields


@dataclass(frozen=True)
class Entry:
    owner: str
    group: str
    mode: int
    type: str  # find %y: d, f, l, ...
    path: str
    fstype: str | None = None

    def report(self):
        entry = {
            "path": self.path,
            "owner": self.owner,
            "group": self.group,
            "mode": f"{self.mode:04o}",
            "type": self.type,
        }
        if self.fstype is not None:
            entry["fstype"] = self.fstype
        return entry


@dataclass(frozen=True)
class Listing:
    entries: tuple[Entry, ...]
    missing: tuple[str, ...]  # requested paths that do not exist


def listing(result, what):
    """Parse `find -printf` output (formats in the httpd role's collect.yml).

    Lines are `%u\\t%g\\t%m\\t%y\\t[%F\\t]%p`; the path comes last.

    Unreadable paths are ERROR (insufficient privilege), never a pass.
    """
    if result is None:
        raise EvidenceError(f"{what} was not collected")
    missing, other = [], []
    for line in started(result).get("stderr", "").splitlines():
        match = _FIND_ERROR.match(line)
        if match and match["reason"] == "No such file or directory":
            missing.append(match["path"])
        elif match and match["reason"] == "Permission denied":
            raise EvidenceError(f"insufficient privilege: {line}")
        elif line.strip():
            other.append(line)
    if other or (result.get("rc") != 0 and not missing):
        reason = "; ".join(other) or f"exited {result.get('rc')}"
        raise EvidenceError(f"{what}: {reason}")
    entries = []
    for line in result.get("stdout", "").splitlines():
        fields = line.split("\t", 5)
        if len(fields) == 5:
            fields.insert(4, None)  # listing without fstype
        try:
            owner, group, mode, type_, fstype, path = fields
            entries.append(Entry(owner, group, int(mode, 8), type_, path, fstype))
        except ValueError:
            raise EvidenceError(f"{what}: unparseable line {line!r}") from None
    return Listing(tuple(entries), tuple(missing))


def uid_min(files, path="/etc/login.defs"):
    """UID_MIN from login.defs: (value, source)."""
    collected = files.get(path)
    if collected is None:
        raise EvidenceError(f"{path} was not collected")
    if "content" not in collected:
        if "not found" in collected.get("error", "").lower():
            return DEFAULT_UID_MIN, "default"
        raise EvidenceError(f"{path}: {collected['error']}")
    match = _UID_MIN.search(collected["content"])
    if not match:
        return DEFAULT_UID_MIN, "default"
    return int(match["value"]), path


# Mount types (`find -printf %F`) whose files live on another host.
NETWORK_FILESYSTEMS = frozenset(
    (
        "nfs nfs4 cifs smb3 smbfs ncpfs afs coda 9p ceph lustre glusterfs "
        "gfs2 ocfs2 davfs beegfs gpfs orangefs pvfs2 sshfs s3fs"
    ).split()
)


def network_filesystem(fstype):
    """True for a mount type served over the network (`fuse.<type>` too)."""
    return fstype.removeprefix("fuse.") in NETWORK_FILESYSTEMS


def within(path, roots):
    """True when `path` is one of `roots` or below one."""
    path = posixpath.normpath(path)
    return any(
        path == root or path.startswith(root.rstrip("/") + "/") for root in roots
    )
