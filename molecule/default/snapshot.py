"""Print a JSON snapshot of the target's file tree and service states.

Run before and after the audit; the two must be identical. Runs on the
target's Python (3.12).
"""

import hashlib
import json
import os
import stat
import subprocess

# Kernel/runtime filesystems, this script's own temp dir, the journal,
# which logs every command run on the host, and the running JVM's live
# performance counters (Debian tomcat10 runs as user tomcat).
EXCLUDE = {
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/var/log/journal",
    "/tmp/hsperfdata_tomcat",
    os.path.dirname(os.path.abspath(__file__)),
}


def _reader_scratch(path):
    """SQLite WAL index (RHEL 10 rpmdb.sqlite-shm) or Berkeley DB
    environment region (RHEL 8 /var/lib/rpm/__db.00N)."""
    name = os.path.basename(path)
    return name.endswith(".sqlite-shm") or name.startswith("__db.")


def _entry(path):
    st = os.lstat(path)
    entry = {"mode": oct(st.st_mode), "uid": st.st_uid, "gid": st.st_gid}
    if stat.S_ISLNK(st.st_mode):
        entry["target"] = os.readlink(path)
    elif stat.S_ISREG(st.st_mode) and not _reader_scratch(path):
        # Database readers rewrite these, e.g. `rpm -qf`; the databases
        # themselves are still hashed.
        with open(path, "rb") as f:
            entry["sha256"] = hashlib.sha256(f.read()).hexdigest()
    return entry


def files():
    tree = {}
    for root, dirs, names in os.walk("/"):
        dirs[:] = [d for d in dirs if os.path.join(root, d) not in EXCLUDE]
        for name in dirs + names:
            path = os.path.join(root, name)
            tree[path] = _entry(path)
    return tree


def services():
    out = subprocess.run(
        [
            "systemctl",
            "show",
            "--property=Id,ActiveState,SubState,MainPID,ExecMainStartTimestampMonotonic",
            "*.service",
        ],
        stdout=subprocess.PIPE,
        check=True,
    ).stdout.decode()  # text= needs 3.7
    blocks = [
        dict(ln.split("=", 1) for ln in b.splitlines()) for b in out.split("\n\n")
    ]
    return {b["Id"]: b for b in blocks if "Id" in b}


print(json.dumps({"files": files(), "services": services()}, sort_keys=True))
