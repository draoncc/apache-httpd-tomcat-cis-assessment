"""Print a JSON snapshot of the target's file tree and service states.

Run before and after the audit; the two must be identical. Runs on the
target's Python (3.12). Each exemption below is listed, with its reason, in
docs/testing.md (Read-only snapshot); add new ones there too. Scenarios
add their own with --exclude PATH and --ignore-service GLOB (the VM suite:
molecule/vm/molecule.yml).
"""

import argparse
import fnmatch
import hashlib
import json
import os
import stat
import subprocess

EXCLUDE = {
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/var/log/journal",
    os.path.dirname(os.path.abspath(__file__)),
}


def _reader_scratch(path):
    """Database scratch any reader rewrites; the databases are still hashed."""
    name = os.path.basename(path)
    return name.endswith(".sqlite-shm") or name.startswith("__db.")


def _entry(path):
    st = os.lstat(path)
    entry = {"mode": oct(st.st_mode), "uid": st.st_uid, "gid": st.st_gid}
    if stat.S_ISLNK(st.st_mode):
        entry["target"] = os.readlink(path)
    elif stat.S_ISREG(st.st_mode) and not _reader_scratch(path):
        with open(path, "rb") as f:
            entry["sha256"] = hashlib.sha256(f.read()).hexdigest()
    return entry


def files(exclude):
    tree = {}
    for root, dirs, names in os.walk("/"):
        dirs[:] = [d for d in dirs if os.path.join(root, d) not in exclude]
        names = [n for n in names if os.path.join(root, n) not in exclude]
        for name in dirs + names:
            path = os.path.join(root, name)
            tree[path] = _entry(path)
    return tree


def services(ignore):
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
    return {
        b["Id"]: b
        for b in blocks
        if "Id" in b and not any(fnmatch.fnmatch(b["Id"], g) for g in ignore)
    }


parser = argparse.ArgumentParser()
parser.add_argument("--exclude", action="append", default=[])
parser.add_argument("--ignore-service", action="append", default=[])
args = parser.parse_args()
print(
    json.dumps(
        {
            "files": files(EXCLUDE | set(args.exclude)),
            "services": services(args.ignore_service),
        },
        sort_keys=True,
    )
)
