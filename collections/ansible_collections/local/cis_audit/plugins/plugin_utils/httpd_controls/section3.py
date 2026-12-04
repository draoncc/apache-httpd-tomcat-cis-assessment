"""CIS section 3: Principles, Permissions, and Ownership.

Judged against the instance's service account (`Instance.account`) and
file metadata listed by collection (`posix.listing`). `$APACHE_PREFIX` is
ServerRoot, as in ansible-lockdown/APACHE-2.4-CIS (MIT,
(c) 2020 Mindpoint Group / Lockdown Enterprise).
"""

import posixpath

from .. import posix
from ..report import Control, EvidenceError, Outcome, manual

# Shared by unrelated daemons; CIS 3.1 rationale rules them out.
SHARED_ACCOUNTS = ("nobody", "daemon")
INVALID_SHELLS = (
    "/sbin/nologin",
    "/usr/sbin/nologin",
    "/bin/false",
    "/usr/bin/false",
    "/dev/null",
)
# Listed entries per record; the count is always complete.
MAX_ENTRIES = 25
# Entries a verdict's message names.
NAMED_ENTRIES = 5


def _workers(instance):
    """uids of the running instance's worker processes."""
    result = instance.command("workers", ok_rcs=(0, 1))  # ps: 1 = no children
    uids = result["stdout"].split()
    if not all(uid.isdigit() for uid in uids):
        raise EvidenceError(f"ps: unparseable uids {result['stdout']!r}")
    return [int(uid) for uid in uids]


def _non_root_user(instance):
    config = instance.run_config
    user, group = instance.account()
    passwd = instance.getent("passwd")
    group_entry = instance.getent("group")
    uid_min, uid_min_source = posix.uid_min(instance.evidence["files"])
    evidence = {
        "User": config.user and config.user[0],
        "Group": config.group and config.group[0],
        "account": {"user": user, "group": group},
        "uid": passwd and int(passwd[2]),
        "gid": group_entry and int(group_entry[2]),
        "UID_MIN": uid_min,
        "UID_MIN_source": uid_min_source,
    }
    problems = []
    for directive, configured in (("User", config.user), ("Group", config.group)):
        if configured and (configured[0] == "root" or configured[1] == 0):
            problems.append(f"{directive} is root")
    if passwd is None:
        problems.append(f"user {user} does not exist")
    else:
        uid = int(passwd[2])
        if uid == 0:
            problems.append(f"user {user} has uid 0")
        elif uid >= uid_min:
            problems.append(f"uid {uid} is not a system uid (UID_MIN {uid_min})")
        if passwd[0] in SHARED_ACCOUNTS:
            problems.append(f"user {passwd[0]} is shared with other daemons")
    if group_entry is None:
        problems.append(f"group {group} does not exist")
    else:
        gid = int(group_entry[2])
        if gid == 0:
            problems.append(f"group {group} has gid 0")
        if passwd is not None and int(passwd[3]) != gid:
            problems.append(f"primary group of {user} is not {group}")
    if instance.evidence.get("running"):
        workers = _workers(instance)
        evidence["worker_uids"] = sorted(set(workers))
        if passwd is not None and any(uid != int(passwd[2]) for uid in workers):
            problems.append(f"worker processes do not all run as {user}")
    if problems:
        return Outcome("FAIL", evidence, "; ".join(problems))
    return Outcome("PASS", evidence, f"Runs as non-root system account {user}:{group}")


def _passwd(instance):
    user, _ = instance.account()
    passwd = instance.getent("passwd")
    if passwd is None:
        raise EvidenceError(f"user {user} does not exist")
    return passwd


def _invalid_shell(instance):
    passwd = _passwd(instance)
    evidence = {"user": passwd[0], "shell": passwd[6]}
    if passwd[6] in INVALID_SHELLS:
        return Outcome("PASS", evidence, f"{passwd[0]} has shell {passwd[6]}")
    return Outcome("FAIL", evidence, f"{passwd[0]} has login shell {passwd[6]}")


def _account_locked(instance):
    user = _passwd(instance)[0]
    shadow = instance.getent("shadow")
    if shadow is None:
        raise EvidenceError(
            f"insufficient privilege or no shadow entry: getent shadow {user}"
        )
    # Collection masks the hash; only lock markers survive.
    locked = shadow[1][:1] in ("!", "*")
    evidence = {"user": user, "locked": locked}
    if locked:
        return Outcome("PASS", evidence, f"{user} password is locked")
    state = "empty" if not shadow[1] else "usable"
    return Outcome("FAIL", evidence, f"{user} password is {state}, not locked")


def _entries(found, **evidence):
    return evidence | {
        "count": len(found),
        "entries": [e.report() for e in found[:MAX_ENTRIES]],
    }


def _offending(evidence):
    """Judge `_entries` evidence: PASS with no entry, FAIL naming the first few."""
    count = evidence["count"]
    if not count:
        return "PASS", "none found"
    named = [e["path"] for e in evidence["entries"][:NAMED_ENTRIES]]
    more = ", ..." if count > len(named) else ""
    return "FAIL", f"{count} found: {', '.join(named)}{more}"


def _owners(instance):
    server_root = instance.run_config.server_root
    found = instance.listing("owners", f"find {server_root}")
    if server_root in found.missing:
        raise EvidenceError(f"ServerRoot {server_root} does not exist")
    return server_root, found.entries


def _owned_by_root(instance):
    server_root, entries = _owners(instance)
    found = [e for e in entries if e.owner != "root"]
    evidence = _entries(found, server_root=server_root)
    if found:
        return Outcome("FAIL", evidence, f"{len(found)} entries not owned by root")
    return Outcome("PASS", evidence, f"Everything under {server_root} owned by root")


def _group_owned_by_root(instance):
    # CIS prunes htdocs; every DocumentRoot may have a content group.
    server_root, entries = _owners(instance)
    roots = instance.document_roots
    found = [
        e for e in entries if e.group != "root" and not posix.within(e.path, roots)
    ]
    evidence = _entries(found, server_root=server_root, document_roots=roots)
    if found:
        return Outcome("FAIL", evidence, f"{len(found)} entries not in group root")
    return Outcome(
        "PASS",
        evidence,
        f"Everything under {server_root} in group root (DocumentRoots excepted)",
    )


def _writable(instance):
    """Group- or other-writable entries, symlinks followed (CIS `find -L`)."""
    roots = instance.writable_roots()
    found = instance.listing("writable", "find -L " + " ".join(roots))
    return [e for e in found.entries if e.type != "l"]  # broken symlinks


def _other_writable(instance):
    found = [e for e in _writable(instance) if e.mode & 0o002]
    return _entries(found, roots=instance.writable_roots())


def _group_writable(instance):
    roots = instance.document_roots
    found = [
        e
        for e in _writable(instance)
        if e.mode & 0o020 and not posix.within(e.path, roots)
    ]
    return _entries(found, server_root=instance.run_config.server_root)


def _document_root_group_writable(instance):
    _, group = instance.account()
    roots = instance.document_roots
    found = [
        e
        for e in _writable(instance)
        if e.mode & 0o020 and e.group == group and posix.within(e.path, roots)
    ]
    return _entries(found, document_roots=roots, group=group)


def _directory(instance, path):
    """Metadata of one runtime directory, as listed by collection."""
    found = instance.listing("dirs", "find -L -maxdepth 0")
    if path in found.missing:
        return {"path": path, "missing": True}
    for entry in found.entries:
        if entry.path == path:
            in_root = posix.within(path, instance.document_roots)
            return entry.report() | {"in_document_root": in_root}
    raise EvidenceError(f"{path} was not listed")


def _core_dump_directory(instance):
    path = instance.core_dump_directory
    if path is None:
        evidence = {
            "CoreDumpDirectory": None,
            "default": instance.run_config.server_root,
        }
        return Outcome(
            "MANUAL", evidence, "CoreDumpDirectory not set; the server root is used"
        )
    _, group = instance.account()
    evidence = {"CoreDumpDirectory": _directory(instance, path)}
    return Outcome(
        "MANUAL",
        evidence,
        f"Review {path}: owned by root, group {group}, no access for other, "
        "outside DocumentRoot",
    )


def _lock_file(instance):
    dirs = [_directory(instance, d) for d in instance.lock_directories]
    evidence = {"lock_directories": dirs}
    if not dirs:
        return Outcome("MANUAL", evidence, "No Mutex uses a lock file")
    return Outcome(
        "MANUAL",
        evidence,
        "Review lock directories: root:root, writable by root only, local "
        "filesystem, outside DocumentRoot",
    )


def _pid_file(instance):
    pid_file = instance.run_config.pid_file
    if pid_file is None:
        raise EvidenceError("httpd -t -D DUMP_RUN_CFG listed no PidFile")
    evidence = {
        "PidFile": pid_file,
        "directory": _directory(instance, posixpath.dirname(pid_file)),
    }
    return Outcome(
        "MANUAL",
        evidence,
        "Review PidFile directory: root:root, writable by root only, outside "
        "DocumentRoot",
    )


def _scoreboard_file(instance):
    scoreboard = instance.run_config.scoreboard_file
    if scoreboard is None:
        return Outcome(
            "MANUAL",
            {"ScoreBoardFile": None},
            "ScoreBoardFile not set; shared memory used",
        )
    evidence = {
        "ScoreBoardFile": scoreboard,
        "directory": _directory(instance, posixpath.dirname(scoreboard)),
    }
    return Outcome(
        "MANUAL",
        evidence,
        "Review ScoreBoardFile directory: root:root, writable by root only, "
        "local filesystem, outside DocumentRoot",
    )


def _application_writable(instance):
    _, group = instance.account()
    evidence = {"document_roots": instance.document_roots, "group": group}
    return Outcome(
        "MANUAL",
        evidence,
        "Review application-writable directories: single purpose, outside "
        "DocumentRoots, owned by root, not writable by other",
    )


CONTROLS = (
    Control(
        id="3.1",
        title="Ensure the Apache Web Server Runs As a Non-Root User",
        level=1,
        automated=True,
        section=3,
        check=_non_root_user,
    ),
    Control(
        id="3.2",
        title="Ensure the Apache User Account Has an Invalid Shell",
        level=1,
        automated=True,
        section=3,
        check=_invalid_shell,
    ),
    Control(
        id="3.3",
        title="Ensure the Apache User Account Is Locked",
        level=1,
        automated=True,
        section=3,
        check=_account_locked,
    ),
    Control(
        id="3.4",
        title="Ensure Apache Directories and Files Are Owned By Root",
        level=1,
        automated=True,
        section=3,
        check=_owned_by_root,
    ),
    Control(
        id="3.5",
        title="Ensure the Group Is Set Correctly on Apache Directories and Files",
        level=1,
        automated=True,
        section=3,
        check=_group_owned_by_root,
    ),
    Control(
        id="3.6",
        title="Ensure Other Write Access on Apache Directories and Files Is Restricted",
        level=1,
        automated=False,
        section=3,
        check=manual("Review entries writable by other", _other_writable, _offending),
    ),
    Control(
        id="3.7",
        title="Ensure the Core Dump Directory Is Secured",
        level=1,
        automated=False,
        section=3,
        check=_core_dump_directory,
    ),
    Control(
        id="3.8",
        title="Ensure the Lock File Is Secured",
        level=1,
        automated=False,
        section=3,
        check=_lock_file,
    ),
    Control(
        id="3.9",
        title="Ensure the Pid File Is Secured",
        level=1,
        automated=False,
        section=3,
        check=_pid_file,
    ),
    Control(
        id="3.10",
        title="Ensure the ScoreBoard File Is Secured",
        level=1,
        automated=False,
        section=3,
        check=_scoreboard_file,
    ),
    Control(
        id="3.11",
        title="Ensure Group Write Access for the Apache Directories and Files Is "
        "Properly Restricted",
        level=1,
        automated=False,
        section=3,
        check=manual(
            "Review entries group-writable outside DocumentRoots",
            _group_writable,
            _offending,
        ),
    ),
    Control(
        id="3.12",
        title="Ensure Group Write Access for the Document Root Directories and Files "
        "Is Properly Restricted",
        level=1,
        automated=False,
        section=3,
        check=manual(
            "Review DocumentRoot entries writable by the Apache group",
            _document_root_group_writable,
            _offending,
        ),
    ),
    Control(
        id="3.13",
        title="Ensure Access to Special Purpose Application Writable Directories is "
        "Properly Restricted",
        level=1,
        automated=False,
        section=3,
        check=_application_writable,
    ),
)
