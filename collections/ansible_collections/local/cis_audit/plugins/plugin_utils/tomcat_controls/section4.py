"""CIS section 4: Protect Tomcat Configurations.

Each control checks one path's owner, group and mode (`find -L -maxdepth 0`
listed by collection, `commands.permissions`), as CIS's `find -follow
-maxdepth 0 \\( -perm /... -o ! -user tomcat_admin -o ! -group tomcat \\)`:

- owner: `tomcat_cis_audit_config_owner` (CIS: tomcat_admin);
- group: the service group (`account.group`): the one the instance runs as,
  or `tomcat_cis_audit_service_group`. A root service account (user or
  group root) FAILs every control and no group is compared;
- mode: none of the bits CIS forbids.

CIS names `$CATALINA_HOME/conf`, `logs`, `temp`, `webapps` and the config
files; Tomcat reads those from `$CATALINA_BASE`. So they are checked under
both when the two differ, each location reported on its own; a path absent
from one location does not apply there only. `bin` stays under
`$CATALINA_HOME`. Tomcat 9 v1.2.0 and 10.1 v1.0.0 share 4.1-4.15.
"""

import posixpath
from dataclasses import dataclass

from .. import posix
from ..report import Control, EvidenceError, Outcome
from ._common import root_finding, service_account_of

# Policy (role vars `tomcat_cis_audit_<key>`), CIS values by default.
POLICY_DEFAULTS = {
    # CIS: an administrative account owns the files; the service group reads.
    "config_owner": "tomcat_admin",
}

# Mode bits CIS forbids (find -perm /...).
_DIRECTORY = 0o027  # o+rwx,g=w
_DIRECTORY_GROUP_WRITABLE = 0o007  # o+rwx (logs, temp)
_FILE = 0o177  # o+rwx,g+rwx,u+x
_READ_ONLY_FILE = 0o377  # o+rwx,g+rwx,u+wx (web.xml)


@dataclass(frozen=True)
class _Target:
    id: str
    title: str
    # "home", "base", or "both": CIS's $CATALINA_HOME path and the
    # $CATALINA_BASE one Tomcat reads.
    root: str
    parts: tuple
    forbidden: int
    # CATALINA_HOME / CATALINA_BASE themselves: missing is ERROR, not NA.
    required: bool = False

    def paths(self, home, base):
        """Locations to check, CATALINA_BASE's first, each once."""
        roots = {"home": [home], "base": [base], "both": [base, home]}[self.root]
        return list(
            dict.fromkeys(
                posixpath.join(posixpath.normpath(r), *self.parts) for r in roots
            )
        )


def _config_file(id_, name, title=None):
    forbidden = _READ_ONLY_FILE if name == "web.xml" else _FILE
    title = title or f"Restrict access to Tomcat {name}"
    return _Target(id_, title, "both", ("conf", name), forbidden)


_TARGETS = (
    _Target("4.1", "Restrict access to $CATALINA_HOME", "home", (), _DIRECTORY, True),
    _Target("4.2", "Restrict access to $CATALINA_BASE", "base", (), _DIRECTORY, True),
    _Target(
        "4.3",
        "Restrict access to Tomcat configuration directory",
        "both",
        ("conf",),
        _DIRECTORY,
    ),
    _Target(
        "4.4",
        "Restrict access to Tomcat logs directory",
        "both",
        ("logs",),
        _DIRECTORY_GROUP_WRITABLE,
    ),
    _Target(
        "4.5",
        "Restrict access to Tomcat temp directory",
        "both",
        ("temp",),
        _DIRECTORY_GROUP_WRITABLE,
    ),
    _Target(
        "4.6",
        "Restrict access to Tomcat binaries directory",
        "home",
        ("bin",),
        _DIRECTORY,
    ),
    _Target(
        "4.7",
        "Restrict access to Tomcat web application directory",
        "both",
        ("webapps",),
        _DIRECTORY,
    ),
    _config_file("4.8", "catalina.properties"),
    _config_file("4.9", "catalina.policy"),
    _config_file("4.10", "context.xml"),
    _config_file("4.11", "logging.properties"),
    _config_file("4.12", "server.xml"),
    _config_file("4.13", "tomcat-users.xml"),
    _config_file("4.14", "web.xml"),
    _config_file(
        "4.15", "jaspic-providers.xml", "Restrict access to jaspic-providers.xml"
    ),
)


def listed_paths(home, base):
    """Paths collection lists for section 4, or none without both roots."""
    if not home or not base:
        return []
    return list(dict.fromkeys(p for t in _TARGETS for p in t.paths(home, base)))


def _first_line(result):
    if not result or result.get("rc") != 0:
        return None
    return next(iter(result.get("stdout", "").splitlines()), "").strip() or None


def _unit_properties(result):
    if not result or result.get("rc") != 0:
        return None
    lines = result.get("stdout", "").splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line)


def service_account(ps, unit, service_user="", service_group="", primary=None):
    """{user, group} the instance runs as, for collection.

    `ps`: `ps -o user=,group= -p <pid>` of the running JVM; `unit`:
    `systemctl show --property=User,Group <unit>`; `primary`: `id -gn
    <user>`, looked up when only the user is known. Role overrides win; a
    unit without `User=` runs as root. Unknown parts are None.
    """
    running = (_first_line(ps) or "").split()
    properties = _unit_properties(unit)
    if service_user:
        user, group = service_user, None
    elif len(running) == 2:
        user, group = running
    elif properties is not None:
        user = properties.get("User") or "root"
        group = properties.get("Group") or (None if properties.get("User") else "root")
    else:
        user, group = None, None
    group = service_group or group or (_first_line(primary) if user else None)
    return {"user": user, "group": group}


def _entry(instance, path):
    """Listed metadata of `path`, or None when it does not exist."""
    found = posix.listing(
        instance.evidence.get("commands", {}).get("permissions"),
        "find -L -maxdepth 0",
    )
    if path in found.missing:
        return None
    for entry in found.entries:
        if entry.path == path:
            return entry
    raise EvidenceError(f"{path} was not listed")


def _problems(entry, owner, group, forbidden):
    problems = []
    if entry.owner != owner:
        problems.append(f"owner {entry.owner}, not {owner}")
    if group is not None and entry.group != group:
        problems.append(f"group {entry.group}, not {group}")
    if granted := entry.mode & forbidden:
        problems.append(f"mode {entry.mode:04o} grants {granted:04o}")
    return problems


def _check(target):
    def check(instance):
        evidence = instance.evidence
        paths = target.paths(evidence["catalina_home"], evidence["catalina_base"])
        account = service_account_of(instance)
        owner = instance.policy["config_owner"]
        root = root_finding(account)
        # A root account has no valid group: owner and mode are still judged.
        group = None if root else account["group"]
        locations, failing = [], []
        for path in paths:
            entry = _entry(instance, path)
            if entry is None:
                if target.required:
                    raise EvidenceError(f"{path} does not exist")
                locations.append({"path": path, "missing": True})
                continue
            problems = _problems(entry, owner, group, target.forbidden)
            locations.append(entry.report() | {"problems": problems})
            if problems:
                failing.append(f"{path}: " + "; ".join(problems))
        report = {
            "paths": locations,
            "expected": {
                "owner": owner,
                "group": group,
                "forbidden": f"{target.forbidden:04o}",
            },
            "account": {"user": account.get("user"), "group": account["group"]},
        }
        if root:
            return Outcome("FAIL", report, "; ".join([root, *failing]))
        if failing:
            return Outcome("FAIL", report, "; ".join(failing))
        present = [loc["path"] for loc in locations if not loc.get("missing")]
        if not present:
            return Outcome("NA", report, f"{' and '.join(paths)} do not exist")
        return Outcome("PASS", report, f"{', '.join(present)} restricted")

    return check


_CONTROLS = tuple(
    Control(
        id=t.id,
        title=t.title,
        level=1,
        automated=True,
        section=4,
        check=_check(t),
    )
    for t in _TARGETS
)

TOMCAT_9 = _CONTROLS
TOMCAT_10_1 = _CONTROLS
