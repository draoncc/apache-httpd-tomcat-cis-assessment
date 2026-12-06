"""CIS section 7: Establish and Protect Logging Facilities."""

import re

from .. import tomcat_config as config
from ..report import Control, EvidenceError, Outcome
from . import _common as common

POLICY_DEFAULTS = {
    # CIS 7.5: request date and time, URL, remote and local IP, method,
    # local port, query string, status.
    "access_log_pattern_fields": ["%t", "%U", "%a", "%A", "%m", "%p", "%q", "%s"],
}

# AccessLogValve's pattern aliases.
_ALIASES = {
    "common": '%h %l %u %t "%r" %s %b',
    "combined": '%h %l %u %t "%r" %s %b "%{Referer}i" "%{User-Agent}i"',
}
_PARAMETERIZED = re.compile(r"%\{[^}]*\}\w")
_FIELD = re.compile(r"%\w")


def _inspected(apps):
    """The `apps` whose own config is read."""
    return [a for a in apps if a.inspected]


def _app_logging(instance):
    apps = common.applications(instance)
    if not apps:
        return Outcome("NA", None, "No application deployed")
    paths = [a.file("logging") for a in _inspected(apps)]
    missing = [p for p in paths if common.collected(instance, p, optional=True) is None]
    evidence = {"apps": [a.name for a in apps], "missing": missing}
    if missing:
        outcome = Outcome("FAIL", evidence, "Application without its own logging")
    else:
        outcome = Outcome("PASS", evidence, "Every application has its own logging")
    return common.unless_inspected(outcome, apps)


def _logging_files(instance, apps):
    """conf/logging.properties and every one of the `apps`' own that is read."""
    paths = [common.base_path(instance, "conf", "logging.properties")]
    paths += [
        p
        for p in (a.file("logging") for a in _inspected(apps))
        if common.exists(instance, p)
    ]
    return paths


def _is_off(props, key):
    return props.get(key, "").strip().upper() == "OFF"


def _file_handler(instance):
    apps = common.applications(instance)
    files, failing = {}, []
    for path in _logging_files(instance, apps):
        props = common.properties_file(instance, path)
        handlers = config.handlers(props)
        file_handlers = [h for h in handlers if h.endswith("FileHandler")]
        on = [h for h in file_handlers if not _is_off(props, f"{h}.level")]
        files[path] = {"handlers": handlers, "level": props.get(".level")}
        if not on or _is_off(props, ".level"):
            failing.append(path)
    evidence = {"files": files, "failing": failing}
    if failing:
        outcome = Outcome("FAIL", evidence, "Logging without a file handler, or off")
    else:
        outcome = Outcome("PASS", evidence, "Every logging.properties logs to a file")
    return common.unless_inspected(outcome, apps)


def _app_contexts(apps, instance):
    """(path, tree or None) of the META-INF/context.xml of each of the
    `apps` whose config is read."""
    return [
        (path, common.xml(instance, path, optional=True))
        for path in (a.file("context") for a in _inspected(apps))
    ]


def _valves(tree):
    if tree is None:
        return []
    return [
        v
        for v in common.elements(tree, "Valve")
        if v.get("className") in config.ACCESS_LOG_VALVES
    ]


def _class_name(instance):
    apps = common.applications(instance)
    if not apps:
        return Outcome("NA", None, "No application deployed")
    contexts = _app_contexts(apps, instance)
    missing = sorted(path for path, tree in contexts if not _valves(tree))
    evidence = {"files": [p for p, _ in contexts], "missing": missing}
    if missing:
        outcome = Outcome(
            "FAIL", evidence, "Application context without AccessLogValve"
        )
    else:
        outcome = Outcome(
            "PASS", evidence, "Every application context has AccessLogValve"
        )
    return common.unless_inspected(outcome, apps)


def _valve_directories(instance):
    # Judged like 7.6: the config owner (policy) and the service group; a
    # root service account FAILs and no group is compared.
    apps = common.applications(instance)
    owner = instance.policy["config_owner"]
    account = common.service_account_of(instance)
    root = common.root_finding(account)
    base = instance.evidence.get("catalina_base")
    home = instance.evidence.get("catalina_home")
    valves = []
    for path, tree in _app_contexts(apps, instance):
        for valve in _valves(tree):
            directory = config.access_log_dir(valve, base, home)
            valves.append(
                common.location(path, valve)
                | {"directory": valve.get("directory", "logs"), "dir": directory}
                | _valve_dir_stat(instance, directory)
            )
    evidence = {
        "owner": owner,
        "group": None if root else account["group"],
        "root": root,
        "valves": valves,
    }
    verdict, finding = _judge_valve_directories(evidence)
    owners = owner if root else f"{owner}:{account['group']}"
    outcome = Outcome(
        "MANUAL",
        evidence,
        f"Check each access log directory is o-rwx and owned by {owners}; {finding}",
        verdict,
    )
    return common.unless_inspected(outcome, apps)


def _valve_dir_stat(instance, directory):
    """Metadata of access log `directory`; `error` when not inspected."""
    try:
        return common.stat(instance, directory)
    except EvidenceError as exc:
        return {"error": str(exc)}


def _judge_valve_directories(evidence):
    owner, group, root = evidence["owner"], evidence["group"], evidence["root"]
    if not evidence["valves"]:
        return None, "no AccessLogValve directory to judge"
    if root:
        return "FAIL", root
    judged = [v for v in evidence["valves"] if "error" not in v]
    insecure = list(
        dict.fromkeys(v["dir"] for v in judged if not _secure_dir(v, owner, group))
    )
    if insecure:
        return "FAIL", (
            f"{len(insecure)} access log directory(ies) not o-rwx and owned by "
            f"{owner}:{group}: {', '.join(insecure)}"
        )
    errors = list(dict.fromkeys(v["error"] for v in evidence["valves"] if "error" in v))
    if errors:
        return None, "; ".join(errors)
    return "PASS", f"every access log directory o-rwx, owned by {owner}:{group}"


def _fields(pattern):
    pattern = _ALIASES.get(pattern, pattern)
    return set(_FIELD.findall(_PARAMETERIZED.sub("", pattern)))


def _pattern(instance):
    apps = common.applications(instance)
    if not apps:
        return Outcome("NA", None, "No application deployed")
    contexts = _app_contexts(apps, instance)
    required = instance.policy["access_log_pattern_fields"]
    valves, without = [], []
    for path, tree in contexts:
        found = _valves(tree)
        if not found:
            without.append(path)
        for valve in found:
            pattern = valve.get("pattern", "common")
            missing = [f for f in required if f not in _fields(pattern)]
            valves.append(
                common.location(path, valve) | {"pattern": pattern, "missing": missing}
            )
    evidence = {"required": required, "valves": valves, "without_valve": without}
    if without or any(v["missing"] for v in valves):
        outcome = Outcome("FAIL", evidence, "Access log pattern lacks required fields")
    else:
        outcome = Outcome(
            "PASS", evidence, "Access log patterns have every required field"
        )
    return common.unless_inspected(outcome, apps)


def _log_dirs(instance, apps):
    base = instance.evidence.get("catalina_base")
    home = instance.evidence.get("catalina_home")
    dirs = []
    for path in _logging_files(instance, apps):
        props = common.properties_file(instance, path)
        for directory in config.file_handler_dirs(props, base, home).values():
            if directory not in dirs:
                dirs.append(directory)
    return dirs


def _secure_dir(stat, owner, group):
    mode = int(stat.get("mode") or "0", 8)
    return (
        stat.get("exists")
        and stat.get("isdir")
        and stat.get("owner") == owner
        and (group is None or stat.get("group") == group)
        and not mode & 0o007
    )


def _log_dir_location(instance):
    # As section 4: the config owner (policy) and the service group; a root
    # service account FAILs and no group is compared.
    apps = common.applications(instance)
    return common.unless_inspected(_log_dir_outcome(instance, apps), apps)


def _log_dir_outcome(instance, apps):
    owner = instance.policy["config_owner"]
    account = common.service_account_of(instance)
    root = common.root_finding(account)
    group = None if root else account["group"]
    dirs = [
        {"dir": d} | common.stat(instance, d) | {"secure": False}
        for d in _log_dirs(instance, apps)
    ]
    for entry in dirs:
        entry["secure"] = bool(_secure_dir(entry, owner, group))
    evidence = {"owner": owner, "group": group, "dirs": dirs}
    insecure = not all(d["secure"] for d in dirs)
    if root:
        found = [f"Log directory not o-rwx and owned by {owner}"] if insecure else []
        return Outcome("FAIL", evidence, "; ".join([root, *found]))
    if insecure:
        return Outcome(
            "FAIL", evidence, f"Log directory not o-rwx and owned by {owner}:{group}"
        )
    return Outcome("PASS", evidence, f"Log directories o-rwx, owned by {owner}:{group}")


def _controls():
    return (
        Control("7.1", "Application specific logging", 2, True, 7, _app_logging),
        Control(
            "7.2",
            "Specify file handler in logging.properties files",
            1,
            True,
            7,
            _file_handler,
        ),
        Control(
            "7.3",
            "Ensure className is set correctly in context.xml",
            2,
            True,
            7,
            _class_name,
        ),
        Control(
            "7.4",
            "Ensure directory in context.xml is a secure location",
            1,
            False,
            7,
            _valve_directories,
        ),
        Control(
            "7.5", "Ensure pattern in context.xml is correct", 1, True, 7, _pattern
        ),
        Control(
            "7.6",
            "Ensure directory in logging.properties is a secure location",
            1,
            True,
            7,
            _log_dir_location,
        ),
    )


TOMCAT_9 = _controls()
TOMCAT_10_1 = _controls()
