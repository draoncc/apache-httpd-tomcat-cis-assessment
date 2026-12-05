"""CIS section 7: Establish and Protect Logging Facilities."""

import re

from .. import tomcat_config as config
from ..report import Control, Outcome
from . import _common as common

POLICY_DEFAULTS = {
    # CIS 7.5: request date and time, URL, remote and local IP, method,
    # local port, query string, status.
    "access_log_pattern_fields": ["%t", "%U", "%a", "%A", "%m", "%p", "%q", "%s"],
}

ACCESS_LOG_VALVES = (
    "org.apache.catalina.valves.AccessLogValve",
    "org.apache.catalina.valves.ExtendedAccessLogValve",
)
# AccessLogValve's pattern aliases.
_ALIASES = {
    "common": '%h %l %u %t "%r" %s %b',
    "combined": '%h %l %u %t "%r" %s %b "%{Referer}i" "%{User-Agent}i"',
}
_PARAMETERIZED = re.compile(r"%\{[^}]*\}\w")
_FIELD = re.compile(r"%\w")


def _apps(instance):
    return common.applications(instance)


def _app_logging(instance):
    apps = _apps(instance)
    if not apps:
        return Outcome("NA", None, "No application deployed")
    paths = [a.file("logging") for a in apps]
    missing = [p for p in paths if common.collected(instance, p, optional=True) is None]
    evidence = {"apps": [a.name for a in apps], "missing": missing}
    if missing:
        return Outcome("FAIL", evidence, "Application without its own logging")
    return Outcome("PASS", evidence, "Every application has its own logging")


def _logging_files(instance):
    """conf/logging.properties and every application's own."""
    paths = [common.base_path(instance, "conf", "logging.properties")]
    paths += [
        p
        for p in (a.file("logging") for a in _apps(instance))
        if common.exists(instance, p)
    ]
    return paths


def _is_off(props, key):
    return props.get(key, "").strip().upper() == "OFF"


def _file_handler(instance):
    files, failing = {}, []
    for path in _logging_files(instance):
        props = common.properties_file(instance, path)
        handlers = config.handlers(props)
        file_handlers = [h for h in handlers if h.endswith("FileHandler")]
        on = [h for h in file_handlers if not _is_off(props, f"{h}.level")]
        files[path] = {"handlers": handlers, "level": props.get(".level")}
        if not on or _is_off(props, ".level"):
            failing.append(path)
    evidence = {"files": files, "failing": failing}
    if failing:
        return Outcome("FAIL", evidence, "Logging without a file handler, or off")
    return Outcome("PASS", evidence, "Every logging.properties logs to a file")


def _app_contexts(instance):
    """(path, tree or None) of every application's META-INF/context.xml."""
    return [
        (path, common.xml(instance, path, optional=True))
        for path in (a.file("context") for a in _apps(instance))
    ]


def _valves(tree):
    if tree is None:
        return []
    return [
        v
        for v in common.elements(tree, "Valve")
        if v.get("className") in ACCESS_LOG_VALVES
    ]


def _class_name(instance):
    contexts = _app_contexts(instance)
    if not contexts:
        return Outcome("NA", None, "No application deployed")
    missing = sorted(path for path, tree in contexts if not _valves(tree))
    evidence = {"files": [p for p, _ in contexts], "missing": missing}
    if missing:
        return Outcome("FAIL", evidence, "Application context without AccessLogValve")
    return Outcome("PASS", evidence, "Every application context has AccessLogValve")


def _valve_directories(instance):
    valves = [
        common.location(path, v) | {"directory": v.get("directory", "logs")}
        for path, tree in _app_contexts(instance)
        for v in _valves(tree)
    ]
    return Outcome(
        "MANUAL",
        {"valves": valves},
        "Check each access log directory is o-rwx and owned by tomcat_admin:tomcat",
    )


def _fields(pattern):
    pattern = _ALIASES.get(pattern, pattern)
    return set(_FIELD.findall(_PARAMETERIZED.sub("", pattern)))


def _pattern(instance):
    contexts = _app_contexts(instance)
    if not contexts:
        return Outcome("NA", None, "No application deployed")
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
        return Outcome("FAIL", evidence, "Access log pattern lacks required fields")
    return Outcome("PASS", evidence, "Access log patterns have every required field")


def _log_dirs(instance):
    base = instance.evidence.get("catalina_base")
    home = instance.evidence.get("catalina_home")
    dirs = []
    for path in _logging_files(instance):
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
    owner = instance.policy["config_owner"]
    account = common.service_account_of(instance)
    root = common.root_finding(account)
    group = None if root else account["group"]
    dirs = [
        {"dir": d} | common.stat(instance, d) | {"secure": False}
        for d in _log_dirs(instance)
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
