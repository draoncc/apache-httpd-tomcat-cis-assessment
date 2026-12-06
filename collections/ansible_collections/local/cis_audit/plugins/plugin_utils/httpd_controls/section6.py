"""CIS section 6: Operations - Logging, Monitoring and Maintenance.

Logging is judged per context: the main server and each <VirtualHost>,
which inherits what it does not set itself.
"""

import fnmatch
import posixpath
import re

from ..posix import privilege
from ..report import Control, EvidenceError, Outcome
from ._common import section_tag, where

# Policy (role vars `httpd_cis_audit_<key>`), CIS values by default.
POLICY_DEFAULTS = {"log_retention_days_min": 91}

# LogLevel severities, least verbose first.
_LEVELS = (
    "emerg",
    "alert",
    "crit",
    "error",
    "warn",
    "notice",
    "info",
    "debug",
    *(f"trace{n}" for n in range(1, 9)),
)
_DEFAULT_LOGLEVEL = "warn"
_DEFAULT_ERRORLOG = "logs/error_log"


def _contexts(instance, *names):
    """(label, scope) of the main server, each virtual host, and each other
    section directly holding one of the directives `names`."""
    holding = {
        d.scope[-1] for n in names for d in instance.all_directives(n) if d.scope
    }
    sections = [
        s for s in instance.config.sections if s.is_("VirtualHost") or s in holding
    ]
    return [("server", ())] + [(section_tag(s), (*s.scope, s)) for s in sections]


def _effective(instance, name, scope):
    """`name` directives applying to `scope`, outermost scope first.

    httpd merges a section's config over its enclosing one's whatever their
    order in the file, so file order counts only within one scope.
    """
    found = instance.all_directives(name)
    return [
        d for depth in range(len(scope) + 1) for d in found if d.scope == scope[:depth]
    ]


def _verbosity(directive, level):
    try:
        return _LEVELS.index(level.lower())
    except ValueError:
        raise EvidenceError(
            f"LogLevel {level!r} at {directive.file}:{directive.line} is not a level"
        ) from None


def _log_level(directives):
    """(base level, {module: level}) after applying `directives` in order.

    A level without a module resets every module to it (httpd LogLevel).
    """
    base, modules = _DEFAULT_LOGLEVEL, {}
    for directive in directives:
        for arg in directive.args:
            module, _, level = arg.rpartition(":")
            _verbosity(directive, level)
            if module:
                modules[module.lower()] = level.lower()
            else:
                base, modules = level.lower(), {}
    return base, modules


def _log_level_problems(base, modules):
    notice, info = _LEVELS.index("notice"), _LEVELS.index("info")
    problems = []
    if _LEVELS.index(base) < notice:
        problems.append(f"LogLevel {base}, expected notice or more verbose")
    core = modules.get("core", base)
    if _LEVELS.index(core) < info:
        problems.append(f"core module logs at {core}, expected info or more verbose")
    problems += [
        f"{module} module logs at {level}, expected notice or more verbose"
        for module, level in modules.items()
        if module != "core" and _LEVELS.index(level) < notice
    ]
    return problems


def _error_log_of(instance, scope):
    """Effective ErrorLog value for `scope`, and its evidence."""
    logs = _effective(instance, "ErrorLog", scope)
    if not logs:
        return _DEFAULT_ERRORLOG, {"default": _DEFAULT_ERRORLOG}
    return logs[-1].value, where(logs[-1])


def _error_log(instance):
    contexts, failed = [], []
    for label, scope in _contexts(instance, "LogLevel"):
        levels = _effective(instance, "LogLevel", scope)
        base, modules = _log_level(levels)
        problems = _log_level_problems(base, modules)
        target, error_log = _error_log_of(instance, scope)
        if target.lower() in ("/dev/null", ""):
            problems.append(f"ErrorLog {target or 'empty'} discards errors")
        contexts.append(
            {
                "context": label,
                "LogLevel": {"level": base, "modules": modules},
                "LogLevel_directives": [where(d) for d in levels],
                "ErrorLog": error_log,
            }
        )
        failed += [f"{label}: {p}" for p in problems]
    evidence = {"contexts": contexts}
    if failed:
        return Outcome("FAIL", evidence, "; ".join(failed))
    return Outcome("PASS", evidence, "Error log and LogLevel are configured")


def _judge_syslog(evidence):
    """(verdict, finding) for CIS 6.2 from its evidence."""
    contexts = evidence["contexts"]
    files = [c["context"] for c in contexts if not c["syslog"] and not c["piped"]]
    if files:
        return (
            "FAIL",
            f"{len(files)} of {len(contexts)} context(s) don't log errors to"
            f" syslog: {', '.join(files)}",
        )
    piped = [c["context"] for c in contexts if c["piped"]]
    if piped:
        return None, f"can't judge where a piped ErrorLog goes: {', '.join(piped)}"
    return "PASS", "every context logs errors to syslog"


def _syslog_error_log(instance):
    contexts = []
    for label, scope in _contexts(instance):
        target, error_log = _error_log_of(instance, scope)
        syslog = target.lower().startswith("syslog")
        contexts.append(
            {
                "context": label,
                "ErrorLog": error_log,
                "syslog": syslog,
                "piped": target.startswith("|"),
            }
        )
    using = sum(c["syslog"] for c in contexts)
    evidence = {"contexts": contexts}
    verdict, finding = _judge_syslog(evidence)
    return Outcome(
        "MANUAL",
        evidence,
        f"Verify error logging goes to a syslog facility; {using} of"
        f" {len(contexts)} context(s) log to syslog; {finding}",
        verdict,
    )


# mod_log_config tokens: `%`, modifiers (`<`, `>`, `!400,501`), `{arg}`, letter.
_TOKEN = re.compile(
    r"%(?P<final>[<>]?)(?:!?\d+(?:,\d+)*)?(?:\{(?P<arg>[^}]*)\})?(?P<letter>[a-zA-Z])"
)
# CIS 6.3 tokens: (shown as, accepted (final, header, letter) forms).
_REQUIRED_TOKENS = (
    ("%h", {("", "", "h"), ("", "x-forwarded-for", "i")}),
    ("%l", {("", "", "l")}),
    ("%u", {("", "", "u")}),
    ("%t", {("", "", "t")}),
    ("%r", {("", "", "r")}),
    ("%>s", {(">", "", "s")}),
    ("%b", {("", "", "b")}),
    ("%{Referer}i", {("", "referer", "i")}),
    ("%{User-agent}i", {("", "user-agent", "i")}),
)
# TransferLog without a nickless LogFormat logs Common Log Format.
_COMMON_LOG_FORMAT = '%h %l %u %t "%r" %>s %b'


def _missing_tokens(fmt):
    found = {
        (
            m["final"],
            (m["arg"] or "").lower() if m["letter"] == "i" else "",
            m["letter"],
        )
        for m in _TOKEN.finditer(fmt)
    }
    return [shown for shown, forms in _REQUIRED_TOKENS if not forms & found]


def _log_format(instance, scope, nickname):
    """Format a nickname stands for in `scope`; httpd takes an unknown one
    as a literal format."""
    formats = _effective(instance, "LogFormat", scope)
    named = [d for d in formats if len(d.args) > 1 and d.args[1] == nickname]
    return named[-1].args[0] if named else nickname


def _access_log(instance, scope, directive):
    if directive.is_("TransferLog"):
        formats = [
            d for d in _effective(instance, "LogFormat", scope) if len(d.args) == 1
        ]
        fmt = formats[-1].args[0] if formats else _COMMON_LOG_FORMAT
    elif len(directive.args) < 2:
        raise EvidenceError(
            f"{directive.name} at {directive.file}:{directive.line} has no format"
        )
    else:
        fmt = directive.args[1]
        if "%" not in fmt:
            fmt = _log_format(instance, scope, fmt)
    return where(directive) | {
        "target": directive.args[0] if directive.args else "",
        "format": fmt,
        "missing": _missing_tokens(fmt),
        # `env=` / `expr=` log only some requests.
        "conditional": any(
            a.lower().startswith(("env=", "expr=")) for a in directive.args[2:]
        ),
    }


_ACCESS_LOGS = ("CustomLog", "TransferLog")


def _context_access_logs(instance, scope):
    """Access log directives in effect for `scope`."""
    found = [d for d in instance.directives if any(d.is_(n) for n in _ACCESS_LOGS)]
    # A virtual host with logs of its own doesn't use the server's;
    # GlobalLog applies everywhere.
    logs = [d for d in found if d.scope == scope] or [d for d in found if not d.scope]
    return logs + instance.all_directives("GlobalLog")


def _judge_access_logs(evidence):
    """(verdict, finding) for CIS 6.3 from its evidence."""
    failed = []
    for c in evidence["contexts"]:
        if not c["logs"]:
            failed.append(f"{c['context']}: no access log")
        failed += [
            f"{c['context']}: {log['target']} lacks {', '.join(log['missing'])}"
            for log in c["logs"]
            if log["missing"]
        ]
    if failed:
        return "FAIL", "; ".join(failed)
    conditional = [
        f"{c['context']}: {log['target']}"
        for c in evidence["contexts"]
        for log in c["logs"]
        if log["conditional"]
    ]
    if conditional:
        return None, f"can't judge a conditional access log: {', '.join(conditional)}"
    return "PASS", "every context has an access log with CIS tokens"


def _access_logs(instance):
    contexts = []
    for label, scope in _contexts(instance):
        logs = _context_access_logs(instance, scope)
        contexts.append(
            {
                "context": label,
                "logs": [_access_log(instance, scope, d) for d in logs],
            }
        )
    incomplete = sum(
        1 for c in contexts if not c["logs"] or any(log["missing"] for log in c["logs"])
    )
    evidence = {"contexts": contexts}
    verdict, finding = _judge_access_logs(evidence)
    return Outcome(
        "MANUAL",
        evidence,
        "Verify each context's access log target and format; "
        f"{incomplete} of {len(contexts)} context(s) lack an access log or"
        f" CIS format tokens; {finding}",
        verdict,
    )


def _log_targets(instance):
    """(context, directive or None for the default ErrorLog, target) of
    every error and access log, context by context."""
    targets = []
    for label, scope in _contexts(instance):
        logs = _effective(instance, "ErrorLog", scope)
        if logs:
            targets.append((label, logs[-1], logs[-1].args[0] if logs[-1].args else ""))
        else:
            targets.append((label, None, _DEFAULT_ERRORLOG))
        targets += [
            (label, log, log.args[0] if log.args else "")
            for log in _context_access_logs(instance, scope)
        ]
    return targets


def _is_file(target):
    # Piped logs (`|program`, `|$program`) and syslog are not files.
    return target and not target.startswith("|") and target.split(":")[0] != "syslog"


def log_files(instance):
    """Absolute paths of the files the instance logs to (ServerRoot-relative
    ones resolved), in config order: collection resolves their symlinks."""
    paths = [instance.resolve(t) for _, _, t in _log_targets(instance) if _is_file(t)]
    return list(dict.fromkeys(paths))


_PERIOD_DAYS = {"hourly": 1 / 24, "daily": 1, "weekly": 7, "monthly": 30, "yearly": 365}
_LOGROTATE_CONF = "/etc/logrotate.conf"
_SCRIPTS = ("postrotate", "prerotate", "firstaction", "lastaction", "preremove")
_LOGROTATE_WORD = re.compile(r'"([^"]*)"|\'([^\']*)\'|([^\s"\']+)')


def _logrotate_file(files, path):
    collected = files.get(path)
    if not collected or "content" not in collected:
        reason = (collected or {}).get("error", "not collected")
        raise EvidenceError(f"{path}: {privilege(reason)}")
    return collected["content"]


def _logrotate_rules(files):
    """logrotate rules from /etc/logrotate.conf and what it includes, each
    with the global settings in force where it starts."""
    settings = {"period": None, "rotate": 0}
    rules = []

    def read(path):
        # `pending`: patterns of a stanza whose `{` is still to come; like
        # logrotate, a top-level line not starting with a letter lists files.
        stanza, script, pending = None, False, None
        for number, raw in enumerate(_logrotate_file(files, path).splitlines(), 1):
            text = raw.split("#")[0]
            words = ["".join(g) for g in _LOGROTATE_WORD.findall(text)]
            if not words:
                continue
            key = words[0].lower()
            if script:
                script = key != "endscript"
            elif key in _SCRIPTS:
                script = True
            elif (
                stanza is None
                and key != "}"
                and (pending or "{" in text or not text.lstrip()[0].isalpha())
            ):
                pending = pending or {"line": number, "patterns": []}
                pending["patterns"] += [w for w in words if w != "{"]
                if "{" in text:
                    stanza = {"file": path, **pending} | settings
                    pending = None
            elif key == "}":
                rules.append(stanza)
                stanza = None
            else:
                target = settings if stanza is None else stanza
                if key in _PERIOD_DAYS:
                    target["period"] = key
                elif key == "rotate" and len(words) > 1 and words[1].isdigit():
                    target["rotate"] = int(words[1])
                elif key == "include" and stanza is None and len(words) > 1:
                    include(words[1])

    def include(target):
        if target in files:
            read(target)
            return
        for path in sorted(p for p in files if posixpath.dirname(p) == target):
            read(path)

    # Absent (logrotate not installed) is evidence; unreadable is not.
    if files.get(_LOGROTATE_CONF, {}).get("error", "").startswith("file not found"):
        return None
    read(_LOGROTATE_CONF)
    return rules


def _rotation(rules, paths):
    for rule in rules:
        for pattern in rule["patterns"]:
            if any(fnmatch.fnmatchcase(p, pattern) for p in paths):
                days = _PERIOD_DAYS.get(rule["period"])
                return {
                    "file": rule["file"],
                    "line": rule["line"],
                    "pattern": pattern,
                    "period": rule["period"],
                    "rotate": rule["rotate"],
                    "retention_days": None
                    if days is None
                    else int(rule["rotate"] * days),
                }
    return None


def _real_paths(instance, paths):
    if not paths:
        return {}
    result = instance.command("log_paths")
    argv = result.get("argv") or []
    asked = argv[argv.index("--") + 1 :] if "--" in argv else []
    return dict(zip(asked, result["stdout"].splitlines(), strict=False))


def _judge_rotation(evidence):
    """(verdict, finding) for CIS 6.4 from its evidence."""
    minimum = evidence["retention_days_min"]
    files = evidence["files"]
    if not files:
        return None, "can't judge: no log is a file"
    unmatched = [f["path"] for f in files if f["rotation"] is None]
    short = [
        f["path"]
        for f in files
        if f["rotation"]
        and f["rotation"]["retention_days"] is not None
        and f["rotation"]["retention_days"] < minimum
    ]
    failed = []
    if unmatched:
        failed.append(f"no logrotate rule: {', '.join(unmatched)}")
    if short:
        failed.append(f"keep less than {minimum} days: {', '.join(short)}")
    if failed:
        return "FAIL", "; ".join(failed)
    unknown = [f["path"] for f in files if f["rotation"]["retention_days"] is None]
    if unknown:
        return None, f"can't judge a rule without a period: {', '.join(unknown)}"
    return "PASS", f"every log file keeps {minimum} days or more"


def _log_rotation(instance):
    targets = _log_targets(instance)
    rules = _logrotate_rules(instance.evidence.get("files", {}))
    note = "" if rules is not None else f"; no {_LOGROTATE_CONF}"
    rules = rules or []
    minimum = instance.policy["log_retention_days_min"]
    paths, not_files = {}, []
    for label, directive, target in targets:
        if _is_file(target):
            paths.setdefault(instance.resolve(target), []).append(label)
        else:
            not_files.append({"context": label, "directive": directive.text})
    real = _real_paths(instance, list(paths))
    logs = []
    for path, contexts in paths.items():
        realpath = real.get(path)
        logs.append(
            {
                "path": path,
                "realpath": realpath,
                "contexts": list(dict.fromkeys(contexts)),
                "rotation": _rotation(rules, [p for p in (realpath, path) if p]),
            }
        )
    unmatched = sum(1 for log in logs if log["rotation"] is None)
    short = sum(
        1
        for log in logs
        if log["rotation"] and (log["rotation"]["retention_days"] or 0) < minimum
    )
    evidence = {"files": logs, "not_files": not_files, "retention_days_min": minimum}
    verdict, finding = _judge_rotation(evidence)
    return Outcome(
        "MANUAL",
        evidence,
        f"Verify every log, each virtual host's too, rotates keeping {minimum}"
        f" days or more; {unmatched} of {len(logs)} log file(s) match no"
        f" logrotate rule, {short} keep less than {minimum} days{note};"
        f" {finding}",
        verdict,
    )


def _patches(instance):
    # rc 1: not owned by any package (built from source), evidence too.
    query = instance.command("package", ok_rcs=(0, 1))
    package = query["stdout"].strip() if query["rc"] == 0 else None
    version = instance.evidence.get("product_version")
    source = f"package {package}" if package else "a build outside any package"
    return Outcome(
        "MANUAL",
        {"product_version": version, "package": package},
        f"Verify Apache {version} ({source}) has every security patch released"
        " more than a month ago",
    )


def _mod_security(instance):
    loaded = "security2_module" in instance.loaded_modules
    evidence = {"security2_module": loaded}
    if loaded:
        return Outcome("PASS", evidence, "ModSecurity (security2_module) is loaded")
    return Outcome("FAIL", evidence, "ModSecurity (security2_module) is not loaded")


CONTROLS = (
    Control(
        id="6.1",
        title="Ensure the Error Log Filename and Severity Level Are Configured "
        "Correctly",
        level=1,
        automated=True,
        section=6,
        check=_error_log,
    ),
    Control(
        id="6.2",
        title="Ensure a Syslog Facility Is Configured for Error Logging",
        level=2,
        automated=False,
        section=6,
        check=_syslog_error_log,
    ),
    Control(
        id="6.3",
        title="Ensure the Server Access Log Is Configured Correctly",
        level=1,
        automated=False,
        section=6,
        check=_access_logs,
    ),
    Control(
        id="6.4",
        title="Ensure Log Storage and Rotation Is Configured Correctly",
        level=1,
        automated=False,
        section=6,
        check=_log_rotation,
    ),
    Control(
        id="6.5",
        title="Ensure Applicable Patches Are Applied",
        level=1,
        automated=False,
        section=6,
        check=_patches,
    ),
    Control(
        id="6.6",
        title="Ensure ModSecurity Is Installed and Enabled",
        level=2,
        automated=True,
        section=6,
        check=_mod_security,
    ),
)
