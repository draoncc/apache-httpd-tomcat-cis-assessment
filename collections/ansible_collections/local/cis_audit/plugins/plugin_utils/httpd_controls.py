"""CIS Apache HTTP Server 2.4 Benchmark v2.4.0 controls.

Parts adapted from ansible-lockdown/APACHE-2.4-CIS, marked where used:

    MIT License

    Copyright (c) 2020 Mindpoint Group / Lockdown Enterprise / Lockdown
    Enterprise Releases

    Permission is hereby granted, free of charge, to any person obtaining a
    copy of this software and associated documentation files (the
    "Software"), to deal in the Software without restriction, including
    without limitation the rights to use, copy, modify, merge, publish,
    distribute, sublicense, and/or sell copies of the Software, and to
    permit persons to whom the Software is furnished to do so, subject to
    the following conditions:

    The above copyright notice and this permission notice shall be included
    in all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
    OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
    MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
    IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
    CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
    TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
    SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
"""

import fnmatch
import ipaddress
import math
import re

from . import httpd_mac
from .httpd_config import Directive
from .report import Control, EvidenceError, Outcome

# Policy (role vars `httpd_cis_audit_<key>`), CIS values by default.
POLICY_DEFAULTS = {
    "required_modules": ["log_config_module"],
    "allowed_modules": [],
    "timeout_max": 10,
    "max_keepalive_requests_min": 100,
    "keepalive_timeout_max": 15,
    "request_header_timeout_max": 40,
    "request_body_timeout_max": 20,
    "limit_request_line_max": 8190,
    "limit_request_fields_max": 100,
    "limit_request_field_size_max": 8190,
    "limit_request_body_max": 102400,
}

_ACCESS = ("Require", "Allow", "Deny", "Order")


def _where(directive):
    return {"directive": directive.text, "file": directive.file, "line": directive.line}


def _named(directives, name):
    return [d for d in directives if d.is_(name)]


def _words(directive):
    return tuple(a.lower() for a in directive.args)


def _root_directories(instance):
    """Server-level `<Directory />` sections; elsewhere they don't apply."""
    return [s for s in instance.sections("Directory", "/") if not s.scope]


def _root_directives(instance, names):
    """Directives named `names` anywhere within the root directory, and evidence."""
    found = [
        d
        for section in _root_directories(instance)
        for d in instance.inside(section, direct=False)
        if any(d.is_(n) for n in names)
    ]
    evidence = {"Directory /": [_where(d) for d in found]}
    if not _root_directories(instance):
        evidence = {"Directory /": None}
    return found, evidence


def _no_root_directory(evidence):
    return Outcome("FAIL", evidence, "No server-level <Directory /> section")


def _root_denied(instance):
    found, evidence = _root_directives(instance, _ACCESS)
    if not _root_directories(instance):
        return _no_root_directory(evidence)
    # Anything nested, e.g. in <Limit>, applies only partially.
    direct = all(len(d.scope) == 1 for d in found)
    require, allow, deny, order = (_named(found, n) for n in _ACCESS)
    require_denied = (
        [_words(d) for d in require] == [("all", "denied")] and not allow and not deny
    )
    order_denied = (
        not require
        and not allow
        and ["".join(_words(d)) for d in order] == ["deny,allow"]
        and deny
        and all(_words(d) == ("from", "all") for d in deny)
    )
    if direct and (require_denied or order_denied):
        return Outcome("PASS", evidence, "Access to <Directory /> is denied")
    return Outcome(
        "FAIL",
        evidence,
        "<Directory /> needs only 'Require all denied', "
        "or 'Order Deny,Allow' with 'Deny from all'",
    )


def _root_single(name, allowed, also=()):
    """Check: `<Directory />` has exactly one `name`, with a value in `allowed`,
    and none of the directives named in `also`."""

    def check(instance):
        found, evidence = _root_directives(instance, (name, *also))
        if not _root_directories(instance):
            return _no_root_directory(evidence)
        values = [_words(d) for d in found if len(d.scope) == 1 and d.is_(name)]
        if len(values) == 1 and len(found) == 1 and values[0] in allowed:
            return Outcome("PASS", evidence, f"<Directory /> has {found[0].text}")
        expected = " or ".join(f"'{name} {' '.join(v)}'" for v in allowed)
        return Outcome("FAIL", evidence, f"<Directory /> needs only {expected}")

    return check


def _override_disabled(instance):
    found = [
        d
        for d in instance.directives
        if d.is_("AllowOverride") or d.is_("AllowOverrideList")
    ]
    enabled = [d for d in found if not d.is_("AllowOverride") or _words(d) != ("none",)]
    evidence = {"AllowOverride": [_where(d) for d in enabled or found]}
    if enabled:
        return Outcome("FAIL", evidence, f"{len(enabled)} directive(s) allow overrides")
    return Outcome("PASS", evidence, "No directory allows overrides")


def _path(value):
    return value.rstrip("/") or "/"


def _document_roots(instance):
    """Effective DocumentRoot of the main server and of each virtual host."""
    last = {}
    for d in instance.all_directives("DocumentRoot"):
        if not d.scope or (len(d.scope) == 1 and d.scope[0].is_("VirtualHost")):
            last[d.scope] = d
    return list(last.values())


def _web_root_restricted(instance):
    allowed = [("none",), ("multiviews",)]
    evidence, failed = [], []
    for root in _document_roots(instance):
        path = _path(root.args[0]) if root.args else ""
        # The main server's <Directory> applies to virtual hosts too.
        sections = [
            s
            for s in instance.sections("Directory")
            if s.scope in ((), root.scope) and s.args and _path(s.args[0]) == path
        ]
        options = [d for s in sections for d in instance.inside(s) if d.is_("Options")]
        evidence.append(
            {
                "path": path,
                "file": root.file,
                "line": root.line,
                "Options": [_where(d) for d in options],
            }
        )
        if [_words(d) for d in options] not in ([v] for v in allowed):
            failed.append(path)
    evidence = {"DocumentRoot": evidence}
    if not evidence["DocumentRoot"]:
        return Outcome("FAIL", evidence, "No DocumentRoot configured")
    if failed:
        return Outcome(
            "FAIL",
            evidence,
            f"<Directory> of {', '.join(failed)} needs only 'Options None' "
            "or 'Options Multiviews'",
        )
    return Outcome("PASS", evidence, "Web root Options are restricted")


def _options_without_includes(instance):
    found = instance.all_directives("Options")
    enabling = [d for d in found if {"includes", "+includes", "all"} & set(_words(d))]
    evidence = {"Options": [_where(d) for d in enabling]}
    if enabling:
        return Outcome("FAIL", evidence, "Options enable server-side Includes")
    return Outcome("PASS", evidence, "No Options enable server-side Includes")


def _server_level(instance, name):
    """Occurrences of `name` in the main server context, outside any section."""
    return [d for d in instance.all_directives(name) if not d.scope]


def _trace_disabled(instance):
    found = instance.all_directives("TraceEnable")
    evidence = {"TraceEnable": [_where(d) for d in found], "default": "on"}
    if not _server_level(instance, "TraceEnable"):
        return Outcome("FAIL", evidence, "TraceEnable not set at server level")
    if any(_words(d) != ("off",) for d in found):
        return Outcome("FAIL", evidence, "TraceEnable is not off everywhere")
    return Outcome("PASS", evidence, "TraceEnable is off")


def _forbids_all(rule):
    """RewriteRule whose pattern matches any path and whose flags forbid."""
    flags = rule.args[2].strip("[]").split(",") if len(rule.args) > 2 else []
    try:
        pattern = re.compile(rule.args[0])
    except (IndexError, re.error):
        return False
    return all(pattern.search(p) for p in ("/", "/index.html")) and any(
        f.strip().lower() in ("f", "forbidden") for f in flags
    )


def _rewrite_guard(instance, variable, matches):
    """Server-level RewriteCond on `variable` with a negated pattern accepted by
    `matches`, followed by a forbidding RewriteRule, with RewriteEngine on.

    Returns (compliant, evidence)."""
    engine = _server_level(instance, "RewriteEngine")
    evidence = {
        "RewriteEngine": _where(engine[-1]) if engine else None,
        "RewriteCond": None,
        "RewriteRule": None,
    }
    server = [d for d in instance.directives if not d.scope]
    for at, cond in enumerate(server):
        if not (
            cond.is_("RewriteCond")
            and len(cond.args) > 1
            and cond.args[0].upper() == variable
            and cond.args[1].startswith("!")
            and matches(cond.args[1])
        ):
            continue
        rule = next((d for d in server[at + 1 :] if d.is_("RewriteRule")), None)
        if rule and _forbids_all(rule):
            evidence |= {"RewriteCond": _where(cond), "RewriteRule": _where(rule)}
            break
    on = bool(engine) and _words(engine[-1]) == ("on",)
    return on and evidence["RewriteRule"] is not None, evidence


def _old_http_disallowed(instance):
    guarded, evidence = _rewrite_guard(
        instance, "%{THE_REQUEST}", lambda p: "HTTP/1.1" in p.replace("\\", "")
    )
    hosts = []
    for vhost in instance.sections("VirtualHost"):
        own = instance.inside(vhost)
        engine = [d for d in own if d.is_("RewriteEngine")]
        inherit = any(
            {"inherit", "inheritbefore"} & set(_words(d))
            for d in own
            if d.is_("RewriteOptions")
        )
        hosts.append(
            {
                "VirtualHost": " ".join(vhost.args),
                "file": vhost.file,
                "line": vhost.line,
                "inherits": inherit and _words(engine[-1]) == ("on",)
                if engine
                else False,
            }
        )
    evidence["VirtualHost"] = hosts
    if not guarded:
        return Outcome(
            "FAIL",
            evidence,
            "No server-level rewrite rule forbids pre-HTTP/1.1 requests",
        )
    if not all(h["inherits"] for h in hosts):
        return Outcome(
            "FAIL",
            evidence,
            "Virtual hosts need 'RewriteEngine On' and 'RewriteOptions Inherit'",
        )
    return Outcome("PASS", evidence, "Requests older than HTTP/1.1 are forbidden")


def _ip_requests_disallowed(instance):
    # `!^$` would only forbid requests without a Host header.
    guarded, evidence = _rewrite_guard(
        instance, "%{HTTP_HOST}", lambda p: p.lstrip("!").strip("^$") != ""
    )
    if guarded:
        return Outcome(
            "PASS", evidence, "Requests without an expected Host are forbidden"
        )
    return Outcome(
        "FAIL", evidence, "No server-level rewrite rule forbids IP based requests"
    )


def _listen_address(value):
    """Address part of a Listen argument, or None when only a port is given."""
    if value.startswith("["):
        return value[1 : value.find("]")]
    return value.rsplit(":", 1)[0] if ":" in value else None


def _listen_specific(instance):
    found = instance.all_directives("Listen")
    wildcard = []
    for d in found:
        address = _listen_address(d.args[0]) if d.args else None
        try:
            if address in (None, "*") or ipaddress.ip_address(address).is_unspecified:
                wildcard.append(d)
        except ValueError:
            pass  # a host name: specific
    evidence = {"Listen": [_where(d) for d in wildcard or found]}
    if not found:
        return Outcome("FAIL", evidence, "No Listen directive")
    if wildcard:
        return Outcome("FAIL", evidence, "Listen without a specific IP address")
    return Outcome("PASS", evidence, "Every Listen names a specific IP address")


def _matches_ht_files(section):
    """`<FilesMatch regex>`, `<Files ~ regex>` or `<Files wildcard>` covering
    both .htaccess and .htpasswd."""
    args = section.args
    if section.is_("Files") and args[:1] != ("~",):
        return len(args) == 1 and all(
            fnmatch.fnmatchcase(f, args[0]) for f in (".htaccess", ".htpasswd")
        )
    regex = args[-1] if args else None
    try:
        pattern = re.compile(regex) if regex else None
    except re.error:
        return False
    return bool(pattern) and all(pattern.search(f) for f in (".htaccess", ".htpasswd"))


def _ht_files_denied(instance):
    names = ("Files", "FilesMatch")
    sections = [
        s
        for s in instance.config.sections
        if any(s.is_(n) for n in names) and not s.scope and _matches_ht_files(s)
    ]
    evidence = _sections_with_access(instance, names, lambda s: s in sections)
    denied = False
    for section in sections:
        own = instance.inside(section)
        require = [_words(d) for d in _named(own, "Require")]
        deny = [_words(d) for d in _named(own, "Deny")]
        denied = denied or (
            require == [("all", "denied")]
            or (not require and not _named(own, "Allow") and ("from", "all") in deny)
        )
    if denied:
        return Outcome("PASS", evidence, "Access to .ht* files is denied")
    return Outcome(
        "FAIL", evidence, "No server-level <Files> or <FilesMatch> denies .ht* files"
    )


_FRAME_ANCESTORS = re.compile(r"frame-ancestors\s+'(none|self)'\s*(;|$)", re.I)


def _header_field(header):
    """Lowercased response header name a Header directive acts on, or None."""
    words = list(header.args)
    if words[:1] and words[0].lower() in ("always", "onsuccess"):
        words = words[1:]
    return words[1].lower() if len(words) > 1 else None


def _restricts_framing(header):
    words = list(header.args)
    if not words or words[0].lower() != "always" or len(words) < 4:
        return False
    action, name, value = (w.lower() for w in words[1:4])
    if action not in ("set", "append"):
        return False
    if name == "content-security-policy":
        return bool(_FRAME_ANCESTORS.search(words[3]))
    return name == "x-frame-options" and value in ("sameorigin", "deny")


def _framing_restricted(instance):
    fields = ("content-security-policy", "x-frame-options")
    found = [d for d in instance.all_directives("Header") if _header_field(d) in fields]
    evidence = {"Header": [_where(d) for d in found]}
    # The last server-level Header per field decides, e.g. a later unset.
    last = {_header_field(d): d for d in found if not d.scope}
    if any(_restricts_framing(d) for d in last.values()):
        return Outcome("PASS", evidence, "Browser framing is restricted")
    return Outcome(
        "FAIL",
        evidence,
        "No server-level 'Header always set' of Content-Security-Policy "
        "frame-ancestors or X-Frame-Options restricts framing",
    )


def _manual(message, collect):
    """Check for a non-automatable control: evidence to review, status MANUAL."""

    def check(instance):
        return Outcome("MANUAL", collect(instance), message)

    return check


def _sections_with_access(instance, names, keep=lambda section: True):
    return {
        "sections": [
            {
                "section": f"<{' '.join((s.name, *s.args))}>",
                "file": s.file,
                "line": s.line,
                "access": [
                    _where(d)
                    for d in instance.inside(s)
                    if any(d.is_(n) for n in _ACCESS)
                ],
            }
            for s in instance.config.sections
            if any(s.is_(n) for n in names) and keep(s)
        ]
    }


def _mentioning(instance, names, words):
    return [
        _where(d)
        for d in instance.directives
        if any(d.is_(n) for n in names)
        and any(w in a.lower() for a in d.args for w in words)
    ]


def _default_html_evidence(instance):
    return {
        "handlers": _mentioning(
            instance, ("SetHandler",), ("server-status", "server-info", "perl-status")
        ),
        "aliases": _mentioning(instance, ("Alias", "AliasMatch"), ("manual",)),
    }


def _cgi(instance):
    names = ("Script", "ScriptAlias", "ScriptAliasMatch")
    return {
        "cgi": [_where(d) for d in instance.directives if any(d.is_(n) for n in names)]
    }


def _methods(instance):
    evidence = _sections_with_access(instance, ("Limit", "LimitExcept"))
    evidence["AllowMethods"] = [
        _where(d) for d in instance.all_directives("AllowMethods")
    ]
    return evidence


def _hidden(word):
    def collect(instance):
        return _sections_with_access(
            instance,
            ("Files", "FilesMatch", "Directory", "DirectoryMatch"),
            lambda s: any(word in a.lower() for a in s.args),
        )

    return collect


def _header(name):
    def collect(instance):
        return {"Header": _mentioning(instance, ("Header",), (name.lower(),))}

    return collect


def _planning_checklist(instance):
    return Outcome(
        "MANUAL",
        None,
        "Review the pre-installation planning checklist; nothing to collect",
    )


def _multi_use(instance):
    evidence = {"enabled_services": instance.enabled_services}
    return Outcome(
        "MANUAL",
        evidence,
        "Review enabled services: the web server must be the only primary function",
    )


def _binaries(instance):
    version = re.search(r"Server version: (.+)", instance.command("version")["stdout"])
    if not version:
        raise EvidenceError("httpd -V output has no 'Server version:'")
    # rc 1: not owned by any package, which is evidence too.
    query = instance.command("package", ok_rcs=(0, 1))
    evidence = {
        "binary": instance.evidence.get("binary"),
        "server_version": version[1].strip(),
        "package_query": " ".join(query.get("argv") or []),
        "package": query["stdout"].strip() if query["rc"] == 0 else None,
    }
    found = (query["stdout"] or query.get("stderr", "")).strip()
    return Outcome(
        "MANUAL",
        evidence,
        f"Review that the binary comes from the appropriate vendor package: {found}",
    )


# Separate auth and LDAP module lists for review, as in ansible-lockdown
# APACHE-2.4-CIS task 2.1 (see the MIT notice at the top of this file);
# `^auth` widens its `auth._` to auth_basic_* and authnz_*.
def _auth_modules(instance):
    loaded = instance.loaded_modules
    evidence = {
        "auth": [m for m in loaded if m.startswith("auth")],
        "ldap": [m for m in loaded if "ldap" in m],
    }
    return Outcome(
        "MANUAL",
        evidence,
        "Review that only necessary auth and LDAP modules are loaded",
    )


def _log_config(instance):
    loaded = instance.loaded_modules
    missing = [m for m in instance.policy["required_modules"] if m not in loaded]
    evidence = {"missing": missing, "loaded": loaded}
    if missing:
        return Outcome("FAIL", evidence, f"Not loaded: {', '.join(missing)}")
    return Outcome("PASS", evidence, "Required modules are loaded")


def _disabled(pattern):
    """Check failing when a loaded module matches `pattern` (CIS `httpd -M | grep`)."""
    regex = re.compile(pattern)

    def check(instance):
        matched = [m for m in instance.loaded_modules if regex.search(m)]
        permitted = set(instance.policy["allowed_modules"])
        disallowed = [m for m in matched if m not in permitted]
        evidence = {
            "disallowed": disallowed,
            "allowed": [m for m in matched if m in permitted],
        }
        if disallowed:
            return Outcome("FAIL", evidence, f"Loaded: {', '.join(disallowed)}")
        return Outcome("PASS", evidence, "No such module loaded")

    return check


def _server_tokens(instance):
    found = instance.last_directive("ServerTokens")
    if found is None:
        evidence = {"ServerTokens": None, "default": "Full"}
        return Outcome("FAIL", evidence, "ServerTokens not set; default is Full")
    value = found.args[0] if found.args else ""
    evidence = {"ServerTokens": value, "file": found.file, "line": found.line}
    if value.lower() in ("prod", "productonly"):
        return Outcome("PASS", evidence, f"ServerTokens is {value}")
    return Outcome(
        "FAIL", evidence, f"ServerTokens is {value}, expected Prod or ProductOnly"
    )


def _occurrences(directives):
    return [{"value": d.value, "file": d.file, "line": d.line} for d in directives]


def _server_signature(instance):
    # Scopes are flattened: any ServerSignature other than Off fails.
    found = instance.all_directives("ServerSignature")
    enabled = [d for d in found if d.value.lower() != "off"]
    evidence = {"ServerSignature": _occurrences(enabled or found), "default": "Off"}
    if enabled:
        return Outcome("FAIL", evidence, "ServerSignature is enabled")
    return Outcome("PASS", evidence, "ServerSignature is not enabled")


_URL_MAPPINGS = {
    "alias",
    "aliasmatch",
    "scriptalias",
    "scriptaliasmatch",
    "<directory",
    "<directorymatch",
    "<location",
    "<locationmatch",
}


def _default_content(instance):
    # CIS audit: no alias or directory access to the Apache icons directory.
    icons = []
    for item in instance.config.items:
        name = item.name if isinstance(item, Directive) else f"<{item.name}"
        value = " ".join(item.args)
        if name.lower() in _URL_MAPPINGS and "icons" in value.lower():
            icons.append(
                {
                    "directive": name,
                    "value": value,
                    "file": item.file,
                    "line": item.line,
                }
            )
    return Outcome(
        "MANUAL",
        {"icons_access": icons},
        f"Verify no access to the icons directory; {len(icons)} alias or"
        " container(s) reference icons",
    )


def _file_etag(instance):
    # Any scope counts: a FileETag naming inodes anywhere fails.
    found = instance.all_directives("FileETag")
    with_inode = [
        d for d in found if {a.lower() for a in d.args} & {"all", "inode", "+inode"}
    ]
    evidence = {
        "FileETag": _occurrences(with_inode or found),
        "default": "MTime Size",
    }
    if with_inode:
        return Outcome("FAIL", evidence, "FileETag includes inodes")
    return Outcome("PASS", evidence, "FileETag does not include inodes")


def _integer(directive, value=None):
    value = directive.value if value is None else value
    try:
        return int(value)
    except ValueError:
        raise EvidenceError(
            f"{directive.name} {value!r} at {directive.file}:{directive.line}"
            " is not a number"
        ) from None


def _bounded(instance, name, default, low, high, parse=_integer, required=False):
    """Every occurrence of `name` (default when absent) within low..high.

    `required`: the CIS audit wants the directive set explicitly, so an
    absent one fails whatever its default.

    `high` None is unbounded. Scopes are flattened, so one non-compliant
    occurrence anywhere (e.g. in a vhost) fails.
    """

    def ok(value):
        return low <= value and (high is None or value <= high)

    found = instance.all_directives(name)
    bad = [d for d in found if not ok(parse(d))]
    expected = f"{low} to {high}" if high is not None else f"{low} or more"
    evidence = {name: _occurrences(bad or found), "default": default}
    evidence |= {"max": high} if high is not None else {"min": low}
    if bad:
        first = bad[0]
        return Outcome(
            "FAIL",
            evidence,
            f"{name} {first.value} at {first.file}:{first.line}, expected {expected}",
        )
    if not found:
        if ok(default) and not required:
            return Outcome("PASS", evidence, f"{name} not set; default {default}")
        return Outcome(
            "FAIL", evidence, f"{name} not set; default {default}, expected {expected}"
        )
    return Outcome("PASS", evidence, f"{name} within {expected}")


def _timeout(instance):
    return _bounded(
        instance, "Timeout", 60, 1, instance.policy["timeout_max"], _seconds
    )


def _keepalive(instance):
    found = instance.all_directives("KeepAlive")
    off = [d for d in found if d.value.lower() != "on"]
    evidence = {"KeepAlive": _occurrences(off or found), "default": "On"}
    if off:
        return Outcome("FAIL", evidence, "KeepAlive is disabled")
    return Outcome("PASS", evidence, "KeepAlive is enabled")


def _unlimited_if_zero(directive):
    return _integer(directive) or math.inf


def _max_keepalive_requests(instance):
    minimum = instance.policy["max_keepalive_requests_min"]
    outcome = _bounded(
        instance, "MaxKeepAliveRequests", 100, minimum, None, _unlimited_if_zero
    )
    if outcome.status == "PASS" and any(
        o["value"] == "0" for o in outcome.evidence["MaxKeepAliveRequests"]
    ):
        return Outcome("PASS", outcome.evidence, "MaxKeepAliveRequests 0 (unlimited)")
    return outcome


def _seconds(directive):
    # Timeout values take seconds, or milliseconds with an `ms` suffix.
    value = directive.value
    if value.lower().endswith("ms"):
        return _integer(directive, value[:-2]) / 1000
    return _integer(directive)


def _keepalive_timeout(instance):
    limit = instance.policy["keepalive_timeout_max"]
    return _bounded(instance, "KeepAliveTimeout", 5, 0, limit, _seconds)


def _request_read_timeout(phase, policy_key):
    # Manual per CIS: RequestReadTimeout syntax has too many forms to judge.
    def check(instance):
        loaded = [
            d
            for d in instance.all_directives("LoadModule")
            if d.args and d.args[0] == "reqtimeout_module"
        ]
        limit = instance.policy[policy_key]
        evidence = {
            "RequestReadTimeout": _occurrences(
                instance.all_directives("RequestReadTimeout")
            ),
            "reqtimeout_module": (
                {"file": loaded[-1].file, "line": loaded[-1].line} if loaded else None
            ),
            "max": limit,
        }
        # Compiled-in modules have no LoadModule; `httpd -M` is not collected.
        module = "loaded" if loaded else "not loaded (unless compiled in)"
        return Outcome(
            "MANUAL",
            evidence,
            f"Verify the {phase} timeout is {limit}s or less;"
            f" mod_reqtimeout is {module}",
        )

    return check


def _request_limit(name, default, low, policy_key):
    def check(instance):
        high = instance.policy[policy_key]
        return _bounded(instance, name, default, low, high, required=True)

    return check


CONTROLS = (
    Control(
        id="1.1",
        title="Ensure the Pre-Installation Planning Checklist Has Been Implemented",
        level=1,
        automated=False,
        section=1,
        check=_planning_checklist,
    ),
    Control(
        id="1.2",
        title="Ensure the Server Is Not a Multi-Use System",
        level=1,
        automated=False,
        section=1,
        check=_multi_use,
    ),
    Control(
        id="1.3",
        title="Ensure Apache Is Installed From the Appropriate Binaries",
        level=1,
        automated=False,
        section=1,
        check=_binaries,
    ),
    Control(
        id="2.1",
        title="Ensure Only Necessary Authentication and Authorization Modules "
        "Are Enabled",
        level=1,
        automated=False,
        section=2,
        check=_auth_modules,
    ),
    Control(
        id="2.2",
        title="Ensure the Log Config Module Is Enabled",
        level=1,
        automated=True,
        section=2,
        check=_log_config,
    ),
    Control(
        id="2.3",
        title="Ensure the WebDAV Modules Are Disabled",
        level=1,
        automated=True,
        section=2,
        check=_disabled(r"(?i)dav"),
    ),
    Control(
        id="2.4",
        title="Ensure the Status Module Is Disabled",
        level=1,
        automated=True,
        section=2,
        check=_disabled(r"^status_module$"),
    ),
    Control(
        id="2.5",
        title="Ensure the Autoindex Module Is Disabled",
        level=1,
        automated=True,
        section=2,
        check=_disabled(r"^autoindex_module$"),
    ),
    Control(
        id="2.6",
        title="Ensure the Proxy Modules Are Disabled if not in use",
        level=1,
        automated=True,
        section=2,
        check=_disabled(r"proxy_"),
    ),
    Control(
        id="2.7",
        title="Ensure the User Directories Module Is Disabled",
        level=1,
        automated=True,
        section=2,
        check=_disabled(r"userdir_"),
    ),
    Control(
        id="2.8",
        title="Ensure the Info Module Is Disabled",
        level=1,
        automated=True,
        section=2,
        check=_disabled(r"^info_module$"),
    ),
    Control(
        id="2.9",
        title="Ensure the Basic and Digest Authentication Modules are Disabled",
        level=1,
        automated=True,
        section=2,
        check=_disabled(r"^auth_(basic|digest)_module$"),
    ),
    Control(
        id="4.1",
        title="Ensure Access to OS Root Directory Is Denied By Default",
        level=1,
        automated=True,
        section=4,
        check=_root_denied,
    ),
    Control(
        id="4.2",
        title="Ensure Appropriate Access to Web Content Is Allowed",
        level=1,
        automated=False,
        section=4,
        check=_manual(
            "Review that each <Directory> and <Location> allows only intended access",
            lambda instance: _sections_with_access(instance, ("Directory", "Location")),
        ),
    ),
    Control(
        id="4.3",
        title="Ensure OverRide Is Disabled for the OS Root Directory",
        level=1,
        automated=True,
        section=4,
        check=_root_single("AllowOverride", [("none",)], also=("AllowOverrideList",)),
    ),
    Control(
        id="4.4",
        title="Ensure OverRide Is Disabled for All Directories",
        level=1,
        automated=True,
        section=4,
        check=_override_disabled,
    ),
    Control(
        id="5.1",
        title="Ensure Options for the OS Root Directory Are Restricted",
        level=1,
        automated=True,
        section=5,
        check=_root_single("Options", [("none",)]),
    ),
    Control(
        id="5.2",
        title="Ensure Options for the Web Root Directory Are Restricted",
        level=2,
        automated=True,
        section=5,
        check=_web_root_restricted,
    ),
    Control(
        id="5.3",
        title="Ensure Options for Other Directories Are Minimized",
        level=2,
        automated=True,
        section=5,
        check=_options_without_includes,
    ),
    Control(
        id="5.4",
        title="Ensure Default HTML Content Is Removed",
        level=1,
        automated=False,
        section=5,
        check=_manual(
            "Review that no welcome page, manual, server-status or server-info "
            "content is served",
            _default_html_evidence,
        ),
    ),
    Control(
        id="5.5",
        title="Ensure the Default CGI Content printenv Script Is Removed",
        level=2,
        automated=False,
        section=5,
        check=_manual("Check no listed cgi-bin directory holds printenv", _cgi),
    ),
    Control(
        id="5.6",
        title="Ensure the Default CGI Content test-cgi Script Is Removed",
        level=2,
        automated=False,
        section=5,
        check=_manual("Check no listed cgi-bin directory holds test-cgi", _cgi),
    ),
    Control(
        id="5.7",
        title="Ensure HTTP Request Methods Are Restricted",
        level=2,
        automated=False,
        section=5,
        check=_manual(
            "Review that each <Directory> allows only GET, POST and OPTIONS", _methods
        ),
    ),
    Control(
        id="5.8",
        title="Ensure the HTTP TRACE Method Is Disabled",
        level=1,
        automated=True,
        section=5,
        check=_trace_disabled,
    ),
    Control(
        id="5.9",
        title="Ensure Old HTTP Protocol Versions Are Disallowed",
        level=1,
        automated=True,
        section=5,
        check=_old_http_disallowed,
    ),
    Control(
        id="5.10",
        title="Ensure Access to .ht* Files Is Restricted",
        level=1,
        automated=True,
        section=5,
        check=_ht_files_denied,
    ),
    Control(
        id="5.11",
        title="Ensure Access to .git Files Is Restricted",
        level=1,
        automated=False,
        section=5,
        check=_manual("Review that access to .git files is denied", _hidden("git")),
    ),
    Control(
        id="5.12",
        title="Ensure Access to .svn Files Is Restricted",
        level=1,
        automated=False,
        section=5,
        check=_manual("Review that access to .svn files is denied", _hidden("svn")),
    ),
    Control(
        id="5.13",
        title="Ensure Access to Inappropriate File Extensions Is Restricted",
        level=2,
        automated=False,
        section=5,
        check=_manual(
            "Review that all files are denied except approved extensions",
            lambda instance: _sections_with_access(instance, ("FilesMatch",)),
        ),
    ),
    Control(
        id="5.14",
        title="Ensure IP Address Based Requests Are Disallowed",
        level=2,
        automated=True,
        section=5,
        check=_ip_requests_disallowed,
    ),
    Control(
        id="5.15",
        title="Ensure the IP Addresses for Listening for Requests Are Specified",
        level=2,
        automated=True,
        section=5,
        check=_listen_specific,
    ),
    Control(
        id="5.16",
        title="Ensure Browser Framing Is Restricted",
        level=2,
        automated=True,
        section=5,
        check=_framing_restricted,
    ),
    Control(
        id="5.17",
        title="Ensure HTTP Header Referrer-Policy is set appropriately",
        level=2,
        automated=False,
        section=5,
        check=_manual(
            "Review that Referrer-Policy is set appropriately",
            _header("Referrer-Policy"),
        ),
    ),
    Control(
        id="5.18",
        title="Ensure HTTP Header Permissions-Policy is set appropriately",
        level=2,
        automated=False,
        section=5,
        check=_manual(
            "Review that Permissions-Policy matches required browser features",
            _header("Permissions-Policy"),
        ),
    ),
    Control(
        id="8.1",
        title="Ensure ServerTokens is Set to 'Prod' or 'ProductOnly'",
        level=1,
        automated=True,
        section=8,
        check=_server_tokens,
    ),
    Control(
        id="8.2",
        title="Ensure ServerSignature Is Not Enabled",
        level=1,
        automated=True,
        section=8,
        check=_server_signature,
    ),
    Control(
        id="8.3",
        title="Ensure All Default Apache Content Is Removed",
        level=2,
        automated=False,
        section=8,
        check=_default_content,
    ),
    Control(
        id="8.4",
        title="Ensure ETag Response Header Fields Do Not Include Inodes",
        level=2,
        automated=True,
        section=8,
        check=_file_etag,
    ),
    Control(
        id="9.1",
        title="Ensure the TimeOut Is Set to 10 or Less",
        level=1,
        automated=True,
        section=9,
        check=_timeout,
    ),
    Control(
        id="9.2",
        title="Ensure KeepAlive Is Enabled",
        level=1,
        automated=True,
        section=9,
        check=_keepalive,
    ),
    Control(
        id="9.3",
        title="Ensure MaxKeepAliveRequests is Set to a Value of 100 or Greater",
        level=1,
        automated=True,
        section=9,
        check=_max_keepalive_requests,
    ),
    Control(
        id="9.4",
        title="Ensure KeepAliveTimeout is Set to a Value of 15 or Less",
        level=1,
        automated=True,
        section=9,
        check=_keepalive_timeout,
    ),
    Control(
        id="9.5",
        title="Ensure the Timeout Limits for Request Headers is Set to 40 or Less",
        level=1,
        automated=False,
        section=9,
        check=_request_read_timeout("request header", "request_header_timeout_max"),
    ),
    Control(
        id="9.6",
        title="Ensure Timeout Limits for the Request Body is Set to 20 or Less",
        level=1,
        automated=False,
        section=9,
        check=_request_read_timeout("request body", "request_body_timeout_max"),
    ),
    Control(
        id="10.1",
        title="Ensure the LimitRequestLine directive is Set to 8190 or less but not 0",
        level=2,
        automated=True,
        section=10,
        check=_request_limit("LimitRequestLine", 8190, 1, "limit_request_line_max"),
    ),
    Control(
        id="10.2",
        title="Ensure the LimitRequestFields Directive is Set to 100 or Less but not 0",
        level=2,
        automated=True,
        section=10,
        check=_request_limit("LimitRequestFields", 100, 1, "limit_request_fields_max"),
    ),
    Control(
        id="10.3",
        title="Ensure the LimitRequestFieldsize Directive is Set to 8190 or Less",
        level=2,
        automated=True,
        section=10,
        check=_request_limit(
            "LimitRequestFieldSize", 8190, 0, "limit_request_field_size_max"
        ),
    ),
    Control(
        id="10.4",
        title="Ensure the LimitRequestBody Directive is Set to 102400 or Less but not 0",
        level=2,
        automated=True,
        section=10,
        check=_request_limit("LimitRequestBody", 0, 1, "limit_request_body_max"),
    ),
    Control(
        id="11.1",
        title="Ensure SELinux Is Enabled in Enforcing Mode",
        level=2,
        automated=True,
        section=11,
        check=httpd_mac.selinux_enforcing,
    ),
    Control(
        id="11.2",
        title="Ensure Apache Processes Run in the httpd_t Confined Context",
        level=2,
        automated=False,
        section=11,
        check=httpd_mac.httpd_process_contexts,
    ),
    Control(
        id="11.3",
        title="Ensure the httpd_t Type is Not in Permissive Mode",
        level=2,
        automated=True,
        section=11,
        check=httpd_mac.httpd_t_not_permissive,
    ),
    Control(
        id="11.4",
        title="Ensure Only the Necessary SELinux Booleans are Enabled",
        level=2,
        automated=False,
        section=11,
        check=httpd_mac.httpd_booleans,
    ),
    Control(
        id="12.1",
        title="Ensure the AppArmor Framework Is Enabled",
        level=2,
        automated=True,
        section=12,
        check=httpd_mac.apparmor_enabled,
    ),
    Control(
        id="12.2",
        title="Ensure the Apache AppArmor Profile Is Configured Properly",
        level=2,
        automated=False,
        section=12,
        check=httpd_mac.apache_profiles,
    ),
    Control(
        id="12.3",
        title="Ensure Apache AppArmor Profile is in Enforce Mode",
        level=2,
        automated=True,
        section=12,
        check=httpd_mac.apache_enforce_mode,
    ),
)
