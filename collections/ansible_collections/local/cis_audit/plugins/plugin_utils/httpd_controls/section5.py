"""CIS section 5: Minimize Features, Content and Options."""

import fnmatch
import ipaddress
import re

from ..report import Control, Outcome
from ._common import (
    lowered_args,
    manual,
    named,
    root_single,
    sections_with_access,
    where,
)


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
                "Options": [where(d) for d in options],
            }
        )
        if [lowered_args(d) for d in options] not in ([v] for v in allowed):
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
    enabling = [
        d for d in found if {"includes", "+includes", "all"} & set(lowered_args(d))
    ]
    evidence = {"Options": [where(d) for d in enabling]}
    if enabling:
        return Outcome("FAIL", evidence, "Options enable server-side Includes")
    return Outcome("PASS", evidence, "No Options enable server-side Includes")


def _server_level(instance, name):
    """Occurrences of `name` in the main server context, outside any section."""
    return [d for d in instance.all_directives(name) if not d.scope]


def _trace_disabled(instance):
    found = instance.all_directives("TraceEnable")
    evidence = {"TraceEnable": [where(d) for d in found], "default": "on"}
    if not _server_level(instance, "TraceEnable"):
        return Outcome("FAIL", evidence, "TraceEnable not set at server level")
    if any(lowered_args(d) != ("off",) for d in found):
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
        "RewriteEngine": where(engine[-1]) if engine else None,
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
            evidence |= {"RewriteCond": where(cond), "RewriteRule": where(rule)}
            break
    on = bool(engine) and lowered_args(engine[-1]) == ("on",)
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
            {"inherit", "inheritbefore"} & set(lowered_args(d))
            for d in own
            if d.is_("RewriteOptions")
        )
        hosts.append(
            {
                "VirtualHost": " ".join(vhost.args),
                "file": vhost.file,
                "line": vhost.line,
                "inherits": inherit and lowered_args(engine[-1]) == ("on",)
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
    evidence = {"Listen": [where(d) for d in wildcard or found]}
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
    evidence = sections_with_access(instance, names, lambda s: s in sections)
    denied = False
    for section in sections:
        own = instance.inside(section)
        require = [lowered_args(d) for d in named(own, "Require")]
        deny = [lowered_args(d) for d in named(own, "Deny")]
        denied = denied or (
            require == [("all", "denied")]
            or (not require and not named(own, "Allow") and ("from", "all") in deny)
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
    evidence = {"Header": [where(d) for d in found]}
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


def _mentioning(instance, names, words):
    return [
        where(d)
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
        "cgi": [where(d) for d in instance.directives if any(d.is_(n) for n in names)]
    }


def _methods(instance):
    evidence = sections_with_access(instance, ("Limit", "LimitExcept"))
    evidence["AllowMethods"] = [
        where(d) for d in instance.all_directives("AllowMethods")
    ]
    return evidence


def _hidden(word):
    def collect(instance):
        return sections_with_access(
            instance,
            ("Files", "FilesMatch", "Directory", "DirectoryMatch"),
            lambda s: any(word in a.lower() for a in s.args),
        )

    return collect


def _header(name):
    def collect(instance):
        return {"Header": _mentioning(instance, ("Header",), (name.lower(),))}

    return collect


CONTROLS = (
    Control(
        id="5.1",
        title="Ensure Options for the OS Root Directory Are Restricted",
        level=1,
        automated=True,
        section=5,
        check=root_single("Options", [("none",)]),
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
        check=manual(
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
        check=manual("Check no listed cgi-bin directory holds printenv", _cgi),
    ),
    Control(
        id="5.6",
        title="Ensure the Default CGI Content test-cgi Script Is Removed",
        level=2,
        automated=False,
        section=5,
        check=manual("Check no listed cgi-bin directory holds test-cgi", _cgi),
    ),
    Control(
        id="5.7",
        title="Ensure HTTP Request Methods Are Restricted",
        level=2,
        automated=False,
        section=5,
        check=manual(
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
        check=manual("Review that access to .git files is denied", _hidden("git")),
    ),
    Control(
        id="5.12",
        title="Ensure Access to .svn Files Is Restricted",
        level=1,
        automated=False,
        section=5,
        check=manual("Review that access to .svn files is denied", _hidden("svn")),
    ),
    Control(
        id="5.13",
        title="Ensure Access to Inappropriate File Extensions Is Restricted",
        level=2,
        automated=False,
        section=5,
        check=manual(
            "Review that all files are denied except approved extensions",
            lambda instance: sections_with_access(instance, ("FilesMatch",)),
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
        check=manual(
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
        check=manual(
            "Review that Permissions-Policy matches required browser features",
            _header("Permissions-Policy"),
        ),
    ),
)
