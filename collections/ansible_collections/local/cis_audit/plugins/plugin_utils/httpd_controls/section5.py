"""CIS section 5: Minimize Features, Content and Options."""

import fnmatch
import ipaddress
import posixpath
import re

from ..report import Control, EvidenceError, Outcome, manual
from ._common import (
    lowered_args,
    named,
    none_found,
    root_single,
    sections_with_access,
    where,
    where_section,
)

# Policy (role vars `httpd_cis_audit_<key>`), CIS values by default.
POLICY_DEFAULTS = {
    # 5.13: the CIS remediation's example list.
    "approved_file_extensions": [
        *("css", "htm", "html", "js", "pdf", "txt", "xml", "xsl"),
        *("gif", "ico", "jpeg", "jpg", "png"),
    ],
    # 5.17: values that send no full URL cross-origin.
    "referrer_policies_approved": [
        *("no-referrer", "same-origin", "strict-origin"),
        "strict-origin-when-cross-origin",
    ],
    # 5.18: the exact value required; empty: any value set passes.
    "permissions_policy_required": "",
}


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


def _label(section):
    return f"<{' '.join((section.name, *section.args))}>"


def _covers(section, path):
    """Whether `section` applies to `path`. `<Files wildcard>` matches its
    file name; a regex section (`<FilesMatch>`, `<DirectoryMatch>`,
    `<Files ~>`) its file name or the whole path. Raises re.error for a
    regex Python can't read."""
    args = section.args
    name = posixpath.basename(path)
    if section.is_("Files") and args[:1] != ("~",):
        return len(args) == 1 and fnmatch.fnmatchcase(name, args[0])
    pattern = re.compile(args[-1]) if args else None
    return bool(pattern) and any(pattern.search(p) for p in (path, name))


def _access(instance, section):
    """(Require args, Allow args, Deny args) of `section`'s own directives."""
    own = instance.inside(section)
    return tuple(
        [lowered_args(d) for d in named(own, n)] for n in ("Require", "Allow", "Deny")
    )


def _denies(instance, section):
    """`section` denies all access: `Require all denied`, or `Deny from all`
    without Require or Allow."""
    require, allow, deny = _access(instance, section)
    return require == [("all", "denied")] or (
        not require and not allow and ("from", "all") in deny
    )


def _server_sections(instance, names):
    return [
        s
        for s in instance.config.sections
        if not s.scope and any(s.is_(n) for n in names)
    ]


def _covers_all(section, paths):
    try:
        return all(_covers(section, p) for p in paths)
    except re.error:
        return False


def _ht_files_denied(instance):
    names = ("Files", "FilesMatch")
    sections = [
        s
        for s in _server_sections(instance, names)
        if _covers_all(s, ("/.htaccess", "/.htpasswd"))
    ]
    evidence = sections_with_access(instance, names, lambda s: s in sections)
    if any(_denies(instance, s) for s in sections):
        return Outcome("PASS", evidence, "Access to .ht* files is denied")
    return Outcome(
        "FAIL", evidence, "No server-level <Files> or <FilesMatch> denies .ht* files"
    )


def _hidden(word):
    """5.11/5.12, judged like 5.10: a server-level section covering `.<word>`
    paths denies access. Gives (collect, judge)."""
    path = f"/var/www/html/.{word}"
    names = ("Files", "FilesMatch", "DirectoryMatch")

    def mentions(section):
        return any(word in a.lower() for a in section.args)

    def collect(instance):
        evidence = sections_with_access(instance, (*names, "Directory"), mentions)
        denying, unreadable = [], []
        for section in _server_sections(instance, names):
            try:
                covers = _covers(section, path)
            except re.error:
                if mentions(section):
                    unreadable.append(_label(section))
                continue
            if covers and _denies(instance, section):
                denying.append(_label(section))
        return evidence | {"denying": denying, "unreadable": unreadable}

    def judge(evidence):
        if evidence["denying"]:
            return "PASS", f"{', '.join(evidence['denying'])} denies .{word} paths"
        if evidence["unreadable"]:
            return None, (
                f"can't judge the regex of {', '.join(evidence['unreadable'])};"
                f" no other server-level section denies .{word} paths"
            )
        return "FAIL", (
            "no server-level <DirectoryMatch>, <FilesMatch> or <Files>"
            f" denies .{word} paths"
        )

    return collect, judge


# Extensions a grant must not reach unless approved: inappropriate ones
# the CIS rationale names and kin. Words in the grant's own regex are
# probed too, so `\.(html|foo)$` reaches foo.
_PROBED_EXTENSIONS = (
    *("bak", "old", "orig", "save", "swp", "tmp", "config", "conf", "ini"),
    *("inc", "log", "sql", "db", "sh", "py", "php", "pl", "cgi", "exe"),
    *("tar", "gz", "zip", "git", "svn", "htaccess", "htpasswd"),
)
_EVERY_FILE = ("index.html", "index.bak", "README", ".htaccess", "a.b.c")


def _grants(instance, section):
    """`section` grants all access: `Require all granted`, or `Allow from
    all` without Require or Deny."""
    require, allow, deny = _access(instance, section)
    return require == [("all", "granted")] or (
        not require and not deny and ("from", "all") in allow
    )


def _reached(pattern, approved):
    """Unapproved extensions (`(none)` for a name without one) whose files
    `pattern` matches."""
    words = re.findall(r"[a-z0-9]+", pattern.pattern.lower())
    probes = dict.fromkeys((*_PROBED_EXTENSIONS, *words))
    reached = [e for e in probes if e not in approved and pattern.search(f"index.{e}")]
    return reached + ["(none)"] * bool(pattern.search("index"))


def _extensions_evidence(instance):
    approved = [e.lower() for e in instance.policy["approved_file_extensions"]]
    evidence = sections_with_access(instance, ("FilesMatch",))
    evidence |= {
        "approved_extensions": approved,
        "deny_all": None,
        "grants": [],
        "unreadable": [],
    }
    for section in _server_sections(instance, ("FilesMatch",)):
        try:
            pattern = re.compile(section.args[-1]) if section.args else None
        except re.error:
            evidence["unreadable"].append(_label(section))
            continue
        if pattern is None:
            continue
        if evidence["deny_all"] is None:
            if _denies(instance, section) and all(map(pattern.search, _EVERY_FILE)):
                evidence["deny_all"] = _label(section)
        elif _grants(instance, section):
            evidence["grants"].append(
                {"section": _label(section), "reached": _reached(pattern, approved)}
            )
    return evidence


def _extensions_judged(evidence):
    if evidence["unreadable"]:
        return None, f"can't judge the regex of {', '.join(evidence['unreadable'])}"
    if evidence["deny_all"] is None:
        return "FAIL", "no server-level <FilesMatch> denies every file"
    grants = evidence["grants"]
    if not grants:
        return "FAIL", f"no <FilesMatch> after {evidence['deny_all']} grants access"
    reaching = [g for g in grants if g["reached"]]
    if reaching:
        return "FAIL", "; ".join(
            f"{g['section']} grants {', '.join(g['reached'])}" for g in reaching
        )
    return "PASS", (
        f"{evidence['deny_all']} denies every file;"
        f" {', '.join(g['section'] for g in grants)} grants approved extensions only"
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
    # RHEL's welcome.conf serves /.noindex.html from /usr/share/httpd/noindex.
    welcome = [
        where(d) for d in instance.directives if any("noindex" in a for a in d.args)
    ] + [
        where_section(s)
        for s in instance.config.sections
        if any("noindex" in a for a in s.args)
    ]
    return {
        "handlers": _mentioning(
            instance, ("SetHandler",), ("server-status", "server-info", "perl-status")
        ),
        "aliases": _mentioning(instance, ("Alias", "AliasMatch"), ("manual",)),
        "welcome": sorted(welcome, key=lambda w: (w["file"], w["line"])),
    }


def _default_html_in_effect(evidence):
    return none_found(evidence["handlers"] + evidence["aliases"] + evidence["welcome"])


_CGI = ("Script", "ScriptAlias", "ScriptAliasMatch")
CGI_SAMPLES = ("printenv", "test-cgi")


def _url_directories(instance, url):
    """Filesystem directories a URL path maps to: through the first Alias or
    ScriptAlias whose prefix matches, else under every DocumentRoot."""
    for d in instance.directives:
        if (d.is_("Alias") or d.is_("ScriptAlias")) and len(d.args) == 2:
            prefix = d.args[0].rstrip("/")
            if url == prefix or url.startswith(prefix + "/"):
                return [d.args[1].rstrip("/") + url[len(prefix) :]]
    return [posixpath.join(root, url.lstrip("/")) for root in instance.document_roots]


def _match_directory(target):
    """Directory of a ScriptAliasMatch target: its path before the first
    substitution, e.g. /var/www/cgi-bin for `/var/www/cgi-bin$1`."""
    return target.split("$", 1)[0]


def script_directories(instance):
    """Directories the Script, ScriptAlias and ScriptAliasMatch directives map,
    listed for CGI samples (5.5/5.6)."""
    found = []
    for d in instance.directives:
        if d.is_("ScriptAlias") and len(d.args) == 2:
            found.append(d.args[1])
        elif d.is_("ScriptAliasMatch") and len(d.args) == 2:
            found.append(_match_directory(d.args[1]))
        elif d.is_("Script") and len(d.args) == 2:
            found += _url_directories(instance, posixpath.dirname(d.args[1]))
    return list(dict.fromkeys(_path(posixpath.normpath(p)) for p in found))


def _cgi_sample(name):
    def collect(instance):
        cgi = [where(d) for d in instance.directives if any(d.is_(n) for n in _CGI)]
        directories = script_directories(instance)
        evidence = {"cgi": cgi, "directories": directories, "missing": [], name: []}
        if directories:
            found = instance.listing("cgi_samples", "find CGI directories")
            evidence["missing"] = list(found.missing)
            evidence[name] = [
                e.path for e in found.entries if posixpath.basename(e.path) == name
            ]
        return evidence

    def judge(evidence):
        found = evidence[name]
        if found:
            return "FAIL", f"{len(found)} found: {', '.join(found)}"
        if not evidence["directories"]:
            return "PASS", "no CGI directory mapped"
        return "PASS", f"none in {', '.join(evidence['directories'])}"

    return manual(f"Check no listed cgi-bin directory holds {name}", collect, judge)


_METHODS = frozenset(("GET", "POST", "OPTIONS"))


def _only_allowed(directive_or_section):
    methods = {a.upper() for a in directive_or_section.args}
    return bool(methods) and methods <= _METHODS


def _limited(instance, directory):
    """How a `<Directory>` limits methods to GET, POST and OPTIONS."""
    own = instance.inside(directory)
    limit_except = [
        s
        for s in instance.sections("LimitExcept")
        if s.scope[-1:] == (directory,) and _only_allowed(s) and _denies(instance, s)
    ]
    allow = named(own, "AllowMethods")
    return where_section(directory) | {
        "LimitExcept": bool(limit_except),
        "AllowMethods": bool(allow) and _only_allowed(allow[-1]),
    }


def _methods(instance):
    evidence = sections_with_access(instance, ("Limit", "LimitExcept"))
    evidence["AllowMethods"] = [
        where(d) for d in instance.all_directives("AllowMethods")
    ]
    evidence["directories"] = [
        _limited(instance, s)
        for s in instance.sections("Directory")
        if not (s.args and _path(s.args[0]) == "/")
    ]
    try:
        loaded = "allowmethods_module" in instance.loaded_modules
    except EvidenceError:
        loaded = None
    evidence["allowmethods_module"] = loaded
    return evidence


def _methods_limited(evidence):
    loaded = evidence["allowmethods_module"]
    failed, unknown = [], False
    for d in evidence["directories"]:
        if d["LimitExcept"] or (d["AllowMethods"] and loaded):
            continue
        if d["AllowMethods"] and loaded is None:
            unknown = True
            continue
        failed.append(d)
    if failed:
        verdict, finding = none_found(failed)
        return verdict, f"not limited: {finding}"
    if unknown:
        return None, "AllowMethods relies on allowmethods_module; httpd -M unusable"
    return "PASS", "every <Directory> but the root limits methods"


_SETTING = ("set", "append", "merge", "add", "setifempty")


def _header_action(header):
    words = list(header.args)
    if words[:1] and words[0].lower() in ("always", "onsuccess"):
        words = words[1:]
    return words[0].lower() if words else None


def _header_value(header):
    words = list(header.args)
    if words[:1] and words[0].lower() in ("always", "onsuccess"):
        words = words[1:]
    return words[2] if len(words) > 2 else ""


def _effective_header(instance, name):
    """The last server-level Header acting on response header `name`: where,
    action, value, and whether the value is computed per request (an edit,
    `%{...}` or `expr=`); None when there is none."""
    field = name.lower()
    found = [
        d
        for d in _server_level(instance, "Header")
        if _header_field(d) == field
        and _header_action(d) in (*_SETTING, "unset", "edit", "edit*")
    ]
    if not found:
        return None
    last = found[-1]
    action, value = _header_action(last), _header_value(last)
    computed = action.startswith("edit") or "%{" in value or value.startswith("expr=")
    return where(last) | {"action": action, "value": value, "computed": computed}


def _header(name, policy=lambda instance: {}):
    """Collect: Header directives mentioning `name`, the server-level one
    in effect, and `policy(instance)`."""

    def collect(instance):
        return {
            "Header": _mentioning(instance, ("Header",), (name.lower(),)),
            "effective": _effective_header(instance, name),
        } | policy(instance)

    return collect


def _header_judge(name, judge_value):
    """Judge: `judge_value(evidence, value)` gives the (verdict, finding) of
    the value the server-level Header sets `name` to."""

    def judge(evidence):
        effective = evidence["effective"]
        if effective is None or effective["action"] == "unset":
            unset = f"; {effective['directive']} unsets it" if effective else ""
            return "FAIL", f"no server-level Header sets {name}{unset}"
        if effective["computed"]:
            return None, (
                f"can't judge {effective['directive']}: {name} is computed per request"
            )
        return judge_value(evidence, effective)

    return judge


def _referrer_policy(evidence, effective):
    approved = [v.lower() for v in evidence["approved"]]
    values = [v.strip().lower() for v in effective["value"].split(",") if v.strip()]
    unapproved = [v for v in values if v not in approved] if values else ["(empty)"]
    if unapproved:
        return "FAIL", (
            f"{effective['directive']}: Referrer-Policy"
            f" {', '.join(unapproved)} not in {', '.join(approved)}"
        )
    return "PASS", f"{effective['directive']} sets an approved Referrer-Policy"


def _permissions_policy(evidence, effective):
    required = (evidence["required"] or "").strip()
    value = effective["value"].strip()
    if not value:
        return "FAIL", f"{effective['directive']} sets an empty Permissions-Policy"
    if required and value != required:
        return "FAIL", (
            f"{effective['directive']}: Permissions-Policy {value!r} is not"
            f" the required {required!r}"
        )
    return "PASS", f"{effective['directive']} sets Permissions-Policy"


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
            _default_html_in_effect,
        ),
    ),
    Control(
        id="5.5",
        title="Ensure the Default CGI Content printenv Script Is Removed",
        level=2,
        automated=False,
        section=5,
        check=_cgi_sample("printenv"),
    ),
    Control(
        id="5.6",
        title="Ensure the Default CGI Content test-cgi Script Is Removed",
        level=2,
        automated=False,
        section=5,
        check=_cgi_sample("test-cgi"),
    ),
    Control(
        id="5.7",
        title="Ensure HTTP Request Methods Are Restricted",
        level=2,
        automated=False,
        section=5,
        check=manual(
            "Review that each <Directory> allows only GET, POST and OPTIONS",
            _methods,
            _methods_limited,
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
        check=manual("Review that access to .git files is denied", *_hidden("git")),
    ),
    Control(
        id="5.12",
        title="Ensure Access to .svn Files Is Restricted",
        level=1,
        automated=False,
        section=5,
        check=manual("Review that access to .svn files is denied", *_hidden("svn")),
    ),
    Control(
        id="5.13",
        title="Ensure Access to Inappropriate File Extensions Is Restricted",
        level=2,
        automated=False,
        section=5,
        check=manual(
            "Review that all files are denied except approved extensions",
            _extensions_evidence,
            _extensions_judged,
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
            _header(
                "Referrer-Policy",
                lambda instance: {
                    "approved": instance.policy["referrer_policies_approved"]
                },
            ),
            _header_judge("Referrer-Policy", _referrer_policy),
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
            _header(
                "Permissions-Policy",
                lambda instance: {
                    "required": instance.policy["permissions_policy_required"]
                },
            ),
            _header_judge("Permissions-Policy", _permissions_policy),
        ),
    ),
)
