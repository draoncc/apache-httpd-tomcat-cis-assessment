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

import math
import re

from . import httpd_mac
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
    icons = [
        {
            "directive": d.name,
            "value": d.value.removesuffix(">").strip(),
            "file": d.file,
            "line": d.line,
        }
        for d in instance.directives
        if d.name.lower() in _URL_MAPPINGS and "icons" in d.value.lower()
    ]
    return Outcome(
        "MANUAL",
        {"icons_access": icons},
        f"Verify no access to the icons directory; {len(icons)} alias or"
        " container(s) reference icons",
    )


def _file_etag(instance):
    # Scopes are flattened: any FileETag naming inodes fails.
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
