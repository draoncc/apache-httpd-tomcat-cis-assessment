"""CIS section 2: Minimize Apache Modules.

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

import re

from ..report import Control, Outcome

# Policy (role vars `httpd_cis_audit_<key>`), CIS values by default.
POLICY_DEFAULTS = {
    "required_modules": ["log_config_module"],
    "allowed_modules": [],
}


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


CONTROLS = (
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
)
