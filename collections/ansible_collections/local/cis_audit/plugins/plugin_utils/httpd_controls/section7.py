"""CIS section 7: SSL/TLS Configuration.

TLS settings are judged per TLS context: the main server when it has
`SSLEngine on`, and every `<VirtualHost>` whose effective `SSLEngine` is on.
A setting's effective value in a virtual host is its own directive, else the
main server's (as mod_ssl merges them), else the mod_ssl default.

The PDF marks 7.2-7.12 Manual: they report MANUAL, with each context's
setting and a config check against policy as evidence, and that check as
verdict. 7.2's check is `openssl verify` run on the target. Key and
certificate files are reported by metadata only (path, owner, group, mode,
whether a certificate file holds a private key, verify result and expiry);
their content is never collected.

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

import posixpath
import re
from dataclasses import dataclass

from ..report import Control, EvidenceError, Outcome, manual
from ._common import where

# Policy (role vars `httpd_cis_audit_<key>`), CIS values by default.
POLICY_DEFAULTS = {
    "tls_protocols_approved": ["TLSv1.2", "TLSv1.3"],
    "tls_weak_cipher_exclusions": ["!EXP", "!NULL", "!LOW", "!SSLv2", "!RC4", "!aNULL"],
    "tls_medium_cipher_exclusions": ["!3DES", "!IDEA"],
    "tls_cipher_suites_approved": [],
    "hsts_max_age_min": 480,
}

_TLS_MODULES = ("ssl_module", "nss_module")


def _tls_module(instance):
    loaded = [m for m in instance.loaded_modules if m in _TLS_MODULES]
    evidence = {"loaded": loaded}
    if loaded:
        return Outcome("PASS", evidence, f"Loaded: {', '.join(loaded)}")
    return Outcome("FAIL", evidence, "Neither mod_ssl nor mod_nss is loaded")


@dataclass(frozen=True)
class _Context:
    """The main server (`section` None) or one virtual host."""

    name: str
    file: str
    line: int
    section: object = None


def _server_level(instance, name, keep=lambda directive: True):
    found = [d for d in instance.all_directives(name) if not d.scope and keep(d)]
    return found[-1] if found else None


def _effective(instance, context, name, keep=lambda directive: True):
    """Directive `name` (those `keep` accepts) in effect for `context`, or
    None when unset."""
    if context.section is not None:
        own = [d for d in instance.inside(context.section) if d.is_(name) and keep(d)]
        if own:
            return own[-1]
    return _server_level(instance, name, keep)


def _engine_on(directive):
    return directive is not None and directive.value.lower() in ("on", "optional")


def _tls_contexts(instance):
    contexts = []
    engine = _server_level(instance, "SSLEngine")
    if _engine_on(engine):
        contexts.append(_Context("server", engine.file, engine.line))
    for vhost in instance.sections("VirtualHost"):
        context = _Context(
            f"<{' '.join((vhost.name, *vhost.args))}>", vhost.file, vhost.line, vhost
        )
        if not vhost.scope and _engine_on(_effective(instance, context, "SSLEngine")):
            contexts.append(context)
    return contexts


def _setting(directive, default):
    if directive is None:
        return {"value": default, "default": True}
    return {"value": directive.value, "file": directive.file, "line": directive.line}


def _per_context(subject, judge, policy=lambda instance: {}, explain=None):
    """MANUAL check: `judge(instance, context)` gives each TLS context's
    evidence, with `compliant` the config check against policy. The verdict
    is PASS when every context is compliant, else FAIL; None without
    `compliant`. `explain(entry)` says why a context is not compliant."""

    def check(instance):
        contexts = _tls_contexts(instance)
        if not contexts:
            return Outcome("NA", None, "No TLS-enabled server or virtual host")
        entries = [
            {"context": c.name, "file": c.file, "line": c.line} | judge(instance, c)
            for c in contexts
        ]
        failing = [
            e["context"] + (f" ({explain(e)})" if explain else "")
            for e in entries
            if not e.get("compliant", True)
        ]
        evidence = {"contexts": entries} | policy(instance)
        if "compliant" not in entries[0]:
            return Outcome("MANUAL", evidence, f"Review {subject}")
        if failing:
            verdict = "FAIL"
            finding = (
                f"{len(failing)} of {len(entries)} TLS context(s) not compliant:"
                f" {', '.join(failing)}"
            )
        else:
            verdict = "PASS"
            finding = f"all {len(entries)} TLS context(s) compliant"
        message = f"Review {subject}; config check: {finding}"
        return Outcome("MANUAL", evidence, message, verdict)

    return check


_PROTOCOLS = ("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
_PROTOCOL_NAMES = {p.lower(): p for p in _PROTOCOLS}


def _enabled_protocols(directive):
    """Protocols an SSLProtocol value enables, parsed as mod_ssl does."""
    enabled = set()
    for word in directive.args:
        action, name = (word[0], word[1:]) if word[:1] in "+-" else ("", word)
        name = name.lower()
        if name == "sslv2" and action == "-":
            continue
        if name == "all":
            these = set(_PROTOCOLS)
        elif name in _PROTOCOL_NAMES:
            these = {_PROTOCOL_NAMES[name]}
        else:
            raise EvidenceError(
                f"SSLProtocol at {directive.file}:{directive.line}:"
                f" unknown protocol {word!r}"
            )
        if action == "+":
            enabled |= these
        elif action == "-":
            enabled -= these
        else:
            enabled = these
    return [p for p in _PROTOCOLS if p in enabled]


def _approved_protocols(instance):
    return instance.policy["tls_protocols_approved"]


def _protocols(instance, context):
    found = _effective(instance, context, "SSLProtocol")
    enabled = _enabled_protocols(found) if found else list(_PROTOCOLS)
    approved = {p.lower() for p in _approved_protocols(instance)}
    return {
        "SSLProtocol": _setting(found, "all"),
        "enabled": enabled,
        "compliant": bool(enabled) and {p.lower() for p in enabled} <= approved,
    }


def _tls12_suite(directive):
    # `SSLCipherSuite [SSL|TLSv1.3] spec`: TLSv1.3 suites are set apart and
    # all forward secret.
    return len(directive.args) == 1 or directive.args[0].upper() == "SSL"


def _cipher_suite(instance, context):
    """Effective TLSv1.2-and-older SSLCipherSuite: (directive, spec tokens)."""
    found = _effective(instance, context, "SSLCipherSuite", _tls12_suite)
    if found is None or not found.args:
        return found, None
    # OpenSSL cipher lists separate with ':', ',' or spaces.
    return found, [t for t in re.split(r"[:, ]+", found.args[-1]) if t]


def _approved_suite(instance, found):
    return (
        found is not None
        and found.args[-1:]
        and found.args[-1] in (instance.policy["tls_cipher_suites_approved"])
    )


def _cipher_policy(key):
    def policy(instance):
        return {
            "required_exclusions": instance.policy[key],
            "approved_suites": instance.policy["tls_cipher_suites_approved"],
        }

    return policy


# Judging SSLCipherSuite by the `!` exclusions it must carry follows
# ansible-lockdown APACHE-2.4-CIS `apache_cis_sslciphersuite_settings`
# (7.5: !NULL:!SSLv2:!RC4:!aNULL, widened to the CIS list; 7.8: !3DES:!IDEA);
# see the MIT notice at the top of this file.
def _excludes(key, honor_order=False):
    """Context judge: SSLCipherSuite carries every `!` exclusion in policy
    `key`, or is an approved suite (CIS 7.5 and 7.8)."""

    def judge(instance, context):
        found, tokens = _cipher_suite(instance, context)
        entry = {"SSLCipherSuite": _setting(found, None)}
        missing = None
        if tokens is not None:
            missing = [t for t in instance.policy[key] if t not in tokens]
        compliant = missing == [] or _approved_suite(instance, found)
        if honor_order:
            order = _effective(instance, context, "SSLHonorCipherOrder")
            entry["SSLHonorCipherOrder"] = _setting(order, "off")
            compliant = compliant and order is not None and order.value.lower() == "on"
        return entry | {"missing": missing, "compliant": bool(compliant)}

    return judge


# Key exchanges with forward secrecy, as OpenSSL cipher list keywords.
_FORWARD_SECRET = frozenset(
    ("EECDH", "EDH", "ECDHE", "DHE", "kEECDH", "kEDH", "kECDHE", "kDHE")
)


def _forward_secret_token(token):
    """True when a cipher list token adds only forward secret suites, removes
    suites, or is a command such as @STRENGTH."""
    if token[:1] in "!-+@":
        return True
    if token.startswith(("ECDHE-", "DHE-")):
        return True
    return any(part in _FORWARD_SECRET for part in token.split("+"))


def _forward_secrecy(instance, context):
    found, tokens = _cipher_suite(instance, context)
    adding = [t for t in tokens or [] if not _forward_secret_token(t)]
    compliant = (tokens is not None and not adding) or _approved_suite(instance, found)
    return {
        "SSLCipherSuite": _setting(found, None),
        "not_forward_secret": adding if tokens is not None else None,
        "compliant": bool(compliant),
    }


def _off(name):
    """Context judge: `name` unset (default off) or off (CIS 7.6, 7.7)."""

    def judge(instance, context):
        found = _effective(instance, context, name)
        compliant = found is None or found.value.lower() == "off"
        return {name: _setting(found, "off"), "compliant": compliant}

    return judge


def _stapling(instance, context):
    # SSLStaplingCache is server config only.
    cache = _server_level(instance, "SSLStaplingCache")
    use = _effective(instance, context, "SSLUseStapling")
    on = use is not None and use.value.lower() == "on"
    return {
        "SSLStaplingCache": _setting(cache, None),
        "SSLUseStapling": _setting(use, "off"),
        "compliant": cache is not None and on,
    }


_HSTS = "strict-transport-security"
_SETTING_ACTIONS = ("set", "add", "append", "merge", "setifempty")
_MAX_AGE = re.compile(r"max-age=(?P<seconds>\d+)", re.IGNORECASE)


def _hsts_max_age(header):
    """(acts on HSTS, max-age it sets or None) for a Header directive."""
    words = list(header.args)
    if words[:1] and words[0].lower() in ("always", "onsuccess"):
        words = words[1:]
    if len(words) < 2 or words[1].lower() != _HSTS:
        return False, None
    match = _MAX_AGE.search(words[2]) if len(words) > 2 else None
    if words[0].lower() in _SETTING_ACTIONS and match:
        return True, int(match["seconds"])
    return True, None


def _hsts(instance, context):
    # Header directives add up: the main server's, then the virtual host's.
    headers = [d for d in instance.all_directives("Header") if not d.scope]
    if context.section is not None:
        headers += [d for d in instance.inside(context.section) if d.is_("Header")]
    acting = [d for d in headers if _hsts_max_age(d)[0]]
    max_age = _hsts_max_age(acting[-1])[1] if acting else None
    return {
        "Header": _setting(acting[-1] if acting else None, None),
        "max_age": max_age,
        "compliant": max_age is not None
        and max_age >= instance.policy["hsts_max_age_min"],
    }


def _effective_all(instance, context, name):
    """Every `name` in effect for `context`, for cumulative directives such as
    SSLCertificateFile: the virtual host's own, else the main server's."""
    if context.section is not None:
        own = [d for d in instance.inside(context.section) if d.is_(name)]
        if own:
            return own
    return [d for d in instance.all_directives(name) if not d.scope]


def _path(instance, directive):
    """Absolute path a file directive names; relative ones under ServerRoot."""
    path = directive.args[0] if directive.args else ""
    return path if posixpath.isabs(path) else instance.resolve(path)


def _paths(instance, context, name):
    return [_path(instance, d) for d in _effective_all(instance, context, name)]


def _chains(instance, context):
    """(certificate, untrusted chain) pairs `openssl verify` checks for a
    context: each SSLCertificateFile with itself (it may carry
    intermediates), then SSLCertificateChainFile and SSLCACertificateFile."""
    chain = [
        _path(instance, found)
        for found in (
            _effective(instance, context, "SSLCertificateChainFile"),
            _effective(instance, context, "SSLCACertificateFile"),
        )
        if found is not None
    ]
    return [
        (certificate, list(dict.fromkeys([certificate, *chain])))
        for certificate in _paths(instance, context, "SSLCertificateFile")
    ]


def tls_files(instance):
    """Key and certificate files the configuration names, for collection:
    {"key_files": [...], "certificate_files": [...], "certificate_chains":
    [{"certificate", "untrusted"}, ...]}. Empty when the configuration can't
    be read; the controls then report ERROR."""
    files = {"key_files": [], "certificate_files": [], "certificate_chains": []}
    try:
        for key, name in (
            ("key_files", "SSLCertificateKeyFile"),
            ("certificate_files", "SSLCertificateFile"),
        ):
            paths = (_path(instance, d) for d in instance.all_directives(name))
            files[key] = list(dict.fromkeys(paths))
        chains = {}
        for context in _tls_contexts(instance):
            for certificate, untrusted in _chains(instance, context):
                chains[(certificate, tuple(untrusted))] = untrusted
        files["certificate_chains"] = [
            {"certificate": certificate, "untrusted": untrusted}
            for (certificate, _), untrusted in chains.items()
        ]
    except EvidenceError:
        pass
    return files


# `openssl verify` result lines: `<file>: OK`, or `error <n> at <depth>
# depth lookup: <reason>`; `x509 -checkend 0` says whether it has expired.
_VERIFY_ERROR = re.compile(r"^error \d+ at \d+ depth lookup: (?P<reason>.*)$")


def _verification(instance, certificate, untrusted):
    """Evidence entry for one certificate from `certificate_verify`."""
    found = [
        r
        for r in instance.evidence.get("certificate_verify") or []
        if r.get("certificate") == certificate and r.get("untrusted") == untrusted
    ]
    if not found:
        raise EvidenceError(f"openssl verify of {certificate} was not collected")
    result = found[-1]
    lines = result.get("stdout", "").splitlines()
    if result.get("rc") != 0:
        raise EvidenceError(
            f"openssl verify of {certificate} exited {result.get('rc')}"
            + (": openssl not found" if result.get("rc") == 127 else "")
        )
    if lines == ["missing"]:
        return {"path": certificate, "missing": True}
    errors = [m["reason"] for m in map(_VERIFY_ERROR.match, lines) if m]
    not_after = [
        line.split("=", 1)[1] for line in lines if line.startswith("notAfter=")
    ]
    if not ((f"{certificate}: OK" in lines or errors) and not_after):
        raise EvidenceError(f"openssl verify of {certificate} gave no result")
    return {
        "path": certificate,
        "untrusted": untrusted,
        "verify": "OK" if not errors else "; ".join(errors),
        "not_after": not_after[0],
        "expired": "Certificate will expire" in lines,
    }


def _trusted(entry):
    return not entry.get("missing") and entry["verify"] == "OK" and not entry["expired"]


def _trust(instance, context):
    entries = [
        _verification(instance, certificate, untrusted)
        for certificate, untrusted in _chains(instance, context)
    ]
    return {
        "SSLCertificateFile": entries,
        "compliant": bool(entries) and all(_trusted(e) for e in entries),
    }


def _untrusted(entry):
    """Why a context's certificates fail CIS 7.2."""
    if not entry["SSLCertificateFile"]:
        return "no SSLCertificateFile"
    reasons = []
    for found in entry["SSLCertificateFile"]:
        if found.get("missing"):
            reasons.append(f"{found['path']} missing")
            continue
        if found["verify"] != "OK":
            reasons.append(f"{found['path']} untrusted: {found['verify']}")
        if found["expired"]:
            reasons.append(f"{found['path']} expired: {found['not_after']}")
    return "; ".join(reasons)


_GREP_ERROR = re.compile(r"^grep: (?P<path>.*): (?P<reason>[^:]+)$")


def _certificates_with_keys(instance):
    """(paths holding a private key, missing paths) from `grep -l`."""
    result = instance.evidence.get("commands", {}).get("certificates_with_keys")
    what = "grep for private keys in certificate files"
    if result is None:
        raise EvidenceError(f"{what} was not collected")
    missing = []
    # rc 0: some hold a key, 1: none do; only rc 2 means errors (stderr then
    # has grep's messages, not the command module's "non-zero return code").
    errors = result.get("stderr", "") if result.get("rc") not in (0, 1) else ""
    for line in errors.splitlines():
        match = _GREP_ERROR.match(line)
        if match and match["reason"] == "No such file or directory":
            missing.append(match["path"])
        elif match and match["reason"] == "Permission denied":
            raise EvidenceError(f"insufficient privilege: {line}")
        elif line.strip():
            raise EvidenceError(f"{what}: {line}")
    if result.get("rc") not in (0, 1) and not missing:
        raise EvidenceError(f"{what} exited {result.get('rc')}")
    return set(result.get("stdout", "").splitlines()), set(missing)


def _protected_key(entry):
    # CIS 7.3: owned by root:root, mode 0400, the state ansible-lockdown
    # APACHE-2.4-CIS task 7.3 sets (see the MIT notice at the top of this file).
    return (entry.owner, entry.group, entry.mode) == ("root", "root", 0o400)


def _private_keys(instance, context):
    keys = _paths(instance, context, "SSLCertificateKeyFile")
    certificates = _paths(instance, context, "SSLCertificateFile")
    entries, compliant = [], True
    if keys:
        listing = instance.listing("key_files", "key file metadata")
        found = {e.path: e for e in listing.entries}
        for path in keys:
            if path in found:
                entries.append(found[path].report())
                compliant = compliant and _protected_key(found[path])
            else:
                entries.append({"path": path, "missing": True})
                compliant = False
    reported = []
    if certificates:
        with_keys, missing = _certificates_with_keys(instance)
        for path in certificates:
            if path in missing:
                reported.append({"path": path, "missing": True})
                compliant = False
            else:
                reported.append({"path": path, "private_key": path in with_keys})
                compliant = compliant and path not in with_keys
    return {
        "SSLCertificateKeyFile": entries,
        "SSLCertificateFile": reported,
        "compliant": compliant,
    }


def _plain_http(instance):
    """Listen addresses not for HTTPS, and virtual hosts without TLS."""
    listen = [
        d
        for d in instance.all_directives("Listen")
        if d.args
        and d.args[0].rsplit(":", 1)[-1] != "443"
        and d.args[1:2] != ("https",)
    ]
    tls = {c.section for c in _tls_contexts(instance)}
    redirects = ("Redirect", "RedirectMatch", "RedirectPermanent", "RewriteRule")
    hosts = [
        {
            "context": f"<{' '.join((v.name, *v.args))}>",
            "file": v.file,
            "line": v.line,
            "redirects": [
                where(d)
                for d in instance.inside(v, direct=False)
                if any(d.is_(n) for n in redirects)
            ],
        }
        for v in instance.sections("VirtualHost")
        if not v.scope and v not in tls
    ]
    return {"Listen": [where(d) for d in listen], "virtual_hosts": hosts}


CONTROLS = (
    Control(
        id="7.1",
        title="Ensure mod_ssl and/or mod_nss Is Installed",
        level=1,
        automated=True,
        section=7,
        check=_tls_module,
    ),
    Control(
        id="7.2",
        title="Ensure a Valid Trusted Certificate Is Installed",
        level=1,
        automated=False,
        section=7,
        check=_per_context(
            "that each certificate is valid and trusted",
            _trust,
            explain=_untrusted,
        ),
    ),
    Control(
        id="7.3",
        title="Ensure the Server's Private Key Is Protected",
        level=1,
        automated=False,
        section=7,
        check=_per_context("private key files", _private_keys),
    ),
    Control(
        id="7.4",
        title="Ensure the TLSv1.0 and TLSv1.1 Protocols are Disabled",
        level=1,
        automated=False,
        section=7,
        check=_per_context(
            "SSLProtocol",
            _protocols,
            lambda instance: {"approved": _approved_protocols(instance)},
        ),
    ),
    Control(
        id="7.5",
        title="Ensure Weak SSL/TLS Ciphers Are Disabled",
        level=1,
        automated=False,
        section=7,
        check=_per_context(
            "SSLCipherSuite and SSLHonorCipherOrder",
            _excludes("tls_weak_cipher_exclusions", honor_order=True),
            _cipher_policy("tls_weak_cipher_exclusions"),
        ),
    ),
    Control(
        id="7.6",
        title="Ensure Insecure SSL Renegotiation Is Not Enabled",
        level=1,
        automated=False,
        section=7,
        check=_per_context(
            "SSLInsecureRenegotiation", _off("SSLInsecureRenegotiation")
        ),
    ),
    Control(
        id="7.7",
        title="Ensure SSL Compression is not Enabled",
        level=1,
        automated=False,
        section=7,
        check=_per_context("SSLCompression", _off("SSLCompression")),
    ),
    Control(
        id="7.8",
        title="Ensure Medium Strength SSL/TLS Ciphers Are Disabled",
        level=1,
        automated=False,
        section=7,
        check=_per_context(
            "SSLCipherSuite",
            _excludes("tls_medium_cipher_exclusions"),
            _cipher_policy("tls_medium_cipher_exclusions"),
        ),
    ),
    Control(
        id="7.9",
        title="Ensure All Web Content is Accessed via HTTPS",
        level=1,
        automated=False,
        section=7,
        check=manual(
            "Review that every plain HTTP address and virtual host only "
            "redirects to HTTPS or errors",
            _plain_http,
        ),
    ),
    Control(
        id="7.10",
        title="Ensure OCSP Stapling Is Enabled",
        level=2,
        automated=False,
        section=7,
        check=_per_context("SSLStaplingCache and SSLUseStapling", _stapling),
    ),
    Control(
        id="7.11",
        title="Ensure HTTP Strict Transport Security Is Enabled",
        level=2,
        automated=False,
        section=7,
        check=_per_context(
            "the Strict-Transport-Security header",
            _hsts,
            lambda instance: {"min": instance.policy["hsts_max_age_min"]},
        ),
    ),
    Control(
        id="7.12",
        title="Ensure Only Cipher Suites That Provide Forward Secrecy Are Enabled",
        level=2,
        automated=False,
        section=7,
        check=_per_context(
            "SSLCipherSuite",
            _forward_secrecy,
            lambda instance: {
                "approved_suites": instance.policy["tls_cipher_suites_approved"]
            },
        ),
    ),
)
