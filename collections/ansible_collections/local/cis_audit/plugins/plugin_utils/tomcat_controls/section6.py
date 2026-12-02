"""CIS section 6: Connector Security.

Connectors in server.xml, as parsed XML (commented-out ones do not count).
SSL settings are read from each SSLHostConfig, falling back to the
Connector's legacy attributes (the implicit default SSLHostConfig).

AJP connectors take scheme, secure and TLS from the proxy's request, so
6.2-6.4 judge HTTP connectors only. Which HTTP connectors carry sensitive
data (6.2) is policy: `plaintext_connector_ports` lists the ports allowed
without SSL (none by default). Every connector names its key and keystore
files with their collected metadata, never their content or passwords.
"""

import re

from .. import tomcat_keystores
from ..report import Control, Outcome

POLICY_DEFAULTS = {
    # CIS 6.5: TLSv1.2, TLSv1.3 or TLSv1.2+TLSv1.3.
    "ssl_protocols": ["TLSv1.2", "TLSv1.3"],
    # CIS 6.2: ports of HTTP connectors that carry no sensitive data.
    "plaintext_connector_ports": [],
}

_PROTOCOL_SEPARATORS = re.compile(r"[\s,+]+")
# certificateVerification values (and legacy clientAuth) that require a
# client certificate.
_REQUIRED = ("required", "require", "true", "yes", "on")


def _true(value):
    """Tomcat's Boolean.parseBoolean: absent means false."""
    return (value or "").lower() == "true"


def _ssl(connector):
    return _true(connector.get("SSLEnabled"))


def _ajp(connector):
    protocol = connector.get("protocol") or "HTTP/1.1"
    return protocol.upper().startswith("AJP") or ".ajp." in protocol.lower()


def _host_configs(connector):
    """SSLHostConfig elements, or the Connector itself as the implicit one."""
    return connector.findall("SSLHostConfig") or [connector]


def _setting(host_config, connector, *names):
    """(attribute, value) of the first of `names` set on `host_config`, else
    on the Connector's legacy attributes; (None, None) when unset."""
    for element in dict.fromkeys((host_config, connector)):
        for name in names:
            if element.get(name) is not None:
                return name, element.get(name)
    return None, None


def _keystores(instance, connector):
    collected = instance.evidence.get("keystores", {})
    base = instance.evidence.get("catalina_base")
    home = instance.evidence.get("catalina_home")
    entries = []
    for element in connector.iter("Connector", "SSLHostConfig", "Certificate"):
        for attribute, value in tomcat_keystores.key_files(element):
            path = tomcat_keystores.resolve(value, base, home)
            if path is None:
                meta = {"error": "not a local file"}
            else:
                meta = collected.get(path, {"error": "not collected"})
            entries.append({"attribute": attribute, "path": path or value} | meta)
    return entries


def _describe(instance, connector):
    evidence = {
        "line": connector.sourceline,
        "port": connector.get("port"),
        "protocol": connector.get("protocol") or "HTTP/1.1",
        "SSLEnabled": connector.get("SSLEnabled"),
        "scheme": connector.get("scheme"),
        "secure": connector.get("secure"),
    }
    if keystores := _keystores(instance, connector):
        evidence["keystores"] = keystores
    return evidence


def _connectors(instance):
    return list(instance.server_xml.getroot().iter("Connector"))


def _judge(instance, connectors, failing, na, fail, ok, extra=None):
    """Outcome over `connectors`: NA when none, FAIL listing `failing`."""
    evidence = {
        "file": instance.evidence["path"],
        "connectors": [_describe(instance, c) for c in connectors],
    } | (extra or {})
    if not connectors:
        return Outcome("NA", evidence, na)
    if failing:
        evidence["failing"] = [_describe(instance, c) for c in failing]
        return Outcome("FAIL", evidence, fail)
    return Outcome("PASS", evidence, ok)


def _requires_client_cert(connector):
    return all(
        (
            _setting(h, connector, "certificateVerification", "clientAuth")[1] or ""
        ).lower()
        in _REQUIRED
        for h in _host_configs(connector)
    )


def _client_cert(instance):
    connectors = _connectors(instance)
    ssl = [c for c in connectors if _ssl(c)]
    evidence = {
        "file": instance.evidence["path"],
        "connectors": [_describe(instance, c) for c in connectors],
    }
    if not ssl:
        return Outcome(
            "FAIL", evidence, "No SSL connector requires client certificates"
        )
    failing = [c for c in ssl if not _requires_client_cert(c)]
    if failing:
        evidence["failing"] = [_describe(instance, c) for c in failing]
        return Outcome(
            "FAIL", evidence, "SSL connector does not require client certificates"
        )
    return Outcome("PASS", evidence, "Every SSL connector requires client certificates")


def _ssl_enabled(instance):
    http = [c for c in _connectors(instance) if not _ajp(c)]
    allowed = {str(p) for p in instance.policy["plaintext_connector_ports"]}
    failing = [c for c in http if not _ssl(c) and c.get("port") not in allowed]
    return _judge(
        instance,
        http,
        failing,
        "No HTTP connector",
        'HTTP connector without SSLEnabled="true"',
        'Every HTTP connector carrying sensitive data has SSLEnabled="true"',
        {"plaintext_connector_ports": sorted(allowed)},
    )


def _scheme(instance):
    http = [c for c in _connectors(instance) if not _ajp(c)]
    failing = [
        c
        for c in http
        if (c.get("scheme") or "http") != ("https" if _ssl(c) else "http")
    ]
    return _judge(
        instance,
        http,
        failing,
        "No HTTP connector",
        "Connector scheme does not match its SSLEnabled",
        "Every connector's scheme matches its SSLEnabled",
    )


def _secure(instance):
    http = [c for c in _connectors(instance) if not _ajp(c)]
    failing = [c for c in http if _true(c.get("secure")) != _ssl(c)]
    return _judge(
        instance,
        http,
        failing,
        "No HTTP connector",
        "Connector secure does not match its SSLEnabled",
        "secure is true exactly on SSL-enabled connectors",
    )


def _protocols(host_config, connector):
    """(attribute, value) deciding the enabled protocols: `protocols` (or
    legacy `sslEnabledProtocols`), else the `sslProtocol` context name."""
    attribute, value = _setting(
        host_config, connector, "protocols", "sslEnabledProtocols"
    )
    if attribute is None:
        attribute, value = _setting(host_config, connector, "sslProtocol")
    return attribute, value


def _approved(value, approved):
    tokens = [t for t in _PROTOCOL_SEPARATORS.split(value or "") if t]
    return bool(tokens) and all(t in approved for t in tokens)


def _ssl_protocol(instance):
    approved = list(instance.policy["ssl_protocols"])
    ssl = [c for c in _connectors(instance) if _ssl(c)]
    failing = [
        c
        for c in ssl
        if not all(_approved(_protocols(h, c)[1], approved) for h in _host_configs(c))
    ]
    outcome = _judge(
        instance,
        ssl,
        failing,
        "No SSL-enabled connector",
        "SSL connector protocols unset (default TLS) or not approved",
        "Every SSL connector enables approved protocols only",
        {"approved": approved},
    )
    for connector, described in zip(ssl, outcome.evidence["connectors"], strict=True):
        described["ssl_protocols"] = [
            dict(zip(("attribute", "value"), _protocols(h, connector), strict=True))
            for h in _host_configs(connector)
        ]
    return outcome


def _controls():
    return (
        Control(
            id="6.1",
            title="Setup Client-cert Authentication",
            level=2,
            automated=True,
            section=6,
            check=_client_cert,
        ),
        Control(
            id="6.2",
            title="Ensure SSLEnabled is set to True for Sensitive Connectors",
            level=1,
            automated=True,
            section=6,
            check=_ssl_enabled,
        ),
        Control(
            id="6.3",
            title="Ensure scheme is set accurately",
            level=1,
            automated=True,
            section=6,
            check=_scheme,
        ),
        Control(
            id="6.4",
            title="Ensure secure is set to true only for SSL-enabled Connectors",
            level=1,
            automated=True,
            section=6,
            check=_secure,
        ),
        Control(
            id="6.5",
            title="Ensure 'sslProtocol' is Configured Correctly for Secure Connectors",
            level=1,
            automated=True,
            section=6,
            check=_ssl_protocol,
        ),
    )


TOMCAT_9 = _controls()
TOMCAT_10_1 = _controls()
