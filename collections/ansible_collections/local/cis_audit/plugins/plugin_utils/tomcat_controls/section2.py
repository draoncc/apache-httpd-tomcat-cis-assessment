"""CIS section 2: Limit Server Platform Information Leaks."""

import re

from ..report import Control, Outcome
from ._common import connector, connectors

# A Server header naming the product, its connector or a version number.
_REVEALING_SERVER = re.compile(r"tomcat|coyote|\d+\.\d+", re.IGNORECASE)


def _is_true(value):
    # Tomcat sets boolean attributes with Boolean.parseBoolean.
    return (value or "").lower() == "true"


def _x_powered_by(instance):
    offending = [
        connector(c, "xpoweredBy")
        for c in connectors(instance)
        if _is_true(c.get("xpoweredBy"))
    ]
    evidence = {"file": instance.evidence["path"], "connectors": offending}
    if offending:
        return Outcome(
            "FAIL", evidence, f"{len(offending)} Connector(s) set xpoweredBy true"
        )
    return Outcome("PASS", evidence, "No Connector sets xpoweredBy true")


def _server_header(instance):
    offending = [
        connector(c, "server")
        for c in connectors(instance)
        if not (c.get("server") or "").strip()
        or _REVEALING_SERVER.search(c.get("server"))
    ]
    evidence = {"file": instance.evidence["path"], "connectors": offending}
    if offending:
        return Outcome(
            "FAIL",
            evidence,
            f"{len(offending)} Connector(s) send the default or a revealing "
            "Server header",
        )
    return Outcome("PASS", evidence, "Every Connector sets a neutral Server header")


def _controls():
    return (
        Control(
            id="2.4",
            title="Disable X-Powered-By HTTP Header and Rename the Server Value "
            "for all Connectors",
            level=2,
            automated=True,
            section=2,
            check=_x_powered_by,
        ),
        Control(
            id="2.7",
            title="Ensure Sever Header is Modified To Prevent Information Disclosure",
            level=2,
            automated=True,
            section=2,
            check=_server_header,
        ),
    )


TOMCAT_9 = _controls()
TOMCAT_10_1 = _controls()
