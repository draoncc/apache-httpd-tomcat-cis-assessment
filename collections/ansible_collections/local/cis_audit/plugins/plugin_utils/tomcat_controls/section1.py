"""CIS section 1: Remove Extraneous Resources."""

import posixpath

from ..report import Control, Outcome, manual
from ._common import connector, connectors, webapps

POLICY_DEFAULTS = {
    # CIS 1.2: ports of the Connectors the instance needs; any other
    # Connector is unused. Empty: not judged.
    "required_connector_ports": [],
}

# Web applications shipped with Tomcat (CIS 1.1).
STOCK_WEBAPPS = ("docs", "examples", "host-manager", "manager", "ROOT")


def _is_stock(path):
    name = posixpath.basename(path)
    return name.removesuffix(".war") in STOCK_WEBAPPS


def _extraneous_resources(instance):
    found = webapps(instance)
    extraneous = sorted(e.path for e in found.entries if _is_stock(e.path))
    evidence = {
        "webapps": [e.report() for e in found.entries],
        "missing": list(found.missing),
        "extraneous": extraneous,
    }
    return Outcome(
        "MANUAL",
        evidence,
        f"{len(extraneous)} stock web application(s) present; confirm none is needed",
    )


def _connectors(instance):
    return {
        "file": instance.evidence["path"],
        "connectors": [
            connector(c, "protocol", "address") for c in connectors(instance)
        ],
        "required_ports": [str(p) for p in instance.policy["required_connector_ports"]],
    }


def _judge_connectors(evidence):
    required = evidence["required_ports"]
    if not required:
        return None, "no required ports set (tomcat_cis_audit_required_connector_ports)"
    found = evidence["connectors"]
    if any("${" in (c["port"] or "") for c in found):
        return None, "a Connector port is a ${property}; not judged"
    unused = [c for c in found if c["port"] not in required]
    if not unused:
        return "PASS", "every Connector is on a required port"
    names = ", ".join(f"port {c['port']} (line {c['line']})" for c in unused)
    return "FAIL", f"{len(unused)} Connector(s) not required: {names}"


_unused_connectors = manual(
    "Connectors configured; confirm each is needed", _connectors, _judge_connectors
)


def _controls():
    return (
        Control(
            id="1.1",
            title="Remove extraneous files and directories",
            level=2,
            automated=False,
            section=1,
            check=_extraneous_resources,
        ),
        Control(
            id="1.2",
            title="Disable Unused Connectors",
            level=2,
            automated=False,
            section=1,
            check=_unused_connectors,
        ),
    )


TOMCAT_9 = _controls()
TOMCAT_10_1 = _controls()
