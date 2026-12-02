"""CIS section 1: Remove Extraneous Resources."""

import posixpath

from ..report import Control, Outcome
from ._common import connector, connectors, webapps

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


def _unused_connectors(instance):
    found = [connector(c, "protocol", "address") for c in connectors(instance)]
    evidence = {"file": instance.evidence["path"], "connectors": found}
    return Outcome(
        "MANUAL",
        evidence,
        f"{len(found)} Connector(s) configured; confirm each is needed",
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
