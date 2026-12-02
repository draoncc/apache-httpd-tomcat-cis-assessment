"""CIS section 1: Remove Extraneous Resources."""

from ..report import Control, Outcome
from ._common import connector, connectors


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
