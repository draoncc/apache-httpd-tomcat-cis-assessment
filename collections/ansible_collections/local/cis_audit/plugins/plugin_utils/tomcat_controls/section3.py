"""CIS section 3: Protect the Shutdown Port."""

from ..report import Control, Outcome
from ._common import where

DEFAULT_SHUTDOWN = "SHUTDOWN"


def _shutdown_command(instance):
    server = instance.server_xml.getroot()
    shutdown = server.get("shutdown")
    evidence = where(instance, server) | {
        "port": server.get("port"),
        "shutdown": shutdown,
    }
    if shutdown is None:
        evidence["default"] = DEFAULT_SHUTDOWN
        return Outcome("FAIL", evidence, "Server shutdown not set; default is SHUTDOWN")
    if shutdown == DEFAULT_SHUTDOWN:
        return Outcome("FAIL", evidence, "Server shutdown is the default SHUTDOWN")
    return Outcome("PASS", evidence, "Server shutdown is not the default SHUTDOWN")


def _shutdown_control():
    return Control(
        id="3.1",
        title="Set a nondeterministic Shutdown command value",
        level=1,
        automated=True,
        section=3,
        check=_shutdown_command,
    )


TOMCAT_9 = (_shutdown_control(),)
TOMCAT_10_1 = (_shutdown_control(),)
