"""CIS section 3: Protect the Shutdown Port."""

from ..report import Control, Outcome
from ._common import location

DEFAULT_SHUTDOWN = "SHUTDOWN"
DEFAULT_PORT = "8005"


def _shutdown_command(instance):
    server = instance.server_xml.getroot()
    shutdown = server.get("shutdown")
    evidence = location(instance.evidence["path"], server) | {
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


def _shutdown_port(instance):
    server = instance.server_xml.getroot()
    port = server.get("port")
    evidence = location(instance.evidence["path"], server) | {"port": port}
    if port is None:
        evidence["default"] = DEFAULT_PORT
        return Outcome(
            "FAIL", evidence, f"Server port not set; default is {DEFAULT_PORT}"
        )
    if port.strip() == "-1":
        return Outcome("PASS", evidence, "Server shutdown port is disabled (-1)")
    return Outcome("FAIL", evidence, f"Server shutdown port is {port}, not -1")


def _port_control():
    return Control(
        id="3.2",
        title="Disable the Shutdown port",
        level=2,
        automated=True,
        section=3,
        check=_shutdown_port,
    )


TOMCAT_9 = (_shutdown_control(), _port_control())
TOMCAT_10_1 = (_shutdown_control(), _port_control())
