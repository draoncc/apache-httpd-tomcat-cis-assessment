"""CIS Apache Tomcat 9 v1.2.0 and 10.1 v1.0.0 controls."""

from .report import Control, Outcome

DEFAULT_SHUTDOWN = "SHUTDOWN"


def _shutdown_command(instance):
    server = instance.server_xml.getroot()
    shutdown = server.get("shutdown")
    evidence = {
        "file": instance.evidence["path"],
        "line": server.sourceline,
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
