"""CIS section 9: Application Deployment.

Tomcat 9 v1.2.0 opens with 9.1 Starting Tomcat with Security Manager;
Tomcat 10.1 v1.0.0 drops it and renumbers the rest.
"""

from ..report import Control, Outcome
from . import _common as common

_SECURITY_MANAGER_ARGS = (
    "-security",
    "-Djava.security.manager",
    "-Djava.security.policy",
)


def _security_manager(instance):
    args = common.jvm_args(instance)
    policy = common.base_path(instance, "conf", "catalina.policy")
    evidence = {
        "running": instance.evidence.get("running"),
        # Only the Security Manager's own arguments: others may hold secrets.
        "jvm_args": None
        if args is None
        else [a for a in args if a.startswith(_SECURITY_MANAGER_ARGS)],
        "catalina_policy": policy
        if "content" in instance.evidence.get("files", {}).get(policy, {})
        else None,
    }
    return Outcome(
        "MANUAL",
        evidence,
        "Check Tomcat starts with -security (Security Manager) and catalina.policy",
    )


def _hosts_off(attribute):
    def check(instance):
        hosts = [
            common.location(instance.evidence["path"], h)
            | {"name": h.get("name"), attribute: h.get(attribute, "true")}
            for h in instance.server_xml.getroot().iter("Host")
        ]
        on = [h["name"] for h in hosts if common.is_true(h[attribute])]
        evidence = {"hosts": hosts}
        if on:
            return Outcome("FAIL", evidence, f"{attribute} on for Host {', '.join(on)}")
        return Outcome("PASS", evidence, f"{attribute} off on every Host")

    return check


def _auto_deploy(id_):
    return Control(
        id_,
        "Disabling auto deployment of applications",
        2,
        True,
        9,
        _hosts_off("autoDeploy"),
    )


def _deploy_on_startup(id_):
    return Control(
        id_,
        "Disable deploy on startup of applications",
        2,
        True,
        9,
        _hosts_off("deployOnStartup"),
    )


TOMCAT_9 = (
    Control(
        "9.1", "Starting Tomcat with Security Manager", 1, False, 9, _security_manager
    ),
    _auto_deploy("9.2"),
    _deploy_on_startup("9.3"),
)
TOMCAT_10_1 = (_auto_deploy("9.1"), _deploy_on_startup("9.2"))
