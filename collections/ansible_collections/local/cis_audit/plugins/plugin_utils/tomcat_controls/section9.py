"""CIS section 9: Application Deployment.

Tomcat 9 v1.2.0 opens with 9.1 Starting Tomcat with Security Manager;
Tomcat 10.1 v1.0.0 drops it and renumbers the rest.
"""

import re

from ..report import Control, Outcome, manual
from . import _common as common

_SECURITY_MANAGER_ARGS = (
    "-security",
    "-Djava.security.manager",
    "-Djava.security.policy",
)


def _enables_security_manager(arg):
    """-security (catalina.sh) or -Djava.security.manager, not
    -Djava.security.policy alone, and not Java's `allow` or `disallow`
    (neither installs one)."""
    name, _, value = arg.partition("=")
    return name in ("-security", "-Djava.security.manager") and value not in (
        "allow",
        "disallow",
    )


# RHEL-family tomcat packages' launcher adds -Djava.security.manager when
# its EnvironmentFile sets this; catalina.sh ignores it.
_SECURITY_MANAGER_VARIABLE = re.compile(r"^\s*SECURITY_MANAGER=[\"']?true\b", re.M)


def _startup_args(instance):
    """Evidence from the startup configuration a stopped instance would
    start with; None when it has none."""
    texts = common.startup_sources(instance)
    if not texts:
        return None
    read = [(source, text) for source, text in texts if text is not None]
    words = (w for _, text in read for w in re.findall(r"-[^\s\"']+", text))
    return {
        "jvm_args": [w for w in words if w.startswith(_SECURITY_MANAGER_ARGS)],
        "sources": [source for source, _ in read],
        "not_inspected": [source for source, text in texts if text is None],
        "security_manager_variable": [
            source for source, text in read if _SECURITY_MANAGER_VARIABLE.search(text)
        ],
    }


def _security_manager_evidence(instance):
    args = common.jvm_args(instance)
    startup = {
        "jvm_args": None,
        "sources": [],
        "not_inspected": [],
        "security_manager_variable": [],
    }
    if args is not None:
        # Only the Security Manager's own arguments: others may hold secrets.
        startup |= {
            "jvm_args": [a for a in args if a.startswith(_SECURITY_MANAGER_ARGS)],
            "sources": ["JVM arguments"],
        }
    elif found := _startup_args(instance):
        startup = found
    policy = common.base_path(instance, "conf", "catalina.policy")
    return (
        {"running": instance.evidence.get("running")}
        | startup
        | {
            "catalina_policy": policy
            if "content" in instance.evidence.get("files", {}).get(policy, {})
            else None,
        }
    )


def _judge_security_manager(evidence):
    args = evidence["jvm_args"]
    if args is None:
        return None, "JVM not running and no startup configuration found; not judged"
    if any(_enables_security_manager(a) for a in args):
        return "PASS", "a Security Manager is enabled"
    if variable := evidence["security_manager_variable"]:
        return None, (
            f"SECURITY_MANAGER=true in {', '.join(variable)}: only a packaged "
            "launcher honours it; not judged"
        )
    if unread := evidence["not_inspected"]:
        return None, (
            f"no Security Manager flag where read; not inspected: {', '.join(unread)}"
        )
    return "FAIL", "no Security Manager enabled (-security or -Djava.security.manager)"


_security_manager = manual(
    "Check Tomcat starts with -security (Security Manager) and catalina.policy",
    _security_manager_evidence,
    _judge_security_manager,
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
