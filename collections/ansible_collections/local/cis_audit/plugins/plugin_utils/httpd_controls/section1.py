"""CIS section 1: Planning and Installation."""

import re

from ..report import Control, EvidenceError, Outcome


def _planning_checklist(instance):
    return Outcome(
        "MANUAL",
        None,
        "Review the pre-installation planning checklist; nothing to collect",
    )


def _multi_use(instance):
    evidence = {"enabled_services": instance.enabled_services}
    return Outcome(
        "MANUAL",
        evidence,
        "Review enabled services: the web server must be the only primary function",
    )


def _binaries(instance):
    version = re.search(r"Server version: (.+)", instance.command("version")["stdout"])
    if not version:
        raise EvidenceError("httpd -V output has no 'Server version:'")
    # rc 1: not owned by any package, which is evidence too.
    query = instance.command("package", ok_rcs=(0, 1))
    evidence = {
        "binary": instance.evidence.get("binary"),
        "server_version": version[1].strip(),
        "package_query": " ".join(query.get("argv") or []),
        "package": query["stdout"].strip() if query["rc"] == 0 else None,
    }
    found = (query["stdout"] or query.get("stderr", "")).strip()
    return Outcome(
        "MANUAL",
        evidence,
        f"Review that the binary comes from the appropriate vendor package: {found}",
    )


CONTROLS = (
    Control(
        id="1.1",
        title="Ensure the Pre-Installation Planning Checklist Has Been Implemented",
        level=1,
        automated=False,
        section=1,
        check=_planning_checklist,
    ),
    Control(
        id="1.2",
        title="Ensure the Server Is Not a Multi-Use System",
        level=1,
        automated=False,
        section=1,
        check=_multi_use,
    ),
    Control(
        id="1.3",
        title="Ensure Apache Is Installed From the Appropriate Binaries",
        level=1,
        automated=False,
        section=1,
        check=_binaries,
    ),
)
