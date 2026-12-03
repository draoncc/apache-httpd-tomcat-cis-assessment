"""CIS section 8: Configure Catalina Policy."""

from ..report import Control, Outcome
from . import _common as common

POLICY_DEFAULTS = {
    # CIS 8.1: packages package.access must restrict (its default list).
    "package_access": [
        "sun.",
        "org.apache.catalina.",
        "org.apache.coyote.",
        "org.apache.jasper.",
        "org.apache.tomcat.",
    ],
}


def _package_access(instance):
    path = common.base_path(instance, "conf", "catalina.properties")
    value = common.properties_file(instance, path).get("package.access")
    restricted = [p.strip() for p in (value or "").split(",") if p.strip()]
    missing = [p for p in instance.policy["package_access"] if p not in restricted]
    evidence = {"file": path, "package.access": restricted, "missing": missing}
    if missing:
        return Outcome("FAIL", evidence, "package.access lacks sensitive packages")
    return Outcome("PASS", evidence, "package.access restricts sensitive packages")


def _controls():
    return (
        Control(
            "8.1",
            "Restrict runtime access to sensitive packages",
            1,
            True,
            8,
            _package_access,
        ),
    )


TOMCAT_9 = _controls()
TOMCAT_10_1 = _controls()
