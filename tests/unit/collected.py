"""Evidence bundles saved by Molecule (CIS_AUDIT_BUNDLE_DUMP_DIR)."""

import json
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"
PLATFORMS = ("rhel8", "rhel10")
# The instance control tests describe, per role: the httpd package's, and
# the running unit of the shared Tomcat 10.1 home (molecule/<scenario>/
# prepare.yml sets up the others).
_DEFAULT_INSTANCE = {"httpd": "httpd.service", "tomcat": "tomcat-app1.service"}


def collected(platform, instance="", role="httpd"):
    """Bundle `role` collected on `platform`, narrowed to one instance: by
    default the one control tests describe. `instance=None` keeps all."""
    bundle = json.loads((FIXTURES / role / f"{platform}.json").read_text())
    if instance is None:
        return bundle
    name = instance or _DEFAULT_INSTANCE[role]
    instances = [i for i in bundle["instances"] if i["name"] == name]
    return bundle | {"instances": instances}
