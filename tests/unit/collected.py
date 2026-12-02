"""Evidence bundles saved by Molecule (CIS_AUDIT_BUNDLE_DUMP_DIR)."""

import json
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures" / "httpd"
PLATFORMS = ("rhel8", "rhel10")


def collected(platform, instance="httpd.service"):
    """Bundle from `platform`, narrowed to one instance: by default the httpd
    package's, the one control tests describe (molecule/default/prepare.yml
    sets up the others). `instance=None` keeps all of them."""
    bundle = json.loads((FIXTURES / f"{platform}.json").read_text())
    if instance is None:
        return bundle
    instances = [i for i in bundle["instances"] if i["name"] == instance]
    return bundle | {"instances": instances}
