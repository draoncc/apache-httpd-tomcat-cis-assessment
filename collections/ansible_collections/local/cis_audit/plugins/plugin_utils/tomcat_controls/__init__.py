"""CIS Apache Tomcat 9 v1.2.0 and 10.1 v1.0.0 controls, one module per section.

`section<N>.py` defines `TOMCAT_9` and `TOMCAT_10_1`: CIS section N's
controls in each benchmark (a control present in one benchmark only is in
that tuple only) and, when its controls take policy, `POLICY_DEFAULTS`
(checks read `instance.policy[key]`). Its rule toggles and policy defaults
live in
`roles/tomcat_cis_audit/defaults/main/section<N>.yml`. Every helper
several sections use (reading collected files, listings and metadata from
a bundle instance) lives in `_common.py`; config file formats collection
shares (XML parser, .properties, `${catalina.*}`) in `../tomcat_config.py`.
Section modules are found by file name, so adding a section edits nothing
here.
"""

import importlib
import os
import re

from .section3 import DEFAULT_SHUTDOWN

_SECTION = re.compile(r"section(?P<number>\d+)\.py")


def _section_modules():
    names = os.listdir(os.path.dirname(__file__))
    numbers = sorted(int(m["number"]) for m in map(_SECTION.fullmatch, names) if m)
    return [importlib.import_module(f"{__name__}.section{n}") for n in numbers]


SECTIONS = _section_modules()
TOMCAT_9 = tuple(c for module in SECTIONS for c in module.TOMCAT_9)
TOMCAT_10_1 = tuple(c for module in SECTIONS for c in module.TOMCAT_10_1)
# Policy (role vars `tomcat_cis_audit_<key>`), CIS values by default.
POLICY_DEFAULTS = {
    key: value
    for module in SECTIONS
    for key, value in getattr(module, "POLICY_DEFAULTS", {}).items()
}

__all__ = [
    "DEFAULT_SHUTDOWN",
    "POLICY_DEFAULTS",
    "SECTIONS",
    "TOMCAT_9",
    "TOMCAT_10_1",
]
