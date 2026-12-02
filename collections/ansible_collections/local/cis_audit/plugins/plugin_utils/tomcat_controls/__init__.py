"""CIS Apache Tomcat 9 v1.2.0 and 10.1 v1.0.0 controls, one module per section.

`section<N>.py` defines `TOMCAT_9` and `TOMCAT_10_1`: CIS section N's
controls in each benchmark (a control present in one benchmark only is in
that tuple only). Its rule toggles live in
`roles/tomcat_cis_audit/defaults/main/section<N>.yml`. Helpers several
sections use live in `_common.py`. Section modules are found by file name,
so adding a section edits nothing here.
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

__all__ = ["DEFAULT_SHUTDOWN", "SECTIONS", "TOMCAT_9", "TOMCAT_10_1"]
