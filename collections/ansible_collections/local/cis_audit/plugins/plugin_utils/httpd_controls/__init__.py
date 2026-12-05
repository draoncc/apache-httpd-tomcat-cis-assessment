"""CIS Apache HTTP Server 2.4 Benchmark v2.4.0 controls, one module per section.

`section<N>.py` defines `CONTROLS` for CIS section N and, when its controls
take policy, `POLICY_DEFAULTS` (and `POLICY_LISTS`, the list keys among them
that default to None); its role defaults live in
`roles/httpd_cis_audit/defaults/main/section<N>.yml`. Helpers several sections
use live in `_common.py`. Section modules are found by file name, so adding a
section edits nothing here.
"""

import importlib
import os
import re

_SECTION = re.compile(r"section(?P<number>\d+)\.py")


def _section_modules():
    names = os.listdir(os.path.dirname(__file__))
    numbers = sorted(int(m["number"]) for m in map(_SECTION.fullmatch, names) if m)
    return [importlib.import_module(f"{__name__}.section{n}") for n in numbers]


SECTIONS = _section_modules()
CONTROLS = tuple(c for module in SECTIONS for c in module.CONTROLS)
# Policy (role vars `httpd_cis_audit_<key>`), CIS values by default.
POLICY_DEFAULTS = {
    key: value
    for module in SECTIONS
    for key, value in getattr(module, "POLICY_DEFAULTS", {}).items()
}
# List policies whose default is unset (None), so their type isn't the
# default's.
POLICY_LISTS = frozenset(
    key for module in SECTIONS for key in getattr(module, "POLICY_LISTS", ())
)
