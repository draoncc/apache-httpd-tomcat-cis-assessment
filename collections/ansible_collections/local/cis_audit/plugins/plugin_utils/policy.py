"""Role policy variables as the evaluators take them."""

import re

from ansible.module_utils.parsing.convert_bool import boolean

_TOGGLE = re.compile(r"section\d+|rule_\w+")


def coerce_policy(policy, integers=()):
    """Toggles as booleans, `integers` keys as ints; extra vars arrive as
    strings (`-e httpd_cis_audit_section8=false`). Other keys (levels, vars
    the evaluator ignores) pass through.
    """

    def coerce(key, value):
        if key in integers:
            return int(value)
        if _TOGGLE.fullmatch(key):
            return boolean(value, strict=True)
        return value

    return {key: coerce(key, value) for key, value in policy.items()}
