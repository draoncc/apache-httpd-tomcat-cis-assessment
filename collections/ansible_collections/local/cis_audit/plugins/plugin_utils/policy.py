"""Role policy variables as the evaluators take them."""

import re

from ansible.module_utils.parsing.convert_bool import boolean

_TOGGLE = re.compile(r"section\d+|rule_\w+")


def policy_var_names(names, prefix, thresholds):
    """Role vars (`<prefix><key>`) that make up the evaluator policy:
    profile, toggles, and the keys of `thresholds`."""
    return [
        name
        for name in names
        if name.startswith(prefix)
        and (
            (key := name.removeprefix(prefix)) == "levels"
            or key in thresholds
            or _TOGGLE.fullmatch(key)
        )
    ]


def coerce_policy(policy, defaults=None, lists=()):
    """Toggles as booleans, `defaults` keys as their default's type; extra
    vars arrive as strings (`-e tomcat_cis_audit_section8=false`). A list
    default, or a key in `lists` (list policies unset by default), takes a
    comma-separated string. Other keys (levels, vars the evaluator ignores)
    pass through.
    """
    defaults = defaults or {}

    def coerce(key, value):
        if key in defaults:
            default = defaults[key]
            if isinstance(default, bool):
                return boolean(value, strict=True)
            if isinstance(default, int):
                return int(value)
            listed = isinstance(default, list) or key in lists
            if listed and isinstance(value, str):
                return [v.strip() for v in value.split(",") if v.strip()]
            return value
        if _TOGGLE.fullmatch(key):
            return boolean(value, strict=True)
        return value

    return {key: coerce(key, value) for key, value in policy.items()}
