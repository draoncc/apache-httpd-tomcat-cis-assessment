"""CIS section 10: Request Limits."""

import re

from ..report import Control
from ._common import bounded, integer, size

# Policy (role vars `httpd_cis_audit_<key>`), CIS values by default.
POLICY_DEFAULTS = {
    "limit_request_line_max": 8190,
    "limit_request_fields_max": 100,
    "limit_request_field_size_max": 8190,
    "limit_request_body_max": 102400,
}


_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def _request_body_default(instance):
    """LimitRequestBody's default: 0 (unlimited) up to 2.4.53, 1 GiB from
    2.4.54 (httpd CHANGES); None when the instance's version is unknown."""
    match = _VERSION.match(instance.evidence.get("product_version") or "")
    if not match:
        return None
    return 1073741824 if tuple(map(int, match.groups())) >= (2, 4, 54) else 0


def _request_limit(name, default, low, policy_key, parse=integer):
    """`default`: the directive's default, or a function of the instance."""

    def check(instance):
        high = instance.policy[policy_key]
        value = default(instance) if callable(default) else default
        return bounded(instance, name, value, low, high, parse, required=True)

    return check


CONTROLS = (
    Control(
        id="10.1",
        title="Ensure the LimitRequestLine directive is Set to 8190 or less but not 0",
        level=2,
        automated=True,
        section=10,
        check=_request_limit("LimitRequestLine", 8190, 1, "limit_request_line_max"),
    ),
    Control(
        id="10.2",
        title="Ensure the LimitRequestFields Directive is Set to 100 or Less but not 0",
        level=2,
        automated=True,
        section=10,
        check=_request_limit("LimitRequestFields", 100, 1, "limit_request_fields_max"),
    ),
    Control(
        id="10.3",
        title="Ensure the LimitRequestFieldsize Directive is Set to 8190 or Less",
        level=2,
        automated=True,
        section=10,
        check=_request_limit(
            "LimitRequestFieldSize", 8190, 0, "limit_request_field_size_max"
        ),
    ),
    Control(
        id="10.4",
        title="Ensure the LimitRequestBody Directive is Set to 102400 or Less but not 0",
        level=2,
        automated=True,
        section=10,
        # Only LimitRequestBody takes size suffixes; httpd reads the other
        # three with atoi.
        check=_request_limit(
            "LimitRequestBody",
            _request_body_default,
            1,
            "limit_request_body_max",
            parse=size,
        ),
    ),
)
