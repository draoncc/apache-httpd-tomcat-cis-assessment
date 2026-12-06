"""CIS section 10: Request Limits."""

from ..httpd_config import version
from ..report import Control
from ._common import bounded, integer, size

# Policy (role vars `httpd_cis_audit_<key>`), CIS values by default.
POLICY_DEFAULTS = {
    "limit_request_line_max": 8190,
    "limit_request_fields_max": 100,
    "limit_request_field_size_max": 8190,
    "limit_request_body_max": 102400,
}


def _request_body_default(instance):
    """LimitRequestBody's default: 0 (unlimited) up to 2.4.53, 1 GiB from
    2.4.54 (httpd CHANGES); None when the instance's version is unknown."""
    found = version(instance.evidence.get("product_version") or "")
    if not found:
        return None
    return 1073741824 if found >= (2, 4, 54) else 0


# First release reading LimitRequestBody with ap_size_parameter_parse
# (apache/httpd 2.4.x b4336de4f8; core docs: suffixes "available in 2.4.72
# and later"). Before it, any trailing text stops httpd from starting.
_SIZE_SUFFIXES_FROM = (2, 4, 72)


def _request_body_parse(instance):
    """LimitRequestBody's reader: a size with a b/k/m/g suffix from 2.4.72,
    else (or when the version is unknown) a plain integer."""
    found = version(instance.evidence.get("product_version") or "")
    return size if found and found >= _SIZE_SUFFIXES_FROM else integer


def _request_limit(name, default, low, policy_key, parse=lambda instance: integer):
    """`default`: the directive's default, or a function of the instance;
    `parse`: the instance's reader of its value."""

    def check(instance):
        high = instance.policy[policy_key]
        value = default(instance) if callable(default) else default
        return bounded(instance, name, value, low, high, parse(instance), required=True)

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
        # Only LimitRequestBody takes size suffixes, from 2.4.72; httpd
        # reads the other three with atoi.
        check=_request_limit(
            "LimitRequestBody",
            _request_body_default,
            1,
            "limit_request_body_max",
            parse=_request_body_parse,
        ),
    ),
)
