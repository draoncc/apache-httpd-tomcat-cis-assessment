"""CIS section 9: Denial of Service Mitigations."""

import math

from ..report import Control, Outcome
from ._common import bounded, integer, occurrences

# Policy (role vars `httpd_cis_audit_<key>`), CIS values by default.
POLICY_DEFAULTS = {
    "timeout_max": 10,
    "max_keepalive_requests_min": 100,
    "keepalive_timeout_max": 15,
    "request_header_timeout_max": 40,
    "request_body_timeout_max": 20,
}


def _timeout(instance):
    return bounded(instance, "Timeout", 60, 1, instance.policy["timeout_max"], _seconds)


def _keepalive(instance):
    found = instance.all_directives("KeepAlive")
    off = [d for d in found if d.value.lower() != "on"]
    evidence = {"KeepAlive": occurrences(off or found), "default": "On"}
    if off:
        return Outcome("FAIL", evidence, "KeepAlive is disabled")
    return Outcome("PASS", evidence, "KeepAlive is enabled")


def _unlimited_if_zero(directive):
    return integer(directive) or math.inf


def _max_keepalive_requests(instance):
    minimum = instance.policy["max_keepalive_requests_min"]
    outcome = bounded(
        instance, "MaxKeepAliveRequests", 100, minimum, None, _unlimited_if_zero
    )
    if outcome.status == "PASS" and any(
        o["value"] == "0" for o in outcome.evidence["MaxKeepAliveRequests"]
    ):
        return Outcome("PASS", outcome.evidence, "MaxKeepAliveRequests 0 (unlimited)")
    return outcome


def _seconds(directive):
    # Timeout values take seconds, or milliseconds with an `ms` suffix.
    value = directive.value
    if value.lower().endswith("ms"):
        return integer(directive, value[:-2]) / 1000
    return integer(directive)


def _keepalive_timeout(instance):
    limit = instance.policy["keepalive_timeout_max"]
    return bounded(instance, "KeepAliveTimeout", 5, 0, limit, _seconds)


def _request_read_timeout(phase, policy_key):
    # Manual per CIS: RequestReadTimeout syntax has too many forms to judge.
    def check(instance):
        loaded = [
            d
            for d in instance.all_directives("LoadModule")
            if d.args and d.args[0] == "reqtimeout_module"
        ]
        limit = instance.policy[policy_key]
        evidence = {
            "RequestReadTimeout": occurrences(
                instance.all_directives("RequestReadTimeout")
            ),
            "reqtimeout_module": (
                {"file": loaded[-1].file, "line": loaded[-1].line} if loaded else None
            ),
            "max": limit,
        }
        # Compiled-in modules have no LoadModule; `httpd -M` is not collected.
        module = "loaded" if loaded else "not loaded (unless compiled in)"
        return Outcome(
            "MANUAL",
            evidence,
            f"Verify the {phase} timeout is {limit}s or less;"
            f" mod_reqtimeout is {module}",
        )

    return check


CONTROLS = (
    Control(
        id="9.1",
        title="Ensure the TimeOut Is Set to 10 or Less",
        level=1,
        automated=True,
        section=9,
        check=_timeout,
    ),
    Control(
        id="9.2",
        title="Ensure KeepAlive Is Enabled",
        level=1,
        automated=True,
        section=9,
        check=_keepalive,
    ),
    Control(
        id="9.3",
        title="Ensure MaxKeepAliveRequests is Set to a Value of 100 or Greater",
        level=1,
        automated=True,
        section=9,
        check=_max_keepalive_requests,
    ),
    Control(
        id="9.4",
        title="Ensure KeepAliveTimeout is Set to a Value of 15 or Less",
        level=1,
        automated=True,
        section=9,
        check=_keepalive_timeout,
    ),
    Control(
        id="9.5",
        title="Ensure the Timeout Limits for Request Headers is Set to 40 or Less",
        level=1,
        automated=False,
        section=9,
        check=_request_read_timeout("request header", "request_header_timeout_max"),
    ),
    Control(
        id="9.6",
        title="Ensure Timeout Limits for the Request Body is Set to 20 or Less",
        level=1,
        automated=False,
        section=9,
        check=_request_read_timeout("request body", "request_body_timeout_max"),
    ),
)
