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


# mod_reqtimeout's defaults apply to a phase no directive sets.
_REQTIMEOUT_DEFAULTS = {"header": 40, "body": 20}


def _upper_bound(value, phase):
    """(seconds, open-ended) a `RequestReadTimeout` value allows for
    `phase`, from the `phase=timeout[-max][,MinRate=n]` argument it holds:
    seconds None when it sets none, infinity when 0 disables the limit;
    open-ended when MinRate raises the timeout with no maximum. ValueError:
    unparseable."""
    for argument in value.split():
        name, _, setting = argument.partition("=")
        if name.lower() != phase:
            continue
        timeout, *options = setting.split(",")
        timeouts = timeout.split("-")
        if len(timeouts) > 2:
            raise ValueError(argument)
        bound = int(timeouts[-1])
        if bound < 0:
            raise ValueError(argument)
        rate = any(o.lower().startswith("minrate=") for o in options)
        return bound or math.inf, rate and len(timeouts) == 1
    return None, False


def _judge_request_read_timeout(phase):
    def judge(evidence):
        limit = evidence["max"]
        if not evidence["reqtimeout_module"]:
            return "FAIL", "mod_reqtimeout is needed to limit reads"
        failures = []
        explicit = False
        for found in evidence["RequestReadTimeout"]:
            where = f"{found['file']}:{found['line']}"
            try:
                bound, open_ended = _upper_bound(found["value"], phase)
            except ValueError:
                return None, f"cannot parse RequestReadTimeout at {where}"
            if bound is None:
                continue
            explicit = True
            if bound == math.inf:
                failures.append(f"{phase} timeout 0 disables the limit at {where}")
            # CIS 9.6's remediation itself sets body=20,MinRate=500: only the
            # header phase must name a maximum.
            elif open_ended and phase == "header":
                failures.append(
                    f"{phase} timeout {bound}s with MinRate and no maximum is"
                    f" unbounded at {where}"
                )
            elif bound > limit:
                failures.append(f"{phase} timeout {bound}s exceeds {limit}s at {where}")
        if failures:
            return "FAIL", "; ".join(failures)
        if explicit:
            return "PASS", f"{phase} timeout within {limit}s"
        default = _REQTIMEOUT_DEFAULTS[phase]
        if default > limit:
            return "FAIL", f"default {phase} timeout {default}s exceeds {limit}s"
        return "PASS", f"default {phase} timeout {default}s within {limit}s"

    return judge


def _request_read_timeout(phase, policy_key):
    judge = _judge_request_read_timeout(phase.split()[-1])

    def check(instance):
        loaded = "reqtimeout_module" in instance.loaded_modules
        limit = instance.policy[policy_key]
        evidence = {
            "RequestReadTimeout": occurrences(
                instance.all_directives("RequestReadTimeout")
            ),
            "reqtimeout_module": loaded,
            "max": limit,
        }
        module = "loaded" if loaded else "not loaded"
        verdict, finding = judge(evidence)
        return Outcome(
            "MANUAL",
            evidence,
            f"Verify the {phase} timeout is {limit}s or less;"
            f" mod_reqtimeout is {module}; {finding}",
            verdict,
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
