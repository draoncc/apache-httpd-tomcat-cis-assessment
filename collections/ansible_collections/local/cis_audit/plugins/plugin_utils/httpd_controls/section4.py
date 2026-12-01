"""CIS section 4: Apache Access Control."""

from ..report import Control, Outcome
from ._common import (
    ACCESS,
    lowered_args,
    manual,
    named,
    no_root_directory,
    root_directives,
    root_directories,
    root_single,
    sections_with_access,
    where,
)


def _root_denied(instance):
    found, evidence = root_directives(instance, ACCESS)
    if not root_directories(instance):
        return no_root_directory(evidence)
    # Anything nested, e.g. in <Limit>, applies only partially.
    direct = all(len(d.scope) == 1 for d in found)
    require, allow, deny, order = (named(found, n) for n in ACCESS)
    require_denied = (
        [lowered_args(d) for d in require] == [("all", "denied")]
        and not allow
        and not deny
    )
    order_denied = (
        not require
        and not allow
        and ["".join(lowered_args(d)) for d in order] == ["deny,allow"]
        and deny
        and all(lowered_args(d) == ("from", "all") for d in deny)
    )
    if direct and (require_denied or order_denied):
        return Outcome("PASS", evidence, "Access to <Directory /> is denied")
    return Outcome(
        "FAIL",
        evidence,
        "<Directory /> needs only 'Require all denied', "
        "or 'Order Deny,Allow' with 'Deny from all'",
    )


def _override_disabled(instance):
    found = [
        d
        for d in instance.directives
        if d.is_("AllowOverride") or d.is_("AllowOverrideList")
    ]
    enabled = [
        d for d in found if not d.is_("AllowOverride") or lowered_args(d) != ("none",)
    ]
    evidence = {"AllowOverride": [where(d) for d in enabled or found]}
    if enabled:
        return Outcome("FAIL", evidence, f"{len(enabled)} directive(s) allow overrides")
    return Outcome("PASS", evidence, "No directory allows overrides")


CONTROLS = (
    Control(
        id="4.1",
        title="Ensure Access to OS Root Directory Is Denied By Default",
        level=1,
        automated=True,
        section=4,
        check=_root_denied,
    ),
    Control(
        id="4.2",
        title="Ensure Appropriate Access to Web Content Is Allowed",
        level=1,
        automated=False,
        section=4,
        check=manual(
            "Review that each <Directory> and <Location> allows only intended access",
            lambda instance: sections_with_access(instance, ("Directory", "Location")),
        ),
    ),
    Control(
        id="4.3",
        title="Ensure OverRide Is Disabled for the OS Root Directory",
        level=1,
        automated=True,
        section=4,
        check=root_single("AllowOverride", [("none",)], also=("AllowOverrideList",)),
    ),
    Control(
        id="4.4",
        title="Ensure OverRide Is Disabled for All Directories",
        level=1,
        automated=True,
        section=4,
        check=_override_disabled,
    ),
)
