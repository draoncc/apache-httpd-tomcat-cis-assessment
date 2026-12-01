"""HTTPD evaluator: evidence bundle in, host report out."""

import datetime
from functools import cached_property

from . import httpd_config
from .httpd_controls import CONTROLS, POLICY_DEFAULTS
from .report import (
    LEVELS,
    Benchmark,
    EvidenceError,
    Outcome,
    host_report,
    record,
    select_controls,
)
from .waivers import Waivers

BUNDLE_SCHEMA_VERSION = 1
BENCHMARK = Benchmark("CIS Apache HTTP Server 2.4 Benchmark", "v2.4.0")
PLAYBOOK = "httpd"


class Instance:
    """What controls see of one discovered HTTPD instance."""

    # Keyword-only: section issues extend this in parallel; names keep
    # rebased call sites from silently swapping arguments.
    def __init__(self, evidence, *, policy, host):
        self.evidence = evidence
        self.policy = POLICY_DEFAULTS | {
            k: v for k, v in policy.items() if k in POLICY_DEFAULTS
        }
        self.host = host

    def host_command(self, key):
        """Host-wide command output (bundle `host.commands`)."""
        result = self.host.get("commands", {}).get(key)
        if result is None:
            raise EvidenceError(f"host command {key} was not collected")
        return result

    def command(self, key, ok_rcs=(0,)):
        """Instance command result; see `httpd_config.command`."""
        return httpd_config.command(self.evidence.get("commands", {}), key, ok_rcs)

    @cached_property
    def enabled_services(self):
        result = httpd_config.command(self.host.get("commands", {}), "enabled_services")
        return httpd_config.enabled_services(result["stdout"])

    @cached_property
    def loaded_modules(self):
        return httpd_config.loaded_modules(self.command("modules")["stdout"])

    @cached_property
    def config(self):
        return httpd_config.config(self.evidence)

    @property
    def directives(self):
        return self.config.directives

    def sections(self, name, *args):
        """Sections named `name` (and with `args`, when given), in order."""
        return [s for s in self.config.sections if s.is_(name, *args)]

    def inside(self, section, direct=True):
        """Directives within `section`: only its own, or nested ones too."""
        if direct:
            return [d for d in self.directives if d.scope[-1:] == (section,)]
        return [d for d in self.directives if section in d.scope]

    def all_directives(self, name):
        """Every occurrence of a directive, in effective order."""
        return [d for d in self.directives if d.name.lower() == name.lower()]

    def last_directive(self, name):
        """Effective (last) occurrence of a directive, or None."""
        matches = self.all_directives(name)
        return matches[-1] if matches else None


def evaluate(bundle, policy, waivers, run):
    """Host report for one evidence bundle.

    `policy` holds the role's policy variables without the role prefix,
    e.g. `levels`, `section8`, `rule_8_1` (see `select_controls`), and
    control thresholds such as `timeout_max` (see `POLICY_DEFAULTS`).
    `waivers` is a list of parsed waiver files, merged in order.
    """
    if bundle.get("schema_version") != BUNDLE_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported evidence bundle schema_version {bundle.get('schema_version')}"
            f", expected {BUNDLE_SCHEMA_VERSION}"
        )
    host = bundle["host"]
    levels = sorted(policy.get("levels", LEVELS))
    controls = select_controls(CONTROLS, levels, policy)
    run_date = datetime.date.fromisoformat(run["timestamp"][:10])
    merged = Waivers(waivers, run_date)
    records = []
    for evidence in bundle["instances"]:
        instance = Instance(evidence, policy=policy, host=host)
        for control in controls:
            waiver = merged.find(control.id, evidence["name"])
            if waiver and not waiver.run:
                outcome = Outcome("WAIVED", None, "Waived; check not run")
            else:
                outcome = control.run(instance)
            rec = record(run, PLAYBOOK, BENCHMARK, host, evidence, control, outcome)
            if waiver:
                rec |= {"status": "WAIVED", "waiver": waiver.record_field()}
            records.append(rec)
    if not bundle["instances"]:
        outcome = Outcome("NA", None, "No HTTPD instance discovered")
        records.append(record(run, PLAYBOOK, BENCHMARK, host, None, None, outcome))
    return host_report(run, PLAYBOOK, host, levels, records)
