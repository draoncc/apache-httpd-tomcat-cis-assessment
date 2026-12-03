"""Tomcat evaluator: evidence bundle in, host report out."""

import datetime
import re
from dataclasses import dataclass
from functools import cached_property

from lxml import etree

from .redaction import Redactor, is_secret_name
from .report import (
    LEVELS,
    Benchmark,
    EvidenceError,
    Outcome,
    host_report,
    instance_records,
    record,
    select_controls,
)
from .tomcat_controls import (
    DEFAULT_SHUTDOWN,
    POLICY_DEFAULTS,
    TOMCAT_9,
    TOMCAT_10_1,
)
from .tomcat_controls._common import xml
from .waivers import Waivers

BUNDLE_SCHEMA_VERSION = 1
PLAYBOOK = "tomcat"
TOMCAT_9_BENCHMARK = Benchmark("CIS Apache Tomcat 9 Benchmark", "v1.2.0")
TOMCAT_10_1_BENCHMARK = Benchmark("CIS Apache Tomcat 10.1 Benchmark", "v1.0.0")
# Records about an instance no benchmark applies to.
NO_BENCHMARK = Benchmark(None, None)

_VERSION = re.compile(r"^(?P<major>\d+)\.(?P<minor>\d+)(?:\.\d+)*$")


class Instance:
    """What controls see of one discovered Tomcat instance."""

    # Keyword-only: section issues extend this in parallel; names keep
    # rebased call sites from silently swapping arguments.
    def __init__(self, evidence, *, policy):
        self.evidence = evidence
        # Thresholds checks read (`POLICY_DEFAULTS`); role vars win.
        self.policy = POLICY_DEFAULTS | {
            k: v for k, v in policy.items() if k in POLICY_DEFAULTS
        }

    @cached_property
    def server_xml(self):
        return etree.ElementTree(xml(self, self.evidence["path"]))

    @cached_property
    def redactor(self):
        """Redactor for secret values in any collected XML config: secret
        attributes (server.xml, context.xml, context descriptors,
        applications' context.xml) and secret-named web.xml parameters."""
        secrets = []
        for path in self.evidence.get("files", {}):
            if not path.endswith(".xml"):
                continue
            try:
                root = xml(self, path, optional=True)
            except EvidenceError:
                continue
            if root is not None:
                secrets += _secret_values(root)
        return Redactor(secrets, public=[DEFAULT_SHUTDOWN])


def _secret_values(root):
    """Secret attribute values, and <param-value>s whose <param-name> is a
    secret name (web.xml context-param / init-param), under `root`."""
    found = [
        value
        for element in root.iter(etree.Element)
        for name, value in element.attrib.items()
        if is_secret_name(name)
    ]
    for param in root.iter(etree.Element):
        name = param.findtext("{*}param-name") or param.findtext("param-name")
        value = param.findtext("{*}param-value") or param.findtext("param-value")
        if name and value and is_secret_name(name.strip()):
            found.append(value.strip())
    return found


@dataclass(frozen=True)
class Selection:
    """Benchmark and controls for an instance, or why it is not audited."""

    benchmark: Benchmark
    controls: tuple = ()
    mismatch: bool = False
    status: str | None = None
    message: str | None = None


def select_benchmark(version):
    """Selection by Tomcat version: 9 and 10.1 have a benchmark, 11 borrows
    10.1's, 7 / 8.x / 10.0 are end of life, anything else is not audited."""
    match = _VERSION.match(version or "")
    if not match:
        return Selection(
            NO_BENCHMARK, status="ERROR", message=f"Tomcat version unknown: {version}"
        )
    major_minor = (int(match["major"]), int(match["minor"]))
    if major_minor[0] == 9:
        return Selection(TOMCAT_9_BENCHMARK, TOMCAT_9)
    if major_minor == (10, 1):
        return Selection(TOMCAT_10_1_BENCHMARK, TOMCAT_10_1)
    if major_minor[0] == 11:
        return Selection(TOMCAT_10_1_BENCHMARK, TOMCAT_10_1, mismatch=True)
    if major_minor[0] in (7, 8) or major_minor == (10, 0):
        return Selection(
            NO_BENCHMARK,
            status="FAIL",
            message=f"Tomcat {version} is end of life; not audited",
        )
    return Selection(
        NO_BENCHMARK, status="ERROR", message=f"Tomcat {version} has no CIS benchmark"
    )


def evaluate(bundle, policy, waivers, run):
    """Host report for one evidence bundle.

    `policy` holds the role's policy variables without the role prefix,
    e.g. `levels`, `section3`, `rule_3_1` (see `select_controls`), and
    control thresholds (see `POLICY_DEFAULTS`).
    `waivers` is a list of parsed waiver files, merged in order.
    """
    if bundle.get("schema_version") != BUNDLE_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported evidence bundle schema_version {bundle.get('schema_version')}"
            f", expected {BUNDLE_SCHEMA_VERSION}"
        )
    host = bundle["host"]
    levels = sorted(policy.get("levels", LEVELS))
    run_date = datetime.date.fromisoformat(run["timestamp"][:10])
    merged = Waivers(waivers, run_date)
    records = []
    for evidence in bundle["instances"]:
        selection = select_benchmark(evidence.get("product_version"))
        if selection.status:
            outcome = Outcome(selection.status, None, selection.message)
            records.append(
                record(
                    run, PLAYBOOK, selection.benchmark, host, evidence, None, outcome
                )
            )
            continue
        instance = Instance(evidence, policy=policy)
        records += map(
            instance.redactor.redact_record,
            instance_records(
                run,
                PLAYBOOK,
                selection.benchmark,
                host,
                evidence,
                instance,
                select_controls(selection.controls, levels, policy),
                merged,
                mismatch=selection.mismatch,
            ),
        )
    if not bundle["instances"]:
        outcome = Outcome("NA", None, "No Tomcat instance discovered")
        records.append(record(run, PLAYBOOK, NO_BENCHMARK, host, None, None, outcome))
    return host_report(run, PLAYBOOK, host, levels, records)
