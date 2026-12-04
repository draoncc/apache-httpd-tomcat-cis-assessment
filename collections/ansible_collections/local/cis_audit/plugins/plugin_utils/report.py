"""Result record schema shared by the HTTPD and Tomcat evaluators."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

REPORT_SCHEMA_VERSION = 1
STATUSES = ("PASS", "FAIL", "MANUAL", "NA", "ERROR", "WAIVED")
# A MANUAL check's judgement; None when the tool can't judge.
VERDICTS = ("PASS", "FAIL")
LEVELS = (1, 2)


class EvidenceError(Exception):
    """Evidence a control needs is missing or unusable: the control is ERROR."""


@dataclass(frozen=True)
class Outcome:
    """A check's result. `verdict` ("PASS", "FAIL" or None) judges a MANUAL
    check; any other status carries None."""

    status: str
    evidence: Any
    message: str
    verdict: str | None = None

    def __post_init__(self):
        if self.verdict not in (None, *VERDICTS):
            raise ValueError(f"verdict {self.verdict!r}")
        if self.verdict is not None and self.status != "MANUAL":
            raise ValueError(f"verdict on a {self.status} outcome")


def manual(message, collect, judge=None):
    """Check for a control CIS marks Manual: status MANUAL, evidence to review.

    `collect(instance)` gives the evidence. `judge(evidence)`, when the tool
    can judge the control, gives `(verdict, finding)`: verdict "PASS",
    "FAIL" or None (can't judge), and a finding, naming what failed, that
    follows the message. It judges from the evidence alone, so the record
    shows what the verdict rests on.
    """

    def check(instance):
        evidence = collect(instance)
        if judge is None:
            return Outcome("MANUAL", evidence, message)
        verdict, finding = judge(evidence)
        return Outcome("MANUAL", evidence, f"{message}; {finding}", verdict)

    return check


@dataclass(frozen=True)
class Control:
    id: str
    title: str
    level: int
    automated: bool
    section: int
    check: Callable[[Any], Outcome]

    def run(self, instance):
        try:
            return self.check(instance)
        except EvidenceError as exc:
            return Outcome("ERROR", None, str(exc))


def select_controls(controls, levels, toggles):
    """Controls of the selected levels, minus ansible-lockdown style toggles.

    `toggles` keys: `section<N>` and `rule_<id>` (dots as `_`); absent is on.
    """
    return [
        c
        for c in controls
        if c.level in levels
        and toggles.get(f"section{c.section}", True)
        and toggles.get("rule_" + c.id.replace(".", "_"), True)
    ]


# The design's scope (DESIGN.md): RHEL 8.10 or any RHEL 10.x, Python 3.12.x.
IN_SPEC_DISTRIBUTION = "RedHat"
IN_SPEC_OS_VERSIONS = ("8.10",)
IN_SPEC_OS_MAJORS = ("10",)
IN_SPEC_PYTHON = "3.12"


def out_of_spec_reasons(host):
    """Why `host` is outside the design's scope; empty when in spec.

    Out-of-spec hosts are audited all the same, without any guarantee.
    """
    distribution = host.get("distribution")
    version = host.get("os_version") or ""
    python = host.get("python_version") or ""
    reasons = []
    if distribution != IN_SPEC_DISTRIBUTION or not (
        version in IN_SPEC_OS_VERSIONS or version.split(".")[0] in IN_SPEC_OS_MAJORS
    ):
        reasons.append(f"os: {distribution or 'unknown'} {version or 'unknown'}")
    if ".".join(python.split(".")[:2]) != IN_SPEC_PYTHON:
        reasons.append(f"python: {python or 'unknown'}")
    return reasons


@dataclass(frozen=True)
class Benchmark:
    title: str
    version: str


def record(run, playbook, benchmark, host, instance, control, outcome, mismatch=False):
    """One result record; `instance` and `control` may be None (NA host).

    `mismatch` marks an instance audited against another version's benchmark.
    """
    instance = instance or {}
    return {
        "run_id": run["run_id"],
        "timestamp": run["timestamp"],
        "playbook": playbook,
        "benchmark_title": benchmark.title,
        "benchmark_version": benchmark.version,
        "host": host["name"],
        "os_family": host.get("os_family"),
        "os_version": host.get("os_version"),
        "instance": instance.get("name"),
        "instance_path": instance.get("path"),
        "running": instance.get("running"),
        "product_version": instance.get("product_version"),
        "benchmark_mismatch": mismatch,
        "out_of_spec": bool(out_of_spec_reasons(host)),
        "control_id": control.id if control else None,
        "title": control.title if control else None,
        "level": control.level if control else None,
        "automated": control.automated if control else None,
        "status": outcome.status,
        "verdict": outcome.verdict,
        "evidence": outcome.evidence,
        "waiver": None,
        "message": outcome.message,
    }


def instance_records(
    run,
    playbook,
    benchmark,
    host,
    evidence,
    instance,
    controls,
    waivers,
    mismatch=False,
):
    """Records of `controls` run on one instance, waivers applied.

    `instance` is what the controls' checks receive; see `record` for
    `mismatch`.
    """
    records = []
    for control in controls:
        waiver = waivers.find(control.id, evidence["name"])
        if waiver and not waiver.run:
            outcome = Outcome("WAIVED", None, "Waived; check not run")
        else:
            outcome = control.run(instance)
        rec = record(
            run, playbook, benchmark, host, evidence, control, outcome, mismatch
        )
        if waiver:
            rec |= {"status": "WAIVED", "waiver": waiver.record_field()}
        records.append(rec)
    return records


def host_report(run, playbook, host, levels, records):
    """Records wrapped with the evaluated levels, counts per status and level,
    and MANUAL records counted by verdict ("null": not judged)."""
    by_status = dict.fromkeys(STATUSES, 0)
    by_level = {str(level): dict.fromkeys(STATUSES, 0) for level in LEVELS}
    by_verdict = dict.fromkeys((*VERDICTS, "null"), 0)
    for rec in records:
        by_status[rec["status"]] += 1
        if rec["level"] is not None:
            by_level[str(rec["level"])][rec["status"]] += 1
        if rec["status"] == "MANUAL":
            by_verdict[rec["verdict"] or "null"] += 1
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "run_id": run["run_id"],
        "timestamp": run["timestamp"],
        "playbook": playbook,
        "host": host["name"],
        "levels": levels,
        "summary": {
            "status": by_status,
            "level": by_level,
            "manual_verdict": by_verdict,
            "out_of_spec_reasons": out_of_spec_reasons(host),
        },
        "records": records,
    }
