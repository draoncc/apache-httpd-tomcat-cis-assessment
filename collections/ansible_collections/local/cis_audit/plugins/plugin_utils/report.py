"""Result record schema shared by the HTTPD and Tomcat evaluators."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

REPORT_SCHEMA_VERSION = 1
STATUSES = ("PASS", "FAIL", "MANUAL", "NA", "ERROR", "WAIVED")
LEVELS = (1, 2)


class EvidenceError(Exception):
    """Evidence a control needs is missing or unusable: the control is ERROR."""


@dataclass(frozen=True)
class Outcome:
    status: str
    evidence: Any
    message: str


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
        "control_id": control.id if control else None,
        "title": control.title if control else None,
        "level": control.level if control else None,
        "automated": control.automated if control else None,
        "status": outcome.status,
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
    """Records wrapped with the evaluated levels and counts per status and level."""
    by_status = dict.fromkeys(STATUSES, 0)
    by_level = {str(level): dict.fromkeys(STATUSES, 0) for level in LEVELS}
    for rec in records:
        by_status[rec["status"]] += 1
        if rec["level"] is not None:
            by_level[str(rec["level"])][rec["status"]] += 1
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "run_id": run["run_id"],
        "timestamp": run["timestamp"],
        "playbook": playbook,
        "host": host["name"],
        "levels": levels,
        "summary": {"status": by_status, "level": by_level},
        "records": records,
    }
