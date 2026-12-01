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


@dataclass(frozen=True)
class Benchmark:
    title: str
    version: str


def record(run, playbook, benchmark, host, instance, control, outcome):
    """One result record; `instance` and `control` may be None (NA host)."""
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
        "benchmark_mismatch": False,
        "control_id": control.id if control else None,
        "title": control.title if control else None,
        "level": control.level if control else None,
        "automated": control.automated if control else None,
        "status": outcome.status,
        "evidence": outcome.evidence,
        "waiver": None,
        "message": outcome.message,
    }


def host_report(run, playbook, host, records):
    """Records wrapped with counts per status and per level."""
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
        "summary": {"status": by_status, "level": by_level},
        "records": records,
    }
