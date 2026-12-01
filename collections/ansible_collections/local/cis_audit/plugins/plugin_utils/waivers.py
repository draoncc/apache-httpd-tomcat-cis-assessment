"""Waivers in InSpec waivers.yml format, shared by both evaluators."""

import datetime
from dataclasses import dataclass


@dataclass(frozen=True)
class Waiver:
    justification: str | None
    expiration_date: datetime.date | None
    run: bool

    def record_field(self):
        """The record's `waiver` field."""
        expiration = self.expiration_date
        return {
            "justification": self.justification,
            "expiration_date": expiration.isoformat() if expiration else None,
            "run": self.run,
        }


class Waivers:
    """Waiver files merged in order; later entries override earlier ones.

    Keys are plain CIS control numbers; a `<control>@<instance>` key scopes
    a waiver to one instance and takes precedence over the host-wide one.
    Like InSpec, a waiver holds through its expiration date.
    """

    def __init__(self, files, today):
        self._today = today
        self._waivers = {}
        for entries in files:
            for key, entry in (entries or {}).items():
                self._waivers[_key(key)] = _waiver(key, entry)

    def find(self, control_id, instance):
        """Unexpired waiver for a control on an instance, or None."""
        return self._find(f"{control_id}@{instance}") or self._find(control_id)

    def _find(self, key):
        waiver = self._waivers.get(key)
        if waiver and waiver.expiration_date and waiver.expiration_date < self._today:
            return None
        return waiver


def _key(key):
    if not isinstance(key, str):
        raise ValueError(
            f"Waiver key {key!r} is not a string; quote control numbers "
            f"(YAML reads 2.10 as 2.1)"
        )
    return key


def _waiver(key, entry):
    if not isinstance(entry, dict):
        raise ValueError(f"Waiver {key}: expected a mapping, got {entry!r}")
    run = entry.get("run", True)
    if not isinstance(run, bool):
        raise ValueError(f"Waiver {key}: run must be true or false, got {run!r}")
    try:
        expiration = _date(entry.get("expiration_date"))
    except ValueError as exc:
        raise ValueError(f"Waiver {key}: expiration_date {exc}") from exc
    return Waiver(entry.get("justification"), expiration, run)


def _date(value):
    if value is None or type(value) is datetime.date:
        return value
    if isinstance(value, datetime.datetime):
        return value.date()
    return datetime.date.fromisoformat(str(value))
