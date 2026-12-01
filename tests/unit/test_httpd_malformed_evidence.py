"""Every control turns malformed evidence into a status, never an exception."""

import copy
import json
from pathlib import Path

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    evaluate,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.report import STATUSES

RUN = {"run_id": "20261201T120000Z", "timestamp": "2026-12-01T12:00:00Z"}
COLLECTED = json.loads(
    (Path(__file__).parent / "fixtures" / "httpd" / "rocky9.json").read_text()
)

MALFORMED = {
    "missing": None,
    "no output": {"rc": 0},
    "garbage": {"rc": 0, "stdout": "garbage\n\n  \n\t\n", "stderr": ""},
    "could not start": {"rc": None, "stdout": "", "stderr": "[Errno 2] No such file"},
    "failed": {"rc": 1, "stdout": "", "stderr": "error"},
}
# Host commands added by later sections are malformed too when absent.
HOST_KEYS = sorted(
    set(COLLECTED["host"].get("commands", {}))
    | {"sestatus", "semodule_list", "getsebool", "aa_enabled", "aa_status", "ps"}
)
INSTANCE_KEYS = sorted(COLLECTED["instances"][0]["commands"])


def _set(commands, key, result):
    if result is None:
        commands.pop(key, None)
    else:
        commands[key] = result


def _assert_every_record_has_a_status(bundle):
    report = evaluate(bundle, {}, [], RUN)

    assert {r["status"] for r in report["records"]} <= set(STATUSES)


@pytest.mark.parametrize("variant", MALFORMED)
@pytest.mark.parametrize("key", INSTANCE_KEYS)
def test_malformed_instance_command(key, variant):
    bundle = copy.deepcopy(COLLECTED)
    _set(bundle["instances"][0]["commands"], key, MALFORMED[variant])

    _assert_every_record_has_a_status(bundle)


@pytest.mark.parametrize("variant", MALFORMED)
@pytest.mark.parametrize("key", HOST_KEYS)
def test_malformed_host_command(key, variant):
    bundle = copy.deepcopy(COLLECTED)
    _set(bundle["host"].setdefault("commands", {}), key, MALFORMED[variant])

    _assert_every_record_has_a_status(bundle)


def test_host_without_commands():
    bundle = copy.deepcopy(COLLECTED)
    del bundle["host"]["commands"]

    _assert_every_record_has_a_status(bundle)


@pytest.mark.parametrize(
    "content", ["", "\n\n", "<VirtualHost\n", '"unterminated\n', "Listen\n"]
)
def test_malformed_config_file(content):
    bundle = copy.deepcopy(COLLECTED)
    instance = bundle["instances"][0]
    instance["files"][instance["path"]] = {"content": content}

    _assert_every_record_has_a_status(bundle)
