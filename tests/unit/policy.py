"""Evaluator policies that pin the control set, so tests outlive new controls."""

from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_controls import (
    CONTROLS,
)


def only(*control_ids):
    """Policy toggling off every HTTPD control except `control_ids`."""
    return {"rule_" + c.id.replace(".", "_"): c.id in control_ids for c in CONTROLS}
