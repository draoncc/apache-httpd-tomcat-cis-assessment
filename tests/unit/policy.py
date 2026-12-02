"""Evaluator policies that pin the control set, so tests outlive new controls."""

from ansible_collections.local.cis_audit.plugins.plugin_utils import tomcat_controls
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_controls import (
    CONTROLS,
)


def _only(controls, control_ids):
    return {"rule_" + c.id.replace(".", "_"): c.id in control_ids for c in controls}


def only(*control_ids):
    """Policy toggling off every HTTPD control except `control_ids`."""
    return _only(CONTROLS, control_ids)


def only_tomcat(*control_ids):
    """Policy toggling off every Tomcat control (either benchmark) except
    `control_ids`."""
    return _only(tomcat_controls.TOMCAT_9 + tomcat_controls.TOMCAT_10_1, control_ids)
