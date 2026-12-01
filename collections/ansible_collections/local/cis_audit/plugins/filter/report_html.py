"""Control-node filters rendering host reports as self-contained HTML."""

from ansible.utils.unsafe_proxy import wrap_var
from ansible_collections.local.cis_audit.plugins.plugin_utils.report_html import (
    host_html,
    index_html,
)


def report_html(report):
    """Host report page; see plugin_utils/report_html.py."""
    return wrap_var(host_html(report))


def report_index_html(reports):
    """Per-playbook index page over every host report of one run."""
    return wrap_var(index_html(reports))


class FilterModule:
    def filters(self):
        return {
            "report_html": report_html,
            "report_index_html": report_index_html,
        }
