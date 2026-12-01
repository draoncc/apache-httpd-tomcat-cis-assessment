"""CIS section 11: Enable SELinux to Restrict Apache Processes."""

from .. import httpd_mac
from ..report import Control

CONTROLS = (
    Control(
        id="11.1",
        title="Ensure SELinux Is Enabled in Enforcing Mode",
        level=2,
        automated=True,
        section=11,
        check=httpd_mac.selinux_enforcing,
    ),
    Control(
        id="11.2",
        title="Ensure Apache Processes Run in the httpd_t Confined Context",
        level=2,
        automated=False,
        section=11,
        check=httpd_mac.httpd_process_contexts,
    ),
    Control(
        id="11.3",
        title="Ensure the httpd_t Type is Not in Permissive Mode",
        level=2,
        automated=True,
        section=11,
        check=httpd_mac.httpd_t_not_permissive,
    ),
    Control(
        id="11.4",
        title="Ensure Only the Necessary SELinux Booleans are Enabled",
        level=2,
        automated=False,
        section=11,
        check=httpd_mac.httpd_booleans,
    ),
)
