"""CIS section 12: Enable AppArmor to Restrict Apache Processes."""

from .. import httpd_mac
from ..report import Control

CONTROLS = (
    Control(
        id="12.1",
        title="Ensure the AppArmor Framework Is Enabled",
        level=2,
        automated=True,
        section=12,
        check=httpd_mac.apparmor_not_applicable,
    ),
    Control(
        id="12.2",
        title="Ensure the Apache AppArmor Profile Is Configured Properly",
        level=2,
        automated=False,
        section=12,
        check=httpd_mac.apparmor_not_applicable,
    ),
    Control(
        id="12.3",
        title="Ensure Apache AppArmor Profile is in Enforce Mode",
        level=2,
        automated=True,
        section=12,
        check=httpd_mac.apparmor_not_applicable,
    ),
)
