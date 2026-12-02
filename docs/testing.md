# Testing

Seam 1: `evaluate(bundle, policy, waivers, run)` in pytest (`tests/unit/`).
Seam 2: Molecule container scenarios (`molecule/`). VM suite: opt-in.

## Not container-testable

A container shares the host kernel's MAC state and has no confined Apache
processes of its own. These controls are proven at seam 1 only; Molecule
checks just that they are reported. The VM suite covers them.

| Control | Title | Why |
| --- | --- | --- |
| 11.1 | Ensure SELinux Is Enabled in Enforcing Mode | Kernel SELinux state |
| 11.2 | Ensure Apache Processes Run in the httpd_t Confined Context | Process labels |
| 11.3 | Ensure the httpd_t Type is Not in Permissive Mode | Policy store |
| 11.4 | Ensure Only the Necessary SELinux Booleans are Enabled | Kernel SELinux state |
| 12.1 | Ensure the AppArmor Framework Is Enabled | Kernel AppArmor state |
| 12.2 | Ensure the Apache AppArmor Profile Is Configured Properly | Loaded profiles |
| 12.3 | Ensure Apache AppArmor Profile is in Enforce Mode | Process labels |

Section 12 is NA on RedHat hosts, so on the in-spec RHEL 8.10 / 10 hosts
(`MAC_SYSTEMS` in `plugin_utils/httpd_mac.py`); section 11 is NA elsewhere.

## Proven at seam 1 only

Molecule audits as root, so section 3's `ERROR` (insufficient privilege)
for an unreadable shadow entry or `find: Permission denied` is proven in
`tests/unit/test_httpd_section3.py` only.
