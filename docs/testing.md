# Testing

Seam 1: `evaluate(bundle, policy, waivers, run)` in pytest (`tests/unit/`).
Seam 2: Molecule container scenarios (`molecule/`). VM suite: opt-in.

## Read-only snapshot

Each scenario's verify step snapshots the target before and after a second
audit (`molecule/default/snapshot.py`, shared by every scenario) and fails
on any difference. A difference is an audit write until shown to be noise
the audit did not cause. Proven noise is exempted here, one entry each, and
in exactly one place in code:

| Exemption | Why | Where |
| --- | --- | --- |
| `/proc`, `/sys`, `/dev`, `/run` | Kernel and runtime state | `EXCLUDE`, snapshot.py |
| `/var/log/journal` | Logs every command run on the host | `EXCLUDE` |
| `/tmp/hsperfdata_tomcat` | Running JVM's live performance counters | `EXCLUDE` |
| snapshot.py's own temp dir | Copied in by `ansible.builtin.script` | `EXCLUDE` |
| `*.sqlite-shm` content | SQLite WAL index any reader rewrites (RHEL 10 rpmdb on `rpm -qf`) | `_reader_scratch`, snapshot.py |
| `__db.*` content | Berkeley DB environment regions any reader rewrites (RHEL 8 `/var/lib/rpm` on `rpm -qf`) | `_reader_scratch` |
| `dnf-makecache.timer`, `systemd-tmpfiles-clean.timer` | Fire on a schedule mid-run | masked in `molecule/default/Dockerfile.j2` |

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
