# apache-httpd-tomcat-cis-assessment

Read-only Ansible audit of Apache HTTPD and Tomcat installations against CIS Benchmarks.

In spec: targets running **RHEL 8.10** or **RHEL 10**, with **ansible-core 2.16.x** and
**Python 3.12.x**. Nothing else is supported; other targets are audited without
guarantee and flagged `OUT OF SPEC` in every report. See [DESIGN.md](DESIGN.md).

## Layout

- `collections/ansible_collections/local/cis_audit/`: collection `local.cis_audit`
  - `roles/httpd_cis_audit` (vars `httpd_cis_audit_*`), `roles/tomcat_cis_audit` (vars `tomcat_cis_audit_*`)
  - `plugins/`: shared control-node plugins
  - HTTPD controls: one CIS section per file, `plugins/plugin_utils/httpd_controls/section<N>.py`
    with its defaults in `roles/httpd_cis_audit/defaults/main/section<N>.yml`
  - Tomcat controls: likewise, `plugins/plugin_utils/tomcat_controls/section<N>.py`
    (`TOMCAT_9` and `TOMCAT_10_1` tuples) with its defaults in
    `roles/tomcat_cis_audit/defaults/main/section<N>.yml`
- `playbooks/httpd.yml`, `playbooks/tomcat.yml`
- `molecule/`: container integration scenarios; `vm`, `vm-delegated`: opt-in RHEL VM suite
- `tests/unit/`: pytest; `fixtures/` holds evidence bundles saved by Molecule
- `docs/evidence-bundle.md`: collection → evaluation contract
- `docs/testing.md`: test seams; controls not testable in containers

Run: `ansible-playbook -i <inventory> playbooks/httpd.yml` writes
`reports/<run-id>/httpd/<host>.{json,html}` and `reports/<run-id>/httpd/index.html`
under the current directory. HTML pages are self-contained (open offline, email as-is).

Waivers: list InSpec `waivers.yml` files in `httpd_cis_audit_waiver_files`
(per host/group; absolute paths, read on the control node; merged in
order, later entries win; an expired `@instance` entry falls back to the
host-wide one):

```yaml
"8.1":                      # quote control numbers: YAML reads 2.10 as 2.1
  justification: Vendor needs full banner
  expiration_date: 2027-06-30  # optional; holds through this date
  run: false                   # optional; skip the check entirely
"8.1@httpd-b.service":      # one instance only; beats the host-wide entry
  justification: Legacy app
```

Waived records get status `WAIVED` and the waiver in their `waiver` field.

### Narrowing an audit

- Profile: `--tags l1` evaluates Level 1 controls only; `--tags l2` (or no
  tags) evaluates Level 1 + Level 2. The host report's `levels` records which.
  Use `--tags`, not `--skip-tags`: every audit task carries both tags, so
  skipping either skips the whole audit.
- Sections and controls follow ansible-lockdown toggle naming
  (`httpd_cis_audit_section<N>`,
  `httpd_cis_audit_rule_<CIS number with dots as underscores>`),
  all `true` by default and listed under the role's `defaults/main/`:
  `-e httpd_cis_audit_section9=false` drops section 9,
  `-e httpd_cis_audit_rule_8_4=false` drops control 8.4. Toggled-off controls
  get no record.

Every record carries its CIS `level` and `automated` flag.

### Policy thresholds

Numeric limits (timeouts, request limits) are role variables with CIS
values by default, e.g. `httpd_cis_audit_timeout_max: 10`; override per
group or host. Each is listed in its section's `defaults/main/section<N>.yml`.

Config is scope-aware: each directive knows its enclosing sections
(`<Directory>`, `<VirtualHost>`, `<Location>`, ...), includes included. A
control whose CIS audit names a context (e.g. `<Directory />`, the server
level) counts only directives there, so a directive in the wrong scope never
passes. Other controls judge a directive in every context it appears, so one
non-compliant virtual host fails the control.

Only what httpd applies counts. `<IfModule x>` holds when module `x` is
loaded (`httpd -M`), named by identifier (`ssl_module`) or source file
(`mod_ssl.c`); `<IfModule !x>` when it isn't. `<IfDefine X>` holds when
httpd runs with `X` defined (the `Define:` lines of `httpd -t -D
DUMP_RUN_CFG`, run with the unit's and command line's `-D` flags);
`<IfDefine !X>` when it doesn't. `<IfVersion>` is compared with the
instance's version (`httpd -V`) using mod_version's operators (`=`, `==`,
`!=`, `<`, `<=`, `>`, `>=`) and regex forms (`~ regex`, `/regex/`), so
legacy `<IfVersion < 2.4>` blocks don't count. Directives, sections and
includes under a false container, or nested in one, count nowhere. Other
conditional containers (`<IfFile>`, `<IfDirective>`, `<IfSection>`) and
conditions the tool can't parse or lacks the evidence for (no `httpd -M`,
`DUMP_RUN_CFG` or version) are read as if they hold.

### Server binary trust

HTTPD evidence comes from running the instance's server binary (`httpd -V`,
`-M`, `-t -D DUMP_INCLUDES`, `-t -D DUMP_RUN_CFG`) as the audit user,
usually root. Before running it, the audit resolves the binary's symlinks,
its own and its directories' (`/sbin` -> `usr/sbin`), and checks the binary
and every directory above it up to `/`: each must be owned by root and not
writable by group or other, and no directory may be sticky (like `/tmp`).
Otherwise, or when they can't be read, nothing runs the binary and every
control of that instance reports `ERROR`, naming the path and why (e.g.
`Server binary not run: /opt/web/bin/httpd is owned by alice, not root`).
Package and tarball installs owned by root are audited as usual. Owner,
group and mode of each are kept in the instance's `binary_trust` evidence.

Caveat: only the binary is vetted, not what it loads. `-t` and `-M` read
the config under `ServerRoot` and load the modules its `LoadModule` lines
name (`.so` files), and some modules run code from the config at that point
(e.g. mod_perl's `PerlRequire` startup scripts). The audit doesn't vet
those: keep them, too, writable by root only.

### Installation (section 1)

1.3 (Manual) reports `MANUAL` with verdict `PASS` when the server binary
belongs to an installed package that verifies clean (`rpm -V`; changed
config files aside, other controls audit them) and is signed by a trusted
key, `FAIL` when the binary is in no package, the package has modified or
missing files, or it is unsigned or signed by another key. Trusted keys
(long key ids): `httpd_cis_audit_package_signing_keys_trusted` in
`defaults/main/section1.yml`, Red Hat's release keys by default.

### Service account

Section 3 (permissions and ownership) audits the account each instance runs
as: the `User`/`Group` httpd resolves (`httpd -t -D DUMP_RUN_CFG`). Where
httpd can't resolve them on its own (e.g. `User` set from an environment variable), set
`httpd_cis_audit_service_user` / `httpd_cis_audit_service_group`. Shadow
entries and root-only paths need `become`; without it those controls report
`ERROR` (insufficient privilege), never `FAIL`.

Tomcat section 4 (configuration permissions) wants `CATALINA_HOME`,
`CATALINA_BASE`, their directories and config files owned by
`tomcat_cis_audit_config_owner` (CIS: `tomcat_admin`) and in the group the
instance runs as: the running JVM's, else its unit's `User`/`Group`
(systemd defaults: root, the user's primary group). Override with
`tomcat_cis_audit_service_user` / `tomcat_cis_audit_service_group`. An
instance whose service user or group is root fails every section 4
control and 7.6 (log directories): CIS expects a dedicated non-root service
group, so root is never the expected group. Owner and mode problems are
still listed per path.

### Tomcat applications

Per-application controls (1.1, 2.5, 2.6, 7.1, 7.3-7.5, 10.3-10.5, 10.12-10.14,
10.18) judge every application the instance deploys: each directory and
WAR in the `appBase` of every `<Host>` in `server.xml` (relative to
`CATALINA_BASE` unless absolute; a WAR beside its unpacked directory is
that one application), and each context descriptor
(`conf/<engine>/<host>/<app>.xml`) and `server.xml` `<Context>` (named by
its `path`) whose `docBase` is not directly in an `appBase` (outside every
one, or deeper in one), judged at that `docBase`. Applications in
`CATALINA_HOME/webapps` count only when a Host deploys them, except in 1.1,
which also lists the stock ones there as the CIS audit does. WAR contents are never read: 2.5, 2.6,
7.1-7.3, 7.5, 7.6, 10.12-10.14 and 10.18, which need an application's own
`web.xml`, `context.xml` or `logging.properties`, list WARs as
`not_inspected` and report `MANUAL` instead of `PASS` when nothing else
fails.

### Logging

Section 6 judges logging per context: the main server and each
`<VirtualHost>`, which inherits the server's `ErrorLog` and `LogLevel` and,
unless it has access logs of its own, the server's `CustomLog`s. 6.1 fails
when any context logs below `notice` (`core` below `info`) or discards
errors. 6.4 (manual) matches each log file, symlinks resolved, to its
`/etc/logrotate.conf` / `/etc/logrotate.d` rule and shows its retention
against `httpd_cis_audit_log_retention_days_min` (91, 13 weeks).

### Deny rules and security headers (section 5)

The CIS PDF marks 5.11-5.13, 5.17 and 5.18 Manual; they report `MANUAL`
with a verdict from the server-level config (sections inside a
`<VirtualHost>` or `<Directory>` don't count). 5.11/5.12, like 5.10: a
`<DirectoryMatch>`, `<FilesMatch>` or `<Files>` covering `.git` / `.svn`
paths denies access. 5.13: a `<FilesMatch>` denies every file and later
ones grant only `httpd_cis_audit_approved_file_extensions` (a grant's regex
is probed with common inappropriate extensions and the words it contains).
5.17: the last Header on Referrer-Policy sets a value in
`httpd_cis_audit_referrer_policies_approved`. 5.18: it sets
Permissions-Policy, equal to `httpd_cis_audit_permissions_policy_required`
when that is not empty. A regex Python can't read, or a header computed per
request, leaves the verdict `null`.

### TLS (section 7)

7.1 (mod_ssl/mod_nss loaded) is PASS/FAIL. The CIS PDF marks 7.2-7.12
Manual, so they report `MANUAL`, each with a config check per TLS context:
the main server with `SSLEngine on` and every `<VirtualHost>` with TLS on,
which inherits the main server's settings it doesn't override. The
evidence names each context, its effective setting and whether it is
compliant with policy; the message names the contexts that aren't. Without
a TLS context they report `NA` (7.9 excepted). Policy, in
`defaults/main/section7.yml`: `httpd_cis_audit_tls_protocols_approved`
(7.4), `_tls_weak_cipher_exclusions` (7.5), `_tls_medium_cipher_exclusions`
(7.8), `_tls_cipher_suites_approved` (7.5/7.8/7.12, e.g. `PROFILE=SYSTEM`),
`_hsts_max_age_min` (7.11). Private keys and certificates are reported by
metadata only (path, owner, group, mode, whether a certificate file holds a
private key); their content is never read off the target.

### SELinux (section 11)

11.2 (manual) is judged PASS when every process of the instance (its
master and the master's children) runs in `httpd_t`; no verdict without
processes or SELinux contexts. 11.4 (manual) is judged against `httpd_cis_audit_selinux_booleans_allowed` (a list, or a
comma-separated extra var): FAIL names the enabled `httpd_*` booleans
outside it. Unset by default: no verdict.

### Secrets in reports

Reports are redacted on the control node before they are written. HTTPD:
the arguments of directives named like a secret (ending in `pass`,
`password`, `passphrase` or `secret`, e.g. `AuthLDAPBindPassword`;
`ProxyPass` excepted) and the `user:password` of any URL argument are
masked as `***` wherever they appear in evidence and messages; the rest of
a URL stays readable. Tomcat: secret attributes (`keystorePass`, `secret`,
...) and secret-named `web.xml` parameters likewise.

Save collected bundles as fixtures: `make fixtures` (or `fixtures-httpd`,
`fixtures-tomcat`); see `docs/testing.md` "Fixtures".

## Development

Prerequisites: Nix with flakes, and rootless Podman on the host (Molecule).

```sh
nix develop      # dev shell: ansible-core 2.16, Python 3.12, lxml, pytest, Molecule + Podman driver, ansible-lint, ruff
make check       # ansible-lint, ruff, pytest, Molecule container scenarios
```

With direnv, `direnv allow` loads the dev shell automatically (`.envrc`).
`make molecule` suffixes container names per checkout, so worktrees can run it in parallel.

Individual gates: `make lint`, `make ruff`, `make test`, `make molecule`
(one scenario: `make molecule SCENARIO=default` or `SCENARIO=tomcat`).
Opt-in, outside `make check` and CI: the RHEL VM suite, `make molecule-vm`
in `nix develop .#vm` (setup: `docs/testing.md`, VM suite).
`nix develop` points git at `.githooks/`: pre-push runs `make lint ruff test`
and keeps `main` fast-forward only. Without Nix: `git config core.hooksPath .githooks`.
`make deps` installs test-only collections (`collections/requirements.yml`) into `.ansible/`.

Without Nix: venv on the Python in `.python-version`, `pip install -r requirements.txt`, then `make check`.
`requirements.txt` mirrors the flake pins; `make test` fails if they drift.

CI runs `nix develop --command make check` on every PR.
