# CIS audit for Apache HTTPD and Tomcat — agreed design

Agreed 2026-11-30 in a design interview. Q-numbers refer to the decisions made there.

## Scope
- **Audit only, strictly read-only.** `check_mode`-safe tasks, no changes, no restarts on targets. (Q1)
- Benchmarks: latest **CIS Apache HTTP Server 2.4** and **CIS Apache Tomcat 9 / 10.1**. Version detected per instance selects the control set. (Q2)
- CIS PDFs supplied by the user under `benchmarks/` are the source of truth; each result records the exact benchmark version. (Q23)
- Tomcat 7, 8.x, 10.0 → reported as EOL finding, not audited. Tomcat 11 → audited against 10.1 controls with `benchmark_mismatch: true`. (Q2, Q28)
- Level 1 + Level 2, selected with `l1` / `l2` tags; evaluation runs on the control node, so the tags set the evaluated levels and each result records its level. (Q5)
- Target OSes in spec: **RHEL 8.10** and **RHEL 10** only (systemd, SELinux). Other distros and RHEL versions are out of spec. HTTPD section 12 (AppArmor) is always `NA`.
- **Nothing is designed for out-of-spec versions**: no compatibility code, fallbacks or branches for other OSes, RHEL versions, Python or Ansible versions. An out-of-spec target is audited all the same, without any guarantee, and flagged: every record carries `out_of_spec: true`, the summary lists `out_of_spec_reasons` (e.g. `os: CentOS 9`, `python: 3.9.18`), and the console line, host HTML and index show `OUT OF SPEC`. The controller's ansible-core is enforced by `requires_ansible`.

## Execution
- Push mode over SSH from a desktop control node, run manually, `become: true`. (Q4, Q9, Q10)
- Control node: NixOS WSL with a pinned `flake.nix` dev shell (ansible-core, Python, lxml); `requirements.txt` as fallback. (Q19)
- Toolchain in use: **ansible-core 2.16.x** and **Python 3.12.x** only, on the control node and as the target interpreter. Other versions are out of spec. (Q11)
- One-off runs, but every result carries run timestamp and benchmark version. (Q13)
- Playbook succeeds whenever the audit completes; task failures mean only "could not audit". Console prints per-host PASS/FAIL/MANUAL/WAIVED counts and `MANUAL_FAIL`, the MANUAL records with verdict `FAIL`. (Q29)
- Checks needing root that can't run → `ERROR (insufficient privilege)`, never `FAIL`. (Q10)

## Architecture
- **Two separate playbooks**: `playbooks/httpd.yml`, `playbooks/tomcat.yml`. (Q18)
- One repo, a local collection with roles `httpd_cis_audit`, `tomcat_cis_audit` and shared plugins (waivers, result schema, redaction, JSON/HTML rendering). Variable namespaces `httpd_cis_audit_*` / `tomcat_cis_audit_*` (role-name prefix, enforced by ansible-lint `var-naming[no-role-prefix]`). (Q24)
- **Engine: native Ansible evidence collection + control-node evaluation.** Targets only run read-only `stat` / `slurp` / `command` (e.g. `httpd -M`, `httpd -S`, `httpd -t -D DUMP_INCLUDES`, `server.xml`, `web.xml`, file modes). Python filter plugins on the control node judge each control. No binaries left on targets. (Q17)
- Build on **ansible-lockdown** conventions: section toggles (`*_cis_audit_section<N>`), per-control enable variables. Borrow check logic from `ansible-lockdown/APACHE-2.4-CIS` (MIT, stale since 2020, remediation-only) where it still matches the current benchmark, with MIT attribution. Tomcat written fresh (lockdown has only a Tomcat 9 STIG role). (Q8, Q16)
- **Discovery** from running systemd units and processes (`ExecStart`, `-Dcatalina.base`, `httpd -V` / `-f`), not package names; covers RHEL packages (`httpd`), tarballs under `/opt` (Tomcat: RHEL 8 and 10 ship no `tomcat` package), multiple instances per host. Each instance audited separately. (Q3)
- HTTPD config is what httpd applies: files from `httpd -t -D DUMP_INCLUDES`, walked in order with includes spliced in at their line. `<IfModule>` is resolved against the instance's loaded modules (`httpd -M`), matching the module identifier (`ssl_module`) or source file name (`mod_ssl.c`); `<IfDefine>` against the `Define:` lines of `httpd -t -D DUMP_RUN_CFG` (run with the launch's `-D` flags; `DUMP_RUN_CFG` itself excluded); `!` negates both. `<IfVersion>` is resolved against the instance's product version (`httpd -V`) like mod_version: `=`/`==` (or `/regex/`), `!=` and other `!` forms, `<`, `<=`, `>`, `>=` comparing `major[.minor[.patch]]` with missing parts 0, `~` regex. A false container adds nothing, nested ones count only when every enclosing condition holds. Other conditional containers (`<IfFile>`, `<IfDirective>`, `<IfSection>`) and unparseable conditions are read as if they hold, as is a container whose module, run-settings or version evidence is missing or unreadable.
- **HTTPD binary trust**: nothing runs an instance's server binary (`-V`, `-M`, `-t`) unless the binary (symlinks resolved, its parent directories' too) and every directory above it up to `/` are owned by root, not group- or other-writable, and (directories) not sticky; the resolved path is what runs. Otherwise discovery records why, the binary is never run and the instance's controls report `ERROR` naming the path. Known caveat: what the binary loads is not vetted: the config under `ServerRoot`, the `LoadModule` `.so` files, and config-time module code `-t` runs (e.g. mod_perl startup scripts).
- Instance identity: systemd unit name, falling back to config path; both recorded. (Q20)
- Tomcat applications: every directory and WAR in each `<Host>`'s `appBase` (resolved against `CATALINA_BASE`), and every `docBase` of a context descriptor or `server.xml` `<Context>` not directly in an appBase (outside them, or deeper in one), judged there. WAR contents are never read: per-application controls report them `not_inspected` and `MANUAL` rather than `PASS`.
- Host with nothing discovered → one `NA` record. Installed-but-stopped instances audited from config with `running: false`. (Q21)

## Policy, waivers, secrets
- Policy choices are variables with CIS-default values, overridable per group/host. Controls CIS marks Manual report `MANUAL` with evidence, and a `verdict` (`PASS`/`FAIL`) when the tool can judge them; `automated` stays CIS's flag. (Q6)
- Waivers in **InSpec `waivers.yml` format**, one set per playbook (`httpd_cis_audit_waiver_files`, `tomcat_cis_audit_waiver_files`), attached per host/group, merged in order. Control IDs are plain CIS numbers (no prefix). Only extension: optional `@<instance>` suffix. `run: false` → `WAIVED` without running; expired waiver → real result. (Q14, Q18)
- **Redaction** on the control node before anything is written, for HTTPD and Tomcat alike: values of `password`, `keystorePass`, `truststorePass`, `certificateKeystorePassword` etc. masked as `***`; HTTPD: arguments of directives named like a secret (`AuthLDAPBindPassword`, `SessionCryptoPassphrase`; not `ProxyPass`) and `user:password@` in URL arguments; key/keystore files reported as metadata only; raw slurped data never written to disk. (Q25)

## Output
- `reports/<run-ts>/{httpd,tomcat}/<host>.{json,html}` on the control node, plus one index page per playbook. Nothing stored on targets. (Q15, Q24)
- Per-check JSON record (Q33):
  `run_id`, `timestamp`, `playbook`, `benchmark_title`, `benchmark_version`, `host`, `os_family`, `os_version`, `instance`, `instance_path`, `running`, `product_version`, `benchmark_mismatch`, `out_of_spec`, `control_id`, `title`, `level`, `automated`, `status` (`PASS`/`FAIL`/`MANUAL`/`NA`/`ERROR`/`WAIVED`), `verdict`, `evidence` (redacted), `waiver`, `message`.
  `verdict` is `PASS`, `FAIL` or `null`: non-null only on a `MANUAL` record the tool could judge, or a `WAIVED` one over such a check that ran (`null` with `run: false`). Missing or unusable evidence gives `null` or `ERROR`, never `FAIL`; the message explains the verdict, naming what failed.
  Each host file wraps records with a summary block of counts per status and level, `manual_verdict` (MANUAL records by verdict: `PASS`, `FAIL`, `null`), plus `out_of_spec_reasons` (empty in spec).
- HTML: self-contained (inline CSS/JS, no CDN), client-side filter by status, verdict, level, instance. (Q22)

## Testing
- **Unit**: pytest on evaluator plugins with a compliant and a non-compliant fixture config per control. (Q26)
- **Container integration**: Molecule + Podman, systemd-enabled images for RHEL 8.10 and RHEL 10 (UBI init images), Python 3.12. Scenarios: package `httpd` install beside two tarball-style `httpd` copies under `/opt` (one a stopped unit, one a process without a unit), and tarball Tomcat under `/opt` with two instances (RHEL 8 and 10 ship no `tomcat` package). Controls not testable in containers are flagged in test docs. (Q26, Q27)
- **VM suite (opt-in, `molecule test -s vm`)**: Vagrant + libvirt on KVM inside WSL (fallback: Hyper-V via delegated driver). Covers the flagged controls plus one full end-to-end run on RHEL 8.10 and on RHEL 10. (Q30, Q31)
- **CI**: `ansible-lint`, `ruff`, pytest, container scenarios. `make check` runs the same locally. VM suite stays local. (Q32)

## Next steps
1. User supplies CIS PDFs into `benchmarks/`.
2. Scaffold collection, flake dev shell, Makefile, CI.
3. Implement shared plugins (schema, waivers, redaction, rendering) with tests.
4. Discovery for HTTPD, then Tomcat.
5. Controls section by section, test-first against fixtures.
