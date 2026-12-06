# Evidence bundle

The contract between collection (on the target) and evaluation (on the
control node). Collection produces one bundle per host; the evaluator
`evaluate(bundle, policy, waivers, run)` turns it into the host report.

Bundles hold raw config content. They live in memory during a run and are
never written to disk, except by the test-only `*_bundle_dump_dir` variable
(Molecule saves them as pytest fixtures under `tests/unit/fixtures/`).

Bump `schema_version` on any incompatible change and regenerate fixtures.

## HTTPD, schema version 1

```json
{
  "schema_version": 1,
  "host": {
    "name": "web1",
    "os_family": "RedHat",
    "distribution": "RedHat",
    "os_version": "10.1",
    "python_version": "3.12.11",
    "commands": {
      "enabled_services": {"argv": ["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-legend", "--plain"], "rc": 0, "stdout": "httpd.service enabled disabled\n...", "stderr": ""},
      "sestatus": {"argv": ["sestatus"], "rc": 0, "stdout": "SELinux status: enabled\n...", "stderr": ""}
    }
  },
  "instances": [
    {
      "name": "httpd.service",
      "unit": "httpd.service",
      "path": "/etc/httpd/conf/httpd.conf",
      "binary": "/usr/sbin/httpd",
      "args": ["-DFOREGROUND"],
      "running": true,
      "product_version": "2.4.62",
      "account": {"user": "apache", "group": "apache"},
      "commands": {
        "version": {"argv": ["/usr/sbin/httpd", "-V"], "rc": 0, "stdout": "...", "stderr": ""},
        "dump_includes": {"argv": ["/usr/sbin/httpd", "-t", "-D", "DUMP_INCLUDES"], "rc": 0, "stdout": "...", "stderr": ""},
        "modules": {"argv": ["/usr/sbin/httpd", "-M"], "rc": 0, "stdout": "Loaded Modules:\n core_module (static)\n...", "stderr": ""},
        "package": {"argv": ["rpm", "-qf", "/usr/sbin/httpd"], "rc": 0, "stdout": "httpd-2.4.62-4.el10.x86_64\n", "stderr": ""}
      },
      "files": {
        "/etc/httpd/conf/httpd.conf": {"content": "ServerRoot \"/etc/httpd\"\n..."},
        "/etc/httpd/conf.d/secret.conf": {"error": "file is not readable"}
      }
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `host.name` | Inventory hostname. |
| `host.os_family`, `host.distribution`, `host.os_version` | Ansible facts `os_family`, `distribution`, `distribution_version`. |
| `host.python_version` | Ansible fact `python_version`: the target's interpreter. |
| `host.commands.<key>` | Host-wide read-only command output, same shape as `commands.<key>`: `enabled_services` (`systemctl list-unit-files --type=service --state=enabled`, CIS 1.2), `sestatus`, `semodule_list` (`semodule -l`), `getsebool` (`getsebool -a`). Optional: bundles without it make 1.2 and section 11 `ERROR`. |
| `instances` | One entry per discovered instance; empty when none found (report: one `NA` record). |
| `name` | Instance identity: systemd unit, else config path. |
| `unit` | systemd unit name, or `null` for a process outside any unit. |
| `path` | Main config file: `-f` (else `SERVER_CONFIG_FILE`) under `-d` (else `HTTPD_ROOT`), from `args` and `httpd -V`. |
| `binary` | Server binary: the running master's argv (`/proc/<pid>/cmdline`, `/proc/<pid>/exe`), else the unit's `ExecStart`, else the `httpd` beside its `apachectl` launcher. |
| `args` | Server arguments replayed for `-V` and `-t`: the master's argv, else `ExecStart` without unexpanded `$VARS`; `-k <signal>` dropped. |
| `running` | Unit `ActiveState` is `active`; always `true` for a process outside any unit. |
| `product_version` | From `Server version: Apache/<v>` in `httpd -V`. |
| `commands.<key>` | Read-only command output: `argv`, `rc`, `stdout`, `stderr`. A non-zero `rc` is evidence, not a collection failure. `rc` is `null` when the command could not start (e.g. not installed); `stderr` then holds the reason and `argv` is still the list run. |
| `commands.modules` | `httpd -M`: loaded modules (section 2). |
| `commands.package` | `rpm -qf` on `binary` (CIS 1.3); `rc` 1 means not owned by a package. |
| `commands.package_verify` | `rpm -V -f <binary>`: files of the owning package that differ from the rpm database, one per line (CIS 1.3); `rc` 1 with lines means discrepancies. |
| `commands.package_signature` | `rpm -q --qf '%{RSAHEADER:pgpsig}\n' -f <binary>`: the owning package's signature, e.g. `RSA/SHA256, <date>, Key ID 199e2f91fd431d51`, or `(none)` (CIS 1.3). |
| `commands.run_cfg` | `httpd -t -D DUMP_RUN_CFG`: ServerRoot, main DocumentRoot, User, Group, PidFile, Mutex, ScoreBoardFile as httpd resolves them (section 3). |
| `account` | Service `user`/`group` looked up for section 3: `User`/`Group` from `run_cfg`, or `httpd_cis_audit_service_user`/`_group`. `null` when neither gives one. |
| `commands.passwd`, `commands.group` | `getent passwd <user>`, `getent group <group>` (CIS 3.1, 3.2). |
| `commands.shadow` | `getent shadow <user>` (CIS 3.3). The password hash is replaced by `REDACTED` before it enters the bundle; lock markers (`!`, `*`) are kept. Empty (`rc` 2) without root. |
| `commands.workers` | `ps -o uid= --ppid <master pid>`, only while running (CIS 3.1); `rc` 1 means no workers. |
| `commands.processes` | `ps -o pid=,label=,comm= -p <master pid> --ppid <master pid>`: the master and its children with their SELinux labels, only while running (CIS 11.2). |
| `commands.startup` | `ps -o user:64=,group:64= -p <master pid>`: the startup user and group, only while running (CIS 3.8-3.10 accept runtime directories it owns). Without it, a directory owned by another user than root has verdict `null`. |
| `commands.owners` | `find <ServerRoot> ( ! -user root -o ! -group root ) -printf ...` (CIS 3.4, 3.5). |
| `commands.writable` | `find -L <ServerRoot> <DocumentRoots outside it> ! -type l -perm /022 -printf ...` (CIS 3.6, 3.11, 3.12). |
| `commands.dirs` | `find -L <CoreDumpDirectory, lock, PidFile, ScoreBoardFile dirs> -maxdepth 0 -printf ...` (CIS 3.7-3.10), with each directory's filesystem type (`%F`, the mount type: `nfs4`, `cifs`, `fuse.sshfs` count as network filesystems for CIS 3.8 and 3.10; `unknown` leaves the verdict `null`). |
| `commands.log_paths` | `realpath -m -- <log files>`: the `ErrorLog`/`CustomLog`/`TransferLog`/`GlobalLog` files (ServerRoot-relative ones resolved; not piped or syslog), one canonical path per line (CIS 6.4). Absent when the instance logs to no file. |
| `commands.cgi_samples` | `find -L <Script/ScriptAlias/ScriptAliasMatch dirs> -maxdepth 1 ( -name printenv -o -name test-cgi ) -printf ...`: owner, group, mode, type, path of each CGI sample (CIS 5.5/5.6). Directories: a ScriptAlias target, a ScriptAliasMatch target before its first `$`, a Script URL's directory through Alias/ScriptAlias or under each DocumentRoot. Absent when the config maps none. |
| `commands.key_files` | `find -L <every SSLCertificateKeyFile> -maxdepth 0 -printf ...`: owner, group, mode, path (CIS 7.3). Absent when the config names none. |
| `commands.certificates_with_keys` | `grep -l -e 'PRIVATE KEY' -- <every SSLCertificateFile>`: names of certificate files holding a private key (CIS 7.3); `rc` 1 means none. Absent when the config names none. Key and certificate content never enters the bundle. |
| `certificate_verify` | One entry per `SSLCertificateFile` of a TLS context (CIS 7.2): `certificate`, `untrusted` (the file itself, then the context's `SSLCertificateChainFile` and `SSLCACertificateFile`), and the command fields of `sh -c <script> sh <certificate> <untrusted...>`. The script runs `openssl x509 -enddate -checkend 0` and `openssl verify -no-CApath -purpose sslserver -untrusted ...` against the system CA bundle and keeps only `notAfter=`, `Certificate will [not] expire`, `<file>: OK` and `error <n> at <depth> depth lookup: <reason>` lines; `stdout` is `missing` when the file is absent; `rc` 127 means no `openssl`. Absent when the config names no certificate. |
| `files.<path>` | Every file listed by `DUMP_INCLUDES`, plus `/etc/login.defs` (UID_MIN, CIS 3.1), `/etc/logrotate.conf` and every file in `/etc/logrotate.d` (CIS 6.4): UTF-8 `content`, or `error` when it could not be read. A missing `/etc/logrotate.conf` (`file not found`) means logrotate is not installed. |

`host.distribution`, `host.os_version` and `host.python_version` decide
whether the host is in spec: RHEL 8.10 or RHEL 10 with Python 3.12.x
(DESIGN.md). An out-of-spec host is audited all the same; every record
carries `out_of_spec: true` and the report summary lists
`out_of_spec_reasons`.

Section 3 commands skipped for lack of a target (no account, no ServerRoot,
not running) are absent. `find` listings are pre-filtered on the target to
keep bundles small; each line is
`owner<TAB>group<TAB>octal mode<TAB>type<TAB>[fstype<TAB>]path`.
`Permission denied` in `stderr` makes the controls `ERROR` (insufficient
privilege); `No such file or directory` marks that path missing.

Controls that need missing or failed evidence report `ERROR`, never `FAIL`;
unreadable files and `Permission denied` from httpd say `insufficient privilege`.
Likewise a MANUAL control's `verdict` is never `FAIL` for lack of evidence:
it is `null` or the record `ERROR`.

Every report record carries `verdict`: `PASS` or `FAIL` when the tool judged
a control CIS marks Manual from this evidence (status stays `MANUAL`; a
waiver over a check that ran keeps it), else `null`. Judged so far: HTTPD
1.3 (PASS when `binary`'s package verifies clean, config files aside, and
is signed by a key in `package_signing_keys_trusted`), 3.6, 3.11, 3.12 (PASS with no offending entry in `commands.writable`),
7.2 (PASS when every certificate verifies and has not expired, per
`certificate_verify`) and 7.3-7.8, 7.10-7.12 (PASS when every TLS context is
compliant). The summary's
`manual_verdict` counts MANUAL records by verdict.

### Discovery

Candidates (`plugin_utils/httpd_discovery.py`):

1. Every service unit (unit files plus loaded template instances) whose
   `ExecStart` runs an `httpd` binary (any name, any path) or `apachectl`.
2. Every `httpd` master process (`ps`) that is no unit's `MainPID`, e.g. a
   tarball started by hand.

Known gaps: options set only in environment files (`$OPTIONS` in
`/etc/sysconfig/httpd`) are not replayed for a stopped unit; tarballs
neither running nor under a unit are not found.

### Effective config

`-C`/`-c` command-line includes in the replayed `args` are walked before
and after the main config.

The evaluator splices each included file in at its `DUMP_INCLUDES` line,
inside the sections (`<Directory>`, `<VirtualHost>`, `<Location>`,
`<Files>`, `<Limit>`, `<If>`, ...) enclosing the `Include`. Controls judge a
directive by that scope, so a directive in the wrong section never passes.
An unbalanced section is `ERROR`.

Known limitation: conditional containers (`<IfModule>`, `<IfDefine>`,
`<IfVersion>`, `<IfFile>`, `<IfDirective>`, `<IfSection>`) are read as if
their condition holds; the bundle has no loaded-module or define list.

## Tomcat, schema version 2

Version 2 replaced `commands.webapps` with `commands.app_bases` and
`commands.doc_bases`: applications in every Host, not only
`<catalina_base>/webapps`.

```json
{
  "schema_version": 2,
  "host": {"name": "app1", "os_family": "RedHat", "distribution": "RedHat", "os_version": "8.10", "python_version": "3.12.8"},
  "instances": [
    {
      "name": "tomcat-app1.service",
      "unit": "tomcat-app1.service",
      "path": "/opt/tomcat/app1/conf/server.xml",
      "catalina_base": "/opt/tomcat/app1",
      "catalina_home": "/opt/tomcat/apache-tomcat-10.1.60",
      "running": true,
      "product_version": "10.1.60",
      "files": {
        "/opt/tomcat/app1/conf/server.xml": {"content": "<?xml version=\"1.0\"?>\n<Server ..."}
      }
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `host` | As for HTTPD, without `commands`. |
| `name` | Instance name: `unit`, else `catalina_base`, else `pid <n>`. |
| `unit` | systemd unit whose `ExecStart` runs a Tomcat JVM (`org.apache.catalina.startup.Bootstrap`) or `catalina.sh` / `startup.sh`, or whose `Environment` sets `CATALINA_BASE` / `CATALINA_HOME`; any name. `null` for a Tomcat JVM outside any unit (found in `ps`). A JVM is its unit's by `MainPID`, or by running the unit's `CATALINA_BASE` (forking wrapper, or a stopped unit's base started by hand: then `running` is `true`). |
| `catalina_base`, `catalina_home` | `-Dcatalina.base` / `-Dcatalina.home` of the running JVM (`/proc/<pid>/cmdline`), else `CATALINA_BASE` / `CATALINA_HOME` from the unit's `Environment`, else `-D` arguments in its `ExecStart`, else the install its `bin/catalina.sh` belongs to. Either one defaults to the other. |
| `path` | `<catalina_base>/conf/server.xml`, or `null` when no base was found. |
| `running` | Unit `ActiveState` is `active` or `reloading`; always `true` for a JVM outside a unit. |
| `product_version` | `Implementation-Version` of `<catalina_home>/lib/catalina.jar`'s manifest, else its `ServerInfo.properties` `server.info` (CIS 2.1–2.3 remediation rewrites the latter); read on the control node, `null` when unreadable. Only the version enters the bundle, not the jar. |
| `files.<path>` | `server.xml`: UTF-8 `content`, or `error` (slurp's `file is not readable` reports as ERROR "insufficient privilege"). |
| `keystores.<path>` | Key, certificate, keystore and truststore files `server.xml` names (`keystoreFile`, `truststoreFile`, `certificateKeystoreFile`, `certificateKeyFile`, ...; relative to `catalina_base`, `${catalina.base}` / `${catalina.home}` expanded), stat'ed, never read: `{exists, isdir, owner, group, mode}`, `{exists: false}`, or `error`. Optional: reported as `not collected` (section 6 evidence only). |
| `files.<path>` (besides server.xml) | Read once per instance: `conf/{catalina.policy,catalina.properties,context.xml,logging.properties,web.xml}` under `catalina_base` (always tried); `lib/org/apache/catalina/util/ServerInfo.properties` under `catalina_base` then `catalina_home`, which override the jar's in class loader order (CIS 2.1-2.3; `error: file not found` is normal); `bin/setenv.sh` under `catalina_base` and `catalina_home` (CIS 9.1, 10.6-10.8 of a stopped instance; not found is normal); the unit's `EnvironmentFile`s (`startup.environment_files`; CIS 9.1, 10.6-10.8, not found is normal); context descriptors `conf/<engine>/<host>/<app>.xml`; and each application's own `{WEB-INF/classes/logging.properties,META-INF/context.xml,WEB-INF/web.xml}` that exists (`find`), under `<appBase>/<app>/` or an external `<docBase>/` (never inside a WAR). An application file or descriptor absent from `files` does not exist, unless it is under `unlisted`. |
| `unlisted.<dir>` | Directories the application config `find` (every appBase and external directory docBase) or context descriptor `find` (`<catalina_base>/conf`) could not list, with the reason (each root when the task failed; a missing appBase shows as `is not a directory`). A file there may exist uncollected: controls needing it report ERROR, not FAIL. |
| `server_info` | `ServerInfo.properties` keys from `catalina.jar` (`server.info`, `server.number`, `server.built`; CIS 2.1-2.3), `null` when the jar is unreadable. |
| `commands.app_bases` | `find <appBase>... -mindepth 1 -maxdepth 1 -printf ...` over the `appBase` of every `<Host>` in `server.xml` (relative to `catalina_base` unless absolute, `${catalina.*}` expanded; default `webapps`) and `<catalina_home>/webapps` (CIS 1.1 lists its stock applications, deployed or not), each once; same line format and errors as the HTTPD `find` listings. Absent when neither `catalina_home` nor a Host is known. The evaluator maps entries back to Hosts from `server.xml`: each directory is an application, each `*.war` file too unless its unpacked directory is beside it. A missing appBase deploys nothing. |
| `commands.doc_bases` | `find -L <docBase>... -maxdepth 0 -printf ...` over every `docBase` of a context descriptor or a `server.xml` `<Context>` (relative to its Host's appBase unless absolute) that is not directly in an appBase: outside every appBase, or deeper in one. Absent when there is none. Each listed directory or `*.war` is an application named by its descriptor, or by its `<Context path>`; a missing one deploys nothing. CIS 1.1, 2.5, 2.6, 7, 10 judge the applications of both listings; WAR contents are never read. |
| `account` | Service `user`/`group` (section 4, CIS 7.6): `tomcat_cis_audit_service_user`/`_group`, else the running JVM's (`ps -o user=,group= -p <pid>`), else the unit's `User`/`Group` (`systemctl show`; no `User` is root, no `Group` the user's primary group, `id -gn`). `null` parts are unknown; section 4 and 7.6 then report `ERROR`. |
| `commands.permissions` | `find -L <paths> -maxdepth 0 -printf ...` over `catalina_home`, `catalina_base`, `<home>/bin`, and `conf`, `logs`, `temp`, `webapps` and the `conf` files CIS 4.8–4.15 name under both `catalina_base` (Tomcat reads them) and `catalina_home` (CIS names them); same shape and line format as HTTPD's `commands.<key>`. Absent when there are no paths. |
| `stats.<dir>` | Every JULI file handler `directory` in the collected `logging.properties` (default `${catalina.base}/logs`, `${catalina.*}` resolved): `{exists, isdir, owner, group, mode}`, `{exists: false}`, or `error` (CIS 7.6); likewise every AccessLogValve `directory` in an application's own `META-INF/context.xml` (default `logs`, relative to `catalina_base` unless absolute; CIS 7.4). |
| `devices.<path>` | `catalina_home` and every appBase (as `commands.app_bases`), stat'ed through a link: `{dev}` (device id), `{exists: false}`, or `error` (CIS 10.1). Absent: 10.1 MANUAL without a verdict. |
| `jvm_args` | The running JVM's argv (`/proc/<pid>/cmdline`); `null` when not running. Controls report only the `-D` flags they judge, never the whole list. |
| `startup` | What the unit starts the JVM with, from `systemctl show`: `exec` (`ExecStart` argv), `environment` (`JAVA_OPTS`, `CATALINA_OPTS` from `Environment`) and `environment_files` (`EnvironmentFiles` paths, read into `files`); `null` without a unit. With `setenv.sh`, CIS 9.1 and 10.6-10.8 judge a stopped instance by them (a later one wins: `Environment`, `EnvironmentFile`s, `setenv.sh`, `ExecStart`); with none of them, MANUAL saying so. CIS 10.6-10.8 then (and for a running JVM) read `conf/catalina.properties`, whose entries Tomcat sets as system properties. A source not read (`not_inspected`) leaves a flag it may set unjudged (verdict `null`). |

`product_version` selects the benchmark: 9 → Tomcat 9 v1.2.0, 10.1 → Tomcat
10.1 v1.0.0, 11 → 10.1 with `benchmark_mismatch: true`; 7 / 8.x / 10.0 get
one end-of-life `FAIL` record, an unknown version one `ERROR` record.
Secret attribute values found in any collected XML file (`server.xml`,
`context.xml`, context descriptors, applications' `context.xml` and
`web.xml`: `password`, `keystorePass`, `secret`, a non-default `shutdown`,
...), and `web.xml` parameters with a secret `param-name`, are masked as
`***` wherever they appear in a record.
