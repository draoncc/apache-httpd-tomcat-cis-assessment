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
    "os_version": "9.6",
    "commands": {
      "sestatus": {"argv": ["sestatus"], "rc": 0, "stdout": "SELinux status: enabled\n...", "stderr": ""},
      "aa_enabled": {"argv": ["aa-status", "--enabled"], "rc": null, "stdout": "", "stderr": "[Errno 2] No such file or directory: b'aa-status'"}
    }
  },
  "instances": [
    {
      "name": "httpd.service",
      "unit": "httpd.service",
      "path": "/etc/httpd/conf/httpd.conf",
      "binary": "/usr/sbin/httpd",
      "running": true,
      "product_version": "2.4.62",
      "commands": {
        "version": {"argv": ["/usr/sbin/httpd", "-V"], "rc": 0, "stdout": "...", "stderr": ""},
        "dump_includes": {"argv": ["/usr/sbin/httpd", "-t", "-D", "DUMP_INCLUDES"], "rc": 0, "stdout": "...", "stderr": ""}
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
| `host.os_family`, `host.os_version` | Ansible facts `os_family`, `distribution_version`. |
| `host.commands.<key>` | Host-wide read-only command output, same shape as `commands.<key>`: `sestatus`, `semodule_list` (`semodule -l`), `getsebool` (`getsebool -a`), `aa_enabled` (`aa-status --enabled`), `aa_status` (`aa-status`), `ps` (`ps -e -o pid=,comm=,label=`). Optional: bundles without it make sections 11-12 `ERROR`. |
| `instances` | One entry per discovered instance; empty when none found (report: one `NA` record). |
| `name` | Instance identity: systemd unit, else config path. |
| `unit` | systemd unit name, or `null`. |
| `path` | Main config file: `HTTPD_ROOT` + `SERVER_CONFIG_FILE` from `httpd -V`. |
| `binary` | Server binary, from the unit's `ExecStart`. |
| `running` | Unit `ActiveState` is `active`. |
| `product_version` | From `Server version: Apache/<v>` in `httpd -V`. |
| `commands.<key>` | Read-only command output: `argv`, `rc`, `stdout`, `stderr`. A non-zero `rc` is evidence, not a collection failure. `rc` is `null` when the command could not start (e.g. not installed); `stderr` then holds the reason. |
| `files.<path>` | Every file listed by `DUMP_INCLUDES`: UTF-8 `content`, or `error` when it could not be read. |

Controls that need missing or failed evidence report `ERROR`, never `FAIL`.
