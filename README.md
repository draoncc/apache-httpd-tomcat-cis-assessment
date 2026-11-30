# apache-httpd-tomcat-cis-assessment

Read-only Ansible audit of Apache HTTPD and Tomcat installations against CIS Benchmarks.

See [DESIGN.md](DESIGN.md).

## Layout

- `collections/ansible_collections/local/cis_audit/`: collection `local.cis_audit`
  - `roles/httpd_cis_audit` (vars `httpd_cis_audit_*`), `roles/tomcat_cis_audit` (vars `tomcat_cis_audit_*`)
  - `plugins/`: shared control-node plugins
- `playbooks/httpd.yml`, `playbooks/tomcat.yml`
- `molecule/`: container integration scenarios
- `tests/unit/`: pytest

## Development

Prerequisites: Nix with flakes, and rootless Podman on the host (Molecule).

```sh
nix develop      # dev shell: ansible-core 2.16, Python 3.12, lxml, pytest, Molecule + Podman driver, ansible-lint, ruff
make check       # ansible-lint, ruff, pytest, Molecule container scenarios
```

Individual gates: `make lint`, `make ruff`, `make test`, `make molecule`.
`make deps` installs test-only collections (`collections/requirements.yml`) into `.ansible/`.

Without Nix: venv on the Python in `.python-version`, `pip install -r requirements.txt`, then `make check`.
`requirements.txt` mirrors the flake pins; `make test` fails if they drift.

CI runs `nix develop --command make check` on every PR.
