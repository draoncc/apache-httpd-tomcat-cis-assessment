# apache-httpd-tomcat-cis-assessment

Read-only Ansible audit of Apache HTTPD and Tomcat installations against CIS Benchmarks.

See [DESIGN.md](DESIGN.md).

## Layout

- `collections/ansible_collections/local/cis_audit/`: collection `local.cis_audit`
  - `roles/httpd_cis_audit` (vars `httpd_cis_audit_*`), `roles/tomcat_cis_audit` (vars `tomcat_cis_audit_*`)
  - `plugins/`: shared control-node plugins
- `playbooks/httpd.yml`, `playbooks/tomcat.yml`
- `molecule/`: container integration scenarios
- `tests/unit/`: pytest; `fixtures/` holds evidence bundles saved by Molecule
- `docs/evidence-bundle.md`: collection → evaluation contract

Run: `ansible-playbook -i <inventory> playbooks/httpd.yml` writes
`reports/<run-id>/httpd/<host>.{json,html}` and `reports/<run-id>/httpd/index.html`
under the current directory. HTML pages are self-contained (open offline, email as-is).

Save collected bundles as fixtures:
`CIS_AUDIT_BUNDLE_DUMP_DIR=$PWD/tests/unit/fixtures/httpd make molecule`.

## Development

Prerequisites: Nix with flakes, and rootless Podman on the host (Molecule).

```sh
nix develop      # dev shell: ansible-core 2.16, Python 3.12, lxml, pytest, Molecule + Podman driver, ansible-lint, ruff
make check       # ansible-lint, ruff, pytest, Molecule container scenarios
```

With direnv, `direnv allow` loads the dev shell automatically (`.envrc`).
`make molecule` takes a machine-wide lock: scenarios share container names.

Individual gates: `make lint`, `make ruff`, `make test`, `make molecule`.
`make deps` installs test-only collections (`collections/requirements.yml`) into `.ansible/`.

Without Nix: venv on the Python in `.python-version`, `pip install -r requirements.txt`, then `make check`.
`requirements.txt` mirrors the flake pins; `make test` fails if they drift.

CI runs `nix develop --command make check` on every PR.
