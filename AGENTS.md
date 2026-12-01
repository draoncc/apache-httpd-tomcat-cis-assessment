# AGENTS.md

## Contributing

Follow `CONTRIBUTING.md`: linear history (rebase, never merge), Conventional Commits.

Run tools via the dev shell: `nix develop --command <cmd>` (e.g. `nix develop --command make test`).

## Benchmarks

Control lookup (id, title, section, level, automated): `benchmarks/*.yml`.
The PDFs beside them hold audit procedure and rationale.

## Agent skills

### Issue tracker

GitHub Issues via `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Default five canonical labels (needs-triage, needs-info, ready-for-agent, ready-for-human, wontfix). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: root `GLOSSARY.md` + `docs/adr/`. See `docs/agents/domain.md`.
