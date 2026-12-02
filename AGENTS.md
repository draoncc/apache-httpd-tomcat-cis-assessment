# AGENTS.md

## Contributing

Follow `CONTRIBUTING.md`: linear history (rebase, never merge), Conventional Commits.

Run tools via the dev shell: `nix develop --command <cmd>` (e.g. `nix develop --command make test`).

## Benchmarks

Control lookup (id, title, section, level, automated, audit procedure,
default value): `benchmarks/*.yml`. The PDFs beside them add rationale.

## Agent skills

### Issue tracker

GitHub Issues via `gh`. Read: `gh issue view <n> --json title,body,labels,comments`. Other operations: `docs/agents/issue-tracker.md`.

### Triage labels

Default five canonical labels (needs-triage, needs-info, ready-for-agent, ready-for-human, wontfix). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: root `GLOSSARY.md` + `docs/adr/`. See `docs/agents/domain.md`.
