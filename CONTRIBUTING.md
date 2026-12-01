# Contributing

Worktree agents land their own work: rebase onto `origin/main`, run
`make check`, then fast-forward push with `git push origin HEAD:main`.
Standing authorization while `CONTRIBUTING.md` says to commit directly to `main`.

## History

`main` has linear history. No merge commits.

Until #1 is closed, commit directly to `main`:

- Run `make check` before pushing.
- Rebase on pull, never merge: `git pull --rebase`.
- Never force-push `main`.

Recommended local config:

```sh
git config pull.rebase true
git config rebase.autoStash true
```

## Commit messages

Follow [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/).

```
<type>[optional scope][!]: <description>

[optional body]

[optional footer(s)]
```

Types:

| Type       | Use for                                   |
| ---------- | ----------------------------------------- |
| `feat`     | New check, role, or capability            |
| `fix`      | Bug fix                                   |
| `docs`     | Docs only                                 |
| `refactor` | Code change, no behavior change           |
| `test`     | Adding/fixing tests                       |
| `build`    | Build system, dependencies                |
| `ci`       | CI config                                 |
| `chore`    | Maintenance, no src/test change           |
| `perf`     | Performance                               |
| `style`    | Formatting, no logic change               |
| `revert`   | Revert a prior commit                     |

Rules:

- Description: imperative, lowercase, no trailing period, ≤72 chars header.
- Scope optional, e.g. `httpd`, `tomcat`, `tomcat9`, `tomcat10`.
- Breaking change: `!` after type/scope and/or `BREAKING CHANGE:` footer.
- One logical change per commit. Squash fixups before merge (`git rebase -i --autosquash`).

Examples:

```
feat(httpd): add check for CIS 2.4 ServerTokens
fix(tomcat10): handle missing server.xml connector attribute
docs: describe report output format
feat(tomcat)!: rename inventory var tomcat_home to catalina_home
```
