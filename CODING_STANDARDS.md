# Coding standards

Judgement calls for review. Mechanical rules live in tooling (`make check`).

## Tool defaults over local preference

When `DESIGN.md`, an issue, or a convention conflicts with a linter's or
tool's default, the tool default wins until the user decides otherwise.
Flag the conflict in review; propose updating the design to match the tool.

Approved lint suppressions are listed in
`tests/unit/test_lint_suppressions.py`; a new entry there is a user decision.
