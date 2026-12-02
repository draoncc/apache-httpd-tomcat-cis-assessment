# Coding standards

Judgement calls for review. Mechanical rules live in tooling (`make check`).

## Tool defaults over local preference

When `DESIGN.md`, an issue, or a convention conflicts with a linter's or
tool's default, the tool default wins until the user decides otherwise.
Flag the conflict in review; propose updating the design to match the tool.

Approved lint suppressions are listed in
`tests/unit/test_lint_suppressions.py`; a new entry there is a user decision.

## Typed values stay inside one template expression

Ansible (non-native Jinja) renders every templated var to a string and
`literal_eval`s it back; values with non-JSON types (YAML dates, sets) come
back as plain text. Produce such values inside the expression that consumes
them, e.g. `query('file', ...) | map('from_yaml')` as a filter argument,
not in a role var or `set_fact` read by a later template. Unit tests call
plugins directly and miss this; only Molecule catches it.

## Only in-spec versions

Code targets RHEL 8.10 and RHEL 10, Python 3.12.x and ansible-core 2.16.x
only (`DESIGN.md`). No branches, fallbacks or compatibility shims for other
distros, OS families, RHEL releases, Python or Ansible versions, and no
tests of audit behaviour on them. Out-of-spec hosts are only flagged
(`out_of_spec`), never accommodated; tests of that flag are the one
exception. The Debian Tomcat scenario and fixture are a tracked breach
until #16 moves them to RHEL.

## Tests outlive new controls, instances and platforms

Every section issue adds controls, so seam-1 tests name the controls they
observe: select records by `control_id`, or pin the evaluated set with
`only(...)` from `tests/unit/policy.py` before asserting on counts,
summaries or rendered rows. Selection tests assert by level or section,
never an exact list of control ids.

A host carries several instances, so tests and Molecule verify files also
name the instance they observe: select records by `instance` (or load a
fixture with `collected(platform)` from `tests/unit/collected.py`) before
keying records by `control_id`.

Collected fixtures change with each RHEL release. Assertions on them take
distro file contents, such as a line number in a packaged config, from the
fixture itself; literals there belong to config the test writes.
