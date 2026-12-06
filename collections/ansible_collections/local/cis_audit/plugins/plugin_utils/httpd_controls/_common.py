"""Helpers shared by several sections' controls."""

import re
from dataclasses import dataclass

from ..report import EvidenceError, Outcome

ACCESS = ("Require", "Allow", "Deny", "Order")
# Header actions that give a response header a value.
SETTING_ACTIONS = ("set", "append", "merge", "add", "setifempty")


@dataclass(frozen=True)
class HeaderParts:
    """A `Header [condition] action header [value]` directive: condition,
    action and header lowercased (None when absent), value as written."""

    condition: str | None
    action: str | None
    field: str | None
    value: str


def header_parts(directive):
    words = list(directive.args)
    condition = None
    if words[:1] and words[0].lower() in ("always", "onsuccess"):
        condition = words.pop(0).lower()
    words += [None] * (3 - len(words))
    action, field, value = words[:3]
    return HeaderParts(
        condition,
        action and action.lower(),
        field and field.lower(),
        value or "",
    )


def where(directive):
    return {"directive": directive.text, "file": directive.file, "line": directive.line}


def section_tag(section):
    """A section's opening tag, e.g. `<Directory "/var/www">`."""
    return f"<{' '.join((section.name, *section.args))}>"


def where_section(section):
    return {
        "directive": section_tag(section),
        "file": section.file,
        "line": section.line,
    }


def _where_name(found):
    return f"{found['directive']} at {found['file']}:{found['line']}"


def none_found(found, shown=5, count=None, name=_where_name):
    """Judge found items, `where` ones by default: PASS when there are none,
    FAIL naming the first few. `count`: the full count when `found` is
    truncated; `name`: an item's label."""
    count = len(found) if count is None else count
    if not count:
        return "PASS", "none found"
    names = [name(f) for f in found[:shown]]
    more = ", ..." if count > len(names) else ""
    return "FAIL", f"{count} found: {', '.join(names)}{more}"


def _access(directives):
    """(Require args, Allow args, Deny args) of one section's directives."""
    return tuple(
        [lowered_args(d) for d in named(directives, n)]
        for n in ("Require", "Allow", "Deny")
    )


def denies(directives):
    """Access directives of one section deny everyone: `Require all denied`,
    or `Deny from all` without Require or Allow."""
    require, allow, deny = _access(directives)
    return require == [("all", "denied")] or (
        not require and not allow and ("from", "all") in deny
    )


def grants(directives):
    """Access directives of one section grant everyone: `Require all
    granted`, or `Allow from all` without Require or Deny."""
    require, allow, deny = _access(directives)
    return require == [("all", "granted")] or (
        not require and not deny and ("from", "all") in allow
    )


def named(directives, name):
    return [d for d in directives if d.is_(name)]


def lowered_args(directive):
    return tuple(a.lower() for a in directive.args)


def root_directories(instance):
    """Server-level `<Directory />` sections; elsewhere they don't apply."""
    return [s for s in instance.sections("Directory", "/") if not s.scope]


def root_directives(instance, names):
    """Directives named `names` anywhere within the root directory, and evidence."""
    found = [
        d
        for section in root_directories(instance)
        for d in instance.inside(section, direct=False)
        if any(d.is_(n) for n in names)
    ]
    evidence = {"Directory /": [where(d) for d in found]}
    if not root_directories(instance):
        evidence = {"Directory /": None}
    return found, evidence


def no_root_directory(evidence):
    return Outcome("FAIL", evidence, "No server-level <Directory /> section")


def root_single(name, allowed, also=()):
    """Check: `<Directory />` has exactly one `name`, with a value in `allowed`,
    and none of the directives named in `also`."""

    def check(instance):
        found, evidence = root_directives(instance, (name, *also))
        if not root_directories(instance):
            return no_root_directory(evidence)
        values = [lowered_args(d) for d in found if len(d.scope) == 1 and d.is_(name)]
        if len(values) == 1 and len(found) == 1 and values[0] in allowed:
            return Outcome("PASS", evidence, f"<Directory /> has {found[0].text}")
        expected = " or ".join(f"'{name} {' '.join(v)}'" for v in allowed)
        return Outcome("FAIL", evidence, f"<Directory /> needs only {expected}")

    return check


def sections_with_access(instance, names, keep=lambda section: True):
    return {
        "sections": [
            {
                "section": section_tag(s),
                "file": s.file,
                "line": s.line,
                "access": [
                    where(d)
                    for d in instance.inside(s)
                    if any(d.is_(n) for n in ACCESS)
                ],
            }
            for s in instance.config.sections
            if any(s.is_(n) for n in names) and keep(s)
        ]
    }


def occurrences(directives):
    return [{"value": d.value, "file": d.file, "line": d.line} for d in directives]


def _not_a_number(directive, value):
    return EvidenceError(
        f"{directive.name} {value!r} at {directive.file}:{directive.line}"
        " is not a number"
    )


def integer(directive, value=None):
    value = directive.value if value is None else value
    try:
        return int(value)
    except ValueError:
        raise _not_a_number(directive, value) from None


_SIZE = re.compile(r"([+-]?[0-9]+)([bkmg]?)", re.IGNORECASE)
_SIZE_MULTIPLIERS = {"": 1, "b": 1, "k": 1024, "m": 1024**2, "g": 1024**3}


def size(directive):
    """A size in bytes, read as httpd 2.4.72+'s ap_size_parameter_parse
    does: an integer with an optional b/k/m/g suffix (1024-based)."""
    match = _SIZE.fullmatch(directive.value)
    if not match:
        raise _not_a_number(directive, directive.value)
    return int(match[1]) * _SIZE_MULTIPLIERS[match[2].lower()]


def bounded(instance, name, default, low, high, parse=integer, required=False):
    """Every occurrence of `name` (default when absent) within low..high.

    `required`: the CIS audit wants the directive set explicitly, so an
    absent one fails whatever its default.

    `high` None is unbounded. Scopes are flattened, so one non-compliant
    occurrence anywhere (e.g. in a vhost) fails.
    """

    def ok(value):
        return low <= value and (high is None or value <= high)

    found = instance.all_directives(name)
    bad = [d for d in found if not ok(parse(d))]
    expected = f"{low} to {high}" if high is not None else f"{low} or more"
    evidence = {name: occurrences(bad or found), "default": default}
    evidence |= {"max": high} if high is not None else {"min": low}
    if bad:
        first = bad[0]
        return Outcome(
            "FAIL",
            evidence,
            f"{name} {first.value} at {first.file}:{first.line}, expected {expected}",
        )
    if not found:
        if not required and ok(default):
            return Outcome("PASS", evidence, f"{name} not set; default {default}")
        return Outcome(
            "FAIL", evidence, f"{name} not set; default {default}, expected {expected}"
        )
    return Outcome("PASS", evidence, f"{name} within {expected}")
