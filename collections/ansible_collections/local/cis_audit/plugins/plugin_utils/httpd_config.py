"""Effective HTTPD configuration from an evidence bundle instance."""

import re
from dataclasses import dataclass

from .report import EvidenceError

_MODULE = re.compile(r"^\s*(\w+) \((?:static|shared)\)\s*$")
_INCLUDE = re.compile(r"^(?P<indent>\s*)\((?P<line>\*|\d+)\) (?P<path>.+)$")
# Like ap_getword_conf: quotes count only at the start of a word.
_WORD = re.compile(r'"((?:\\.|[^"\\])*)"|\'((?:\\.|[^\'\\])*)\'|(\S+)')


@dataclass(frozen=True)
class Directive:
    name: str
    args: tuple[str, ...]
    file: str
    line: int

    @property
    def value(self):
        """Arguments as written, joined by single spaces."""
        return " ".join(self.args)


def directives(instance):
    """Directives in effective order, includes spliced in at their line."""
    root = _include_tree(instance["commands"].get("dump_includes"))
    return list(_walk(root, instance["files"]))


def command(commands, key, ok_rcs=(0,)):
    """Collected command `key`; EvidenceError if absent, unrun or rc not in ok_rcs."""
    result = commands.get(key)
    if not result or "stdout" not in result:
        raise EvidenceError(f"Command '{key}' was not collected")
    if result.get("rc") not in ok_rcs:
        argv = " ".join(result.get("argv") or [key])
        raise EvidenceError(
            f"{argv} exited {result.get('rc')}: {result.get('stderr', '').strip()}"
        )
    return result


def enabled_services(output):
    """Unit names in `systemctl list-unit-files --plain --no-legend` output."""
    return [line.split()[0] for line in output.splitlines() if line.strip()]


def loaded_modules(output):
    """Module names in `httpd -M` output, e.g. `log_config_module`."""
    lines = output.splitlines()
    if not lines or lines[0].strip() != "Loaded Modules:":
        raise EvidenceError("httpd -M output has no 'Loaded Modules:' header")
    return [m[1] for line in lines[1:] if (m := _MODULE.match(line))]


def _include_tree(dump):
    if not dump:
        raise EvidenceError("httpd -t -D DUMP_INCLUDES was not collected")
    if dump.get("rc") != 0:
        raise EvidenceError(
            f"httpd -t -D DUMP_INCLUDES exited {dump.get('rc')}: "
            f"{dump.get('stderr', '').strip()}"
        )
    root = None
    stack = []  # (indent, node)
    for text in dump["stdout"].splitlines():
        match = _INCLUDE.match(text)
        if not match:
            continue
        indent = len(match["indent"])
        line = 0 if match["line"] == "*" else int(match["line"])
        node = {"path": match["path"].strip(), "line": line, "children": []}
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if stack:
            stack[-1][1]["children"].append(node)
        else:
            root = node
        stack.append((indent, node))
    if root is None:
        raise EvidenceError("httpd -t -D DUMP_INCLUDES listed no files")
    return root


def _walk(node, files):
    collected = files.get(node["path"])
    if not collected or "content" not in collected:
        reason = (collected or {}).get("error", "not collected")
        raise EvidenceError(f"{node['path']}: {reason}")
    children = list(node["children"])
    for directive in _parse(collected["content"], node["path"]):
        while children and children[0]["line"] < directive.line:
            yield from _walk(children.pop(0), files)
        yield directive
    for child in children:
        yield from _walk(child, files)


def _parse(content, path):
    # Container blocks (<IfModule> etc.) are flattened, conditions ignored.
    pending, start = "", 0
    for number, raw in enumerate(content.splitlines(), 1):
        if not pending:
            start = number
        if raw.endswith("\\"):
            pending += raw[:-1]
            continue
        text, pending = (pending + raw).strip(), ""
        if not text or text.startswith("#"):
            continue
        words = ["".join(groups) for groups in _WORD.findall(text)]
        yield Directive(words[0], tuple(words[1:]), path, start)
