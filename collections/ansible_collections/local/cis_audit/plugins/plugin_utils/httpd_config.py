"""Effective HTTPD configuration from an evidence bundle instance."""

import operator
import re
from dataclasses import dataclass
from functools import cached_property

from .posix import privilege, started
from .redaction import is_secret_name
from .report import EvidenceError

_MODULE = re.compile(r"^\s*(\w+) \((?:static|shared)\)\s*$")
_INCLUDE = re.compile(r"^(?P<indent>\s*)\((?P<line>\*|\d+)\) (?P<path>.+)$")
# Like ap_getword_conf: quotes count only at the start of a word.
_WORD = re.compile(r'"((?:\\.|[^"\\])*)"|\'((?:\\.|[^\'\\])*)\'|(\S+)')
# Conditional containers: they add no scope. `<IfModule>`, `<IfDefine>` and
# `<IfVersion>` are resolved; the rest count as if their condition holds.
_CONDITIONAL = frozenset(
    ("ifdefine", "ifdirective", "iffile", "ifmodule", "ifsection", "ifversion")
)
# Named like a secret, but maps URLs; credentials in them are still found.
_NOT_SECRET = frozenset(("proxypass",))
# `user:password@` in a URL, anywhere in an argument.
_URL_CREDENTIALS = re.compile(r"[a-z][a-z0-9+.-]*://([^\s/?#@:]*:[^\s/?#@]+)@", re.I)
# Source file names of modules not named `mod_<name>.c` (`<IfModule core.c>`).
_SOURCE_FILES = {
    "core_module": "core.c",
    "http_module": "http_core.c",
    "mpm_event_module": "event.c",
    "mpm_prefork_module": "prefork.c",
    "mpm_worker_module": "worker.c",
}


@dataclass(frozen=True)
class Section:
    """A scoping container, e.g. `<Directory />` or `<VirtualHost *:80>`."""

    name: str
    args: tuple[str, ...]
    file: str
    line: int
    scope: tuple["Section", ...] = ()

    def is_(self, name, *args):
        """Case-insensitive name match; `args` also match when given."""
        return self.name.lower() == name.lower() and (not args or self.args == args)


@dataclass(frozen=True)
class Directive:
    name: str
    args: tuple[str, ...]
    file: str
    line: int
    scope: tuple[Section, ...] = ()

    def is_(self, name):
        return self.name.lower() == name.lower()

    @property
    def text(self):
        return " ".join((self.name, *self.args))

    @property
    def value(self):
        """Arguments as written, joined by single spaces."""
        return " ".join(self.args)


@dataclass(frozen=True)
class Config:
    items: tuple[Directive | Section, ...]

    @cached_property
    def directives(self):
        return tuple(i for i in self.items if isinstance(i, Directive))

    @cached_property
    def sections(self):
        return tuple(i for i in self.items if isinstance(i, Section))


def config(instance):
    """Directives and sections httpd applies, in effective order: includes
    spliced in at their line with the scope enclosing the Include, nothing
    under an `<IfModule>`, `<IfDefine>` or `<IfVersion>` whose condition is
    false."""
    roots = _include_forest(command(instance["commands"], "dump_includes"))
    context = _RunContext(instance)
    return Config(
        tuple(i for r in roots for i in _walk(r, instance["files"], (), context))
    )


class _RunContext:
    """What conditional containers are resolved against; each piece of
    evidence is read only when a container needs it."""

    def __init__(self, instance):
        self._commands = instance["commands"]
        self._version = instance.get("product_version")

    @cached_property
    def _modules(self):
        names = loaded_modules(command(self._commands, "modules")["stdout"])
        return frozenset(names) | {_source_file(n) for n in names}

    @cached_property
    def _defines(self):
        return run_config(self._commands).defines

    def holds(self, name, args):
        """Whether a conditional container's content applies; True for
        conditions not resolved here, not parseable, or whose evidence
        (`httpd -M`, `DUMP_RUN_CFG`, `httpd -V`) is missing or unreadable."""
        resolve = {
            "ifmodule": self._module_holds,
            "ifdefine": self._define_holds,
            "ifversion": self._version_holds,
        }.get(name.lower())
        if resolve is None:
            return True
        try:
            return resolve(args)
        except EvidenceError:
            return True

    def _module_holds(self, args):
        return _negatable(args, lambda module: module in self._modules)

    def _define_holds(self, args):
        return _negatable(args, lambda define: define in self._defines)

    def _version_holds(self, args):
        """mod_version: `[[!]op] version`; `=`/`==` compare, or match a
        `/regex/`; `~` matches a regex; `<`, `<=`, `>`, `>=` compare."""
        if len(args) == 1:
            op, wanted = "=", args[0]
        elif len(args) == 2:
            op, wanted = args
        else:
            return True
        negated = op.startswith("!")
        op = op.removeprefix("!")
        if op in ("=", "==") and len(wanted) > 1 and wanted[0] == wanted[-1] == "/":
            op, wanted = "~", wanted[1:-1]
        if op == "~":
            try:
                pattern = re.compile(wanted)
            except re.error:
                return True
            return bool(pattern.search(self._product_version)) != negated
        compare = _VERSION_OPS.get(op)
        if compare is None or not (parsed := _version(wanted)):
            return True
        actual = _version(self._product_version)
        if not actual:
            return True
        return compare(actual, parsed) != negated

    @property
    def _product_version(self):
        if not self._version:
            raise EvidenceError("product version unknown (httpd -V)")
        return self._version


def _negatable(args, holds):
    """`<IfModule>`/`<IfDefine>` condition: one name, `!` negating; True
    when unparseable."""
    if len(args) != 1:
        return True
    negated = args[0].startswith("!")
    name = args[0].removeprefix("!")
    if not name:
        return True
    return holds(name) != negated


_VERSION_OPS = {
    "=": operator.eq,
    "==": operator.eq,
    "<": operator.lt,
    "<=": operator.le,
    ">": operator.gt,
    ">=": operator.ge,
}
_VERSION_NUMBER = re.compile(r"(\d+)(?:\.(\d+)(?:\.(\d+))?)?")


def _version(text):
    """(major, minor, patch) like mod_version reads it, missing parts 0;
    None unless the whole text is `major[.minor[.patch]]`."""
    match = _VERSION_NUMBER.fullmatch(text)
    return match and tuple(int(part or 0) for part in match.groups())


def _source_file(module):
    """Source file name httpd also matches a module by, e.g. `mod_ssl.c`."""
    return _SOURCE_FILES.get(module) or f"mod_{module.removesuffix('_module')}.c"


def secret_values(files):
    """Secrets in every collected file: the arguments of secret-named
    directives and `user:password` of URLs, unparsed config included."""
    found = []
    for collected in files.values():
        for _, name, args, _ in _parse(collected.get("content") or ""):
            if is_secret_name(name) and name.lower() not in _NOT_SECRET:
                found += args
            found += [m for arg in args for m in _URL_CREDENTIALS.findall(arg)]
    return found


def command(commands, key, ok_rcs=(0,)):
    """Collected command `key`; EvidenceError if absent, unrun or rc not in ok_rcs."""
    result = commands.get(key)
    if not result or "stdout" not in result:
        raise EvidenceError(f"Command '{key}' was not collected")
    if started(result).get("rc") not in ok_rcs:
        argv = " ".join(result.get("argv") or [key])
        raise EvidenceError(
            privilege(
                f"{argv} exited {result.get('rc')}: {result.get('stderr', '').strip()}"
            )
        )
    return result


@dataclass(frozen=True)
class RunConfig:
    """Run settings as httpd resolved them (`httpd -t -D DUMP_RUN_CFG`)."""

    server_root: str
    document_root: str | None
    pid_file: str | None
    scoreboard_file: str | None
    user: tuple[str, int] | None  # (name, id)
    group: tuple[str, int] | None
    mutexes: tuple[tuple[str, str, str], ...]  # (name, dir, mechanism)
    defines: frozenset[str] = frozenset()  # names, as `<IfDefine>` sees them


_RUN_PATH = re.compile(
    r'^(?P<key>ServerRoot|Main DocumentRoot|PidFile|ScoreBoardFile): "(?P<path>[^"]*)"'
)
_RUN_ID = re.compile(r'^(?P<key>User|Group): name="(?P<name>[^"]*)" id=(?P<id>-?\d+)')
_RUN_DEFINE = re.compile(r"^Define: (?P<name>[^=\s]+)")
# Defined only to make httpd dump its run settings, not when it runs.
_DUMP_DEFINE = "DUMP_RUN_CFG"
_RUN_MUTEX = re.compile(
    r'^Mutex (?P<name>\S+): dir="(?P<dir>[^"]*)" mechanism=(?P<mechanism>\S+)'
)


def run_config(commands):
    """Parse `httpd -t -D DUMP_RUN_CFG` output (command `run_cfg`)."""
    result = command(commands, "run_cfg")
    paths, ids, mutexes, defines = {}, {}, [], set()
    for text in result["stdout"].splitlines():
        if match := _RUN_PATH.match(text):
            paths[match["key"]] = match["path"].rstrip("/") or "/"
        elif match := _RUN_ID.match(text):
            ids[match["key"]] = (match["name"], int(match["id"]))
        elif match := _RUN_MUTEX.match(text):
            dir_ = match["dir"].rstrip("/") or "/"
            mutexes.append((match["name"], dir_, match["mechanism"]))
        elif match := _RUN_DEFINE.match(text):
            defines.add(match["name"])
    if "ServerRoot" not in paths:
        raise EvidenceError("httpd -t -D DUMP_RUN_CFG listed no ServerRoot")
    return RunConfig(
        server_root=paths["ServerRoot"],
        document_root=paths.get("Main DocumentRoot"),
        pid_file=paths.get("PidFile"),
        scoreboard_file=paths.get("ScoreBoardFile"),
        user=ids.get("User"),
        group=ids.get("Group"),
        mutexes=tuple(mutexes),
        defines=frozenset(defines - {_DUMP_DEFINE}),
    )


def enabled_services(output):
    """Unit names in `systemctl list-unit-files --plain --no-legend` output."""
    return [line.split()[0] for line in output.splitlines() if line.strip()]


def loaded_modules(output):
    """Module names in `httpd -M` output, e.g. `log_config_module`."""
    lines = output.splitlines()
    if not lines or lines[0].strip() != "Loaded Modules:":
        raise EvidenceError("httpd -M output has no 'Loaded Modules:' header")
    return [m[1] for line in lines[1:] if (m := _MODULE.match(line))]


def _include_forest(dump):
    """Top-level include nodes in effective order.

    Usually one root, the main config. `-C`/`-c` command-line includes are
    extra roots: listed before or after it, possibly at child indent, so a
    line number lower than the previous sibling's also starts a new root.
    """
    roots = []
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
        siblings = stack[-1][1]["children"] if stack else []
        if stack and not (siblings and line < siblings[-1]["line"]):
            siblings.append(node)
        else:
            roots.append(node)
            stack.clear()
        stack.append((indent, node))
    if not roots:
        raise EvidenceError("httpd -t -D DUMP_INCLUDES listed no files")
    return roots


def _walk(node, files, scope, context):
    path = node["path"]
    collected = files.get(path)
    if not collected or "content" not in collected:
        reason = (collected or {}).get("error", "not collected")
        raise EvidenceError(f"{path}: {privilege(reason)}")
    children = list(node["children"])
    # (name, line, Section or None when conditional, whether content applies)
    open_ = []

    def current():
        return scope + tuple(s for _, _, s, _ in open_ if s)

    def applies():
        return all(holds for _, _, _, holds in open_)

    for kind, name, args, line in _parse(collected["content"]):
        while children and children[0]["line"] < line:
            child = children.pop(0)
            if applies():
                yield from _walk(child, files, current(), context)
        if kind == "open":
            section, holds = None, applies()
            if holds and name.lower() in _CONDITIONAL:
                holds = context.holds(name, args)
            elif holds:
                section = Section(name, args, path, line, current())
                yield section
            open_.append((name, line, section, holds))
        elif kind == "close":
            if not open_ or open_[-1][0].lower() != name.lower():
                raise EvidenceError(f"{path}:{line}: </{name}> closes no <{name}>")
            open_.pop()
        elif applies():
            yield Directive(name, args, path, line, current())
    if open_:
        name, line, *_ = open_[-1]
        raise EvidenceError(f"{path}:{line}: <{name}> is never closed")
    for child in children:
        yield from _walk(child, files, scope, context)


def _parse(content):
    """(kind, name, args, line) per directive, section open or section close."""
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
        if text.startswith("</"):
            yield "close", text[2:].rstrip(">").strip(), (), start
            continue
        kind = "directive"
        if text.startswith("<"):
            kind, text = "open", text[1:].removesuffix(">")
        words = ["".join(groups) for groups in _WORD.findall(text)]
        if not words:
            continue
        yield kind, words[0], tuple(words[1:]), start
