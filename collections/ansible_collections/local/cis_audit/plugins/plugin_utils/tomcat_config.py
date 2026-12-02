"""Tomcat config beside server.xml (CIS sections 7-10): which files to
collect, and how controls read them from an evidence bundle instance."""

import posixpath
import re

from lxml import etree

from .posix import privilege
from .report import EvidenceError

# Read from <CATALINA_BASE>/conf whether or not `find` lists them.
CONF_FILES = (
    "catalina.policy",
    "catalina.properties",
    "context.xml",
    "logging.properties",
    "web.xml",
)
# An application's own config, relative to <CATALINA_BASE>/webapps.
APP_FILES = {
    "logging": "WEB-INF/classes/logging.properties",
    "context": "META-INF/context.xml",
    "web": "WEB-INF/web.xml",
}
_APP_FILE = re.compile(
    r"^[^/]+/(?:" + "|".join(re.escape(p) for p in APP_FILES.values()) + r")$"
)
# Context descriptors: conf/<engine>/<host>/<app>.xml.
_DESCRIPTOR = re.compile(r"^[^/]+/[^/]+/[^/]+\.xml$")
# JULI's FileHandler and AsyncFileHandler (java.util.logging's has no
# `directory`), optionally prefixed: `1catalina.org.apache.juli.FileHandler`.
_JULI_FILE_HANDLER = re.compile(r"(?:^|\.)org\.apache\.juli\.(?:Async)?FileHandler$")
JULI_DEFAULT_DIRECTORY = "${catalina.base}/logs"

# Entities and DTDs stay unresolved: config comes from the target.
_PARSER = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)


def config_paths(base, webapps_found, conf_found):
    """Files to read for one instance: the conf files, context descriptors,
    and each application's own logging.properties, context.xml, web.xml."""
    conf = posixpath.join(base, "conf")
    webapps = posixpath.join(base, "webapps")
    paths = {posixpath.join(conf, name) for name in CONF_FILES}
    for root, found, shape in (
        (conf, conf_found, _DESCRIPTOR),
        (webapps, webapps_found, _APP_FILE),
    ):
        for entry in found.get("files", []):
            if shape.match(posixpath.relpath(entry["path"], root)):
                paths.add(entry["path"])
    return sorted(paths)


def properties(text):
    """Java .properties as a dict: comments, continuations, `=`/`:`/space
    separators and backslash escapes."""
    result = {}
    lines = iter(text.splitlines())
    for line in lines:
        line = line.lstrip()
        if not line or line[0] in "#!":
            continue
        while _continues(line):
            line = line[:-1] + next(lines, "").lstrip()
        key, value = _split(line)
        result[key] = value
    return result


def _continues(line):
    trailing = len(line) - len(line.rstrip("\\"))
    return trailing % 2 == 1


def _split(line):
    key, i = [], 0
    while i < len(line) and line[i] not in "=: \t\f":
        if line[i] == "\\" and i + 1 < len(line):
            i += 1
        key.append(line[i])
        i += 1
    rest = line[i:].lstrip(" \t\f")
    if rest[:1] in ("=", ":"):
        rest = rest[1:].lstrip(" \t\f")
    return "".join(key), re.sub(r"\\(.)", r"\1", rest)


def handlers(props):
    """Handler names listed in `handlers` (comma or space separated)."""
    return [h for h in re.split(r"[,\s]+", props.get("handlers", "")) if h]


def file_handler_dirs(props, base, home):
    """{handler: directory} for each JULI file handler, `${catalina.*}`
    resolved."""
    return {
        h: resolve(props.get(f"{h}.directory", JULI_DEFAULT_DIRECTORY), base, home)
        for h in handlers(props)
        if _JULI_FILE_HANDLER.search(h)
    }


def resolve(value, base, home):
    return value.replace("${catalina.base}", base or "").replace(
        "${catalina.home}", home or ""
    )


def log_dirs(base, home, contents):
    """Directories of every file handler in the given logging.properties
    contents ({path: text}), each once, in order."""
    dirs = []
    for path, text in contents.items():
        if posixpath.basename(path) != "logging.properties":
            continue
        for directory in file_handler_dirs(properties(text), base, home).values():
            if directory not in dirs:
                dirs.append(directory)
    return dirs


# Evaluator side: reading collected files from an instance's evidence.


def conf_path(instance, name):
    return posixpath.join(instance.evidence["catalina_base"], "conf", name)


def collected(instance, path, required=True):
    """Content of a collected file; None when absent and not `required`."""
    entry = instance.evidence.get("files", {}).get(path)
    if entry is None:
        if required:
            raise EvidenceError(f"{path}: not collected")
        return None
    if "content" not in entry:
        raise EvidenceError(f"{path}: {privilege(entry.get('error', 'not read'))}")
    return entry["content"]


def xml(instance, path, required=True):
    """Parsed XML file, or None when absent and not `required`."""
    content = collected(instance, path, required)
    if content is None:
        return None
    try:
        return etree.ElementTree(etree.fromstring(content.encode(), _PARSER))
    except etree.XMLSyntaxError as exc:
        raise EvidenceError(f"{path}: not well-formed XML: {exc}") from exc


def properties_file(instance, path, required=True):
    content = collected(instance, path, required)
    return None if content is None else properties(content)


def webapps(instance):
    """Application directory names under <CATALINA_BASE>/webapps."""
    apps = instance.evidence.get("webapps")
    if apps is None:
        raise EvidenceError(
            f"{instance.evidence.get('catalina_base')}/webapps: not listed"
        )
    return apps


def app_path(instance, app, kind):
    return posixpath.join(
        instance.evidence["catalina_base"], "webapps", app, APP_FILES[kind]
    )


def descriptors(instance):
    """Collected context descriptors conf/<engine>/<host>/<app>.xml."""
    conf = posixpath.join(instance.evidence["catalina_base"], "conf")
    return sorted(
        path
        for path in instance.evidence.get("files", {})
        if path.startswith(conf + "/")
        and _DESCRIPTOR.match(posixpath.relpath(path, conf))
    )


def context_files(instance):
    """Every context.xml the instance reads: conf/context.xml, context
    descriptors, and each application's META-INF/context.xml."""
    apps = [app_path(instance, a, "context") for a in webapps(instance)]
    return [conf_path(instance, "context.xml"), *descriptors(instance)] + [
        p for p in apps if p in instance.evidence.get("files", {})
    ]


def local(element):
    """Element name without namespace (web.xml has one, context.xml not)."""
    return etree.QName(element).localname


def elements(tree, name):
    return [e for e in tree.iter(etree.Element) if local(e) == name]


def is_true(value):
    """Tomcat's attribute boolean: `true` in any case."""
    return (value or "").strip().lower() == "true"


def where(path, element):
    return {"file": path, "line": element.sourceline}


def stat(instance, path):
    found = instance.evidence.get("stats", {}).get(path)
    if found is None:
        raise EvidenceError(f"{path}: not inspected")
    if "error" in found:
        raise EvidenceError(f"{path}: {privilege(found['error'])}")
    return found


def jvm_args(instance):
    return instance.evidence.get("jvm_args")
