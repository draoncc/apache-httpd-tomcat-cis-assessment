"""Tomcat config file formats, and which files collection reads.

Shared by collection (filters, on the control node before evaluation) and
by controls; the controls' readers of a bundle instance live in
`tomcat_controls/_common.py`.
"""

import posixpath
import re

from lxml import etree

# Entities and DTDs stay unresolved: config comes from the target.
PARSER = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)

# Read from <CATALINA_BASE>/conf whether or not `find` lists them.
CONF_FILES = (
    "catalina.policy",
    "catalina.properties",
    "context.xml",
    "logging.properties",
    "web.xml",
)
# An application's own config, relative to its directory in webapps.
APP_FILES = {
    "logging": "WEB-INF/classes/logging.properties",
    "context": "META-INF/context.xml",
    "web": "WEB-INF/web.xml",
}
_APP_FILE = re.compile(
    r"^[^/]+/(?:" + "|".join(re.escape(p) for p in APP_FILES.values()) + r")$"
)
# Context descriptors: conf/<engine>/<host>/<app>.xml.
DESCRIPTOR = re.compile(r"^[^/]+/[^/]+/[^/]+\.xml$")
# JULI's FileHandler and AsyncFileHandler (java.util.logging's has no
# `directory`), optionally prefixed: `1catalina.org.apache.juli.FileHandler`.
_JULI_FILE_HANDLER = re.compile(r"(?:^|\.)org\.apache\.juli\.(?:Async)?FileHandler$")
JULI_DEFAULT_DIRECTORY = "${catalina.base}/logs"


def config_paths(base, webapps_found, conf_found):
    """Files to read for one instance: the conf files, context descriptors,
    and each application's own logging.properties, context.xml, web.xml."""
    conf = posixpath.join(base, "conf")
    webapps = posixpath.join(base, "webapps")
    paths = {posixpath.join(conf, name) for name in CONF_FILES}
    for root, found, shape in (
        (conf, conf_found, DESCRIPTOR),
        (webapps, webapps_found, _APP_FILE),
    ):
        for entry in found.get("files", []):
            if shape.match(posixpath.relpath(entry["path"], root)):
                paths.add(entry["path"])
    return sorted(paths)


def properties(text):
    """Java .properties as a dict: comments, continuations, `=`/`:`/space
    separators and backslash escapes; a later key wins, as in Java."""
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
    expanded."""
    return {
        h: expand(props.get(f"{h}.directory", JULI_DEFAULT_DIRECTORY), base, home)
        for h in handlers(props)
        if _JULI_FILE_HANDLER.search(h)
    }


def expand(value, base, home):
    """`value` with `${catalina.base}` and `${catalina.home}` substituted."""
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
