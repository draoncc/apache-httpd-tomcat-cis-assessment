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
SERVER_INFO = "org/apache/catalina/util/ServerInfo.properties"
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


def server_info_overrides(base, home):
    """ServerInfo.properties files that override catalina.jar's, in class
    loader order (catalina.properties common.loader: base/lib, then
    home/lib, each before the jars in it)."""
    return list(
        dict.fromkeys(posixpath.join(d, "lib", SERVER_INFO) for d in (base, home))
    )


def config_paths(base, home, app_config, descriptors):
    """Files to read for one instance besides server.xml: the conf files,
    the ServerInfo.properties overrides (CIS 2.1-2.3; usually not found),
    both bin/setenv.sh (CIS 10.6-10.8),
    and of the `find` results over <CATALINA_BASE>/webapps (`app_config`)
    and <CATALINA_BASE>/conf (`descriptors`), each application's own
    logging.properties, context.xml, web.xml and the context descriptors."""
    conf = posixpath.join(base, "conf")
    webapps = posixpath.join(base, "webapps")
    paths = {posixpath.join(conf, name) for name in CONF_FILES}
    paths |= set(server_info_overrides(base, home))
    # CIS 10.6-10.8 of a stopped instance: catalina.sh sources one of them.
    paths |= {posixpath.join(d, "bin", "setenv.sh") for d in (base, home)}
    for root, found, shape in (
        (conf, descriptors, DESCRIPTOR),
        (webapps, app_config, _APP_FILE),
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
