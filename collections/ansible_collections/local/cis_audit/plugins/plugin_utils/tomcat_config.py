"""Tomcat config file formats, and which files collection reads.

Shared by collection (filters, on the control node before evaluation) and
by controls; the controls' readers of a bundle instance live in
`tomcat_controls/_common.py`.
"""

import posixpath
import re

from lxml import etree

from .posix import within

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
# A Host's appBase when it sets none.
DEFAULT_APP_BASE = "webapps"
# An application's own config, relative to its directory (in an appBase, or its docBase).
APP_FILES = {
    "logging": "WEB-INF/classes/logging.properties",
    "context": "META-INF/context.xml",
    "web": "WEB-INF/web.xml",
}
_OWN = "(?:" + "|".join(re.escape(p) for p in APP_FILES.values()) + ")"
# An application's own config relative to its appBase, or to its docBase.
_APP_FILE = re.compile(rf"^[^/]+/{_OWN}$")
_OWN_FILE = re.compile(rf"^{_OWN}$")
# Context descriptors: conf/<engine>/<host>/<app>.xml.
DESCRIPTOR = re.compile(r"^[^/]+/[^/]+/[^/]+\.xml$")
# JULI's FileHandler and AsyncFileHandler (java.util.logging's has no
# `directory`), optionally prefixed: `1catalina.org.apache.juli.FileHandler`.
_JULI_FILE_HANDLER = re.compile(r"(?:^|\.)org\.apache\.juli\.(?:Async)?FileHandler$")
JULI_DEFAULT_DIRECTORY = "${catalina.base}/logs"
ACCESS_LOG_VALVES = (
    "org.apache.catalina.valves.AccessLogValve",
    "org.apache.catalina.valves.ExtendedAccessLogValve",
)
# An AccessLogValve's directory when it sets none; relative to CATALINA_BASE.
ACCESS_LOG_DEFAULT_DIRECTORY = "logs"


def _resolve(path, against, base, home):
    """`path` (`${catalina.*}` expanded) resolved against directory
    `against` unless absolute."""
    return posixpath.normpath(posixpath.join(against, expand(path, base, home)))


def app_bases(root, base, home):
    """{(Engine name, Host name): appBase} of every Host in server.xml
    `root`, relative to CATALINA_BASE unless absolute."""
    return {
        (engine.get("name"), host.get("name")): _resolve(
            host.get("appBase", DEFAULT_APP_BASE), base, base, home
        )
        for engine in root.iter("Engine")
        for host in engine.iter("Host")
    }


def listed_app_bases(app_bases, home):
    """Directories the appBase `find` lists: the Hosts' `app_bases` and,
    for CIS 1.1, CATALINA_HOME's webapps, each once."""
    home_webapps = [posixpath.join(home, DEFAULT_APP_BASE)] if home else []
    return sorted({*app_bases, *home_webapps})


def server_info_overrides(base, home):
    """ServerInfo.properties files that override catalina.jar's, in class
    loader order (catalina.properties common.loader: base/lib, then
    home/lib, each before the jars in it)."""
    return list(
        dict.fromkeys(posixpath.join(d, "lib", SERVER_INFO) for d in (base, home))
    )


def descriptor_paths(base, descriptors):
    """Context descriptors among the `find` results over <CATALINA_BASE>/conf
    (`descriptors`): conf/<engine>/<host>/<app>.xml."""
    conf = posixpath.join(base, "conf")
    return sorted(
        entry["path"]
        for entry in descriptors.get("files", [])
        if DESCRIPTOR.match(posixpath.relpath(entry["path"], conf))
    )


def external_doc_base(descriptor, doc_base, base, home, hosts):
    """docBase `doc_base` of context descriptor `descriptor`, resolved
    against its Host's appBase (`hosts`, as `app_bases` gives), when the
    appBase listings miss it: anywhere but directly in an appBase. None
    otherwise, or when no Host of server.xml reads the descriptor."""
    engine, host, _ = posixpath.relpath(descriptor, posixpath.join(base, "conf")).split(
        "/"
    )
    app_base = hosts.get((engine, host))
    if not doc_base or app_base is None:
        return None
    return _unlisted(_resolve(doc_base, app_base, base, home), hosts)


def _unlisted(path, hosts):
    """docBase `path` unless directly in an appBase of `hosts`, whose
    listing covers it; None then."""
    return None if posixpath.dirname(path) in hosts.values() else path


def server_doc_bases(root, base, home, hosts):
    """(Host name, context path, docBase) of each <Context> of server.xml
    `root` whose docBase, resolved against its Host's appBase (`hosts`, as
    `app_bases` gives), the appBase listings miss (`external_doc_base`)."""
    found = []
    for engine in root.iter("Engine"):
        for host in engine.iter("Host"):
            app_base = hosts[(engine.get("name"), host.get("name"))]
            for context in host.iter("Context"):
                doc_base = context.get("docBase")
                path = doc_base and _resolve(doc_base, app_base, base, home)
                if path and _unlisted(path, hosts):
                    found.append((host.get("name"), context.get("path"), path))
    return found


def config_paths(base, home, app_config, app_bases, doc_bases, environment_files=()):
    """Files to read for one instance besides server.xml and the context
    descriptors: the conf files, the ServerInfo.properties overrides (CIS
    2.1-2.3; usually not found), both bin/setenv.sh and the unit's
    `environment_files` (CIS 9.1, 10.6-10.8), and of
    the `find` results over the appBases and external docBases
    (`app_config`), each application's own logging.properties, context.xml
    and web.xml: <appBase>/<app>/<file> and <docBase>/<file>."""
    conf = posixpath.join(base, "conf")
    paths = {posixpath.join(conf, name) for name in CONF_FILES}
    paths |= set(server_info_overrides(base, home))
    # CIS 10.6-10.8 of a stopped instance: catalina.sh sources one of them.
    paths |= {posixpath.join(d, "bin", "setenv.sh") for d in (base, home)}
    paths |= set(environment_files)
    roots = [(r, _APP_FILE) for r in app_bases] + [(r, _OWN_FILE) for r in doc_bases]
    for entry in app_config.get("files", []):
        if any(
            within(entry["path"], [root])
            and shape.match(posixpath.relpath(entry["path"], root))
            for root, shape in roots
        ):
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


def access_log_valves(root):
    """AccessLogValve elements under context.xml `root`."""
    return [v for v in root.iter("Valve") if v.get("className") in ACCESS_LOG_VALVES]


def access_log_dir(valve, base, home):
    """Directory AccessLogValve `valve` writes to, `${catalina.*}` expanded,
    relative to CATALINA_BASE unless absolute."""
    directory = valve.get("directory", ACCESS_LOG_DEFAULT_DIRECTORY)
    return _resolve(directory, base, base, home)


def access_log_dirs(base, home, contents):
    """Directories of every AccessLogValve in the applications' own
    context.xml among the given contents ({path: text}), each once, in
    order. Malformed files are left out."""
    dirs = []
    for path, text in contents.items():
        if not path.endswith("/" + APP_FILES["context"]):
            continue
        try:
            root = etree.fromstring(text.encode("utf-8"), PARSER)
        except etree.XMLSyntaxError:
            continue
        for valve in access_log_valves(root):
            directory = access_log_dir(valve, base, home)
            if directory not in dirs:
                dirs.append(directory)
    return dirs
