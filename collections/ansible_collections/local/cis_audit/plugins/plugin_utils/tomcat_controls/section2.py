"""CIS section 2: Limit Server Platform Information Leaks."""

import posixpath
import re

from ..posix import privilege
from ..report import Control, EvidenceError, Outcome
from ._common import base_path, config_xml, connector, connectors, webapps

# A Server header naming the product, its connector or a version number.
_REVEALING_SERVER = re.compile(r"tomcat|coyote|\d+\.\d+", re.IGNORECASE)


SERVER_INFO = "org/apache/catalina/util/ServerInfo.properties"


def server_info_overrides(base, home):
    """ServerInfo.properties files that override catalina.jar's, in class
    loader order (catalina.properties common.loader: base/lib, then
    home/lib, each before the jars in it)."""
    return list(
        dict.fromkeys(posixpath.join(d, "lib", SERVER_INFO) for d in (base, home))
    )


def properties(content):
    """key=value (or key: value) pairs of a Java .properties file."""
    found = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line[0] in "#!":
            continue
        key, _, value = line.replace(":", "=", 1).partition("=")
        found.setdefault(key.strip(), value.strip())
    return found


def _server_info(instance):
    """(source, properties) of the ServerInfo.properties Tomcat loads."""
    evidence = instance.evidence
    for path in server_info_overrides(
        evidence["catalina_base"], evidence["catalina_home"]
    ):
        collected = evidence["files"].get(path)
        if collected is None:
            raise EvidenceError(f"{path}: not collected")
        if "content" in collected:
            return path, properties(collected["content"])
        if not collected.get("error", "").startswith("file not found"):
            raise EvidenceError(f"{path}: {privilege(collected.get('error', ''))}")
    jar = posixpath.join(evidence["catalina_home"], "lib", "catalina.jar")
    if evidence.get("server_info") is None:
        raise EvidenceError(f"{jar}: {SERVER_INFO} not read")
    return jar, evidence["server_info"]


def _advertised(key):
    def check(instance):
        source, properties = _server_info(instance)
        evidence = {"source": source, key: properties.get(key)}
        return Outcome(
            "MANUAL",
            evidence,
            f"{key} is {properties.get(key)!r}; confirm it is altered",
        )

    return check


def _is_true(value):
    # Tomcat sets boolean attributes with Boolean.parseBoolean.
    return (value or "").lower() == "true"


def _x_powered_by(instance):
    offending = [
        connector(c, "xpoweredBy")
        for c in connectors(instance)
        if _is_true(c.get("xpoweredBy"))
    ]
    evidence = {"file": instance.evidence["path"], "connectors": offending}
    if offending:
        return Outcome(
            "FAIL", evidence, f"{len(offending)} Connector(s) set xpoweredBy true"
        )
    return Outcome("PASS", evidence, "No Connector sets xpoweredBy true")


def _server_header(instance):
    offending = [
        connector(c, "server")
        for c in connectors(instance)
        if not (c.get("server") or "").strip()
        or _REVEALING_SERVER.search(c.get("server"))
    ]
    evidence = {"file": instance.evidence["path"], "connectors": offending}
    if offending:
        return Outcome(
            "FAIL",
            evidence,
            f"{len(offending)} Connector(s) send the default or a revealing "
            "Server header",
        )
    return Outcome("PASS", evidence, "Every Connector sets a neutral Server header")


def _text(element, tag):
    """Stripped text of `element`'s child `tag` in any namespace."""
    return (element.findtext(f"{{*}}{tag}") or "").strip()


def _throwable_error_page(root):
    return next(
        (
            page
            for page in root.iterfind("{*}error-page")
            if _text(page, "exception-type") == "java.lang.Throwable"
            and _text(page, "location")
        ),
        None,
    )


def _stack_traces(instance):
    path = base_path(instance, "conf", "web.xml")
    page = _throwable_error_page(config_xml(instance, path))
    evidence = {"file": path, "line": page.sourceline if page is not None else None}
    if page is None:
        return Outcome(
            "FAIL", evidence, "No java.lang.Throwable <error-page> with a <location>"
        )
    return Outcome("PASS", evidence, "java.lang.Throwable <error-page> is defined")


def _denies_trace(root):
    """A security-constraint web-resource-collection for TRACE on /*."""
    return any(
        "/*" in {(p.text or "").strip() for p in c.iterfind("{*}url-pattern")}
        and "TRACE" in {(m.text or "").strip() for m in c.iterfind("{*}http-method")}
        for c in root.iterfind("{*}security-constraint/{*}web-resource-collection")
    )


def _application_web_xmls(instance):
    """WEB-INF/web.xml of each application directory in CATALINA_BASE/webapps."""
    appbase = base_path(instance, "webapps")
    return [
        posixpath.join(e.path, "WEB-INF", "web.xml")
        for e in webapps(instance).entries
        if e.type == "d" and posixpath.dirname(e.path) == appbase
    ]


def _trace(instance):
    allowing = [
        connector(c, "allowTrace")
        for c in connectors(instance)
        if _is_true(c.get("allowTrace"))
    ]
    conf = config_xml(instance, base_path(instance, "conf", "web.xml"))
    lacking = []
    for path in _application_web_xmls(instance):
        root = config_xml(instance, path, optional=True)
        if root is not None and not _denies_trace(root):
            lacking.append(path)
    # conf/web.xml constraints apply to every application.
    if _denies_trace(conf):
        lacking = []
    evidence = {
        "file": instance.evidence["path"],
        "connectors": allowing,
        "web_xml": lacking,
    }
    if allowing or lacking:
        return Outcome(
            "FAIL",
            evidence,
            f"{len(allowing)} Connector(s) allow TRACE; "
            f"{len(lacking)} web.xml without a TRACE security-constraint on /*",
        )
    return Outcome("PASS", evidence, "TRACE is off on every Connector and application")


def _controls():
    return (
        *(
            Control(
                id=f"2.{n}",
                title=f"Alter the Advertised {key} {kind}",
                level=2,
                automated=False,
                section=2,
                check=_advertised(key),
            )
            for n, key, kind in (
                (1, "server.info", "String"),
                (2, "server.number", "String"),
                (3, "server.built", "Date"),
            )
        ),
        Control(
            id="2.4",
            title="Disable X-Powered-By HTTP Header and Rename the Server Value "
            "for all Connectors",
            level=2,
            automated=True,
            section=2,
            check=_x_powered_by,
        ),
        Control(
            id="2.5",
            title="Disable client facing Stack Traces",
            level=1,
            automated=True,
            section=2,
            check=_stack_traces,
        ),
        Control(
            id="2.6",
            title="Turn off TRACE",
            level=1,
            automated=True,
            section=2,
            check=_trace,
        ),
        Control(
            id="2.7",
            title="Ensure Sever Header is Modified To Prevent Information Disclosure",
            level=2,
            automated=True,
            section=2,
            check=_server_header,
        ),
    )


TOMCAT_9 = _controls()
TOMCAT_10_1 = _controls()
