"""CIS section 2: Limit Server Platform Information Leaks."""

import posixpath
import re

from ..posix import privilege
from ..report import Control, EvidenceError, Outcome, manual
from ..tomcat_config import SERVER_INFO, properties, server_info_overrides
from ._common import (
    applications,
    base_path,
    connector,
    connectors,
    is_true,
    unless_inspected,
    xml,
)

# A Server header naming the product, its connector or a version number.
_REVEALING_SERVER = re.compile(r"tomcat|coyote|\d+\.\d+", re.IGNORECASE)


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


# Values as Tomcat's build writes them into catalina.jar.
_STOCK_LOOKING = {
    "server.info": re.compile(r"Apache Tomcat/.*"),
    "server.number": re.compile(r"\d+\.\d+\.\d+\.\d+"),
    "server.built": re.compile(r"[A-Z][a-z]{2} +\d{1,2} \d{4} \d\d:\d\d:\d\d( UTC)?"),
}


def _catalina_jar(instance, key):
    """catalina.jar's `key`, and whether that value is stock rather than
    rewritten in the jar as CIS's remediation does: False when it doesn't
    look like Tomcat's build value; True when it does and server.info is
    stock too; None (unknown) when it does but server.info is rewritten.
    None: the jar wasn't read."""
    jar = instance.evidence.get("server_info")
    if jar is None:
        return None

    def looks_stock(name):
        return _STOCK_LOOKING[name].fullmatch(jar.get(name) or "") is not None

    stock = looks_stock(key) and (looks_stock("server.info") or None)
    return {"stock": stock, key: jar.get(key)}


def _reveals(value, version):
    """Whether `value` names `version`'s major.minor (10.1 of 10.1.34)."""
    major_minor = re.escape(".".join(version.split(".")[:2]))
    return re.search(rf"(?<![\d.]){major_minor}(?!\d)", value) is not None


def _advertised(key, revealing):
    """Check of ServerInfo.properties `key` as Tomcat loads it: FAIL when
    it is catalina.jar's stock value or, when `revealing`, names the
    version."""

    def collect(instance):
        source, properties = _server_info(instance)
        return {
            "source": source,
            key: properties.get(key),
            "catalina_jar": _catalina_jar(instance, key),
            "version": instance.evidence.get("product_version"),
        }

    def judge(evidence):
        value, jar, version = (
            evidence[key],
            evidence["catalina_jar"],
            evidence["version"],
        )
        if value is None:
            return None, f"{key} not set"
        if jar is not None and jar["stock"] and value == jar[key]:
            return "FAIL", f"{key} {value!r} is catalina.jar's stock value"
        if revealing and version and _reveals(value, version):
            return "FAIL", f"{key} {value!r} reveals version {version}"
        if jar is None:
            return None, "catalina.jar not read; stock value unknown"
        if jar["stock"] is None and value == jar[key]:
            return None, (
                f"{key} {value!r} is catalina.jar's; can't tell whether"
                f" catalina.jar's {key} is stock"
            )
        return "PASS", f"{key} {value!r} is altered"

    return manual(f"{key} as Tomcat loads it", collect, judge)


def _x_powered_by(instance):
    offending = [
        connector(c, "xpoweredBy")
        for c in connectors(instance)
        if is_true(c.get("xpoweredBy"))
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


def _error_page_line(instance, path):
    """Line of `path`'s java.lang.Throwable <error-page>; None without one
    (or without the file)."""
    root = xml(instance, path, optional=True)
    page = None if root is None else _throwable_error_page(root)
    return None if page is None else page.sourceline


def _stack_traces(instance):
    """conf/web.xml's error page covers every application; without one,
    CIS asks the same of each application's own WEB-INF/web.xml."""
    path = base_path(instance, "conf", "web.xml")
    page = _throwable_error_page(xml(instance, path))
    evidence = {"file": path, "line": page.sourceline if page is not None else None}
    if page is not None:
        return Outcome("PASS", evidence, "java.lang.Throwable <error-page> is defined")
    deployed = applications(instance)
    apps = [
        {"file": app, "line": _error_page_line(instance, app)}
        for app in _web_xmls(deployed)
    ]
    evidence |= {
        "applications": apps,
        "failing": [a["file"] for a in apps if a["line"] is None],
    }
    if not deployed or evidence["failing"]:
        outcome = Outcome(
            "FAIL",
            evidence,
            "No java.lang.Throwable <error-page> with a <location> in conf/web.xml"
            f" or in {len(evidence['failing'])} application web.xml",
        )
    else:
        outcome = Outcome(
            "PASS",
            evidence,
            "Every application's web.xml defines a java.lang.Throwable <error-page>",
        )
    return unless_inspected(outcome, deployed)


def _denies_trace(root):
    """A security-constraint web-resource-collection for TRACE on /*."""
    return any(
        "/*" in {(p.text or "").strip() for p in c.iterfind("{*}url-pattern")}
        and "TRACE" in {(m.text or "").strip() for m in c.iterfind("{*}http-method")}
        for c in root.iterfind("{*}security-constraint/{*}web-resource-collection")
    )


def _web_xmls(apps):
    """WEB-INF/web.xml of each of the `apps` whose config is read."""
    return [a.file("web") for a in apps if a.inspected]


def _trace(instance):
    allowing = [
        connector(c, "allowTrace")
        for c in connectors(instance)
        if is_true(c.get("allowTrace"))
    ]
    conf = xml(instance, base_path(instance, "conf", "web.xml"))
    # conf/web.xml constraints apply to every application.
    apps = [] if _denies_trace(conf) else applications(instance)
    lacking = []
    for path in _web_xmls(apps):
        root = xml(instance, path, optional=True)
        if root is not None and not _denies_trace(root):
            lacking.append(path)
    evidence = {
        "file": instance.evidence["path"],
        "connectors": allowing,
        "web_xml": lacking,
    }
    if allowing or lacking:
        outcome = Outcome(
            "FAIL",
            evidence,
            f"{len(allowing)} Connector(s) allow TRACE; "
            f"{len(lacking)} web.xml without a TRACE security-constraint on /*",
        )
    else:
        outcome = Outcome(
            "PASS", evidence, "TRACE is off on every Connector and application"
        )
    return unless_inspected(outcome, apps)


def _controls():
    return (
        *(
            Control(
                id=f"2.{n}",
                title=f"Alter the Advertised {key} {kind}",
                level=2,
                automated=False,
                section=2,
                check=_advertised(key, revealing),
            )
            for n, key, kind, revealing in (
                (1, "server.info", "String", True),
                (2, "server.number", "String", True),
                (3, "server.built", "Date", False),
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
