"""Helpers shared by several sections' controls: how they read a bundle
instance (collected files, listings, metadata) and its config."""

import posixpath
from dataclasses import dataclass

from lxml import etree

from ..posix import listing, privilege, within
from ..report import EvidenceError
from ..tomcat_config import APP_FILES, DESCRIPTOR, PARSER, properties


def location(path, element):
    """Evidence locating `element` in config file `path`."""
    return {"file": path, "line": element.sourceline}


def connectors(instance):
    """Every Connector element in server.xml."""
    return list(instance.server_xml.getroot().iter("Connector"))


def connector(element, *attributes):
    """Evidence for one Connector: its line, port and `attributes`."""
    found = {"line": element.sourceline, "port": element.get("port")}
    return found | {name: element.get(name) for name in attributes}


def service_account_of(instance):
    """The instance's service `{user, group}` (`account`); an unknown group
    is ERROR."""
    account = instance.evidence.get("account") or {}
    if not account.get("group"):
        raise EvidenceError(
            f"service group unknown (user {account.get('user')}); set "
            "tomcat_cis_audit_service_group"
        )
    return account


def root_finding(account):
    """Why `account` (`service_account_of`) fails ownership controls: user
    or group root, matched by name; None for a non-root account."""
    user, group = account.get("user"), account.get("group")
    if "root" not in (user, group):
        return None
    return f"runs as {user}:{group}; CIS expects a dedicated non-root service group"


def is_true(value):
    """Tomcat's attribute boolean (Boolean.parseBoolean): `true` in any
    case; absent is false."""
    return (value or "").lower() == "true"


def webapps(instance):
    """Entries of `<CATALINA_HOME>/webapps` and `<CATALINA_BASE>/webapps`
    (`commands.webapps`): a `posix.Listing`."""
    result = instance.evidence.get("commands", {}).get("webapps")
    return listing(result, "webapps listing")


@dataclass(frozen=True)
class Application:
    """One deployed application: the `host` (Host name) that deploys it,
    its `name`, its `location` on disk and its `kind` (`directory` or
    `war`)."""

    host: str | None
    name: str
    location: str
    kind: str

    def file(self, kind):
        """The application's own config file of `kind` (`APP_FILES`)."""
        return posixpath.join(self.location, APP_FILES[kind])


def _webapps_host(instance, appbase):
    """Name of the Host whose appBase is `appbase`; None when none is."""
    base = instance.evidence["catalina_base"]
    for host in instance.server_xml.getroot().iter("Host"):
        found = posixpath.normpath(posixpath.join(base, host.get("appBase", "webapps")))
        if found == appbase:
            return host.get("name")
    return None


def applications(instance):
    """Application directories under <CATALINA_BASE>/webapps, by name,
    from `commands.webapps`: `Application` records; none when that
    directory does not exist."""
    appbase = base_path(instance, "webapps")
    locations = sorted(
        e.path
        for e in webapps(instance).entries
        if e.type == "d" and posixpath.dirname(e.path) == appbase
    )
    if not locations:
        return []
    host = _webapps_host(instance, appbase)
    return [Application(host, posixpath.basename(p), p, "directory") for p in locations]


def base_path(instance, *parts):
    """A path under CATALINA_BASE."""
    return posixpath.join(instance.evidence["catalina_base"], *parts)


def _listed(instance, path):
    """ERROR when collection could not list a directory `path` is in, so a
    file absent from the bundle may still exist (`unlisted`)."""
    for directory, reason in instance.evidence.get("unlisted", {}).items():
        if within(path, [directory]):
            raise EvidenceError(f"{directory}: not listed: {privilege(reason)}")


def exists(instance, path):
    """Whether file `path` exists: collected and not `file not found`.
    ERROR when that cannot be told (`unlisted`)."""
    entry = instance.evidence.get("files", {}).get(path)
    if entry is None:
        _listed(instance, path)
        return False
    return not entry.get("error", "").startswith("file not found")


def collected(instance, path, optional=False):
    """Content of collected file `path`; None when `optional` and the file
    does not exist (absent from the bundle, or not found). Unreadable, or
    absent from a directory collection could not list, is ERROR."""
    entry = instance.evidence.get("files", {}).get(path)
    if entry is None:
        if optional:
            _listed(instance, path)
            return None
        raise EvidenceError(f"{path}: not collected")
    if "content" not in entry:
        reason = entry.get("error", "not collected")
        if optional and reason.startswith("file not found"):
            return None
        raise EvidenceError(f"{path}: {privilege(reason)}")
    return entry["content"]


def xml(instance, path, optional=False):
    """Root element (lxml) of collected XML file `path`; None as for
    `collected`. Malformed is ERROR."""
    content = collected(instance, path, optional)
    if content is None:
        return None
    try:
        return etree.fromstring(content.encode(), PARSER)
    except etree.XMLSyntaxError as exc:
        raise EvidenceError(f"{path}: not well-formed XML: {exc}") from exc


def properties_file(instance, path, optional=False):
    """Collected .properties file `path` as a dict; None as for `collected`."""
    content = collected(instance, path, optional)
    return None if content is None else properties(content)


def descriptors(instance):
    """Collected context descriptors conf/<engine>/<host>/<app>.xml; ERROR
    when collection could not list a directory of conf."""
    conf = base_path(instance, "conf")
    for directory in instance.evidence.get("unlisted", {}):
        if within(directory, [conf]):
            _listed(instance, directory)
    return sorted(
        path
        for path in instance.evidence.get("files", {})
        if path.startswith(conf + "/")
        and DESCRIPTOR.match(posixpath.relpath(path, conf))
    )


def context_files(instance):
    """Every context.xml the instance reads: conf/context.xml, context
    descriptors, and each application's META-INF/context.xml."""
    apps = [a.file("context") for a in applications(instance)]
    return [base_path(instance, "conf", "context.xml"), *descriptors(instance)] + [
        p for p in apps if exists(instance, p)
    ]


def elements(root, name):
    """Elements `name` under `root`, in any namespace (web.xml has one,
    context.xml not)."""
    return [e for e in root.iter(etree.Element) if etree.QName(e).localname == name]


def stat(instance, path):
    """Collected metadata of `path` (`stats`)."""
    found = instance.evidence.get("stats", {}).get(path)
    if found is None:
        raise EvidenceError(f"{path}: not inspected")
    if "error" in found:
        raise EvidenceError(f"{path}: {privilege(found['error'])}")
    return found


def jvm_args(instance):
    """The running JVM's argv; None when not running."""
    return instance.evidence.get("jvm_args")
