"""Helpers shared by several sections' controls: how they read a bundle
instance (collected files, listings, metadata) and its config."""

import posixpath
from dataclasses import dataclass

from lxml import etree

from ..posix import listing, privilege, within
from ..report import EvidenceError, Outcome
from ..tomcat_config import (
    APP_FILES,
    DEFAULT_APP_BASE,
    DESCRIPTOR,
    PARSER,
    app_bases,
    external_doc_base,
    properties,
    server_doc_bases,
)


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


@dataclass(frozen=True)
class Application:
    """One deployed application: the `host` (Host name) that deploys it,
    its `name`, its `location` on disk, its `kind` (`directory` or `war`)
    and the context `descriptor` that defines it, if any."""

    host: str | None
    name: str
    location: str
    kind: str
    descriptor: str | None = None

    @property
    def inspected(self):
        """Whether its own config is read: a WAR's contents never are."""
        return self.kind == "directory"

    def file(self, kind):
        """The application's own config file of `kind` (`APP_FILES`); only
        for an `inspected` one."""
        return posixpath.join(self.location, APP_FILES[kind])

    def report(self):
        return {
            "host": self.host,
            "name": self.name,
            "location": self.location,
            "kind": self.kind,
        }


def _hosts(instance):
    """{(Engine name, Host name): appBase} of server.xml."""
    evidence = instance.evidence
    return app_bases(
        instance.server_xml.getroot(),
        evidence["catalina_base"],
        evidence["catalina_home"],
    )


def _kind(entry):
    """`directory`, `war`, or None for a listed entry that is neither."""
    if entry.type == "d":
        return "directory"
    if entry.type == "f" and entry.path.endswith(".war"):
        return "war"
    return None


def _app_base_entries(instance):
    """Entries of the appBase listing (`commands.app_bases`)."""
    return listing(
        instance.evidence.get("commands", {}).get("app_bases"), "appBase listing"
    ).entries


def catalina_home_webapps(instance):
    """Locations of the directories and WARs in CATALINA_HOME/webapps,
    deployed by a Host or not (`commands.app_bases`)."""
    webapps = posixpath.join(instance.evidence["catalina_home"], DEFAULT_APP_BASE)
    return [
        e.path
        for e in _app_base_entries(instance)
        if posixpath.dirname(e.path) == webapps and _kind(e)
    ]


def _in_app_bases(instance, hosts):
    """Applications in each Host's appBase (`commands.app_bases`): its
    directories, and its WARs not unpacked beside them; each with the
    context descriptor conf/<engine>/<host>/<name>.xml when there is one."""
    entries = _app_base_entries(instance)
    own = set(descriptors(instance))
    found = []
    for (engine, host), app_base in hosts.items():
        here = {
            e.path: _kind(e) for e in entries if posixpath.dirname(e.path) == app_base
        }
        for path, kind in sorted(here.items()):
            name = posixpath.basename(path).removesuffix(".war")
            unpacked = kind == "war" and here.get(path[: -len(".war")]) == "directory"
            if kind and not unpacked:
                descriptor = base_path(instance, "conf", engine, host, f"{name}.xml")
                descriptor = descriptor if descriptor in own else None
                found.append(Application(host, name, path, kind, descriptor))
    return found


def context_name(context_path):
    """Application a server.xml <Context path> names (Tomcat's base name:
    "" is ROOT, "/a/b" is a#b)."""
    return (context_path or "").strip("/").replace("/", "#") or "ROOT"


def _at_doc_bases(instance, hosts):
    """Applications whose docBase, of a context descriptor or of a
    server.xml <Context>, is not directly in an appBase
    (`external_doc_base`, `commands.doc_bases`); a missing docBase deploys
    nothing."""
    evidence = instance.evidence
    base, home = evidence["catalina_base"], evidence["catalina_home"]
    external = []  # (host, name, docBase, descriptor)
    for path in descriptors(instance):
        doc_base = external_doc_base(
            path, xml(instance, path).get("docBase"), base, home, hosts
        )
        if doc_base is not None:
            host = posixpath.basename(posixpath.dirname(path))
            name = posixpath.basename(path).removesuffix(".xml")
            external.append((host, name, doc_base, path))
    root = instance.server_xml.getroot()
    external += [
        (host, context_name(path), doc_base, None)
        for host, path, doc_base in server_doc_bases(root, base, home, hosts)
    ]
    if not external:
        return []
    listed = listing(evidence.get("commands", {}).get("doc_bases"), "docBase listing")
    kinds = {e.path: _kind(e) for e in listed.entries}
    return [
        Application(host, name, doc_base, kinds[doc_base], descriptor)
        for host, name, doc_base, descriptor in external
        if kinds.get(doc_base)
    ]


def applications(instance):
    """Every application the instance deploys, as `Application` records:
    the directories and WARs in each Host's appBase, and each docBase of a
    context descriptor or server.xml <Context> not directly in one. ERROR
    when a listing is missing or unreadable."""
    hosts = _hosts(instance)
    if not hosts:
        return []
    return _in_app_bases(instance, hosts) + _at_doc_bases(instance, hosts)


def not_inspected(apps):
    """Locations of the `apps` whose own config is never read (WARs)."""
    return [a.location for a in apps if not a.inspected]


def unless_inspected(outcome, apps):
    """`outcome` of a control judging the `apps`' own config, with the WARs
    among them (`not_inspected`) in its evidence. With any, PASS becomes
    MANUAL: the tool never read their config."""
    skipped = not_inspected(apps)
    if not skipped:
        return outcome
    evidence = (outcome.evidence or {}) | {"not_inspected": skipped}
    if outcome.status != "PASS":
        return Outcome(outcome.status, evidence, outcome.message, outcome.verdict)
    return Outcome(
        "MANUAL",
        evidence,
        f"{outcome.message}; check the config of {len(skipped)} WAR(s) never inspected",
    )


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


@dataclass(frozen=True, eq=False)
class ContextSource:
    """One <Context> Tomcat reads, in file `path`: a server.xml <Context>
    (its `element`) or a context file's root. It configures the application
    `name` of Host `host`, or every one when `shared` (conf/context.xml);
    neither for a descriptor of no application found."""

    path: str
    host: str | None = None
    name: str | None = None
    shared: bool = False
    element: object = None

    def configures(self, app):
        """Whether it applies to `Application` `app`."""
        return self.shared or (self.host, self.name) == (app.host, app.name)

    def root(self, instance, optional=False):
        """The <Context> element; for a file, None as `xml` gives."""
        if self.element is not None:
            return self.element
        return xml(instance, self.path, optional)


def context_sources(instance):
    """Every <Context> the instance reads (`ContextSource`): server.xml's,
    conf/context.xml (every application's), each context descriptor (the
    application it defines, if found), and each application's own
    META-INF/context.xml that exists (never a WAR's)."""
    server = instance.evidence["path"]
    sources = [
        ContextSource(server, host.get("name"), context_name(c.get("path")), element=c)
        for host in instance.server_xml.getroot().iter("Host")
        for c in host.iter("Context")
    ]
    sources.append(
        ContextSource(base_path(instance, "conf", "context.xml"), shared=True)
    )
    apps = applications(instance)
    defined = {a.descriptor: a for a in apps if a.descriptor}
    for path in descriptors(instance):
        app = defined.get(path)
        sources.append(ContextSource(path, app and app.host, app and app.name))
    sources += [
        ContextSource(a.file("context"), a.host, a.name)
        for a in apps
        if a.inspected and exists(instance, a.file("context"))
    ]
    return sources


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


def _uncommented(text):
    """`text` without its comment lines (shell, systemd EnvironmentFile)."""
    lines = text.splitlines()
    return "\n".join(ln for ln in lines if not ln.lstrip().startswith(("#", ";")))


def _setenv(instance):
    """(path, text) of the setenv.sh catalina.sh sources: CATALINA_BASE's,
    else CATALINA_HOME's; text None when unreadable; None when neither
    exists."""
    evidence = instance.evidence
    for root in dict.fromkeys((evidence["catalina_base"], evidence["catalina_home"])):
        path = posixpath.join(root, "bin", "setenv.sh")
        try:
            text = collected(instance, path, optional=True)
        except EvidenceError:
            return path, None
        if text is not None:
            return path, _uncommented(text)
    return None


def _environment_file(instance, path):
    """(path, text) of a unit's EnvironmentFile; text None when not read
    (unreadable, or not collected); None when it does not exist."""
    entry = instance.evidence.get("files", {}).get(path)
    if entry is None:
        return path, None
    if "content" in entry:
        return path, _uncommented(entry["content"])
    if entry.get("error", "").startswith("file not found"):
        return None
    return path, None


def startup_sources(instance):
    """(source, text) of the startup configuration a stopped instance would
    start with, a later one winning: its unit's Environment, then its
    EnvironmentFiles, setenv.sh, its unit's ExecStart. Text None: the
    source exists but was not read."""
    startup = instance.evidence.get("startup") or {}
    sources = []
    if environment := startup.get("environment"):
        sources.append(("unit Environment", " ".join(environment.values())))
    for path in startup.get("environment_files") or []:
        if found := _environment_file(instance, path):
            sources.append(found)
    if setenv := _setenv(instance):
        sources.append(setenv)
    if argv := startup.get("exec"):
        sources.append(("unit ExecStart", " ".join(argv)))
    return sources
