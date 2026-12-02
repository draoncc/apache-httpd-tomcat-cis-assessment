"""Helpers shared by several sections' controls."""

import posixpath

from lxml import etree

from ..posix import listing, privilege
from ..report import EvidenceError

# Entities and DTDs stay unresolved: config comes from the target.
_PARSER = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)


def where(instance, element):
    """Evidence locating a server.xml element."""
    return {"file": instance.evidence["path"], "line": element.sourceline}


def connectors(instance):
    """Every Connector element in server.xml."""
    return list(instance.server_xml.getroot().iter("Connector"))


def connector(element, *attributes):
    """Evidence for one Connector: its line, port and `attributes`."""
    found = {"line": element.sourceline, "port": element.get("port")}
    return found | {name: element.get(name) for name in attributes}


def webapps(instance):
    """Entries of `<CATALINA_HOME>/webapps` and `<CATALINA_BASE>/webapps`
    (`commands.webapps`): a `posix.Listing`."""
    result = instance.evidence.get("commands", {}).get("webapps")
    return listing(result, "webapps listing")


def base_path(instance, *parts):
    """A path under CATALINA_BASE."""
    return posixpath.join(instance.evidence["catalina_base"], *parts)


def config_xml(instance, path, optional=False):
    """Root element of collected XML file `path` (lxml); None when `optional`
    and the file does not exist. Unreadable or malformed is ERROR."""
    collected = instance.evidence["files"].get(path)
    if collected is None:
        raise EvidenceError(f"{path}: not collected")
    if "content" not in collected:
        reason = collected.get("error", "not collected")
        if optional and reason.startswith("file not found"):
            return None
        raise EvidenceError(f"{path}: {privilege(reason)}")
    try:
        return etree.fromstring(collected["content"].encode(), _PARSER)
    except etree.XMLSyntaxError as exc:
        raise EvidenceError(f"{path}: not well-formed XML: {exc}") from exc
