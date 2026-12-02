"""Helpers shared by several sections' controls."""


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
