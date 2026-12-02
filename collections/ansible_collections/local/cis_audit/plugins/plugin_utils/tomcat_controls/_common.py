"""Helpers shared by several sections' controls."""


def where(instance, element):
    """Evidence locating a server.xml element."""
    return {"file": instance.evidence["path"], "line": element.sourceline}
