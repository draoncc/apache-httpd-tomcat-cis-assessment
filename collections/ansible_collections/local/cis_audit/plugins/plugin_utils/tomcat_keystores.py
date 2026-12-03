"""Key and keystore files server.xml names, known by metadata only.

Collection stats them (owner, group, mode) and never reads them; the
evaluator reports that metadata beside the connector naming the file.
"""

import posixpath
import re
from urllib.parse import urlparse

from lxml import etree

from .tomcat_config import PARSER, expand

# File attributes of Connector (legacy), SSLHostConfig and Certificate.
KEY_FILE_ATTRIBUTES = (
    "keystoreFile",
    "truststoreFile",
    "caCertificateFile",
    "certificateKeystoreFile",
    "certificateFile",
    "certificateKeyFile",
    "certificateChainFile",
    "SSLCertificateFile",
    "SSLCertificateKeyFile",
    "SSLCertificateChainFile",
    "SSLCACertificateFile",
)
_ELEMENTS = ("Connector", "SSLHostConfig", "Certificate")
_URI = re.compile(r"^[A-Za-z][\w+.-]*:")


def local_path(value, base, home):
    """Local path Tomcat loads `value` from (relative: under CATALINA_BASE),
    or None when it is not a local file (a URI, an unknown property)."""
    value = expand(value, base, home)
    if "${" in value:
        return None
    if value.startswith("file:"):
        value = urlparse(value).path
    elif _URI.match(value):
        return None
    if not posixpath.isabs(value):
        if not base:
            return None
        value = posixpath.join(base, value)
    return posixpath.normpath(value)


def key_files(element):
    """(attribute, value) of every key file `element` names."""
    return [(a, element.get(a)) for a in KEY_FILE_ATTRIBUTES if element.get(a)]


def paths(server_xml, base, home):
    """Sorted local paths of every key file in `server_xml` (text); empty
    when it does not parse."""
    try:
        root = etree.fromstring(server_xml.encode(), PARSER)
    except etree.XMLSyntaxError:
        return []
    found = {
        local_path(value, base, home)
        for element in root.iter(*_ELEMENTS)
        for _, value in key_files(element)
    }
    return sorted(found - {None})
