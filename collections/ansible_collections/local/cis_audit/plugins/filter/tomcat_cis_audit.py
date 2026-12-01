"""Control-node filters for the tomcat_cis_audit role."""

import base64
import binascii
import io
import posixpath
import re
import shlex
import zipfile

from ansible.utils.unsafe_proxy import wrap_var
from ansible_collections.local.cis_audit.plugins.plugin_utils.policy import (
    coerce_policy,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)

_MANIFEST = "META-INF/MANIFEST.MF"
_MANIFEST_VERSION = re.compile(
    r"^Implementation-Version: (?P<version>[\d.]+)\r?$", re.M
)
_SERVER_INFO = "org/apache/catalina/util/ServerInfo.properties"
_SERVER_INFO_VERSION = re.compile(
    r"^server\.info=Apache Tomcat/(?P<version>[\d.]+)", re.M
)


def _unit_properties(show):
    return dict(line.split("=", 1) for line in show["stdout_lines"] if "=" in line)


def _decoded(result):
    """Slurped bytes, or None when the file was not read."""
    if "content" not in result:
        return None
    try:
        return base64.b64decode(result["content"])
    except binascii.Error:
        return None


def tomcat_catalina_paths(show, cmdline):
    """CATALINA_BASE / CATALINA_HOME of a unit: from the running process's
    -Dcatalina.base / -Dcatalina.home, else from the unit's Environment.
    """
    found = {}
    args = _decoded(cmdline)
    for arg in (args or b"").decode("utf-8", "replace").split("\0"):
        for key in ("base", "home"):
            if arg.startswith(f"-Dcatalina.{key}="):
                found.setdefault(key, arg.split("=", 1)[1])
    environment = _unit_properties(show).get("Environment", "")
    env = dict(item.split("=", 1) for item in shlex.split(environment) if "=" in item)
    base = found.get("base") or env.get("CATALINA_BASE")
    home = found.get("home") or env.get("CATALINA_HOME") or base
    # A home without a base: Tomcat defaults CATALINA_BASE to CATALINA_HOME.
    return wrap_var({"base": base or home, "home": home})


def _file(result):
    if "content" not in result:
        return {"error": result.get("msg", "not collected")}
    try:
        return {"content": base64.b64decode(result["content"]).decode("utf-8")}
    except (binascii.Error, UnicodeDecodeError) as exc:
        return {"error": f"undecodable content: {exc}"}


def _jar_entry(jar, name):
    try:
        return jar.read(name).decode("utf-8", "replace")
    except KeyError:
        return ""


def _product_version(catalina_jar):
    """Version of catalina.jar: its manifest's Implementation-Version, else
    server.info. CIS 2.1-2.3 remediation rewrites ServerInfo.properties in
    the jar, so server.info alone would hide the version on hardened hosts.
    """
    data = _decoded(catalina_jar)
    if data is None:
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as jar:
            manifest = _jar_entry(jar, _MANIFEST)
            info = _jar_entry(jar, _SERVER_INFO)
    except zipfile.BadZipFile:
        return None
    found = _MANIFEST_VERSION.search(manifest) or _SERVER_INFO_VERSION.search(info)
    return found["version"] if found else None


def tomcat_instance_evidence(unit, show, paths, server_xml, catalina_jar):
    """One evidence bundle instance (schema v1) from registered task results.

    Wrapped unsafe: config content must never be templated.
    """
    base = paths["base"]
    path = posixpath.join(base, "conf", "server.xml") if base else None
    return wrap_var(
        {
            "name": unit,
            "unit": unit,
            "path": path,
            "catalina_base": base,
            "catalina_home": paths["home"],
            "running": _unit_properties(show).get("ActiveState") == "active",
            "product_version": _product_version(catalina_jar),
            "files": {path: _file(server_xml)} if path else {},
        }
    )


def tomcat_report(bundle, policy, waivers, run):
    """Host report for an evidence bundle; see plugin_utils/tomcat_audit.py."""
    return wrap_var(evaluate(bundle, coerce_policy(policy), waivers, run))


class FilterModule:
    def filters(self):
        return {
            "tomcat_catalina_paths": tomcat_catalina_paths,
            "tomcat_instance_evidence": tomcat_instance_evidence,
            "tomcat_report": tomcat_report,
        }
