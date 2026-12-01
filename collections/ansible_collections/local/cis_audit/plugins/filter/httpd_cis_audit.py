"""Control-node filters for the httpd_cis_audit role."""

import base64
import binascii
import posixpath
import re

from ansible.module_utils.parsing.convert_bool import boolean
from ansible.utils.unsafe_proxy import wrap_var
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    evaluate,
)

_DEFINE = re.compile(r'-D (?P<name>\w+)="(?P<value>[^"]*)"')
_VERSION = re.compile(r"Server version: Apache/(?P<version>\S+)")


def _command(result):
    return {
        "argv": result.get("cmd"),
        "rc": result.get("rc"),
        "stdout": result.get("stdout", ""),
        "stderr": result.get("stderr", result.get("msg", "")),
    }


def _file(result):
    if "content" not in result:
        return {"error": result.get("msg", "not collected")}
    try:
        return {"content": base64.b64decode(result["content"]).decode("utf-8")}
    except (binascii.Error, UnicodeDecodeError) as exc:
        return {"error": f"undecodable content: {exc}"}


def httpd_instance_evidence(unit, show, binary, version, dump, slurped):
    """One evidence bundle instance (schema v1) from registered task results.

    Wrapped unsafe: config content must never be templated.
    """
    props = dict(line.split("=", 1) for line in show["stdout_lines"] if "=" in line)
    defines = dict(_DEFINE.findall(version["stdout"]))
    config = posixpath.join(
        defines.get("HTTPD_ROOT", "/"), defines.get("SERVER_CONFIG_FILE", "")
    )
    found = _VERSION.search(version["stdout"])
    return wrap_var(
        {
            "name": unit,
            "unit": unit,
            "path": config,
            "binary": binary,
            "running": props.get("ActiveState") == "active",
            "product_version": found["version"] if found else None,
            "commands": {"version": _command(version), "dump_includes": _command(dump)},
            "files": {r["item"]: _file(r) for r in slurped["results"]},
        }
    )


def _coerce_toggles(policy):
    # Extra vars arrive as strings: `-e httpd_cis_audit_section8=false`.
    return {
        key: value if key == "levels" else boolean(value, strict=True)
        for key, value in policy.items()
    }


def httpd_report(bundle, policy, waivers, run):
    """Host report for an evidence bundle; see plugin_utils/httpd_audit.py."""
    return wrap_var(evaluate(bundle, _coerce_toggles(policy), waivers, run))


class FilterModule:
    def filters(self):
        return {
            "httpd_instance_evidence": httpd_instance_evidence,
            "httpd_report": httpd_report,
        }
