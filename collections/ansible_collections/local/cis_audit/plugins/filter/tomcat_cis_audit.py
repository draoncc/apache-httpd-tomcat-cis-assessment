"""Control-node filters for the tomcat_cis_audit role."""

import base64
import binascii
import io
import posixpath
import re
import zipfile

from ansible.utils.unsafe_proxy import wrap_var
from ansible_collections.local.cis_audit.plugins.plugin_utils import (
    tomcat_config,
    tomcat_discovery,
    tomcat_keystores,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.policy import (
    coerce_policy,
    policy_var_names,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.posix import (
    command_record as _command,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_config import (
    PARSER,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_controls import (
    POLICY_DEFAULTS,
    section4,
)
from lxml import etree

_MANIFEST = "META-INF/MANIFEST.MF"
_MANIFEST_VERSION = re.compile(
    r"^Implementation-Version: (?P<version>[\d.]+)\r?$", re.M
)
_SERVER_INFO = "org/apache/catalina/util/ServerInfo.properties"
_SERVER_INFO_VERSION = re.compile(
    r"^server\.info=Apache Tomcat/(?P<version>[\d.]+)", re.M
)


def _decoded(result):
    """Slurped bytes, or None when the file was not read."""
    if "content" not in result:
        return None
    try:
        return base64.b64decode(result["content"])
    except binascii.Error:
        return None


def tomcat_candidates(show, ps):
    """Discovered instances; see plugin_utils/tomcat_discovery.py."""
    return wrap_var(tomcat_discovery.candidates(show, ps))


def tomcat_catalina_paths(candidate, cmdline):
    """CATALINA_BASE / CATALINA_HOME; see plugin_utils/tomcat_discovery.py."""
    args = _decoded(cmdline)
    argv = args.decode("utf-8", "replace").split("\0") if args else None
    return wrap_var(tomcat_discovery.catalina_paths(candidate, argv))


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


def _jar_entries(catalina_jar):
    """(manifest, ServerInfo.properties) text of catalina.jar, or None."""
    data = _decoded(catalina_jar)
    if data is None:
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as jar:
            return _jar_entry(jar, _MANIFEST), _jar_entry(jar, _SERVER_INFO)
    except zipfile.BadZipFile:
        return None


def _product_version(entries):
    """Version of catalina.jar: its manifest's Implementation-Version, else
    server.info. CIS 2.1-2.3 remediation rewrites ServerInfo.properties in
    the jar, so server.info alone would hide the version on hardened hosts.
    """
    if entries is None:
        return None
    manifest, info = entries
    found = _MANIFEST_VERSION.search(manifest) or _SERVER_INFO_VERSION.search(info)
    return found["version"] if found else None


def tomcat_instance_evidence(
    candidate, paths, server_xml, catalina_jar, files=(), commands=None
):
    """One evidence bundle instance (schema v2) from registered task results.

    `files`: slurp loop results keyed by their `item` (the path);
    `commands`: command results by key. Skipped ones are left out.
    Wrapped unsafe: config content must never be templated.
    """
    base = paths["base"]
    path = posixpath.join(base, "conf", "server.xml") if base else None
    entries = _jar_entries(catalina_jar)
    collected = {r["item"]: _file(r) for r in files if not r.get("skipped")}
    return wrap_var(
        {
            "name": tomcat_discovery.instance_name(candidate, base),
            "unit": candidate["unit"],
            "path": path,
            "catalina_base": base,
            "catalina_home": paths["home"],
            "running": candidate["running"],
            # What a stopped unit would start with (CIS 9.1, 10.6-10.8).
            "startup": {
                "exec": candidate["exec"],
                "environment": candidate["options"],
                "environment_files": candidate["environment_files"],
            }
            if candidate["unit"]
            else None,
            "product_version": _product_version(entries),
            "server_info": tomcat_config.properties(entries[1]) if entries else None,
            "files": ({path: _file(server_xml)} if path else {}) | collected,
            "commands": {
                key: _command(result)
                for key, result in (commands or {}).items()
                if not result.get("skipped")
            },
        }
    )


def tomcat_keystore_paths(server_xml, paths):
    """Key and keystore files server.xml names, to stat (never read); see
    plugin_utils/tomcat_keystores.py."""
    data = _decoded(server_xml)
    if data is None:
        return []
    text = data.decode("utf-8", "replace")
    return tomcat_keystores.paths(text, paths["base"], paths["home"])


def _stat(result):
    """Bundle metadata of one `ansible.builtin.stat` loop result."""
    if result.get("failed") or "stat" not in result:
        return {"error": result.get("msg", "not inspected")}
    found = result["stat"]
    if not found.get("exists"):
        return {"exists": False}
    return {
        "exists": True,
        "isdir": found.get("isdir"),
        "owner": found.get("pw_name"),
        "group": found.get("gr_name"),
        "mode": found.get("mode"),
    }


def tomcat_keystore_metadata(stats):
    """Metadata of each stat'ed key file, by path."""
    return {result["item"]: _stat(result) for result in stats.get("results", [])}


def _xml_root(result):
    """Root element of a slurped XML file; None when unread or malformed."""
    data = _decoded(result)
    if data is None:
        return None
    try:
        return etree.fromstring(data, PARSER)
    except etree.XMLSyntaxError:
        return None


def _app_bases(server_xml, paths):
    root = _xml_root(server_xml)
    if root is None or paths["base"] is None:
        return {}
    return tomcat_config.app_bases(root, paths["base"], paths["home"])


def tomcat_app_bases(server_xml, paths):
    """Every Host's appBase, each once; none when server.xml is unreadable."""
    return wrap_var(sorted(set(_app_bases(server_xml, paths).values())))


def tomcat_listed_app_bases(paths, app_bases):
    """Directories the appBase `find` lists; see plugin_utils/tomcat_config.py
    `listed_app_bases`."""
    return wrap_var(tomcat_config.listed_app_bases(app_bases, paths["home"]))


def tomcat_descriptor_paths(paths, descriptors):
    """Context descriptors to read; see plugin_utils/tomcat_config.py
    `descriptor_paths`."""
    if paths["base"] is None:
        return []
    return tomcat_config.descriptor_paths(paths["base"], descriptors)


def tomcat_doc_bases(paths, server_xml, descriptors):
    """docBases of server.xml's <Context> elements and of the slurped context
    descriptors (`descriptors`) the appBase listings miss, each once; see
    plugin_utils/tomcat_config.py `external_doc_base`. Unreadable
    descriptors are left out."""
    hosts = _app_bases(server_xml, paths)
    found = set()
    if hosts:
        found |= {
            doc_base
            for _, _, doc_base in tomcat_config.server_doc_bases(
                _xml_root(server_xml), paths["base"], paths["home"], hosts
            )
        }
    for result in descriptors.get("results", []):
        root = _xml_root(result)
        if root is None:
            continue
        path = tomcat_config.external_doc_base(
            result["item"], root.get("docBase"), paths["base"], paths["home"], hosts
        )
        if path is not None:
            found.add(path)
    return wrap_var(sorted(found))


def tomcat_config_paths(paths, app_config, app_bases, doc_bases, environment_files=()):
    """Config files to read besides server.xml and the context descriptors;
    see plugin_utils/tomcat_config.py `config_paths`."""
    if paths["base"] is None:
        return []
    return tomcat_config.config_paths(
        paths["base"],
        paths["home"],
        app_config,
        app_bases,
        doc_bases,
        environment_files,
    )


def _slurped_texts(config):
    """{path: text} of the files a slurp loop read."""
    texts = {}
    for result in config.get("results", []):
        entry = _file(result)
        if "content" in entry:
            texts[result["item"]] = entry["content"]
    return texts


def tomcat_log_dirs(paths, config):
    """Log directories of every file handler in the slurped logging.properties."""
    return wrap_var(
        tomcat_config.log_dirs(paths["base"], paths["home"], _slurped_texts(config))
    )


def tomcat_access_log_dirs(paths, config):
    """Directories of every AccessLogValve in the slurped applications' own
    context.xml (CIS 7.4)."""
    if paths["base"] is None:
        return []
    return wrap_var(
        tomcat_config.access_log_dirs(
            paths["base"], paths["home"], _slurped_texts(config)
        )
    )


def tomcat_partition_paths(paths, app_bases):
    """CATALINA_HOME and every appBase, each once: their filesystems (CIS
    10.1)."""
    home = [paths["home"]] if paths["home"] else []
    return wrap_var(list(dict.fromkeys(home + sorted(app_bases))))


def _device(result):
    """Device id of one `ansible.builtin.stat` loop result."""
    if result.get("failed") or "stat" not in result:
        return {"error": result.get("msg", "not inspected")}
    found = result["stat"]
    if not found.get("exists"):
        return {"exists": False}
    return {"dev": found.get("dev")}


def tomcat_device_evidence(instance, stats):
    """`instance` plus the device id of each stat'ed path (`devices`)."""
    return wrap_var(
        instance
        | {"devices": {r["item"]: _device(r) for r in stats.get("results", [])}}
    )


def _unlisted(found, directories):
    """{directory: reason} a `find` result could not list: each of
    `directories` when the task failed, else its `skipped_paths`."""
    if found.get("skipped"):
        return {}
    if found.get("failed") or "files" not in found:
        return dict.fromkeys(directories, found.get("msg", "not listed"))
    return dict(found.get("skipped_paths") or {})


def tomcat_config_evidence(
    instance, stats, cmdline, app_config, descriptors, app_roots
):
    """`instance` plus log directory metadata, JVM arguments, and the
    directories the application config `find` (over `app_roots`: appBases
    and external docBases) and context descriptor `find` could not list
    (bundle schema v2)."""
    args = _decoded(cmdline)
    base = instance.get("catalina_base")
    unlisted = {}
    if base is not None:
        unlisted |= _unlisted(app_config, app_roots)
        unlisted |= _unlisted(descriptors, [posixpath.join(base, "conf")])
    return wrap_var(
        instance
        | {
            "unlisted": unlisted,
            "stats": {r["item"]: _stat(r) for r in stats.get("results", [])},
            "jvm_args": args.decode("utf-8", "replace").rstrip("\0").split("\0")
            if args
            else None,
        }
    )


def tomcat_policy_var_names(names):
    """Role vars that make up the evaluator policy: profile, toggles, thresholds.

    Thresholds are the keys of POLICY_DEFAULTS, so adding one needs no
    change to the role's tasks.
    """
    return policy_var_names(names, "tomcat_cis_audit_", POLICY_DEFAULTS)


def tomcat_report(bundle, policy, waivers, run):
    """Host report for an evidence bundle; see plugin_utils/tomcat_audit.py."""
    policy = coerce_policy(policy, POLICY_DEFAULTS)
    return wrap_var(evaluate(bundle, policy, waivers, run))


def tomcat_service_account(ps, unit, service_user, service_group, primary=None):
    """Service user/group for section 4; see tomcat_controls/section4.py."""
    return wrap_var(
        section4.service_account(ps, unit, service_user, service_group, primary)
    )


def tomcat_permission_paths(paths):
    """Paths section 4 lists with `find -L -maxdepth 0`."""
    return wrap_var(section4.listed_paths(paths["home"], paths["base"]))


def tomcat_permission_evidence(instance, account, listing):
    """Instance evidence plus section 4's account and file listing."""
    commands = dict(instance.get("commands", {}))
    if not listing.get("skipped"):
        commands["permissions"] = _command(listing)
    return wrap_var(instance | {"account": account, "commands": commands})


class FilterModule:
    def filters(self):
        return {
            "tomcat_access_log_dirs": tomcat_access_log_dirs,
            "tomcat_app_bases": tomcat_app_bases,
            "tomcat_candidates": tomcat_candidates,
            "tomcat_catalina_paths": tomcat_catalina_paths,
            "tomcat_config_evidence": tomcat_config_evidence,
            "tomcat_config_paths": tomcat_config_paths,
            "tomcat_descriptor_paths": tomcat_descriptor_paths,
            "tomcat_device_evidence": tomcat_device_evidence,
            "tomcat_doc_bases": tomcat_doc_bases,
            "tomcat_instance_evidence": tomcat_instance_evidence,
            "tomcat_keystore_metadata": tomcat_keystore_metadata,
            "tomcat_keystore_paths": tomcat_keystore_paths,
            "tomcat_listed_app_bases": tomcat_listed_app_bases,
            "tomcat_log_dirs": tomcat_log_dirs,
            "tomcat_partition_paths": tomcat_partition_paths,
            "tomcat_permission_evidence": tomcat_permission_evidence,
            "tomcat_permission_paths": tomcat_permission_paths,
            "tomcat_policy_var_names": tomcat_policy_var_names,
            "tomcat_report": tomcat_report,
            "tomcat_service_account": tomcat_service_account,
        }
