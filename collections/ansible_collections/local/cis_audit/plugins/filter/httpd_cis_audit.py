"""Control-node filters for the httpd_cis_audit role."""

import base64
import binascii
import posixpath
import re

from ansible.utils.unsafe_proxy import wrap_var
from ansible_collections.local.cis_audit.plugins.plugin_utils import (
    httpd_discovery as discovery,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    Instance,
    collection_targets,
    evaluate,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_controls import (
    POLICY_DEFAULTS,
    POLICY_LISTS,
    section7,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.policy import (
    coerce_policy,
    policy_var_names,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.posix import (
    command_record as _command,
)

_DEFINE = re.compile(r'-D (?P<name>\w+)="(?P<value>[^"]*)"')
_VERSION = re.compile(r"Server version: Apache/(?P<version>\S+)")


def _file(result):
    if "content" not in result:
        return {"error": result.get("msg", "not collected")}
    try:
        return {"content": base64.b64decode(result["content"]).decode("utf-8")}
    except (binascii.Error, UnicodeDecodeError) as exc:
        return {"error": f"undecodable content: {exc}"}


def httpd_launch(candidate, cmdline, exe, siblings):
    """Launch argv from the slurped cmdline, stat-ed exe and sibling stats.

    Skipped or failed results (no master, no privilege) fall back to
    ExecStart, then to sibling binaries.
    """
    argv = None
    if "content" in cmdline:
        raw = base64.b64decode(cmdline["content"]).decode("utf-8", "replace")
        argv = [a for a in raw.split("\0") if a] or None
    target = exe.get("stat", {}).get("lnk_source")
    existing = [
        r["item"]
        for r in siblings.get("results", [])
        if r.get("stat", {}).get("exists")
    ]
    return discovery.launch(candidate, argv, target, existing)


def httpd_binary_paths(launch, resolved):
    """The server binary, every symlink resolved (its own and its parent
    directories'), then each directory above it up to /: what
    `httpd_trusted_launch` vets. `resolved` is `realpath -e` of the binary;
    when that failed, the binary as launched, whose stat then says why."""
    if launch["binary"] is None:
        return []
    real = resolved.get("stdout", "").strip() if resolved.get("rc") == 0 else ""
    paths = [real or launch["binary"]]
    while paths[-1] != posixpath.dirname(paths[-1]):
        paths.append(posixpath.dirname(paths[-1]))
    return paths


def _owner(result):
    if "stat" not in result:
        return {"path": result["item"], "error": result.get("msg", "not collected")}
    stat = result["stat"]
    if not stat.get("exists"):
        return {"path": result["item"], "error": "not found"}
    # A link's own mode (0777) says nothing of what it points to.
    if stat.get("islnk"):
        return {"path": result["item"], "error": "unresolved symlink"}
    return {
        "path": result["item"],
        "owner": stat["pw_name"],
        "group": stat["gr_name"],
        "mode": stat["mode"],
    }


def httpd_trusted_launch(launch, stats):
    """Launch vetted by the stats of `httpd_binary_paths` (skipped when there
    is no binary); see `httpd_discovery.trust`."""
    found = [_owner(r) for r in stats.get("results", [])]
    binary, *directories = found or [None]
    return discovery.trust(launch, binary, directories)


def httpd_instance_evidence(
    candidate, launch, version, dump, modules, package, run_cfg, slurped
):
    """One evidence bundle instance (schema v1) from registered task results.

    Wrapped unsafe: config content must never be templated.
    """
    version_out = version.get("stdout", "")
    defines = dict(_DEFINE.findall(version_out))
    config = discovery.config_path(
        launch["args"], defines.get("HTTPD_ROOT"), defines.get("SERVER_CONFIG_FILE")
    )
    found = _VERSION.search(version_out)
    # Skipped: the binary was refused (see `binary_trust`).
    commands = {
        key: _command(result)
        for key, result in (
            ("version", version),
            ("dump_includes", dump),
            ("modules", modules),
            ("package", package),
            ("run_cfg", run_cfg),
        )
        if not result.get("skipped")
    }
    return wrap_var(
        {
            "name": discovery.instance_name(candidate, config),
            "unit": candidate["unit"],
            "path": config,
            "binary": launch["binary"],
            "args": launch["args"],
            "running": candidate["running"],
            "product_version": found["version"] if found else None,
            "binary_trust": launch["trust"],
            "commands": commands,
            "files": {r["item"]: _file(r) for r in slurped["results"]},
        }
    )


def httpd_package_evidence(instance, verify, signature):
    """Instance evidence plus CIS 1.3 results: `rpm -V` and the signing key
    of the package owning the binary."""
    commands = {
        "package_verify": _command(verify),
        "package_signature": _command(signature),
    }
    return wrap_var(instance | {"commands": dict(instance["commands"]) | commands})


def httpd_audit_targets(instance, service_user, service_group):
    """Accounts and paths collection reads for section 3 (overrides win)."""
    return wrap_var(collection_targets(instance, service_user, service_group))


_SHADOW_PASSWORD = re.compile(r"^(?P<name>[^:]*):(?P<lock>[!*]*)(?P<hash>[^:]*)")


def _masked_shadow(result):
    # Keep lock markers (`!`, `*`), drop the hash before the bundle exists:
    # CIS 3.3 needs no more. Not redaction.MASK: `*` is a lock marker.
    def mask(match):
        hidden = "REDACTED" if match["hash"] else ""
        return f"{match['name']}:{match['lock']}{hidden}"

    return result | {"stdout": _SHADOW_PASSWORD.sub(mask, result.get("stdout", ""))}


def httpd_permission_evidence(
    instance, targets, getent, workers, owners, writable, dirs, login_defs, startup
):
    """Instance evidence plus section 3 command results.

    Skipped commands are left out; their controls report ERROR (or, for
    `startup`, judge without the startup user).
    """
    commands = {}
    for result in getent["results"]:
        if result.get("skipped"):
            continue
        db = result["item"]["db"]
        commands[db] = _command(_masked_shadow(result) if db == "shadow" else result)
    for key, result in (
        ("workers", workers),
        ("startup", startup),
        ("owners", owners),
        ("writable", writable),
        ("dirs", dirs),
    ):
        if not result.get("skipped"):
            commands[key] = _command(result)
    return wrap_var(
        instance
        | {
            "account": dict(targets["account"]),
            "commands": dict(instance["commands"]) | commands,
            "files": dict(instance["files"]) | {"/etc/login.defs": _file(login_defs)},
        }
    )


def httpd_logging_evidence(instance, log_paths, logrotate):
    """Instance evidence plus section 6 results: log files' resolved paths
    (left out when skipped: no log files) and logrotate config files."""
    commands = {} if log_paths.get("skipped") else {"log_paths": _command(log_paths)}
    return wrap_var(
        instance
        | {
            "commands": dict(instance["commands"]) | commands,
            "files": dict(instance["files"])
            | {r["item"]: _file(r) for r in logrotate["results"]},
        }
    )


def httpd_cgi_evidence(instance, cgi_samples):
    """Instance evidence plus the section 5 CGI sample listing (left out when
    skipped: no CGI directory)."""
    if cgi_samples.get("skipped"):
        return wrap_var(instance)
    commands = dict(instance["commands"]) | {"cgi_samples": _command(cgi_samples)}
    return wrap_var(instance | {"commands": commands})


def httpd_process_evidence(instance, processes):
    """Instance evidence plus the master's and its children's processes
    (CIS 11.2; left out when skipped: not running)."""
    if processes.get("skipped"):
        return wrap_var(instance)
    commands = dict(instance["commands"]) | {"processes": _command(processes)}
    return wrap_var(instance | {"commands": commands})


def httpd_tls_files(instance):
    """Key and certificate files to inspect for section 7 (metadata only)."""
    return wrap_var(section7.tls_files(Instance(instance, policy={}, host={})))


def httpd_tls_evidence(instance, key_files, certificates_with_keys, verified):
    """Instance evidence plus section 7 command results, and `openssl
    verify` per certificate (`verified`, looped over certificate_chains);
    skipped ones are left out."""
    commands = {
        key: _command(result)
        for key, result in (
            ("key_files", key_files),
            ("certificates_with_keys", certificates_with_keys),
        )
        if not result.get("skipped")
    }
    verify = [
        dict(r["item"]) | _command(r)
        for r in verified.get("results", [])
        if not r.get("skipped")
    ]
    evidence = {"commands": dict(instance["commands"]) | commands}
    if verify:
        evidence["certificate_verify"] = verify
    return wrap_var(instance | evidence)


def httpd_host_commands(looped):
    """Bundle `host.commands` from a command task looped over `{key, argv}`."""
    return wrap_var({r["item"]["key"]: _command(r) for r in looped["results"]})


def httpd_policy_var_names(names):
    """Role vars that make up the evaluator policy: profile, toggles, thresholds.

    Thresholds are the keys of POLICY_DEFAULTS, so adding one needs no
    change to the role's tasks.
    """
    return policy_var_names(names, "httpd_cis_audit_", POLICY_DEFAULTS)


def httpd_report(bundle, policy, waivers, run):
    """Host report for an evidence bundle; see plugin_utils/httpd_audit.py."""
    return wrap_var(
        evaluate(
            bundle, coerce_policy(policy, POLICY_DEFAULTS, POLICY_LISTS), waivers, run
        )
    )


class FilterModule:
    def filters(self):
        return {
            "httpd_host_commands": httpd_host_commands,
            # `systemctl show` and `ps` stdout in, candidate instances out.
            "httpd_candidates": discovery.candidates,
            "httpd_launch_siblings": discovery.launch_siblings,
            "httpd_launch": httpd_launch,
            "httpd_binary_paths": httpd_binary_paths,
            "httpd_trusted_launch": httpd_trusted_launch,
            "httpd_instance_evidence": httpd_instance_evidence,
            "httpd_package_evidence": httpd_package_evidence,
            "httpd_policy_var_names": httpd_policy_var_names,
            "httpd_audit_targets": httpd_audit_targets,
            "httpd_permission_evidence": httpd_permission_evidence,
            "httpd_logging_evidence": httpd_logging_evidence,
            "httpd_cgi_evidence": httpd_cgi_evidence,
            "httpd_process_evidence": httpd_process_evidence,
            "httpd_tls_files": httpd_tls_files,
            "httpd_tls_evidence": httpd_tls_evidence,
            "httpd_report": httpd_report,
        }
