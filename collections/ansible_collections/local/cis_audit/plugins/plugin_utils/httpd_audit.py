"""HTTPD evaluator: evidence bundle in, host report out."""

import dataclasses
import datetime
import posixpath
from functools import cached_property

from . import httpd_config, posix
from .httpd_controls import CONTROLS, POLICY_DEFAULTS
from .httpd_controls.section6 import log_files
from .redaction import Redactor
from .report import (
    LEVELS,
    Benchmark,
    EvidenceError,
    Outcome,
    host_report,
    instance_records,
    record,
    select_controls,
)
from .waivers import Waivers

BUNDLE_SCHEMA_VERSION = 1
BENCHMARK = Benchmark("CIS Apache HTTP Server 2.4 Benchmark", "v2.4.0")
PLAYBOOK = "httpd"


class Instance:
    """What controls see of one discovered HTTPD instance."""

    # Keyword-only: section issues extend this in parallel; names keep
    # rebased call sites from silently swapping arguments.
    def __init__(self, evidence, *, policy, host):
        self.evidence = evidence
        self.policy = POLICY_DEFAULTS | {
            k: v for k, v in policy.items() if k in POLICY_DEFAULTS
        }
        self.host = host

    def command(self, key, ok_rcs=(0,)):
        """Instance command result; see `httpd_config.command`."""
        return httpd_config.command(self.evidence.get("commands", {}), key, ok_rcs)

    @cached_property
    def redactor(self):
        """Redactor for the secrets in any collected file."""
        return Redactor(httpd_config.secret_values(self.evidence.get("files", {})))

    @cached_property
    def enabled_services(self):
        result = httpd_config.command(self.host.get("commands", {}), "enabled_services")
        return httpd_config.enabled_services(result["stdout"])

    @cached_property
    def loaded_modules(self):
        return httpd_config.loaded_modules(self.command("modules")["stdout"])

    @cached_property
    def config(self):
        return httpd_config.config(self.evidence)

    @property
    def directives(self):
        return self.config.directives

    def sections(self, name, *args):
        """Sections named `name` (and with `args`, when given), in order."""
        return [s for s in self.config.sections if s.is_(name, *args)]

    def inside(self, section, direct=True):
        """Directives within `section`: only its own, or nested ones too."""
        if direct:
            return [d for d in self.directives if d.scope[-1:] == (section,)]
        return [d for d in self.directives if section in d.scope]

    def all_directives(self, name):
        """Every occurrence of a directive, in effective order."""
        return [d for d in self.directives if d.name.lower() == name.lower()]

    def last_directive(self, name):
        """Effective (last) occurrence of a directive, or None."""
        matches = self.all_directives(name)
        return matches[-1] if matches else None

    @cached_property
    def run_config(self):
        return httpd_config.run_config(self.evidence.get("commands", {}))

    def resolve(self, path):
        """Absolute path; relative paths are under ServerRoot, as httpd does."""
        return posixpath.normpath(posixpath.join(self.run_config.server_root, path))

    @cached_property
    def document_roots(self):
        """Main and virtual host DocumentRoots."""
        main = self.run_config.document_root
        roots = [main] if main else []
        roots += [self.resolve(d.args[0]) for d in self.all_directives("DocumentRoot")]
        return _unique(posixpath.normpath(r) for r in roots)

    @cached_property
    def core_dump_directory(self):
        found = self.last_directive("CoreDumpDirectory")
        return self.resolve(found.args[0]) if found and found.args else None

    @cached_property
    def lock_directories(self):
        """Directories of Mutexes that use lock files."""
        mutexes = self.run_config.mutexes
        return _unique(d for _, d, mechanism in mutexes if mechanism in FILE_MUTEXES)

    def runtime_directories(self):
        """Directories whose metadata CIS 3.7-3.10 report."""
        config = self.run_config
        files = (config.pid_file, config.scoreboard_file)
        dirs = [self.core_dump_directory, *self.lock_directories]
        dirs += [posixpath.dirname(f) for f in files if f]
        return _unique(d for d in dirs if d)

    def writable_roots(self):
        """ServerRoot and the DocumentRoots outside it."""
        server_root = self.run_config.server_root
        outside = [r for r in self.document_roots if not posix.within(r, [server_root])]
        return [server_root, *outside]

    def url_directories(self, url):
        """Filesystem directories a URL path maps to: through the first Alias
        or ScriptAlias whose prefix matches, else under every DocumentRoot."""
        for d in self.directives:
            if (d.is_("Alias") or d.is_("ScriptAlias")) and len(d.args) == 2:
                prefix = d.args[0].rstrip("/")
                if url == prefix or url.startswith(prefix + "/"):
                    return [d.args[1].rstrip("/") + url[len(prefix) :]]
        return [posixpath.join(root, url.lstrip("/")) for root in self.document_roots]

    def script_directories(self):
        """Directories the Script, ScriptAlias and ScriptAliasMatch directives
        map, listed for CGI samples (5.5/5.6)."""
        found = []
        for d in self.directives:
            if d.is_("ScriptAlias") and len(d.args) == 2:
                found.append(d.args[1])
            elif d.is_("ScriptAliasMatch") and len(d.args) == 2:
                # The target's path before the first substitution, e.g.
                # /var/www/cgi-bin for `/var/www/cgi-bin$1`.
                found.append(d.args[1].split("$", 1)[0])
            elif d.is_("Script") and len(d.args) == 2:
                found += self.url_directories(posixpath.dirname(d.args[1]))
        return _unique(posixpath.normpath(p).rstrip("/") or "/" for p in found)

    def account(self):
        """(user, group) the instance runs as: config, or role overrides."""
        account = self.evidence.get("account") or {}
        if not account.get("user") or not account.get("group"):
            config = self.run_config  # raises with the cause, if any
            raise EvidenceError(
                f"service user/group unknown: User {config.user}, Group {config.group}"
            )
        return account["user"], account["group"]

    def getent(self, db):
        return posix.getent(self.evidence.get("commands", {}).get(db), db)

    def listing(self, key, what):
        return posix.listing(self.evidence.get("commands", {}).get(key), what)


FILE_MUTEXES = ("fcntl", "flock", "file")


def _unique(items):
    return list(dict.fromkeys(items))


def collection_targets(evidence, service_user="", service_group=""):
    """What collection reads next for an instance's partial evidence.

    Parts that cannot be derived are None; their controls then report ERROR.
    """
    instance = Instance(evidence, policy={}, host={})
    try:
        config = instance.run_config
    except EvidenceError:
        config = None

    def name(override, configured):
        if override:
            return override
        if configured is None or configured[1] < 0:
            return None
        return configured[0]

    def lookup_key(account):
        # `User #48` comes back as name "#48": look up by id.
        return account[1:] if account and account.startswith("#") else account

    user = name(service_user, config and config.user)
    group = name(service_group, config and config.group)
    targets = {
        "account": {"user": user, "group": group},
        "user_key": lookup_key(user),
        "group_key": lookup_key(group),
        "server_root": None,
        "writable_roots": [],
        "runtime_directories": [],
        "log_files": [],
        "script_directories": [],
    }
    if config is None:
        return targets
    targets["server_root"] = config.server_root
    try:
        targets["writable_roots"] = instance.writable_roots()
        targets["runtime_directories"] = instance.runtime_directories()
        targets["log_files"] = log_files(instance)
        targets["script_directories"] = instance.script_directories()
    except EvidenceError:
        # Unreadable config: ServerRoot and the main DocumentRoot only.
        main = [config.document_root] if config.document_root else []
        targets["writable_roots"] = [config.server_root, *main]
    return targets


def _vetted(controls, evidence):
    """`controls`, each ERROR when collection refused to run the server
    binary (see `httpd_discovery.trust`): its evidence can't be had."""
    refused = (evidence.get("binary_trust") or {}).get("refused")
    if not refused:
        return controls

    def check(_instance):
        raise EvidenceError(f"Server binary not run: {refused}")

    return [dataclasses.replace(c, check=check) for c in controls]


def evaluate(bundle, policy, waivers, run):
    """Host report for one evidence bundle.

    `policy` holds the role's policy variables without the role prefix,
    e.g. `levels`, `section8`, `rule_8_1` (see `select_controls`), and
    control thresholds such as `timeout_max` (see `POLICY_DEFAULTS`).
    `waivers` is a list of parsed waiver files, merged in order.
    """
    if bundle.get("schema_version") != BUNDLE_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported evidence bundle schema_version {bundle.get('schema_version')}"
            f", expected {BUNDLE_SCHEMA_VERSION}"
        )
    host = bundle["host"]
    levels = sorted(policy.get("levels", LEVELS))
    controls = select_controls(CONTROLS, levels, policy)
    run_date = datetime.date.fromisoformat(run["timestamp"][:10])
    merged = Waivers(waivers, run_date)
    records = []
    for evidence in bundle["instances"]:
        instance = Instance(evidence, policy=policy, host=host)
        records += map(
            instance.redactor.redact_record,
            instance_records(
                run,
                PLAYBOOK,
                BENCHMARK,
                host,
                evidence,
                instance,
                _vetted(controls, evidence),
                merged,
            ),
        )
    if not bundle["instances"]:
        outcome = Outcome("NA", None, "No instances discovered")
        records.append(record(run, PLAYBOOK, BENCHMARK, host, None, None, outcome))
    return host_report(run, PLAYBOOK, host, levels, records)
