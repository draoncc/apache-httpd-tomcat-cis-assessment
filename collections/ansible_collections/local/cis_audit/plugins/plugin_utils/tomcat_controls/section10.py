"""CIS section 10: Miscellaneous Configuration Settings."""

import ipaddress
import posixpath
import re

from ..posix import privilege
from ..report import Control, EvidenceError, Outcome, manual
from ..tomcat_config import app_bases
from . import _common as common

POLICY_DEFAULTS = {
    # CIS 10.9: longest Connector connectionTimeout, in ms (Tomcat's default).
    "connection_timeout": 60000,
    # CIS 10.10: largest Connector maxHttpHeaderSize, in bytes.
    "max_http_header_size": 8192,
    # CIS 10.13: applications allowed to run privileged ("unless it is
    # required as for the manager application").
    "privileged_apps": ["manager", "host-manager"],
    # CIS 10.17: OS users SecurityListener must refuse, and the least
    # restrictive umask it may accept (its defaults).
    "security_listener_checked_os_users": ["root"],
    "security_listener_minimum_umask": "0007",
}

REMOTE_ADDR_VALVE = "org.apache.catalina.valves.RemoteAddrValve"
REMOTE_ADDR_VALVES = (REMOTE_ADDR_VALVE, "org.apache.catalina.valves.RemoteCIDRValve")
# CIS 10.2: sample public addresses, IPv6 also as Java's getRemoteAddr()
# spells it. An allow list admitting any of them is open to any address.
PUBLIC_ADDRESSES = (
    "8.8.8.8",
    "193.0.14.129",
    "2001:4860:4860::8888",
    "2001:4860:4860:0:0:0:0:8888",
)
MEMORY_LEAK_LISTENER = "org.apache.catalina.core.JreMemoryLeakPreventionListener"
SECURITY_LISTENER = "org.apache.catalina.security.SecurityListener"
MANAGER = "manager"
# Realms that hold no credentials of their own: wrappers around nested
# Realms (each judged itself), and NullRealm (no users).
_NON_AUTHENTICATING_REALMS = (
    "org.apache.catalina.realm.CombinedRealm",
    "org.apache.catalina.realm.LockOutRealm",
    "org.apache.catalina.realm.NullRealm",
)


def _is_ajp(connector):
    return "ajp" in (connector.get("protocol") or "").lower()


def _remote_addr_valves(tree, path):
    return [
        common.location(path, v)
        | {
            "className": v.get("className"),
            "allow": v.get("allow"),
            "deny": v.get("deny"),
        }
        for v in common.elements(tree, "Valve")
        if v.get("className") in REMOTE_ADDR_VALVES
    ]


def _matcher(valve, attribute):
    """Predicate on an address for the valve's `attribute` list: a regular
    expression matching the whole address (RemoteAddrValve), else
    comma-separated CIDR blocks (RemoteCIDRValve)."""
    value = valve[attribute]
    if not value:
        return lambda address: False
    where = f"{valve['file']}:{valve['line']}: {attribute}={value!r}"
    if valve["className"] == REMOTE_ADDR_VALVE:
        try:
            pattern = re.compile(value)
        except re.error as exc:
            raise EvidenceError(f"{where} is not a regular expression") from exc
        return lambda address: pattern.fullmatch(address) is not None
    try:
        networks = [
            ipaddress.ip_network(n.strip(), strict=False)
            for n in value.split(",")
            if n.strip()
        ]
    except ValueError as exc:
        raise EvidenceError(f"{where} is not a list of CIDR blocks") from exc
    return lambda address: any(ipaddress.ip_address(address) in n for n in networks)


def _admits_public(valve):
    """Whether the valve lets a sample public address through: allowed and
    not denied."""
    allow, deny = _matcher(valve, "allow"), _matcher(valve, "deny")
    return any(allow(a) and not deny(a) for a in PUBLIC_ADDRESSES)


def _admin_restricted(instance):
    valves = _remote_addr_valves(instance.server_xml, instance.evidence["path"])
    allowing = [v for v in valves if v["allow"]]
    evidence = {"valves": valves, "public_addresses": list(PUBLIC_ADDRESSES)}
    if not allowing:
        return Outcome("FAIL", evidence, "No RemoteAddrValve allow list in server.xml")
    if open_valves := [v for v in allowing if _admits_public(v)]:
        evidence["open"] = open_valves
        return Outcome(
            "FAIL", evidence, "RemoteAddrValve allow list admits public addresses"
        )
    return Outcome("PASS", evidence, "RemoteAddrValve restricts access in server.xml")


def _manager_files(instance, kind):
    """Manager application config files of `kind` that exist."""
    paths = (
        [
            a.file(kind)
            for a in common.applications(instance)
            if a.name == MANAGER and a.inspected
        ]
        if kind != "descriptor"
        else []
    )
    if kind in ("context", "descriptor"):
        paths += [
            p
            for p in common.descriptors(instance)
            if posixpath.basename(p) == f"{MANAGER}.xml"
        ]
    return [p for p in paths if common.exists(instance, p)]


def _manager_apps(instance):
    return [a for a in common.applications(instance) if a.name == MANAGER]


def _manager_deployed(instance):
    return bool(_manager_apps(instance) or _manager_files(instance, "descriptor"))


def _manager_evidence(instance, collect):
    """`collect(instance)` for a control about a deployed manager, with the
    manager WARs whose config is never read; None when it isn't deployed."""
    if not _manager_deployed(instance):
        return None
    return collect(instance) | {
        "not_inspected": common.not_inspected(_manager_apps(instance))
    }


def _manager_check(collect, judge, message):
    """Check judging a deployed manager: NA when it isn't deployed."""

    def check(instance):
        evidence = _manager_evidence(instance, collect)
        if evidence is None:
            return Outcome("NA", {}, "The manager application is not deployed")
        verdict, finding = judge(evidence)
        return Outcome("MANUAL", evidence, f"{message}; {finding}", verdict)

    return check


def _manager_valves(instance):
    return {
        "files": _manager_files(instance, "context"),
        "valves": [
            valve
            for path in _manager_files(instance, "context")
            for valve in _remote_addr_valves(common.xml(instance, path), path)
        ],
    }


def _judge_manager_restricted(evidence):
    allowing = [v for v in evidence["valves"] if v["allow"]]
    if open_valves := [v for v in allowing if _admits_public(v)]:
        where = ", ".join(f"{v['file']}:{v['line']}" for v in open_valves)
        return "FAIL", f"allow list admits public addresses: {where}"
    if allowing:
        return "PASS", "RemoteAddrValve allow list restricts the manager"
    if evidence["not_inspected"]:
        return None, "manager WAR not inspected; no RemoteAddrValve found elsewhere"
    return "FAIL", "no RemoteAddrValve allow list in the manager's context"


_manager_restricted = _manager_check(
    _manager_valves,
    _judge_manager_restricted,
    "Check the manager's RemoteAddrValve allows only hosts that need it",
)


def _manager_web_values(instance, name):
    values = []
    for path in _manager_files(instance, "web"):
        for element in common.elements(common.xml(instance, path), name):
            values.append((element.text or "").strip())
    return values


def _transport_guarantees(instance):
    """transport-guarantee of each manager security-constraint (None when
    it has none)."""
    guarantees = []
    for path in _manager_files(instance, "web"):
        tree = common.xml(instance, path)
        for constraint in common.elements(tree, "security-constraint"):
            found = common.elements(constraint, "transport-guarantee")
            guarantees.append((found[0].text or "").strip() if found else None)
    return guarantees


def _manager_transport(instance):
    return {
        "files": _manager_files(instance, "web"),
        "transport_guarantee": _transport_guarantees(instance),
    }


def _judge_manager_ssl(evidence):
    if not evidence["files"]:
        return None, "manager web.xml not inspected"
    guarantees = evidence["transport_guarantee"]
    if not guarantees:
        return "FAIL", "no security constraint in the manager's web.xml"
    weak = [g for g in guarantees if g != "CONFIDENTIAL"]
    if not weak:
        return "PASS", "every security constraint requires CONFIDENTIAL"
    shown = ", ".join(g or "no transport-guarantee" for g in weak)
    return "FAIL", f"{len(weak)} security constraint(s) not CONFIDENTIAL: {shown}"


_manager_ssl = _manager_check(
    _manager_transport,
    _judge_manager_ssl,
    "Check the manager's transport-guarantee is CONFIDENTIAL",
)


def _manager_present(instance):
    return {
        "present": [a.location for a in _manager_apps(instance)]
        + _manager_files(instance, "descriptor")
    }


def _judge_manager_renamed(evidence):
    present = evidence["present"]
    if not present:
        return "PASS", "no manager application or manager.xml present"
    return "FAIL", f"manager not renamed: {', '.join(present)}"


_manager_renamed = manual(
    "Check the manager application is renamed",
    _manager_present,
    _judge_manager_renamed,
)


def _realms(instance):
    realms = [
        common.location(instance.evidence["path"], r)
        | {
            "className": r.get("className"),
            "digest": r.get("digest"),
            "credential_handlers": [
                {"className": h.get("className"), "algorithm": h.get("algorithm")}
                for h in r.iter("CredentialHandler")
            ],
        }
        for r in instance.server_xml.getroot().iter("Realm")
    ]
    return {
        "auth_method": _manager_web_values(instance, "auth-method"),
        "realms": realms,
    }


def _stores_digests(realm):
    return bool(realm["digest"]) or any(
        h["algorithm"] for h in realm["credential_handlers"]
    )


def _judge_digests(evidence):
    """CIS: a Realm without a digest fails; a CredentialHandler with an
    algorithm is how Tomcat 9 and 10.1 configure one."""
    plain = [
        r
        for r in evidence["realms"]
        if r["className"] not in _NON_AUTHENTICATING_REALMS and not _stores_digests(r)
    ]
    if not plain:
        return "PASS", "every authenticating Realm stores digests"
    names = ", ".join(f"{r['className']} (line {r['line']})" for r in plain)
    return (
        "FAIL",
        f"{len(plain)} Realm(s) without a digest or CredentialHandler "
        f"algorithm: {names}",
    )


_manager_digest = manual(
    "Check manager passwords are stored as digests", _realms, _judge_digests
)


def _partitions(instance):
    evidence = instance.evidence
    base, home = evidence.get("catalina_base"), evidence.get("catalina_home")
    hosts = app_bases(instance.server_xml.getroot(), base, home)
    found = sorted(set(hosts.values()))
    devices = evidence.get("devices", {})
    return {
        "catalina_base": base,
        "catalina_home": home,
        "app_bases": found,
        "devices": {p: devices.get(p) for p in [home, *found]},
    }


def _device_id(path, entry):
    """(device id, None), or (None, why it is unknown)."""
    if entry is None:
        return None, f"{path}: device not inspected"
    if "error" in entry:
        return None, f"{path}: device not inspected: {privilege(entry['error'])}"
    if entry.get("dev") is None:
        return None, f"{path}: device not inspected: does not exist"
    return entry["dev"], None


def _judge_partitions(evidence):
    devices = evidence["devices"]
    home = evidence["catalina_home"]
    home_dev, unknown = _device_id(home, devices[home])
    if unknown:
        return None, unknown
    shared, unknowns = [], []
    for path in evidence["app_bases"]:
        dev, unknown = _device_id(path, devices[path])
        if unknown:
            unknowns.append(unknown)
        elif dev == home_dev:
            shared.append(path)
    if shared:
        return "FAIL", (
            f"{len(shared)} appBase(s) on CATALINA_HOME's filesystem: "
            f"{', '.join(shared)}"
        )
    if unknowns:
        return None, "; ".join(unknowns)
    return "PASS", "every appBase on a filesystem apart from CATALINA_HOME"


_partition = manual(
    "Check web content is on a separate partition from Tomcat system files",
    _partitions,
    _judge_partitions,
)


def _setenv(instance):
    """(path, text) of the setenv.sh catalina.sh sources: CATALINA_BASE's,
    else CATALINA_HOME's; None when neither exists."""
    evidence = instance.evidence
    for root in dict.fromkeys((evidence["catalina_base"], evidence["catalina_home"])):
        path = posixpath.join(root, "bin", "setenv.sh")
        text = common.collected(instance, path, optional=True)
        if text is not None:
            return path, text
    return None


def _startup_sources(instance):
    """(source, text) of the startup configuration a stopped instance would
    start with: its unit's Environment, setenv.sh, its unit's ExecStart."""
    startup = instance.evidence.get("startup") or {}
    sources = []
    if environment := startup.get("environment"):
        sources.append(("unit Environment", " ".join(environment.values())))
    if setenv := _setenv(instance):
        path, text = setenv
        lines = (ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        sources.append((path, "\n".join(lines)))
    if argv := startup.get("exec"):
        sources.append(("unit ExecStart", " ".join(argv)))
    return sources


def _jvm_properties(*names, judge=None):
    """MANUAL with the -D flags `names` as the instance runs with them: the
    running JVM's arguments, else what its startup configuration sets (a
    later source wins). `judge(evidence)` gives the verdict."""
    wanted = "|".join(re.escape(n) for n in names)
    flag = re.compile(rf"-D(?P<name>{wanted})=(?P<value>[^\s\"']*)")
    message = "Check the startup script sets " + ", ".join(f"-D{n}" for n in names)

    def check(instance):
        running = instance.evidence.get("running")
        args = common.jvm_args(instance)
        if args is not None:
            sources = [("JVM arguments", "\n".join(args))]
        else:
            sources = _startup_sources(instance)
        if not sources:
            return Outcome(
                "MANUAL",
                {"running": running, "properties": None, "sources": []},
                "JVM not running and no startup configuration (setenv.sh, unit) "
                f"found; {message[0].lower()}{message[1:]}",
            )
        found = dict.fromkeys(names)
        for _, text in sources:
            for match in flag.finditer(text):
                found[match["name"]] = match["value"]
        evidence = {
            "running": running,
            "properties": found,
            "sources": [source for source, _ in sources],
        }
        if judge is None:
            return Outcome("MANUAL", evidence, message)
        verdict, finding = judge(evidence)
        return Outcome("MANUAL", evidence, f"{message}; {finding}", verdict)

    return check


def _judge_properties(unsafe):
    """Judge for `_jvm_properties`: `unsafe({name: value or None})` gives
    what is wrong, as {name: why}; each flag unset is Java's default."""

    def judge(evidence):
        if evidence["properties"] is None:
            return None, "no JVM arguments or startup configuration; not judged"
        wrong = unsafe(evidence["properties"])
        if not wrong:
            return "PASS", "every flag is as CIS requires"
        return "FAIL", "; ".join(f"{name} {why}" for name, why in wrong.items())

    return judge


def _is_true(value):
    return value is not None and value.strip().lower() == "true"


def _strict_servlet(properties):
    return {
        name: f"is {value or 'not set'}, not true"
        for name, value in properties.items()
        if not _is_true(value)
    }


def _flags_off(properties):
    """Boolean flags that default to false: wrong only when true."""
    return {name: "is true" for name, value in properties.items() if _is_true(value)}


def _connector_settings(message, judge=None, **defaults):
    """MANUAL with every Connector's attributes `defaults` ({name: Tomcat's
    default}), the default shown where one isn't set. `judge(evidence)`
    gives the verdict."""

    def check(instance):
        connectors = [
            common.location(instance.evidence["path"], c)
            | {
                "port": c.get("port"),
                "protocol": c.get("protocol"),
                "attributes": {
                    name: {
                        "value": c.get(name, default),
                        "default": name not in c.attrib,
                    }
                    for name, default in defaults.items()
                },
            }
            for c in common.connectors(instance)
        ]
        evidence = {"connectors": connectors}
        if judge is None:
            return Outcome("MANUAL", evidence, message)
        verdict, finding = judge(evidence)
        return Outcome("MANUAL", evidence, f"{message}; {finding}", verdict)

    return check


def _judge_connector_settings(required):
    """Judge for `_connector_settings`: `required` is {attribute: value it
    must have}, compared ignoring case. A Connector outside it fails,
    named with its port and line."""

    def judge(evidence):
        connectors = evidence["connectors"]
        if not connectors:
            return None, "no Connector found; not judged"
        values = [
            c["attributes"][name]["value"] for c in connectors for name in required
        ]
        if any("${" in value for value in values):
            return None, "a Connector setting is a ${property}; not judged"
        wrong = [
            f"{name}={c['attributes'][name]['value']} on port {c['port']} "
            f"(line {c['line']})"
            for c in connectors
            for name, want in required.items()
            if c["attributes"][name]["value"].strip().lower() != want
        ]
        if not wrong:
            return "PASS", "every Connector is as CIS requires"
        return "FAIL", f"{len(wrong)} Connector setting(s) wrong: {', '.join(wrong)}"

    return judge


def _int(connector, attribute, default, instance):
    value = connector.get(attribute)
    if value is None:
        return default
    try:
        return int(value.strip())
    except ValueError as exc:
        raise EvidenceError(
            f"{instance.evidence['path']}:{connector.sourceline}: "
            f"{attribute}={value!r} is not a number"
        ) from exc


def _connector_limit(attribute, key, http_default, ajp_default):
    """Every Connector's `attribute` (default by protocol) within the policy
    limit; non-positive means unlimited. `ajp_default` None: AJP has none."""

    def check(instance):
        limit = instance.policy[key]
        connectors = []
        for c in common.connectors(instance):
            if _is_ajp(c) and ajp_default is None:
                continue
            default = ajp_default if _is_ajp(c) else http_default
            value = _int(c, attribute, default, instance)
            connectors.append(
                common.location(instance.evidence["path"], c)
                | {
                    "port": c.get("port"),
                    "protocol": c.get("protocol"),
                    attribute: value,
                    "ok": 0 < value <= limit,
                }
            )
        evidence = {"limit": limit, "connectors": connectors}
        if not all(c["ok"] for c in connectors):
            return Outcome("FAIL", evidence, f"Connector {attribute} above {limit}")
        return Outcome("PASS", evidence, f"Every Connector {attribute} within {limit}")

    return check


def _force_ssl(instance):
    path = common.base_path(instance, "conf", "web.xml")
    guarantees = [
        common.location(path, e) | {"value": (e.text or "").strip()}
        for e in common.elements(common.xml(instance, path), "transport-guarantee")
    ]
    evidence = {"transport_guarantee": guarantees}
    if not any(g["value"] == "CONFIDENTIAL" for g in guarantees):
        return Outcome("FAIL", evidence, "conf/web.xml does not force CONFIDENTIAL")
    return Outcome(
        "PASS", evidence, "conf/web.xml sets transport-guarantee CONFIDENTIAL"
    )


def _context_attribute(attribute, elements=("Context",), allowed=None):
    def check(instance):
        exempt = instance.policy[allowed] if allowed else []
        on = []
        files = []
        for source in common.context_sources(instance):
            if source.path not in files:
                files.append(source.path)
            if source.name in exempt:
                continue
            root = source.root(instance)
            for name in elements:
                for e in common.elements(root, name):
                    if common.is_true(e.get(attribute)):
                        on.append(
                            common.location(source.path, e)
                            | {attribute: e.get(attribute)}
                        )
        evidence = {"files": files, "on": on}
        if exempt:
            evidence["exempt"] = exempt
        if on:
            outcome = Outcome("FAIL", evidence, f"{attribute} is true in a context")
        else:
            outcome = Outcome(
                "PASS", evidence, f"{attribute} is not true in any context"
            )
        return common.unless_inspected(outcome, common.applications(instance))

    return check


def _enable_lookups(instance):
    connectors = [
        common.location(instance.evidence["path"], c)
        | {"port": c.get("port"), "enableLookups": c.get("enableLookups")}
        for c in common.connectors(instance)
    ]
    on = [c for c in connectors if common.is_true(c["enableLookups"])]
    evidence = {"connectors": connectors}
    if on:
        return Outcome("FAIL", evidence, "Connector with enableLookups true")
    return Outcome("PASS", evidence, "No Connector resolves hosts")


def _server_listeners(instance, class_name):
    return [
        listener
        for listener in instance.server_xml.getroot().findall("Listener")
        if listener.get("className") == class_name
    ]


def _memory_leak_listener(instance):
    found = _server_listeners(instance, MEMORY_LEAK_LISTENER)
    evidence = {
        "listeners": [common.location(instance.evidence["path"], x) for x in found]
    }
    if not found:
        return Outcome("FAIL", evidence, "No JreMemoryLeakPreventionListener")
    return Outcome("PASS", evidence, "JreMemoryLeakPreventionListener present")


def _security_listener(instance):
    users = [u.lower() for u in instance.policy["security_listener_checked_os_users"]]
    umask = int(instance.policy["security_listener_minimum_umask"], 8)
    listeners = []
    for x in _server_listeners(instance, SECURITY_LISTENER):
        checked = x.get("checkedOsUsers", "root")
        minimum = x.get("minimumUmask", "0007")
        try:
            strict = int(minimum, 8) & umask == umask
        except ValueError:
            strict = False
        listed = {u.strip().lower() for u in checked.split(",")}
        listeners.append(
            common.location(instance.evidence["path"], x)
            | {
                "checkedOsUsers": checked,
                "minimumUmask": minimum,
                "ok": strict and set(users) <= listed,
            }
        )
    evidence = {
        "expected": {
            "checkedOsUsers": instance.policy["security_listener_checked_os_users"],
            "minimumUmask": instance.policy["security_listener_minimum_umask"],
        },
        "listeners": listeners,
    }
    if not any(x["ok"] for x in listeners):
        return Outcome("FAIL", evidence, "No SecurityListener with expected settings")
    return Outcome("PASS", evidence, "SecurityListener set with expected settings")


def _logged(sources, instance, app):
    """Whether a <Context> configuring `app` (`sources`, as `context_sources`
    gives: conf/context.xml, its server.xml <Context>, descriptor or own
    context.xml) sets logEffectiveWebXml. A descriptor of no application
    found logs none."""
    for source in sources:
        if not source.configures(app):
            continue
        root = source.root(instance, optional=True)
        if root is not None and common.is_true(root.get("logEffectiveWebXml")):
            return True
    return False


def _web_xml_settings(instance):
    deployed = common.applications(instance)
    if not deployed:
        return Outcome("NA", None, "No application deployed")
    sources = common.context_sources(instance)
    apps = []
    for app in (a for a in deployed if a.inspected):
        tree = common.xml(instance, app.file("web"), optional=True)
        complete = tree is not None and common.is_true(tree.get("metadata-complete"))
        apps.append(
            {
                "app": app.name,
                "location": app.location,
                "metadata_complete": complete,
                "log_effective_web_xml": _logged(sources, instance, app),
            }
        )
    evidence = {"apps": [a for a in apps if not all(a.values())] or apps}
    if not all(a["metadata_complete"] and a["log_effective_web_xml"] for a in apps):
        outcome = Outcome(
            "FAIL",
            evidence,
            "Application without metadata-complete or logEffectiveWebXml",
        )
    else:
        outcome = Outcome("PASS", evidence, "Every application complete and logged")
    return common.unless_inspected(outcome, deployed)


_STRICT_SERVLET = _jvm_properties(
    "org.apache.catalina.STRICT_SERVLET_COMPLIANCE",
    judge=_judge_properties(_strict_servlet),
)
_TOMCAT_9_FACADES = _jvm_properties(
    "org.apache.catalina.connector.RECYCLE_FACADES",
    judge=_judge_properties(_flags_off),
)
_TOMCAT_9_DELIMITERS = _jvm_properties(
    "org.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH",
    "org.apache.tomcat.util.buf.UDecoder.ALLOW_ENCODED_SLASH",
    judge=_judge_properties(_flags_off),
)
# Tomcat 10.1 dropped those system properties for Connector attributes.
_TOMCAT_10_1_FACADES = _connector_settings(
    "Check each Connector's discardFacades is true",
    _judge_connector_settings({"discardFacades": "true"}),
    discardFacades="true",
)
_TOMCAT_10_1_DELIMITERS = _connector_settings(
    "Check each Connector's allowBackslash is false and encodedSolidusHandling "
    "is reject",
    _judge_connector_settings(
        {"allowBackslash": "false", "encodedSolidusHandling": "reject"}
    ),
    allowBackslash="false",
    encodedSolidusHandling="reject",
)


def _controls(facades, delimiters):
    return (
        Control(
            "10.1",
            "Ensure Web content directory is on a separate partition from the "
            "Tomcat system files",
            1,
            False,
            10,
            _partition,
        ),
        Control(
            "10.2",
            "Restrict access to the web administration application",
            1,
            True,
            10,
            _admin_restricted,
        ),
        Control(
            "10.3", "Restrict manager application", 2, False, 10, _manager_restricted
        ),
        Control(
            "10.4",
            "Force SSL when accessing the manager application via HTTP",
            1,
            False,
            10,
            _manager_ssl,
        ),
        Control(
            "10.5", "Rename the manager application", 2, False, 10, _manager_renamed
        ),
        Control(
            "10.6",
            "Enable strict servlet Compliance",
            2,
            False,
            10,
            _STRICT_SERVLET,
        ),
        Control(
            "10.7",
            "Turn off session facade recycling",
            1,
            False,
            10,
            facades,
        ),
        Control(
            "10.8",
            "Do not allow additional path delimiters",
            2,
            False,
            10,
            delimiters,
        ),
        Control(
            "10.9",
            "Configure connectionTimeout",
            2,
            True,
            10,
            # AJP connectors default to no timeout (-1).
            _connector_limit("connectionTimeout", "connection_timeout", 60000, -1),
        ),
        Control(
            "10.10",
            "Configure maxHttpHeaderSize",
            2,
            True,
            10,
            _connector_limit("maxHttpHeaderSize", "max_http_header_size", 8192, None),
        ),
        Control("10.11", "Force SSL for all applications", 2, True, 10, _force_ssl),
        Control(
            "10.12",
            "Do not allow symbolic linking",
            1,
            True,
            10,
            _context_attribute("allowLinking", ("Context", "Resources")),
        ),
        Control(
            "10.13",
            "Do not run applications as privileged",
            1,
            True,
            10,
            _context_attribute("privileged", allowed="privileged_apps"),
        ),
        Control(
            "10.14",
            "Do not allow cross context requests",
            1,
            True,
            10,
            _context_attribute("crossContext"),
        ),
        Control(
            "10.15",
            "Do not resolve hosts on logging valves",
            2,
            True,
            10,
            _enable_lookups,
        ),
        Control(
            "10.16", "Enable memory leak listener", 1, True, 10, _memory_leak_listener
        ),
        Control(
            "10.17",
            "Setting Security Lifecycle Listener",
            1,
            True,
            10,
            _security_listener,
        ),
        Control(
            "10.18",
            "Use the logEffectiveWebXml and metadata-complete settings for "
            "deploying applications in production",
            1,
            True,
            10,
            _web_xml_settings,
        ),
        Control(
            "10.19",
            "Ensure Manager Application Passwords are Encrypted",
            1,
            False,
            10,
            _manager_digest,
        ),
    )


TOMCAT_9 = _controls(_TOMCAT_9_FACADES, _TOMCAT_9_DELIMITERS)
TOMCAT_10_1 = _controls(_TOMCAT_10_1_FACADES, _TOMCAT_10_1_DELIMITERS)
