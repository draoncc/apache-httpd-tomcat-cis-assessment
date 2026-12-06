"""CIS Tomcat section 7: Establish and Protect Logging Facilities."""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from collected import PLATFORMS
from policy import only_tomcat
from records import verdict_of
from tomcat_bundle import BASE, RUN, control_record, server_xml, tomcat_collected
from tomcat_config_bundle import (
    CONF,
    LOGS,
    SECURE_LOGS,
    app_file,
    app_location,
    config_bundle,
)

LOGGING = (
    "handlers=org.apache.juli.FileHandler\n"
    "org.apache.juli.FileHandler.level=INFO\n"
    "org.apache.juli.FileHandler.directory=${catalina.base}/logs\n"
)
VALVE = (
    '<Context>\n  <Valve className="org.apache.catalina.valves.AccessLogValve"'
    ' directory="{directory}" pattern="{pattern}"/>\n</Context>\n'
)
CIS_PATTERN = "%t %U %a %A %m %p %q %s"


def _record(bundle, control_id, policy=None):
    report = evaluate(bundle, only_tomcat(control_id) | (policy or {}), [], RUN)
    return control_record(report, control_id)


def _valve(pattern=CIS_PATTERN, directory="logs"):
    return VALVE.format(pattern=pattern, directory=directory)


# 7.1 Application specific logging


def test_every_application_with_its_own_logging_passes():
    bundle = config_bundle(apps={"shop": {"logging": LOGGING}})

    assert _record(bundle, "7.1")["status"] == "PASS"


def test_application_without_its_own_logging_fails():
    bundle = config_bundle(apps={"shop": {"logging": LOGGING}, "ROOT": {}})

    record = _record(bundle, "7.1")

    assert record["status"] == "FAIL"
    assert record["evidence"]["missing"] == [app_file("ROOT", "logging")]


def test_no_applications_is_not_applicable():
    assert _record(config_bundle(), "7.1")["status"] == "NA"


def test_unlisted_applications_are_an_error():
    bundle = config_bundle()
    bundle["instances"][0]["commands"]["app_bases"] |= {
        "rc": 1,
        "stderr": f"find: '{BASE}/webapps': Permission denied\n",
    }

    assert _record(bundle, "7.1")["status"] == "ERROR"


def _unlisted(bundle, directory=f"{BASE}/webapps", reason="Permission denied"):
    """`bundle` whose application config `find` could not list `directory`."""
    bundle["instances"][0]["unlisted"] = {directory: reason}
    return bundle


@pytest.mark.parametrize("control_id", ["7.1", "7.3", "7.5"])
def test_application_config_not_listed_is_an_error_not_a_fail(control_id):
    bundle = _unlisted(config_bundle(apps={"shop": {}}))

    record = _record(bundle, control_id)

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


def test_application_directory_not_listed_is_an_error():
    shop = f"{BASE}/webapps/shop/WEB-INF"
    bundle = _unlisted(config_bundle(apps={"shop": {}, "api": {}}), shop)

    assert _record(bundle, "7.1")["status"] == "ERROR"


def test_unreadable_application_logging_is_an_error():
    bundle = config_bundle(apps={"shop": {}})
    bundle["instances"][0]["files"][app_file("shop", "logging")] = {
        "error": "file is not readable"
    }

    assert _record(bundle, "7.1")["status"] == "ERROR"


# Applications in every Host, WARs and external docBases (7.1, 7.3, 7.5).

TWO_HOSTS = server_xml(
    "k3Jx9q2Lw",
    """  <Service name="Catalina">
    <Engine name="Catalina" defaultHost="localhost">
      <Host name="localhost" appBase="webapps"/>
      <Host name="shop.example" appBase="/srv/shop"/>
    </Engine>
  </Service>
""",
)
# Each control's config of an application: compliant, and its kind.
OWN_CONFIG = {
    "7.1": ({"logging": LOGGING}, "logging"),
    "7.3": ({"context": _valve()}, "context"),
    "7.5": ({"context": _valve()}, "context"),
}
PER_APPLICATION = pytest.mark.parametrize("control_id", sorted(OWN_CONFIG))


@PER_APPLICATION
def test_application_in_another_host_is_judged(control_id):
    compliant, _ = OWN_CONFIG[control_id]
    apps = {"shop": compliant, "/srv/shop/cart": {}}

    record = _record(config_bundle(TWO_HOSTS, apps=apps), control_id)

    assert record["status"] == "FAIL"
    assert "/srv/shop/cart/" in str(record["evidence"])


@PER_APPLICATION
def test_applications_in_every_host_compliant_pass(control_id):
    compliant, _ = OWN_CONFIG[control_id]
    apps = {"shop": compliant, "/srv/shop/cart": compliant}

    assert _record(config_bundle(TWO_HOSTS, apps=apps), control_id)["status"] == "PASS"


def _external(own):
    """Bundle with an application at docBase /srv/ext, outside webapps."""
    files = {app_file("/srv/ext", kind): {"content": c} for kind, c in own.items()}
    return config_bundle(
        conf={"Catalina/localhost/ext.xml": '<Context docBase="/srv/ext"/>'},
        files=files,
        doc_bases=["/srv/ext"],
    )


@PER_APPLICATION
def test_application_at_an_external_doc_base_is_judged_there(control_id):
    compliant, kind = OWN_CONFIG[control_id]

    assert _record(_external(compliant), control_id)["status"] == "PASS"
    failing = _record(_external({}), control_id)
    assert failing["status"] == "FAIL"
    assert app_file("/srv/ext", kind) in str(failing["evidence"])


@PER_APPLICATION
def test_war_is_not_inspected_and_manual_when_nothing_fails(control_id):
    compliant, _ = OWN_CONFIG[control_id]
    bundle = config_bundle(apps={"shop": compliant, "api.war": {}})

    record = _record(bundle, control_id)

    assert record["status"] == "MANUAL"
    assert record["evidence"]["not_inspected"] == [app_location("api.war")]


@PER_APPLICATION
def test_only_wars_are_manual_not_not_applicable(control_id):
    record = _record(config_bundle(apps={"api.war": {}}), control_id)

    assert record["status"] == "MANUAL"


@PER_APPLICATION
def test_war_does_not_hide_a_failing_application(control_id):
    record = _record(config_bundle(apps={"shop": {}, "api.war": {}}), control_id)

    assert record["status"] == "FAIL"
    assert record["evidence"]["not_inspected"] == [app_location("api.war")]


@pytest.mark.parametrize("control_id", ["7.2", "7.6"])
def test_war_logging_never_read_makes_logging_files_manual(control_id):
    # A WAR's WEB-INF/classes/logging.properties is never read.
    bundle = config_bundle(apps={"shop": {"logging": LOGGING}, "api.war": {}})

    record = _record(bundle, control_id)

    assert record["status"] == "MANUAL"
    assert record["evidence"]["not_inspected"] == [app_location("api.war")]


def test_war_beside_its_unpacked_directory_is_that_application():
    bundle = config_bundle(apps={"shop": {"logging": LOGGING}, "shop.war": {}})

    record = _record(bundle, "7.1")

    assert record["status"] == "PASS"
    assert record["evidence"]["apps"] == ["shop"]


# 7.2 Specify file handler in logging.properties files


def test_file_handler_in_every_logging_properties_passes():
    bundle = config_bundle(apps={"shop": {"logging": LOGGING}})

    assert _record(bundle, "7.2")["status"] == "PASS"


def test_console_only_application_logging_fails():
    console = "handlers=java.util.logging.ConsoleHandler\n"
    bundle = config_bundle(apps={"shop": {"logging": console}})

    record = _record(bundle, "7.2")

    assert record["status"] == "FAIL"
    assert record["evidence"]["files"][app_file("shop", "logging")]["handlers"] == [
        "java.util.logging.ConsoleHandler"
    ]


@pytest.mark.parametrize(
    "off", [".level=OFF\n", "org.apache.juli.FileHandler.level = OFF\n"]
)
def test_file_handler_logging_off_fails(off):
    bundle = config_bundle(conf={"logging.properties": LOGGING + off})

    assert _record(bundle, "7.2")["status"] == "FAIL"


def test_unreadable_logging_properties_is_an_error():
    bundle = config_bundle(conf={"logging.properties": None})
    bundle["instances"][0]["files"][f"{CONF}/logging.properties"] = {
        "error": "file is not readable"
    }

    record = _record(bundle, "7.2")

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


# 7.3 Ensure className is set correctly in context.xml


def test_access_log_valve_in_every_application_context_passes():
    bundle = config_bundle(apps={"shop": {"context": _valve()}})

    assert _record(bundle, "7.3")["status"] == "PASS"


def test_application_without_access_log_valve_fails():
    bundle = config_bundle(
        apps={"shop": {"context": "<Context/>"}, "ROOT": {}, "api": {}}
    )

    record = _record(bundle, "7.3")

    assert record["status"] == "FAIL"
    assert record["evidence"]["missing"] == [
        app_file("ROOT", "context"),
        app_file("api", "context"),
        app_file("shop", "context"),
    ]


def test_malformed_application_context_is_an_error():
    bundle = config_bundle(apps={"shop": {"context": "<Context>"}})

    assert _record(bundle, "7.3")["status"] == "ERROR"


# 7.4 Ensure directory in context.xml is a secure location (Manual)


def test_access_log_directories_are_manual_evidence():
    bundle = config_bundle(apps={"shop": {"context": _valve(directory="/srv/l")}})

    record = _record(bundle, "7.4")

    assert record["status"] == "MANUAL"
    [valve] = record["evidence"]["valves"]
    assert valve["file"] == app_file("shop", "context")
    assert (valve["configured"], valve["dir"]) == ("/srv/l", "/srv/l")


def test_secure_access_log_directory_judged_pass():
    # directory="logs" resolves against CATALINA_BASE: LOGS, tomcat_admin:tomcat 0750.
    bundle = config_bundle(apps={"shop": {"context": _valve()}})

    record = _record(bundle, "7.4")

    assert verdict_of(record) == ("MANUAL", "PASS")
    assert record["evidence"]["valves"][0]["dir"] == LOGS
    assert record["message"].endswith(
        "; every access log directory o-rwx, owned by tomcat_admin:tomcat"
    )


@pytest.mark.parametrize(
    "stat",
    [
        {"exists": True, "isdir": True, "owner": "tomcat_admin", "group": "tomcat"}
        | {"mode": "0755"},
        {"exists": True, "isdir": True, "owner": "root", "group": "tomcat"}
        | {"mode": "0750"},
        {"exists": False},
    ],
)
def test_open_misowned_or_missing_access_log_directory_judged_fail(stat):
    bundle = config_bundle(
        apps={"shop": {"context": _valve(directory="/srv/l")}},
        stats={"/srv/l": stat} | SECURE_LOGS,
    )

    record = _record(bundle, "7.4")

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert record["message"].endswith(
        "; 1 access log directory(ies) not o-rwx and owned by tomcat_admin:tomcat: "
        "/srv/l"
    )


def test_root_service_account_judges_access_log_directories_fail():
    bundle = config_bundle(apps={"shop": {"context": _valve()}})
    bundle["instances"][0]["account"] = {"user": "root", "group": "root"}

    record = _record(bundle, "7.4")

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert record["message"].endswith(
        "; runs as root:root; CIS expects a dedicated non-root service group"
    )
    assert record["evidence"]["group"] is None


def test_uninspected_access_log_directory_not_judged():
    bundle = config_bundle(
        apps={"shop": {"context": _valve(directory="/srv/l")}}, stats=SECURE_LOGS
    )

    record = _record(bundle, "7.4")

    assert verdict_of(record) == ("MANUAL", None)
    assert record["message"].endswith("; /srv/l: not inspected")


def test_no_access_log_valve_judged_pass():
    bundle = config_bundle(apps={"shop": {"context": "<Context/>"}})

    record = _record(bundle, "7.4")

    assert verdict_of(record) == ("MANUAL", "PASS")
    assert record["message"].endswith("; no AccessLogValve; nothing to secure")


@pytest.mark.parametrize("shop", [{"context": "<Context/>"}, {"context": _valve()}])
def test_access_log_directories_beside_a_war_not_judged(shop):
    bundle = config_bundle(apps={"shop": shop, "api.war": {}})

    record = _record(bundle, "7.4")

    assert verdict_of(record) == ("MANUAL", None)
    assert record["message"].endswith(
        f"; WAR(s) never inspected: {app_location('api.war')}"
    )


# 7.5 Ensure pattern in context.xml is correct


def test_pattern_with_every_required_field_passes():
    bundle = config_bundle(apps={"shop": {"context": _valve()}})

    assert _record(bundle, "7.5")["status"] == "PASS"


@pytest.mark.parametrize(
    "pattern",
    [
        "common",  # %h %l %u %t "%r" %s %b
        "%t %U %a %A %m %{p}r %q %s",  # %{..}r is not %p
    ],
)
def test_pattern_missing_a_required_field_fails(pattern):
    bundle = config_bundle(apps={"shop": {"context": _valve(pattern=pattern)}})

    record = _record(bundle, "7.5")

    assert record["status"] == "FAIL"
    assert "%p" in record["evidence"]["valves"][0]["missing"]


def test_required_fields_are_policy():
    bundle = config_bundle(apps={"shop": {"context": _valve(pattern="common")}})
    policy = {"access_log_pattern_fields": ["%h", "%t", "%s"]}

    assert _record(bundle, "7.5", policy)["status"] == "PASS"


def test_application_without_access_log_pattern_fails():
    bundle = config_bundle(apps={"shop": {"context": "<Context/>"}})

    assert _record(bundle, "7.5")["status"] == "FAIL"


# 7.6 Ensure directory in logging.properties is a secure location


def test_log_directory_owned_by_policy_and_closed_to_others_passes():
    assert _record(config_bundle(), "7.6")["status"] == "PASS"


@pytest.mark.parametrize(
    "change",
    [{"mode": "0755"}, {"owner": "root"}, {"group": "wheel"}],
)
def test_open_or_misowned_log_directory_fails(change):
    stat = {"exists": True, "isdir": True, "owner": "tomcat_admin"}
    stat |= {"group": "tomcat", "mode": "0750"} | change
    bundle = config_bundle(stats={LOGS: stat})

    record = _record(bundle, "7.6")

    assert record["status"] == "FAIL"
    assert record["evidence"]["dirs"][0]["dir"] == LOGS


def test_log_directory_owner_is_the_config_owner_policy():
    stat = {"exists": True, "isdir": True, "owner": "tomcat", "group": "tomcat"}
    bundle = config_bundle(stats={LOGS: stat | {"mode": "0770"}})
    policy = {"config_owner": "tomcat"}

    assert _record(bundle, "7.6", policy)["status"] == "PASS"


def test_log_directory_group_is_the_instance_service_group():
    stat = {"exists": True, "isdir": True, "owner": "tomcat_admin", "mode": "0750"}
    bundle = config_bundle(stats={LOGS: stat | {"group": "web"}})
    bundle["instances"][0]["account"] = {"user": "webuser", "group": "web"}

    record = _record(bundle, "7.6")

    assert record["status"] == "PASS"
    assert record["evidence"]["group"] == "web"


def test_log_directory_in_a_group_other_than_the_service_group_fails():
    bundle = config_bundle()  # logs dir group tomcat
    bundle["instances"][0]["account"] = {"user": "webuser", "group": "web"}

    assert _record(bundle, "7.6")["status"] == "FAIL"


def test_unknown_service_group_is_an_error_for_log_directories():
    bundle = config_bundle()
    bundle["instances"][0]["account"] = {"user": None, "group": None}

    record = _record(bundle, "7.6")

    assert record["status"] == "ERROR"
    assert "tomcat_cis_audit_service_group" in record["message"]


@pytest.mark.parametrize(
    "account", [("root", "root"), ("root", "tomcat"), ("tomcat", "root")]
)
def test_root_service_account_fails_log_directories(account):
    bundle = config_bundle()  # logs dir tomcat_admin:tomcat 0750
    bundle["instances"][0]["account"] = {"user": account[0], "group": account[1]}

    record = _record(bundle, "7.6")

    assert record["status"] == "FAIL"
    assert record["message"] == (
        f"runs as {account[0]}:{account[1]}; CIS expects a dedicated non-root "
        "service group"
    )
    assert record["evidence"]["group"] is None
    assert record["evidence"]["dirs"][0]["secure"] is True


def test_root_service_account_reports_open_log_directory_without_group():
    stat = {"exists": True, "isdir": True, "owner": "tomcat_admin"}
    bundle = config_bundle(stats={LOGS: stat | {"group": "tomcat", "mode": "0755"}})
    bundle["instances"][0]["account"] = {"user": "root", "group": "root"}

    record = _record(bundle, "7.6")

    assert record["status"] == "FAIL"
    assert record["message"] == (
        "runs as root:root; CIS expects a dedicated non-root service group; "
        "Log directory not o-rwx and owned by tomcat_admin"
    )
    assert record["evidence"]["dirs"][0]["secure"] is False


def test_missing_log_directory_fails():
    bundle = config_bundle(stats={LOGS: {"exists": False}})

    assert _record(bundle, "7.6")["status"] == "FAIL"


def test_uninspected_log_directory_is_an_error():
    bundle = config_bundle(stats={LOGS: {"error": "Permission denied"}})

    assert _record(bundle, "7.6")["status"] == "ERROR"


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_stock_logging(platform):
    report = evaluate(tomcat_collected(platform), {}, [], RUN)

    # Stock conf/logging.properties logs to files; app1's one application,
    # shop in its shop.example Host (molecule prepare), has its own.
    assert control_record(report, "7.2")["status"] == "PASS"
    record = control_record(report, "7.1")
    assert (record["status"], record["evidence"]["apps"]) == ("PASS", ["shop"])
    # app1 runs as root over a root-owned tarball tree.
    record = control_record(report, "7.6")
    assert record["status"] == "FAIL"
    assert record["message"].startswith("runs as root:root;")
    # shop's AccessLogValve directory is set up as CIS asks, but app1 runs
    # as root.
    record = control_record(report, "7.4")
    assert verdict_of(record) == ("MANUAL", "FAIL")
    [valve] = record["evidence"]["valves"]
    assert (valve["dir"], valve["owner"], valve["mode"]) == (
        "/var/log/app1-shop",
        "tomcat_admin",
        "0750",
    )


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_stock_tomcat9_applications(platform):
    report = evaluate(tomcat_collected(platform, "/opt/tomcat9"), {}, [], RUN)

    # Stock webapps ship no logging.properties of their own.
    assert control_record(report, "7.1")["status"] == "FAIL"
    assert control_record(report, "7.3")["status"] == "FAIL"
