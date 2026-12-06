"""CIS Tomcat section 1: Remove Extraneous Resources."""

from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from tomcat_bundle import (
    RUN,
    control_record,
    instance_bundle,
    server_xml,
)
from tomcat_config_bundle import APP_BASE, config_bundle

CONNECTORS = server_xml(
    "k3Jx9q2Lw",
    """  <Service name="Catalina">
    <Connector port="8080" protocol="HTTP/1.1" connectionTimeout="20000"/>
    <Connector protocol="AJP/1.3" address="::1" port="8009" secret="Ajp5ecret"/>
  </Service>
""",
)


def test_connectors_are_listed_for_manual_review():
    record = control_record(evaluate(instance_bundle(CONNECTORS), {}, [], RUN), "1.2")

    assert record["status"] == "MANUAL"
    assert record["evidence"]["connectors"] == [
        {"line": 4, "port": "8080", "protocol": "HTTP/1.1", "address": None},
        {"line": 5, "port": "8009", "protocol": "AJP/1.3", "address": "::1"},
    ]


def _connector_record(policy):
    report = evaluate(instance_bundle(CONNECTORS), policy, [], RUN)
    return control_record(report, "1.2")


def test_connectors_not_judged_without_a_required_port_policy():
    record = _connector_record({})

    assert (record["status"], record["verdict"]) == ("MANUAL", None)
    assert record["evidence"]["required_ports"] == []


def test_only_required_connectors_judged_pass():
    record = _connector_record({"required_connector_ports": [8080, 8009, 8443]})

    assert (record["status"], record["verdict"]) == ("MANUAL", "PASS")


def test_connector_outside_the_required_ports_judged_fail_naming_it():
    record = _connector_record({"required_connector_ports": [8080]})

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert "1 Connector(s) not required: port 8009 (line 5)" in record["message"]


def test_connector_with_an_unresolved_port_is_not_judged():
    config = CONNECTORS.replace('port="8009"', 'port="${ajp.port}"')
    policy = {"required_connector_ports": [8080]}

    report = evaluate(instance_bundle(config), policy, [], RUN)

    assert control_record(report, "1.2")["verdict"] is None


def test_unparseable_server_xml_is_an_error_for_connector_review():
    record = control_record(evaluate(instance_bundle("<Server"), {}, [], RUN), "1.2")

    assert record["status"] == "ERROR"


STOCK_APPS = ("docs", "examples", "host-manager", "manager", "ROOT")
# Two Hosts: the stock one, and one with an absolute appBase.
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


def _extraneous(bundle):
    return control_record(evaluate(bundle, {}, [], RUN), "1.1")


def test_stock_applications_in_every_host_are_listed_for_manual_review():
    apps = {app: {} for app in STOCK_APPS} | {"/srv/shop/cart": {}}
    apps |= {"/srv/shop/manager.war": {}}

    record = _extraneous(config_bundle(TWO_HOSTS, apps=apps))

    assert record["status"] == "MANUAL"
    assert record["evidence"]["extraneous"] == sorted(
        [f"{APP_BASE}/{app}" for app in STOCK_APPS] + ["/srv/shop/manager.war"]
    )
    assert {
        "host": "shop.example",
        "name": "cart",
        "location": "/srv/shop/cart",
        "kind": "directory",
    } in record["evidence"]["applications"]


def test_stock_application_at_an_external_doc_base_is_extraneous():
    descriptor = '<Context docBase="/opt/samples/examples"/>'
    bundle = config_bundle(
        conf={"Catalina/localhost/examples.xml": descriptor},
        doc_bases=["/opt/samples/examples"],
    )

    assert _extraneous(bundle)["evidence"]["extraneous"] == ["/opt/samples/examples"]


# CATALINA_HOME of `instance_bundle`, apart from its CATALINA_BASE.
HOME_WEBAPPS = "/opt/tomcat/apache-tomcat-10.1.34/webapps"


def test_stock_applications_in_catalina_home_webapps_are_extraneous():
    # CIS audits $CATALINA_HOME/webapps, deployed by a Host or not.
    apps = {f"{HOME_WEBAPPS}/examples": {}, f"{HOME_WEBAPPS}/docs.war": {}}
    apps |= {f"{HOME_WEBAPPS}/shop": {}, "manager": {}}

    record = _extraneous(config_bundle(apps=apps))

    assert record["evidence"]["extraneous"] == sorted(
        [f"{APP_BASE}/manager", f"{HOME_WEBAPPS}/docs.war", f"{HOME_WEBAPPS}/examples"]
    )
    # Not applications: no Host deploys them.
    assert [a["name"] for a in record["evidence"]["applications"]] == ["manager"]


def test_no_application_leaves_nothing_to_review():
    record = _extraneous(config_bundle())

    assert (record["status"], record["verdict"]) == ("MANUAL", "PASS")
    assert record["evidence"]["extraneous"] == []


def test_stock_application_judged_fail_naming_it():
    record = _extraneous(config_bundle(apps={"examples": {}}))

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert (
        f"1 stock web application(s) present: {APP_BASE}/examples"
        in (record["message"])
    )


def test_missing_app_base_leaves_nothing_to_review():
    bundle = config_bundle()
    bundle["instances"][0]["commands"]["app_bases"] |= {
        "rc": 1,
        "stderr": f"find: '{APP_BASE}': No such file or directory\n",
    }

    assert _extraneous(bundle)["evidence"]["extraneous"] == []


def test_unreadable_app_base_is_an_error():
    bundle = config_bundle()
    bundle["instances"][0]["commands"]["app_bases"] |= {
        "rc": 1,
        "stderr": f"find: '{APP_BASE}': Permission denied\n",
    }

    record = _extraneous(bundle)

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


def test_uncollected_app_base_listing_is_an_error():
    bundle = config_bundle()
    del bundle["instances"][0]["commands"]["app_bases"]

    assert _extraneous(bundle)["status"] == "ERROR"


def test_app_base_listing_that_could_not_run_shows_the_command_as_typed():
    bundle = config_bundle()
    bundle["instances"][0]["commands"]["app_bases"] = {
        "argv": ["find", APP_BASE],
        "rc": None,
        "stdout": "",
        "stderr": "[Errno 2] No such file or directory: b'find'",
    }

    record = _extraneous(bundle)

    assert record["status"] == "ERROR"
    assert record["message"] == (
        f"find {APP_BASE} could not run: [Errno 2] No such file or directory: b'find'"
    )
