"""CIS Tomcat section 1: Remove Extraneous Resources."""

from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from tomcat_bundle import (
    BASE,
    RUN,
    control_record,
    instance_bundle,
    server_xml,
)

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


def test_unparseable_server_xml_is_an_error_for_connector_review():
    record = control_record(evaluate(instance_bundle("<Server"), {}, [], RUN), "1.2")

    assert record["status"] == "ERROR"


HOME = "/opt/tomcat/apache-tomcat-10.1.34"
STOCK_APPS = ("docs", "examples", "host-manager", "manager", "ROOT")


def _webapps(stdout="", stderr="", rc=0):
    """Bundle whose webapps listing (`find ... -printf`) is given."""
    bundle = instance_bundle(CONNECTORS)
    bundle["instances"][0]["commands"] = {
        "webapps": {"argv": ["find"], "rc": rc, "stdout": stdout, "stderr": stderr}
    }
    return bundle


def _entry(path, type_="d"):
    return f"root\troot\t755\t{type_}\t{path}\n"


def test_stock_applications_are_listed_for_manual_review():
    listing = "".join(_entry(f"{HOME}/webapps/{app}") for app in STOCK_APPS)
    listing += _entry(f"{BASE}/webapps/shop.war", "f")

    record = control_record(evaluate(_webapps(listing), {}, [], RUN), "1.1")

    assert record["status"] == "MANUAL"
    assert record["evidence"]["extraneous"] == sorted(
        f"{HOME}/webapps/{app}" for app in STOCK_APPS
    )
    assert f"{BASE}/webapps/shop.war" in [
        e["path"] for e in record["evidence"]["webapps"]
    ]


def test_no_webapps_directory_leaves_nothing_to_review():
    missing = f"find: '{BASE}/webapps': No such file or directory\n"

    record = control_record(
        evaluate(_webapps(stderr=missing, rc=1), {}, [], RUN), "1.1"
    )

    assert record["status"] == "MANUAL"
    assert record["evidence"]["extraneous"] == []
    assert record["evidence"]["missing"] == [f"{BASE}/webapps"]


def test_unreadable_webapps_directory_is_an_error():
    denied = f"find: '{BASE}/webapps': Permission denied\n"

    record = control_record(evaluate(_webapps(stderr=denied, rc=1), {}, [], RUN), "1.1")

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


def test_uncollected_webapps_listing_is_an_error():
    record = control_record(evaluate(instance_bundle(CONNECTORS), {}, [], RUN), "1.1")

    assert record["status"] == "ERROR"
