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
