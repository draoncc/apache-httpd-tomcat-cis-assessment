"""CIS Tomcat section 2: Limit Server Platform Information Leaks."""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from tomcat_bundle import (
    RUN,
    control_record,
    instance_bundle,
    server_xml,
)


def _connectors(*attributes):
    """server.xml with one Connector per attribute string."""
    body = "".join(f"  <Connector {a}/>\n" for a in attributes)
    return server_xml("k3Jx9q2Lw", f'<Service name="Catalina">\n{body}</Service>\n')


def _record(config, control_id, **bundle):
    return control_record(
        evaluate(instance_bundle(config, **bundle), {}, [], RUN), control_id
    )


def test_connectors_without_x_powered_by_pass():
    record = _record(
        _connectors('port="8080"', 'port="8443" xpoweredBy="false"'), "2.4"
    )

    assert record["status"] == "PASS"


def test_connector_with_x_powered_by_fails():
    record = _record(_connectors('port="8080"', 'port="8443" xpoweredBy="TRUE"'), "2.4")

    assert record["status"] == "FAIL"
    assert [c["port"] for c in record["evidence"]["connectors"]] == ["8443"]
    assert record["evidence"]["connectors"][0]["line"] == 5


def test_unreadable_server_xml_is_an_error_for_connector_checks():
    bundle = instance_bundle("")
    [instance] = bundle["instances"]
    instance["files"][instance["path"]] = {"error": "file is not readable"}

    record = control_record(evaluate(bundle, {}, [], RUN), "2.4")

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


def test_connectors_with_a_neutral_server_header_pass():
    # CIS's own example value.
    record = _record(_connectors('port="8080" server="Apache"'), "2.7")

    assert record["status"] == "PASS"


@pytest.mark.parametrize(
    "server", ["", 'server="Apache-Coyote/1.1"', 'server="Apache Tomcat/10.1.34"']
)
def test_connector_with_a_missing_or_revealing_server_header_fails(server):
    record = _record(
        _connectors('port="8080" server="Apache"', f'port="8009" {server}'), "2.7"
    )

    assert record["status"] == "FAIL"
    assert [c["port"] for c in record["evidence"]["connectors"]] == ["8009"]
