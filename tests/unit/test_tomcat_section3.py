"""CIS Tomcat section 3: Protect the Shutdown Port."""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from collected import PLATFORMS
from tomcat_bundle import (
    RUN,
    SECRET_CONFIG,
    SERVER_XML,
    control_record,
    instance_bundle,
    server_xml,
    tomcat_collected,
)


def test_default_shutdown_command_fails():
    report = evaluate(instance_bundle(server_xml("SHUTDOWN")), {}, [], RUN)

    assert control_record(report, "3.1")["status"] == "FAIL"


def test_nondeterministic_shutdown_command_passes():
    report = evaluate(instance_bundle(server_xml("k3Jx9q2Lw")), {}, [], RUN)

    assert control_record(report, "3.1")["status"] == "PASS"


def test_unset_shutdown_reports_the_default():
    record = control_record(
        evaluate(instance_bundle('<Server port="8005"/>'), {}, [], RUN), "3.1"
    )

    assert record["status"] == "FAIL"
    assert record["evidence"]["default"] == "SHUTDOWN"


def test_nondeterministic_shutdown_is_masked_in_evidence():
    record = control_record(
        evaluate(instance_bundle(SECRET_CONFIG), {}, [], RUN), "3.1"
    )

    assert record["status"] == "PASS"
    assert record["evidence"]["shutdown"] == "***"


def test_default_shutdown_stays_visible_as_evidence():
    record = control_record(
        evaluate(instance_bundle(server_xml("SHUTDOWN")), {}, [], RUN), "3.1"
    )

    assert record["evidence"]["shutdown"] == "SHUTDOWN"


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_stock_config_fails(platform):
    record = control_record(evaluate(tomcat_collected(platform), {}, [], RUN), "3.1")

    assert record["status"] == "FAIL"
    assert record["benchmark_version"] == "v1.0.0"
    assert record["evidence"] | {"line": None} == {
        "file": SERVER_XML,
        "line": None,
        "port": "8005",
        "shutdown": "SHUTDOWN",
    }
    assert not record["out_of_spec"]


def _port_record(port):
    config = server_xml("k3Jx9q2Lw").replace('port="8005"', f'port="{port}"')
    return control_record(evaluate(instance_bundle(config), {}, [], RUN), "3.2")


def test_disabled_shutdown_port_passes():
    assert _port_record("-1")["status"] == "PASS"


def test_enabled_shutdown_port_fails():
    record = _port_record("8005")

    assert record["status"] == "FAIL"
    assert record["evidence"]["port"] == "8005"


def test_unset_shutdown_port_fails_with_the_default():
    record = control_record(
        evaluate(instance_bundle('<Server shutdown="x"/>'), {}, [], RUN), "3.2"
    )

    assert record["status"] == "FAIL"
    assert record["evidence"]["default"] == "8005"


def test_unparseable_server_xml_is_an_error():
    record = control_record(evaluate(instance_bundle("<Server"), {}, [], RUN), "3.2")

    assert record["status"] == "ERROR"
