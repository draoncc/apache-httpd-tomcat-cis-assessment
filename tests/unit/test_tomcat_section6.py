"""CIS Tomcat section 6: Connector Security."""

import json

import pytest
from ansible_collections.local.cis_audit.plugins.filter.tomcat_cis_audit import (
    tomcat_report,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from collected import PLATFORMS
from policy import only_tomcat
from tomcat_bundle import (
    BASE,
    RUN,
    SECRET_CONFIG,
    SECRETS,
    SERVER_XML,
    control_record,
    instance_bundle,
    server_xml,
    tomcat_collected,
)

SECTION_6 = ("6.1", "6.2", "6.3", "6.4", "6.5")
HTTP = '<Connector port="8080" protocol="HTTP/1.1"/>'
AJP = '<Connector port="8009" protocol="AJP/1.3" secretRequired="false"/>'


def _tls(attributes="", host_config=None):
    """An SSL connector; `host_config` the attributes of its SSLHostConfig."""
    inner = "" if host_config is None else f"<SSLHostConfig {host_config}/>"
    return (
        '<Connector port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol"'
        f' SSLEnabled="true" {attributes}>{inner}</Connector>'
    )


SECURE_TLS = _tls(
    'scheme="https" secure="true"',
    'protocols="TLSv1.2+TLSv1.3" certificateVerification="required"',
)


def _service(*connectors):
    return server_xml(
        "k3Jx9q2Lw",
        '  <Service name="Catalina">\n'
        + "".join(f"    {c}\n" for c in connectors)
        + "  </Service>\n",
    )


def _report(*connectors, policy=None, version="10.1.60"):
    return evaluate(
        instance_bundle(_service(*connectors), version),
        only_tomcat(*SECTION_6) | (policy or {}),
        [],
        RUN,
    )


def _status(control_id, *connectors, **kwargs):
    return control_record(_report(*connectors, **kwargs), control_id)["status"]


# 6.1 Setup Client-cert Authentication


@pytest.mark.parametrize("version", ["9.0.98", "10.1.60"])
def test_required_client_certificate_passes(version):
    assert _status("6.1", SECURE_TLS, version=version) == "PASS"


def test_legacy_connector_client_auth_passes():
    assert _status("6.1", _tls('clientAuth="true"'), version="9.0.98") == "PASS"


@pytest.mark.parametrize(
    "connector",
    [
        _tls(host_config='certificateVerification="optional"'),
        _tls(host_config=""),
        _tls('clientAuth="false"'),
    ],
)
def test_client_certificate_not_required_fails(connector):
    assert _status("6.1", connector) == "FAIL"


def test_no_ssl_connector_has_no_client_cert_authentication():
    record = control_record(_report(HTTP), "6.1")

    assert record["status"] == "FAIL"
    assert record["evidence"]["connectors"][0]["port"] == "8080"


# 6.2 Ensure SSLEnabled is set to True for Sensitive Connectors


@pytest.mark.parametrize("version", ["9.0.98", "10.1.60"])
def test_every_http_connector_ssl_enabled_passes(version):
    assert _status("6.2", SECURE_TLS, AJP, version=version) == "PASS"


def test_plaintext_http_connector_fails():
    record = control_record(_report(SECURE_TLS, HTTP), "6.2")

    assert record["status"] == "FAIL"
    assert [c["port"] for c in record["evidence"]["failing"]] == ["8080"]


def test_plaintext_connector_on_an_approved_port_passes():
    policy = {"plaintext_connector_ports": ["8080"]}

    assert _status("6.2", SECURE_TLS, HTTP, policy=policy) == "PASS"


def test_approved_plaintext_ports_from_an_extra_var_string():
    policy = only_tomcat("6.2") | {"plaintext_connector_ports": "8080, 8081"}

    report = tomcat_report(instance_bundle(_service(HTTP)), policy, [], RUN)

    assert control_record(report, "6.2")["status"] == "PASS"


def test_only_ajp_connectors_is_na():
    assert _status("6.2", AJP) == "NA"


# 6.3 Ensure scheme is set accurately


def test_accurate_scheme_passes():
    assert _status("6.3", SECURE_TLS, HTTP, AJP) == "PASS"


@pytest.mark.parametrize("control_id", ["6.3", "6.4"])
def test_ajp_only_is_na(control_id):
    # AJP takes scheme and secure from the proxy's request.
    assert _status(control_id, AJP) == "NA"


@pytest.mark.parametrize(
    "connector",
    [_tls('secure="true"'), '<Connector port="8080" scheme="https"/>'],
)
def test_inaccurate_scheme_fails(connector):
    record = control_record(_report(connector), "6.3")

    assert record["status"] == "FAIL"
    assert len(record["evidence"]["failing"]) == 1


# 6.4 Ensure secure is set to true only for SSL-enabled Connectors


def test_secure_only_on_ssl_connectors_passes():
    assert _status("6.4", SECURE_TLS, HTTP) == "PASS"


@pytest.mark.parametrize(
    "connector",
    [_tls('scheme="https"'), '<Connector port="8080" secure="true"/>'],
)
def test_secure_mismatching_ssl_fails(connector):
    assert _status("6.4", connector) == "FAIL"


# 6.5 Ensure 'sslProtocol' is Configured Correctly for Secure Connectors


@pytest.mark.parametrize(
    "connector",
    [
        SECURE_TLS,
        _tls(host_config='sslProtocol="TLSv1.3"'),
        _tls('sslProtocol="TLSv1.2"'),
        _tls('sslEnabledProtocols="TLSv1.2,TLSv1.3"'),
        # protocols, not the SSLContext name, decides what is enabled.
        _tls(host_config='sslProtocol="TLS" protocols="TLSv1.3"'),
    ],
)
def test_approved_ssl_protocols_pass(connector):
    assert _status("6.5", connector, version="9.0.98") == "PASS"


@pytest.mark.parametrize(
    "connector",
    [
        _tls(),
        _tls(host_config=""),
        _tls('sslProtocol="TLS"'),
        _tls(host_config='protocols="TLSv1.1+TLSv1.2"'),
        _tls(host_config='protocols="all"'),
        _tls(host_config='protocols="+TLSv1.2 -TLSv1.1"'),
    ],
)
def test_unset_or_unapproved_ssl_protocols_fail(connector):
    record = control_record(_report(connector), "6.5")

    assert record["status"] == "FAIL"
    assert record["evidence"]["approved"] == ["TLSv1.2", "TLSv1.3"]


def test_approved_ssl_protocols_follow_policy():
    policy = {"ssl_protocols": ["TLSv1.3"]}

    assert _status("6.5", SECURE_TLS, policy=policy) == "FAIL"


def test_no_ssl_connector_is_na_for_ssl_protocol():
    assert _status("6.5", HTTP) == "NA"


# Evidence


@pytest.mark.parametrize("control_id", SECTION_6)
def test_unreadable_server_xml_is_error(control_id):
    bundle = instance_bundle(server_xml())
    bundle["instances"][0]["files"][SERVER_XML] = {"error": "file is not readable"}

    record = control_record(evaluate(bundle, {}, [], RUN), control_id)

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


def test_commented_out_connector_is_not_judged():
    assert _status("6.2", SECURE_TLS, f"<!-- {HTTP} -->") == "PASS"


KEYSTORE = f"{BASE}/conf/app1.p12"
KEYSTORE_CONNECTOR = (
    '<Connector port="8443" SSLEnabled="true"'
    ' truststoreFile="/etc/pki/tomcat/trust.jks">'
    "<SSLHostConfig>"
    '<Certificate certificateKeystoreFile="conf/app1.p12"'
    ' certificateKeystorePassword="Keyst0rePass"/>'
    "</SSLHostConfig></Connector>"
)


def _keystore_bundle(keystores):
    bundle = instance_bundle(_service(KEYSTORE_CONNECTOR))
    bundle["instances"][0]["keystores"] = keystores
    return bundle


def test_keystores_are_reported_by_metadata():
    metadata = {
        "exists": True,
        "isdir": False,
        "owner": "root",
        "group": "tomcat",
        "mode": "0640",
    }
    bundle = _keystore_bundle(
        {
            KEYSTORE: metadata,
            "/etc/pki/tomcat/trust.jks": {"exists": False},
        }
    )

    record = control_record(evaluate(bundle, only_tomcat("6.2"), [], RUN), "6.2")

    [connector] = record["evidence"]["connectors"]
    assert connector["keystores"] == [
        {"attribute": "truststoreFile", "path": "/etc/pki/tomcat/trust.jks"}
        | {"exists": False},
        {"attribute": "certificateKeystoreFile", "path": KEYSTORE} | metadata,
    ]


def test_keystore_without_collected_metadata_says_so():
    record = control_record(
        evaluate(_keystore_bundle({}), only_tomcat("6.2"), [], RUN), "6.2"
    )

    keystores = record["evidence"]["connectors"][0]["keystores"]
    assert {k["error"] for k in keystores} == {"not collected"}


@pytest.mark.parametrize("version", ["9.0.98", "10.1.60"])
def test_keystore_and_truststore_passwords_never_appear(version):
    report = evaluate(
        instance_bundle(SECRET_CONFIG, version), only_tomcat(*SECTION_6), [], RUN
    )

    output = json.dumps(report)
    assert {r["control_id"] for r in report["records"]} == set(SECTION_6)
    for name, value in SECRETS.items():
        assert value not in output, name


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_stock_config(platform):
    # Stock server.xml: one plain HTTP/1.1 connector on 8080.
    report = evaluate(tomcat_collected(platform), only_tomcat(*SECTION_6), [], RUN)

    statuses = {c: control_record(report, c)["status"] for c in SECTION_6}
    assert statuses == {
        "6.1": "FAIL",
        "6.2": "FAIL",
        "6.3": "PASS",
        "6.4": "PASS",
        "6.5": "NA",
    }
