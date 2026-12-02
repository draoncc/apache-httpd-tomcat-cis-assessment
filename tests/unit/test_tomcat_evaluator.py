import copy
import json

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from collected import PLATFORMS, collected

RUN = {"run_id": "20261201T120000Z", "timestamp": "2026-12-01T12:00:00Z"}
BASE = "/opt/tomcat/app1"
SERVER_XML = f"{BASE}/conf/server.xml"


def _server_xml(shutdown="SHUTDOWN", body=""):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<Server port="8005" shutdown="{shutdown}">\n'
        f"{body}"
        "</Server>\n"
    )


def _bundle(server_xml, version="10.1.60"):
    return {
        "schema_version": 1,
        "host": {"name": "app1", "os_family": "RedHat", "os_version": "10.1"},
        "instances": [
            {
                "name": "tomcat-app1.service",
                "unit": "tomcat-app1.service",
                "path": SERVER_XML,
                "catalina_base": BASE,
                "catalina_home": "/opt/tomcat/apache-tomcat-10.1.34",
                "running": True,
                "product_version": version,
                "files": {SERVER_XML: {"content": server_xml}},
            }
        ],
    }


def _records(report, control_id):
    return [r for r in report["records"] if r["control_id"] == control_id]


def _record(report, control_id):
    [record] = _records(report, control_id)
    return record


def test_default_shutdown_command_fails():
    report = evaluate(_bundle(_server_xml("SHUTDOWN")), {}, [], RUN)

    assert _record(report, "3.1")["status"] == "FAIL"


def test_nondeterministic_shutdown_command_passes():
    report = evaluate(_bundle(_server_xml("k3Jx9q2Lw")), {}, [], RUN)

    assert _record(report, "3.1")["status"] == "PASS"


@pytest.mark.parametrize(
    ("version", "title", "benchmark_version"),
    [
        ("9.0.98", "CIS Apache Tomcat 9 Benchmark", "v1.2.0"),
        ("10.1.60", "CIS Apache Tomcat 10.1 Benchmark", "v1.0.0"),
    ],
)
@pytest.mark.parametrize(
    ("shutdown", "status"), [("SHUTDOWN", "FAIL"), ("x7Q", "PASS")]
)
def test_version_selects_its_benchmark(
    version, title, benchmark_version, shutdown, status
):
    report = evaluate(_bundle(_server_xml(shutdown), version), {}, [], RUN)

    record = _record(report, "3.1")
    assert record["status"] == status
    assert (record["benchmark_title"], record["benchmark_version"]) == (
        title,
        benchmark_version,
    )
    assert record["benchmark_mismatch"] is False
    assert record["product_version"] == version


def test_tomcat_11_is_audited_against_10_1_with_mismatch_on_every_record():
    report = evaluate(_bundle(_server_xml(), "11.0.2"), {}, [], RUN)

    assert report["records"]
    for record in report["records"]:
        assert record["benchmark_version"] == "v1.0.0"
        assert record["benchmark_title"] == "CIS Apache Tomcat 10.1 Benchmark"
        assert record["benchmark_mismatch"] is True


@pytest.mark.parametrize("version", ["7.0.109", "8.0.53", "8.5.100", "10.0.27"])
def test_end_of_life_version_gets_one_finding_and_no_controls(version):
    report = evaluate(_bundle(_server_xml(), version), {}, [], RUN)

    [record] = report["records"]
    assert record["status"] == "FAIL"
    assert record["control_id"] is None
    assert record["instance"] == "tomcat-app1.service"
    assert record["product_version"] == version
    assert "end of life" in record["message"]
    assert record["benchmark_title"] is None


@pytest.mark.parametrize("version", [None, "12.0.0", "6.0.53", "garbage"])
def test_unknown_or_unsupported_version_is_one_error(version):
    report = evaluate(_bundle(_server_xml(), version), {}, [], RUN)

    [record] = report["records"]
    assert record["status"] == "ERROR"
    assert record["control_id"] is None


def test_unreadable_server_xml_is_error():
    bundle = _bundle(_server_xml())
    bundle["instances"][0]["files"][SERVER_XML] = {"error": "Permission denied"}

    record = _record(evaluate(bundle, {}, [], RUN), "3.1")

    assert record["status"] == "ERROR"
    assert "Permission denied" in record["message"]


def test_malformed_server_xml_is_error_not_fail():
    # A grep audit would match shutdown="SHUTDOWN" here; XML parsing must not.
    bundle = _bundle('<Server shutdown="SHUTDOWN">')

    record = _record(evaluate(bundle, {}, [], RUN), "3.1")

    assert record["status"] == "ERROR"
    assert "XML" in record["message"]


def test_commented_out_server_element_is_not_evaluated():
    xml = '<!-- <Server shutdown="x9"> -->\n<Server port="8005" shutdown="SHUTDOWN"/>\n'

    record = _record(evaluate(_bundle(xml), {}, [], RUN), "3.1")

    assert record["status"] == "FAIL"
    assert record["evidence"]["line"] == 2


def test_external_entities_are_not_resolved():
    xml = (
        '<!DOCTYPE Server [<!ENTITY s SYSTEM "file:///etc/hostname">]>\n'
        '<Server shutdown="&s;"/>\n'
    )

    record = _record(evaluate(_bundle(xml), {}, [], RUN), "3.1")

    assert record["status"] in ("PASS", "ERROR")
    assert "file:///etc/hostname" not in str(record)


def test_unset_shutdown_reports_the_default():
    record = _record(evaluate(_bundle('<Server port="8005"/>'), {}, [], RUN), "3.1")

    assert record["status"] == "FAIL"
    assert record["evidence"]["default"] == "SHUTDOWN"


SECRETS = {
    "shutdown": "Sh7tdownS3cret",
    "keystorePass": "Keyst0rePass",
    "truststorePass": "Trustst0rePass",
    "certificateKeystorePassword": "CertKeyst0rePw",
    "certificateKeyPassword": "CertKeyPw",
    "password": "Re4lmPassw0rd",
    "connectionPassword": "C0nnectionPw",
    "secret": "Ajp5ecret",
}
SECRET_CONFIG = _server_xml(
    SECRETS["shutdown"],
    f"""  <Service name="Catalina">
    <Connector port="8443" SSLEnabled="true"
               keystorePass="{SECRETS["keystorePass"]}"
               truststorePass="{SECRETS["truststorePass"]}">
      <SSLHostConfig>
        <Certificate certificateKeystorePassword="{SECRETS["certificateKeystorePassword"]}"
                     certificateKeyPassword="{SECRETS["certificateKeyPassword"]}"/>
      </SSLHostConfig>
    </Connector>
    <Connector protocol="AJP/1.3" port="8009" secret="{SECRETS["secret"]}"/>
    <Engine name="Catalina" defaultHost="localhost">
      <Realm className="org.apache.catalina.realm.DataSourceRealm"
             connectionPassword="{SECRETS["connectionPassword"]}"/>
      <Realm className="org.apache.catalina.realm.JNDIRealm"
             password="{SECRETS["password"]}"/>
    </Engine>
  </Service>
""",
)


@pytest.mark.parametrize("version", ["9.0.98", "10.1.60", "11.0.2"])
def test_no_secret_value_appears_anywhere_in_the_report(version):
    report = evaluate(_bundle(SECRET_CONFIG, version), {}, [], RUN)

    output = json.dumps(report)
    for name, value in SECRETS.items():
        assert value not in output, name


def test_nondeterministic_shutdown_is_masked_in_evidence():
    record = _record(evaluate(_bundle(SECRET_CONFIG), {}, [], RUN), "3.1")

    assert record["status"] == "PASS"
    assert record["evidence"]["shutdown"] == "***"


def test_default_shutdown_stays_visible_as_evidence():
    record = _record(evaluate(_bundle(_server_xml("SHUTDOWN")), {}, [], RUN), "3.1")

    assert record["evidence"]["shutdown"] == "SHUTDOWN"


WAIVER = {"justification": "Port disabled", "expiration_date": "2027-06-30"}


@pytest.mark.parametrize("key", ["3.1", "3.1@tomcat-app1.service"])
def test_waiver_marks_control_waived(key):
    report = evaluate(_bundle(_server_xml()), {}, [{key: WAIVER}], RUN)

    record = _record(report, "3.1")
    assert record["status"] == "WAIVED"
    assert record["waiver"]["justification"] == "Port disabled"
    assert record["evidence"]["shutdown"] == "SHUTDOWN"


def test_waiver_for_another_instance_does_not_apply():
    waivers = [{"3.1@tomcat-app2.service": WAIVER}]

    record = _record(evaluate(_bundle(_server_xml()), {}, waivers, RUN), "3.1")

    assert record["status"] == "FAIL"


def test_control_toggled_off_has_no_record():
    report = evaluate(_bundle(_server_xml()), {"rule_3_1": False}, [], RUN)

    assert _records(report, "3.1") == []


def test_section_toggled_off_has_no_records():
    report = evaluate(_bundle(_server_xml()), {"section3": False}, [], RUN)

    assert not [r for r in report["records"] if r["control_id"].startswith("3.")]


def test_level_1_profile_evaluates_only_level_1_controls():
    report = evaluate(_bundle(_server_xml()), {"levels": [1]}, [], RUN)

    assert {r["level"] for r in report["records"]} == {1}
    assert report["levels"] == [1]


def test_root_only_config_is_error_for_insufficient_privilege():
    bundle = _bundle(_server_xml())
    # As slurp reports it without root.
    unreadable = {"error": f"file is not readable: {SERVER_XML}"}
    bundle["instances"][0]["files"][SERVER_XML] = unreadable

    record = _record(evaluate(bundle, {}, [], RUN), "3.1")

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


def test_host_without_instances_gets_one_na_record():
    bundle = _bundle(_server_xml()) | {"instances": []}

    [record] = evaluate(bundle, {}, [], RUN)["records"]

    assert record["status"] == "NA"
    assert record["instance"] is None
    assert "Tomcat" in record["message"]


def _collected(platform, instance=""):
    return collected(platform, instance, role="tomcat")


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_stock_config_fails(platform):
    record = _record(evaluate(_collected(platform), {}, [], RUN), "3.1")

    assert record["status"] == "FAIL"
    assert record["benchmark_version"] == "v1.0.0"
    assert record["evidence"] | {"line": None} == {
        "file": SERVER_XML,
        "line": None,
        "port": "8005",
        "shutdown": "SHUTDOWN",
    }
    assert not record["out_of_spec"]


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_instances_are_reported_separately(platform):
    report = evaluate(_collected(platform, instance=None), {}, [], RUN)

    records = {r["instance"]: r for r in _records(report, "3.1")}
    assert set(records) == {
        "tomcat-app1.service",
        "tomcat-app2.service",
        "/opt/tomcat9",
    }
    assert records["tomcat-app2.service"]["running"] is False
    assert records["/opt/tomcat9"]["benchmark_title"] == "CIS Apache Tomcat 9 Benchmark"


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_with_secrets_passes_and_leaks_none(platform):
    bundle = copy.deepcopy(_collected(platform))
    bundle["instances"][0]["files"][SERVER_XML] = {"content": SECRET_CONFIG}

    report = evaluate(bundle, {}, [], RUN)

    assert _record(report, "3.1")["status"] == "PASS"
    for value in SECRETS.values():
        assert value not in json.dumps(report)


@pytest.mark.parametrize("platform", PLATFORMS)
def test_report_carries_no_raw_config_content(platform):
    report = evaluate(_collected(platform, instance=None), {}, [], RUN)

    assert "<Connector" not in json.dumps(report)
