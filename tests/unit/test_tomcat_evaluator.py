import copy
import json

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.report_html import (
    host_html,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from collected import PLATFORMS
from policy import only_tomcat
from tomcat_bundle import (
    RUN,
    SECRET_CONFIG,
    SECRETS,
    SERVER_XML,
    control_record,
    control_records,
    instance_bundle,
    server_xml,
    tomcat_collected,
)
from tomcat_config_bundle import config_bundle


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
    report = evaluate(instance_bundle(server_xml(shutdown), version), {}, [], RUN)

    record = control_record(report, "3.1")
    assert record["status"] == status
    assert (record["benchmark_title"], record["benchmark_version"]) == (
        title,
        benchmark_version,
    )
    assert record["benchmark_mismatch"] is False
    assert record["product_version"] == version


def test_tomcat_11_is_audited_against_10_1_with_mismatch_on_every_record():
    report = evaluate(instance_bundle(server_xml(), "11.0.2"), {}, [], RUN)

    assert report["records"]
    for record in report["records"]:
        assert record["benchmark_version"] == "v1.0.0"
        assert record["benchmark_title"] == "CIS Apache Tomcat 10.1 Benchmark"
        assert record["benchmark_mismatch"] is True


@pytest.mark.parametrize("version", ["7.0.109", "8.0.53", "8.5.100", "10.0.27"])
def test_end_of_life_version_gets_one_finding_and_no_controls(version):
    report = evaluate(instance_bundle(server_xml(), version), {}, [], RUN)

    [record] = report["records"]
    assert record["status"] == "FAIL"
    assert record["control_id"] is None
    assert record["instance"] == "tomcat-app1.service"
    assert record["product_version"] == version
    assert "end of life" in record["message"]
    assert record["benchmark_title"] is None


@pytest.mark.parametrize("version", [None, "12.0.0", "6.0.53", "garbage"])
def test_unknown_or_unsupported_version_is_one_error(version):
    report = evaluate(instance_bundle(server_xml(), version), {}, [], RUN)

    [record] = report["records"]
    assert record["status"] == "ERROR"
    assert record["control_id"] is None


def test_unreadable_server_xml_is_error():
    bundle = instance_bundle(server_xml())
    bundle["instances"][0]["files"][SERVER_XML] = {"error": "Permission denied"}

    record = control_record(evaluate(bundle, {}, [], RUN), "3.1")

    assert record["status"] == "ERROR"
    assert "Permission denied" in record["message"]


def test_malformed_server_xml_is_error_not_fail():
    # A grep audit would match shutdown="SHUTDOWN" here; XML parsing must not.
    bundle = instance_bundle('<Server shutdown="SHUTDOWN">')

    record = control_record(evaluate(bundle, {}, [], RUN), "3.1")

    assert record["status"] == "ERROR"
    assert "XML" in record["message"]


def test_commented_out_server_element_is_not_evaluated():
    xml = '<!-- <Server shutdown="x9"> -->\n<Server port="8005" shutdown="SHUTDOWN"/>\n'

    record = control_record(evaluate(instance_bundle(xml), {}, [], RUN), "3.1")

    assert record["status"] == "FAIL"
    assert record["evidence"]["line"] == 2


def test_external_entities_are_not_resolved():
    xml = (
        '<!DOCTYPE Server [<!ENTITY s SYSTEM "file:///etc/hostname">]>\n'
        '<Server shutdown="&s;"/>\n'
    )

    record = control_record(evaluate(instance_bundle(xml), {}, [], RUN), "3.1")

    assert record["status"] in ("PASS", "ERROR")
    assert "file:///etc/hostname" not in str(record)


@pytest.mark.parametrize("version", ["9.0.98", "10.1.60", "11.0.2"])
def test_no_secret_value_appears_anywhere_in_the_report(version):
    report = evaluate(instance_bundle(SECRET_CONFIG, version), {}, [], RUN)

    output = json.dumps(report)
    for name, value in SECRETS.items():
        assert value not in output, name


DB_PASSWORD = "Db-Pa55w0rd"


@pytest.mark.parametrize("version", ["9.0.98", "10.1.60"])
def test_context_xml_resource_password_never_appears_in_the_report(version):
    # The password is quoted where a control reports a value (7.4, 7.5 show
    # an AccessLogValve's attributes): value scrubbing masks it there too.
    resource = (
        f'<Context>\n  <Resource name="jdbc/shop" password="{DB_PASSWORD}"/>\n'
        "</Context>\n"
    )
    valve = (
        '<Context><Valve className="org.apache.catalina.valves.AccessLogValve" '
        f'directory="/srv/{DB_PASSWORD}" pattern="%t {DB_PASSWORD}"/></Context>'
    )
    bundle = config_bundle(
        conf={"context.xml": resource},
        apps={"shop": {"context": valve}},
        version=version,
    )

    report = evaluate(bundle, {}, [], RUN)

    assert DB_PASSWORD not in json.dumps(report)
    assert DB_PASSWORD not in host_html(report)


def test_application_web_xml_secret_parameter_never_appears_in_the_report():
    web = (
        '<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee"><context-param>'
        f"<param-name>db.password</param-name><param-value>{DB_PASSWORD}"
        "</param-value></context-param></web-app>"
    )
    valve = (
        '<Context><Valve className="org.apache.catalina.valves.AccessLogValve" '
        f'pattern="%t {DB_PASSWORD}"/></Context>'
    )
    bundle = config_bundle(apps={"shop": {"web": web, "context": valve}})

    report = evaluate(bundle, {}, [], RUN)

    assert DB_PASSWORD not in json.dumps(report)


WAIVER = {"justification": "Port disabled", "expiration_date": "2027-06-30"}


@pytest.mark.parametrize("key", ["3.1", "3.1@tomcat-app1.service"])
def test_waiver_marks_control_waived(key):
    report = evaluate(instance_bundle(server_xml()), {}, [{key: WAIVER}], RUN)

    record = control_record(report, "3.1")
    assert record["status"] == "WAIVED"
    assert record["waiver"]["justification"] == "Port disabled"
    assert record["evidence"]["shutdown"] == "SHUTDOWN"


def test_waiver_for_another_instance_does_not_apply():
    waivers = [{"3.1@tomcat-app2.service": WAIVER}]

    record = control_record(
        evaluate(instance_bundle(server_xml()), {}, waivers, RUN), "3.1"
    )

    assert record["status"] == "FAIL"


def test_control_toggled_off_has_no_record():
    report = evaluate(instance_bundle(server_xml()), {"rule_3_1": False}, [], RUN)

    assert control_records(report, "3.1") == []


def test_section_toggled_off_has_no_records():
    report = evaluate(instance_bundle(server_xml()), {"section3": False}, [], RUN)

    assert not [r for r in report["records"] if r["control_id"].startswith("3.")]


def test_level_1_profile_evaluates_only_level_1_controls():
    report = evaluate(instance_bundle(server_xml()), {"levels": [1]}, [], RUN)

    assert {r["level"] for r in report["records"]} == {1}
    assert report["levels"] == [1]


def test_root_only_config_is_error_for_insufficient_privilege():
    bundle = instance_bundle(server_xml())
    # As slurp reports it without root.
    unreadable = {"error": f"file is not readable: {SERVER_XML}"}
    bundle["instances"][0]["files"][SERVER_XML] = unreadable

    record = control_record(evaluate(bundle, {}, [], RUN), "3.1")

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


def test_host_without_instances_gets_one_na_record():
    bundle = instance_bundle(server_xml()) | {"instances": []}

    [record] = evaluate(bundle, {}, [], RUN)["records"]

    assert record["status"] == "NA"
    assert record["instance"] is None
    assert "Tomcat" in record["message"]


@pytest.mark.parametrize("platform", PLATFORMS)
def test_tomcat_records_carry_a_verdict_and_the_summary_counts_them(platform):
    # Stock config: server.info (2.1) and the plaintext UserDatabase Realm
    # (10.19) fail on each of the three instances; required connector
    # ports (1.2) are unset, so it has no verdict.
    policy = only_tomcat("1.2", "2.1", "10.19")
    report = evaluate(tomcat_collected(platform, instance=None), policy, [], RUN)

    verdicts = {(r["control_id"], r["verdict"]) for r in report["records"]}
    assert verdicts == {("1.2", None), ("2.1", "FAIL"), ("10.19", "FAIL")}
    assert report["summary"]["manual_verdict"] == {"PASS": 0, "FAIL": 6, "null": 3}


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_instances_are_reported_separately(platform):
    report = evaluate(tomcat_collected(platform, instance=None), {}, [], RUN)

    records = {r["instance"]: r for r in control_records(report, "3.1")}
    assert records["tomcat-app1.service"]["running"] is True
    assert records["tomcat-app2.service"]["running"] is False
    assert records["/opt/tomcat9"]["benchmark_title"] == "CIS Apache Tomcat 9 Benchmark"


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_with_secrets_passes_and_leaks_none(platform):
    bundle = copy.deepcopy(tomcat_collected(platform))
    bundle["instances"][0]["files"][SERVER_XML] = {"content": SECRET_CONFIG}

    report = evaluate(bundle, {}, [], RUN)

    assert control_record(report, "3.1")["status"] == "PASS"
    for value in SECRETS.values():
        assert value not in json.dumps(report)


@pytest.mark.parametrize("platform", PLATFORMS)
def test_report_carries_no_raw_config_content(platform):
    report = evaluate(tomcat_collected(platform, instance=None), {}, [], RUN)

    assert "<Connector" not in json.dumps(report)
