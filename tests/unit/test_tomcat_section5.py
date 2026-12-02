"""CIS Tomcat section 5: Configure Realms."""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from collected import PLATFORMS
from policy import only_tomcat
from tomcat_bundle import (
    RUN,
    SERVER_XML,
    control_record,
    instance_bundle,
    server_xml,
    tomcat_collected,
)

USER_DATABASE = "org.apache.catalina.realm.UserDatabaseRealm"
DATA_SOURCE = "org.apache.catalina.realm.DataSourceRealm"
LOCK_OUT = "org.apache.catalina.realm.LockOutRealm"


def _engine(realms):
    return server_xml(
        "k3Jx9q2Lw",
        '  <Service name="Catalina">\n'
        '    <Engine name="Catalina" defaultHost="localhost">\n'
        f"{realms}"
        "    </Engine>\n"
        "  </Service>\n",
    )


def _realm(class_name, inner=""):
    return f'<Realm className="{class_name}">{inner}</Realm>\n'


def _report(realms, version="10.1.60"):
    return evaluate(instance_bundle(_engine(realms), version), {}, [], RUN)


@pytest.mark.parametrize(
    "class_name",
    [
        "org.apache.catalina.realm.MemoryRealm",
        "org.apache.catalina.realm.JDBCRealm",
        USER_DATABASE,
        "org.apache.catalina.realm.JAASRealm",
    ],
)
def test_insecure_realm_fails(class_name):
    record = control_record(_report(_realm(LOCK_OUT, _realm(class_name))), "5.1")

    assert record["status"] == "FAIL"
    assert [r["className"] for r in record["evidence"]["realms"]] == [
        LOCK_OUT,
        class_name,
    ]


@pytest.mark.parametrize("version", ["9.0.98", "10.1.60"])
def test_secure_realm_passes(version):
    report = _report(_realm(LOCK_OUT, _realm(DATA_SOURCE)), version)

    assert control_record(report, "5.1")["status"] == "PASS"


def test_insecure_realm_commented_out_passes():
    report = _report(f"<!-- {_realm(USER_DATABASE)} -->{_realm(DATA_SOURCE)}")

    assert control_record(report, "5.1")["status"] == "PASS"


@pytest.mark.parametrize("control_id", ["5.1", "5.2"])
def test_unreadable_server_xml_is_error(control_id):
    bundle = instance_bundle(server_xml())
    bundle["instances"][0]["files"][SERVER_XML] = {"error": "file is not readable"}

    record = control_record(evaluate(bundle, {}, [], RUN), control_id)

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


@pytest.mark.parametrize("control_id", ["5.1", "5.2"])
def test_malformed_server_xml_is_error(control_id):
    record = control_record(
        evaluate(instance_bundle("<Server><Realm></Server>"), {}, [], RUN), control_id
    )

    assert record["status"] == "ERROR"


def test_lockout_realm_wrapping_every_realm_passes():
    report = _report(_realm(LOCK_OUT, _realm(DATA_SOURCE)))

    assert control_record(report, "5.2")["status"] == "PASS"


def test_no_lockout_realm_fails():
    record = control_record(_report(_realm(DATA_SOURCE)), "5.2")

    assert record["status"] == "FAIL"
    assert record["evidence"]["realms"][0]["className"] == DATA_SOURCE


def test_no_realm_at_all_fails():
    assert control_record(_report(""), "5.2")["status"] == "FAIL"


def test_realm_outside_the_lockout_realm_fails():
    combined = "org.apache.catalina.realm.CombinedRealm"
    realms = _realm(
        combined, _realm(LOCK_OUT, _realm(DATA_SOURCE)) + _realm(DATA_SOURCE)
    )

    record = control_record(_report(realms), "5.2")

    assert record["status"] == "FAIL"
    assert record["evidence"]["unprotected"] == [
        {"className": DATA_SOURCE, "line": record["evidence"]["realms"][3]["line"]}
    ]


def test_lockout_realm_inside_another_realm_passes():
    combined = "org.apache.catalina.realm.CombinedRealm"
    realms = _realm(combined, _realm(LOCK_OUT, _realm(DATA_SOURCE)))

    assert control_record(_report(realms), "5.2")["status"] == "PASS"


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_stock_config_wraps_user_database_realm_in_lockout(platform):
    # Stock server.xml: LockOutRealm > UserDatabaseRealm.
    report = evaluate(tomcat_collected(platform), only_tomcat("5.1", "5.2"), [], RUN)

    secure, lockout = control_record(report, "5.1"), control_record(report, "5.2")
    assert (secure["status"], lockout["status"]) == ("FAIL", "PASS")
    assert [r["className"] for r in secure["evidence"]["realms"]] == [
        LOCK_OUT,
        USER_DATABASE,
    ]
