"""Section 4 evidence filters: service account and file metadata."""

from ansible_collections.local.cis_audit.plugins.filter.tomcat_cis_audit import (
    tomcat_permission_evidence,
    tomcat_permission_paths,
    tomcat_service_account,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from policy import only_tomcat
from tomcat_bundle import RUN, control_record, instance_bundle, server_xml

SKIPPED = {"skipped": True, "changed": False}


def _ran(stdout, rc=0, stderr=""):
    return {"cmd": ["x"], "rc": rc, "stdout": stdout, "stderr": stderr}


def _unit(user="", group=""):
    return _ran(f"User={user}\nGroup={group}\n")


def test_running_jvm_account_wins_over_its_unit():
    account = tomcat_service_account(_ran("tomcat tomcat\n"), _unit("app"), "", "")

    assert account == {"user": "tomcat", "group": "tomcat"}


def test_stopped_unit_account_from_user_and_group():
    account = tomcat_service_account(SKIPPED, _unit("tomcat", "web"), "", "")

    assert account == {"user": "tomcat", "group": "web"}


def test_unit_without_user_runs_as_root():
    assert tomcat_service_account(SKIPPED, _unit(), "", "") == {
        "user": "root",
        "group": "root",
    }


def test_unit_user_without_group_takes_the_primary_group():
    unit = _unit("tomcat")

    assert tomcat_service_account(SKIPPED, unit, "", "") == {
        "user": "tomcat",
        "group": None,
    }
    assert tomcat_service_account(SKIPPED, unit, "", "", _ran("tc\n")) == {
        "user": "tomcat",
        "group": "tc",
    }


def test_overrides_win():
    account = tomcat_service_account(_ran("root root\n"), SKIPPED, "tc", "web")

    assert account == {"user": "tc", "group": "web"}


def test_user_override_takes_its_primary_group():
    ps = _ran("root root\n")

    assert tomcat_service_account(ps, SKIPPED, "tc", "")["group"] is None
    assert tomcat_service_account(ps, SKIPPED, "tc", "", _ran("tc\n"))["group"] == "tc"


def test_failed_lookups_leave_the_account_unknown():
    failed = _ran("", rc=1, stderr="error")

    assert tomcat_service_account(failed, failed, "", "", failed) == {
        "user": None,
        "group": None,
    }


def test_paths_listed_are_home_base_and_their_config():
    paths = tomcat_permission_paths({"home": "/opt/h", "base": "/opt/b"})

    assert paths[:2] == ["/opt/h", "/opt/b"]
    assert "/opt/h/bin" in paths
    assert "/opt/b/conf/web.xml" in paths
    # CIS names $CATALINA_HOME's: checked too when it is not the base.
    assert "/opt/h/conf/web.xml" in paths
    assert "/opt/b/bin" not in paths


def test_one_install_lists_each_path_once():
    paths = tomcat_permission_paths({"home": "/opt/t", "base": "/opt/t"})

    assert len(paths) == len(set(paths))
    assert paths.count("/opt/t/conf") == 1


def test_no_paths_without_home_and_base():
    assert tomcat_permission_paths({"home": None, "base": None}) == []


def test_permission_evidence_feeds_the_evaluator():
    bundle = instance_bundle(server_xml())
    instance = bundle["instances"][0]
    home = instance["catalina_home"]
    listing = _ran(f"tomcat_admin\ttomcat\t750\td\t{home}\n")

    bundle["instances"] = [
        tomcat_permission_evidence(
            instance, {"user": "tomcat", "group": "tomcat"}, listing
        )
    ]
    report = evaluate(bundle, only_tomcat("4.1"), [], RUN)

    assert control_record(report, "4.1")["status"] == "PASS"


def test_skipped_listing_is_an_error():
    bundle = instance_bundle(server_xml())
    bundle["instances"] = [
        tomcat_permission_evidence(
            bundle["instances"][0], {"user": None, "group": "tomcat"}, SKIPPED
        )
    ]
    report = evaluate(bundle, only_tomcat("4.1"), [], RUN)

    assert control_record(report, "4.1")["status"] == "ERROR"
