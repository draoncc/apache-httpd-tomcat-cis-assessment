"""CIS Tomcat section 4: Protect Tomcat Configurations."""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from collected import PLATFORMS
from policy import only_tomcat
from tomcat_bundle import (
    BASE,
    RUN,
    control_record,
    instance_bundle,
    server_xml,
    tomcat_collected,
)

HOME = "/opt/tomcat/apache-tomcat-10.1.34"


def _line(path, owner="tomcat_admin", group="tomcat", mode="750", type_="d"):
    return f"{owner}\t{group}\t{mode}\t{type_}\t{path}\n"


def _bundle(lines, account=("tomcat", "tomcat"), stderr="", rc=0, version="10.1.60"):
    bundle = instance_bundle(server_xml(), version=version)
    instance = bundle["instances"][0]
    instance["catalina_home"] = HOME
    instance["account"] = {"user": account[0], "group": account[1]}
    instance["commands"] = {
        "permissions": {
            "argv": ["find", "-L", HOME, BASE, "-maxdepth", "0"],
            "rc": rc,
            "stdout": "".join(lines),
            "stderr": stderr,
        }
    }
    return bundle


def _record(bundle, control_id, **policy):
    report = evaluate(bundle, only_tomcat(control_id) | policy, [], RUN)
    return control_record(report, control_id)


def test_catalina_home_owned_by_admin_and_service_group_passes():
    record = _record(_bundle([_line(HOME)]), "4.1")

    assert record["status"] == "PASS"


def test_catalina_home_owned_by_the_service_user_fails():
    record = _record(_bundle([_line(HOME, owner="tomcat")]), "4.1")

    assert record["status"] == "FAIL"
    assert "owner tomcat, not tomcat_admin" in record["message"]


def test_catalina_home_in_another_group_than_the_service_group_fails():
    record = _record(_bundle([_line(HOME, group="root")]), "4.1")

    assert record["status"] == "FAIL"
    assert "group root, not tomcat" in record["message"]


def test_catalina_home_group_writable_fails():
    record = _record(_bundle([_line(HOME, mode="770")]), "4.1")

    assert record["status"] == "FAIL"
    assert record["evidence"]["mode"] == "0770"
    assert "0020" in record["message"]


def test_catalina_home_world_readable_fails():
    record = _record(_bundle([_line(HOME, mode="754")]), "4.1")

    assert record["status"] == "FAIL"


def test_config_owner_policy_overrides_tomcat_admin():
    record = _record(_bundle([_line(HOME, owner="root")]), "4.1", config_owner="root")

    assert record["status"] == "PASS"


# (control, path, a compliant mode, a mode CIS forbids, find %y type)
CONTROLS = [
    ("4.1", HOME, "750", "770", "d"),
    ("4.2", BASE, "750", "751", "d"),
    ("4.3", f"{BASE}/conf", "750", "770", "d"),
    ("4.4", f"{BASE}/logs", "770", "771", "d"),
    ("4.5", f"{BASE}/temp", "770", "774", "d"),
    ("4.6", f"{HOME}/bin", "750", "770", "d"),
    ("4.7", f"{BASE}/webapps", "750", "752", "d"),
    ("4.8", f"{BASE}/conf/catalina.properties", "600", "700", "f"),
    ("4.9", f"{BASE}/conf/catalina.policy", "600", "640", "f"),
    ("4.10", f"{BASE}/conf/context.xml", "600", "604", "f"),
    ("4.11", f"{BASE}/conf/logging.properties", "600", "610", "f"),
    ("4.12", f"{BASE}/conf/server.xml", "600", "640", "f"),
    ("4.13", f"{BASE}/conf/tomcat-users.xml", "600", "644", "f"),
    ("4.14", f"{BASE}/conf/web.xml", "400", "600", "f"),
    ("4.15", f"{BASE}/conf/jaspic-providers.xml", "600", "601", "f"),
]
VERSIONS = ["9.0.98", "10.1.60"]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize(("control_id", "path", "good", "bad", "type_"), CONTROLS)
def test_restricted_path_passes(version, control_id, path, good, bad, type_):
    bundle = _bundle([_line(path, mode=good, type_=type_)], version=version)

    record = _record(bundle, control_id)

    assert record["status"] == "PASS"
    assert record["evidence"]["path"] == path


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize(("control_id", "path", "good", "bad", "type_"), CONTROLS)
def test_path_with_forbidden_mode_fails(version, control_id, path, good, bad, type_):
    bundle = _bundle([_line(path, mode=bad, type_=type_)], version=version)

    record = _record(bundle, control_id)

    assert record["status"] == "FAIL"
    assert record["evidence"]["mode"] == f"0{bad}"


def test_evidence_names_what_cis_expects():
    record = _record(_bundle([_line(HOME)]), "4.1")

    assert record["evidence"] == {
        "path": HOME,
        "owner": "tomcat_admin",
        "group": "tomcat",
        "mode": "0750",
        "type": "d",
        "expected": {"owner": "tomcat_admin", "group": "tomcat", "forbidden": "0027"},
        "account": {"user": "tomcat", "group": "tomcat"},
    }


def test_uncollected_listing_is_an_error():
    bundle = _bundle([])
    del bundle["instances"][0]["commands"]

    assert _record(bundle, "4.1")["status"] == "ERROR"


def test_permission_denied_is_an_insufficient_privilege_error():
    bundle = _bundle([], stderr=f"find: '{HOME}': Permission denied\n", rc=1)

    record = _record(bundle, "4.1")

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


def test_unparseable_listing_is_an_error():
    assert _record(_bundle(["garbage\n"]), "4.1")["status"] == "ERROR"


def test_unknown_service_group_is_an_error_not_a_failure():
    record = _record(_bundle([_line(HOME)], account=("tomcat", None)), "4.1")

    assert record["status"] == "ERROR"
    assert "service group unknown" in record["message"]


def test_missing_config_file_does_not_apply():
    path = f"{BASE}/conf/jaspic-providers.xml"
    bundle = _bundle([], stderr=f"find: '{path}': No such file or directory\n", rc=1)

    record = _record(bundle, "4.15")

    assert record["status"] == "NA"
    assert record["evidence"] == {"path": path, "missing": True}


def test_missing_catalina_base_is_an_error():
    bundle = _bundle([], stderr=f"find: '{BASE}': No such file or directory\n", rc=1)

    assert _record(bundle, "4.2")["status"] == "ERROR"


SECTION4 = [control_id for control_id, *_ in CONTROLS]


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_root_instance_over_root_owned_files_fails(platform):
    # molecule/tomcat/prepare.yml: app1 runs as root over tarball files.
    report = evaluate(tomcat_collected(platform), only_tomcat(*SECTION4), [], RUN)
    record = control_record(report, "4.2")

    assert record["status"] == "FAIL"
    assert record["evidence"]["owner"] == "root"
    assert record["evidence"]["account"] == {"user": "root", "group": "root"}


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_restricted_instance_passes(platform):
    # prepare.yml: app2 runs as tomcat:tomcat over tomcat_admin:tomcat files.
    bundle = tomcat_collected(platform, "tomcat-app2.service")

    report = evaluate(bundle, only_tomcat(*SECTION4), [], RUN)

    assert {r["control_id"]: r["status"] for r in report["records"]} == {
        control_id: "PASS" for control_id in SECTION4
    }
