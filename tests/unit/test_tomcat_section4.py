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
    assert record["evidence"]["paths"][0]["mode"] == "0770"
    assert "0020" in record["message"]


def test_catalina_home_world_readable_fails():
    record = _record(_bundle([_line(HOME, mode="754")]), "4.1")

    assert record["status"] == "FAIL"


def test_config_owner_policy_overrides_tomcat_admin():
    record = _record(_bundle([_line(HOME, owner="root")]), "4.1", config_owner="root")

    assert record["status"] == "PASS"


def _both(relative):
    """The path CIS names under CATALINA_HOME and the one Tomcat reads under
    CATALINA_BASE; checked at both when they differ."""
    return [f"{BASE}/{relative}", f"{HOME}/{relative}"]


# (control, paths, a compliant mode, a mode CIS forbids, find %y type)
CONTROLS = [
    ("4.1", [HOME], "750", "770", "d"),
    ("4.2", [BASE], "750", "751", "d"),
    ("4.3", _both("conf"), "750", "770", "d"),
    ("4.4", _both("logs"), "770", "771", "d"),
    ("4.5", _both("temp"), "770", "774", "d"),
    ("4.6", [f"{HOME}/bin"], "750", "770", "d"),
    ("4.7", _both("webapps"), "750", "752", "d"),
    ("4.8", _both("conf/catalina.properties"), "600", "700", "f"),
    ("4.9", _both("conf/catalina.policy"), "600", "640", "f"),
    ("4.10", _both("conf/context.xml"), "600", "604", "f"),
    ("4.11", _both("conf/logging.properties"), "600", "610", "f"),
    ("4.12", _both("conf/server.xml"), "600", "640", "f"),
    ("4.13", _both("conf/tomcat-users.xml"), "600", "644", "f"),
    ("4.14", _both("conf/web.xml"), "400", "600", "f"),
    ("4.15", _both("conf/jaspic-providers.xml"), "600", "601", "f"),
]
VERSIONS = ["9.0.98", "10.1.60"]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize(("control_id", "paths", "good", "bad", "type_"), CONTROLS)
def test_restricted_path_passes(version, control_id, paths, good, bad, type_):
    lines = [_line(p, mode=good, type_=type_) for p in paths]

    record = _record(_bundle(lines, version=version), control_id)

    assert record["status"] == "PASS"
    assert [p["path"] for p in record["evidence"]["paths"]] == paths


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize(("control_id", "paths", "good", "bad", "type_"), CONTROLS)
def test_path_with_forbidden_mode_fails(version, control_id, paths, good, bad, type_):
    # The last location (CATALINA_HOME's when there are two) is open.
    lines = [_line(p, mode=good, type_=type_) for p in paths[:-1]]
    lines.append(_line(paths[-1], mode=bad, type_=type_))

    record = _record(_bundle(lines, version=version), control_id)

    assert record["status"] == "FAIL"
    assert record["evidence"]["paths"][-1]["mode"] == f"0{bad}"
    assert paths[-1] in record["message"]


def test_evidence_names_what_cis_expects():
    record = _record(_bundle([_line(HOME)]), "4.1")

    assert record["evidence"] == {
        "paths": [
            {
                "path": HOME,
                "owner": "tomcat_admin",
                "group": "tomcat",
                "mode": "0750",
                "type": "d",
                "problems": [],
            }
        ],
        "expected": {"owner": "tomcat_admin", "group": "tomcat", "forbidden": "0027"},
        "account": {"user": "tomcat", "group": "tomcat"},
    }


def test_catalina_home_config_is_checked_besides_catalina_base():
    lines = [_line(f"{BASE}/conf"), _line(f"{HOME}/conf", owner="root", mode="755")]

    record = _record(_bundle(lines), "4.3")

    assert record["status"] == "FAIL"
    assert record["evidence"]["paths"][0]["problems"] == []
    assert record["evidence"]["paths"][1]["path"] == f"{HOME}/conf"
    assert f"{HOME}/conf" in record["message"]
    assert f"{BASE}/conf:" not in record["message"]


def test_path_missing_in_one_location_does_not_apply_there_only():
    missing = f"{HOME}/conf/jaspic-providers.xml"
    lines = [_line(f"{BASE}/conf/jaspic-providers.xml", mode="600", type_="f")]
    stderr = f"find: '{missing}': No such file or directory\n"

    record = _record(_bundle(lines, stderr=stderr, rc=1), "4.15")

    assert record["status"] == "PASS"
    assert record["evidence"]["paths"][1] == {"path": missing, "missing": True}


def test_one_install_checks_each_path_once():
    bundle = _bundle([_line(f"{BASE}/conf")])
    bundle["instances"][0]["catalina_home"] = BASE

    record = _record(bundle, "4.3")

    assert record["status"] == "PASS"
    assert [p["path"] for p in record["evidence"]["paths"]] == [f"{BASE}/conf"]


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
    paths = _both("conf/jaspic-providers.xml")
    stderr = "".join(f"find: '{p}': No such file or directory\n" for p in paths)

    record = _record(_bundle([], stderr=stderr, rc=1), "4.15")

    assert record["status"] == "NA"
    assert record["evidence"]["paths"] == [{"path": p, "missing": True} for p in paths]


def test_missing_catalina_base_is_an_error():
    bundle = _bundle([], stderr=f"find: '{BASE}': No such file or directory\n", rc=1)

    assert _record(bundle, "4.2")["status"] == "ERROR"


# A root service account fails every control, whatever the files.

ROOT_ACCOUNTS = [("root", "root"), ("root", "tomcat"), ("tomcat", "root")]


@pytest.mark.parametrize("account", ROOT_ACCOUNTS)
def test_root_service_account_fails_a_compliant_path(account):
    record = _record(_bundle([_line(HOME)], account=account), "4.1")

    assert record["status"] == "FAIL"
    assert record["message"] == (
        f"runs as {account[0]}:{account[1]}; CIS expects a dedicated non-root "
        "service group"
    )


def test_root_service_account_evidence_has_no_expected_group():
    record = _record(_bundle([_line(HOME)], account=("root", "root")), "4.1")

    assert record["evidence"]["expected"]["group"] is None
    assert record["evidence"]["account"] == {"user": "root", "group": "root"}
    assert record["evidence"]["paths"][0]["group"] == "tomcat"


def test_root_service_account_lists_owner_and_mode_problems_not_group():
    line = _line(HOME, owner="tomcat", group="tomcat", mode="770")

    record = _record(_bundle([line], account=("root", "root")), "4.1")

    assert record["status"] == "FAIL"
    assert record["message"] == (
        "runs as root:root; CIS expects a dedicated non-root service group; "
        f"{HOME}: owner tomcat, not tomcat_admin; mode 0770 grants 0020"
    )
    assert record["evidence"]["paths"][0]["problems"] == [
        "owner tomcat, not tomcat_admin",
        "mode 0770 grants 0020",
    ]


def test_root_service_account_with_every_optional_path_missing_fails():
    paths = _both("conf/jaspic-providers.xml")
    stderr = "".join(f"find: '{p}': No such file or directory\n" for p in paths)
    bundle = _bundle([], account=("root", "root"), stderr=stderr, rc=1)

    record = _record(bundle, "4.15")

    assert record["status"] == "FAIL"
    assert record["message"].startswith("runs as root:root;")


def test_root_service_account_with_catalina_base_missing_is_an_error():
    stderr = f"find: '{BASE}': No such file or directory\n"
    bundle = _bundle([], account=("root", "root"), stderr=stderr, rc=1)

    assert _record(bundle, "4.2")["status"] == "ERROR"


def test_root_user_with_unknown_group_is_an_error():
    record = _record(_bundle([_line(HOME)], account=("root", None)), "4.1")

    assert record["status"] == "ERROR"
    assert "service group unknown" in record["message"]


SECTION4 = [control_id for control_id, *_ in CONTROLS]


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_root_instance_over_root_owned_files_fails(platform):
    # molecule/tomcat/prepare.yml: app1 runs as root over tarball files.
    report = evaluate(tomcat_collected(platform), only_tomcat(*SECTION4), [], RUN)
    records = {r["control_id"]: r for r in report["records"]}

    assert {i: r["status"] for i, r in records.items()} == {
        control_id: "FAIL" for control_id in SECTION4
    }
    record = records["4.2"]
    assert record["message"].startswith("runs as root:root;")
    assert record["evidence"]["paths"][0]["owner"] == "root"
    assert record["evidence"]["account"] == {"user": "root", "group": "root"}
    assert record["evidence"]["expected"]["group"] is None


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_restricted_instance_passes(platform):
    # prepare.yml: app2 runs as tomcat:tomcat over tomcat_admin:tomcat files.
    bundle = tomcat_collected(platform, "tomcat-app2.service")

    report = evaluate(bundle, only_tomcat(*SECTION4), [], RUN)

    assert {r["control_id"]: r["status"] for r in report["records"]} == {
        control_id: "PASS" for control_id in SECTION4
    }
