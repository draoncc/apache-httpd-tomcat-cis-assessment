"""Evidence filters: registered task results in, bundle instance out."""

import base64
import io
import zipfile

import pytest
from ansible_collections.local.cis_audit.plugins.filter.tomcat_cis_audit import (
    tomcat_catalina_paths,
    tomcat_instance_evidence,
)

HOME = "/opt/tomcat/apache-tomcat-10.1.60"
BASE = "/opt/tomcat/app1"
PATHS = {"base": BASE, "home": HOME}


def _candidate(
    unit="tomcat-app1.service",
    exec_=(),
    environment=None,
    pid=None,
    options=None,
    environment_files=(),
):
    return {
        "unit": unit,
        "running": pid is not None,
        "pid": pid,
        "exec": list(exec_),
        "environment": environment or {},
        "options": options or {},
        "environment_files": list(environment_files),
    }


def _slurped(data):
    return {"content": base64.b64encode(data).decode()}


def _jar(server_info, manifest_version="10.1.60"):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as jar:
        manifest = "Manifest-Version: 1.0\nImplementation-Title: Apache Tomcat\n"
        if manifest_version:
            manifest += f"Implementation-Version: {manifest_version}\n"
        jar.writestr("META-INF/MANIFEST.MF", manifest)
        jar.writestr(
            "org/apache/catalina/util/ServerInfo.properties",
            f"server.info={server_info}\nserver.number=10.1.60.0\n",
        )
    return _slurped(buffer.getvalue())


def _evidence(candidate=None, paths=PATHS, catalina_jar=None):
    return tomcat_instance_evidence(
        candidate or _candidate(),
        paths,
        {"msg": "skipped"},
        catalina_jar or {"skipped": True},
    )


def _version(catalina_jar):
    return _evidence(catalina_jar=catalina_jar)["product_version"]


def test_version_from_the_jar_manifest():
    assert _version(_jar("Apache Tomcat/10.1.60")) == "10.1.60"


def test_version_survives_cis_2_1_server_info_override():
    # CIS 2.1 remediation rewrites server.info inside catalina.jar.
    assert _version(_jar("SomeWebServer")) == "10.1.60"


def test_version_falls_back_to_server_info_without_manifest_version():
    assert _version(_jar("Apache Tomcat/9.0.98", manifest_version=None)) == "9.0.98"


@pytest.mark.parametrize("result", [{"msg": "Permission denied"}, _slurped(b"no zip")])
def test_unreadable_jar_has_no_version(result):
    assert _version(result) is None


def test_paths_from_the_running_jvm_win_over_unit_environment():
    cmdline = _slurped(
        b"/usr/bin/java\0-Dcatalina.base=/srv/a\0-Dcatalina.home=/opt/tomcat\0start\0"
    )
    candidate = _candidate(environment={"CATALINA_BASE": "/x", "CATALINA_HOME": "/y"})

    assert tomcat_catalina_paths(candidate, cmdline) == {
        "base": "/srv/a",
        "home": "/opt/tomcat",
    }


def test_stopped_unit_paths_come_from_its_environment():
    candidate = _candidate(environment={"CATALINA_HOME": "/opt/tomcat"})

    paths = tomcat_catalina_paths(candidate, {"skipped": True})

    # Tomcat defaults CATALINA_BASE to CATALINA_HOME.
    assert paths == {"base": "/opt/tomcat", "home": "/opt/tomcat"}


def test_stopped_unit_paths_come_from_jvm_arguments_in_exec_start():
    candidate = _candidate(
        exec_=["/usr/bin/java", "-Dcatalina.base=/srv/shop", "-Dcatalina.home=/srv/t"]
    )

    paths = tomcat_catalina_paths(candidate, {"skipped": True})

    assert paths == {"base": "/srv/shop", "home": "/srv/t"}


def test_stopped_unit_home_is_its_launcher_scripts_install():
    candidate = _candidate(exec_=[f"{HOME}/bin/catalina.sh", "run"])

    paths = tomcat_catalina_paths(candidate, {"skipped": True})

    assert paths == {"base": HOME, "home": HOME}


def test_instance_is_named_by_its_unit():
    evidence = _evidence()

    assert evidence["name"] == evidence["unit"] == "tomcat-app1.service"
    assert evidence["path"] == f"{BASE}/conf/server.xml"


def test_unit_startup_config_is_kept_for_a_stopped_instance():
    candidate = _candidate(
        exec_=[f"{HOME}/bin/catalina.sh", "run"],
        options={"JAVA_OPTS": "-Dx=1"},
        environment_files=["/etc/sysconfig/tomcat"],
    )

    assert _evidence(candidate)["startup"] == {
        "exec": [f"{HOME}/bin/catalina.sh", "run"],
        "environment": {"JAVA_OPTS": "-Dx=1"},
        "environment_files": ["/etc/sysconfig/tomcat"],
    }


def test_instance_without_unit_has_no_startup_config():
    assert _evidence(_candidate(unit=None, pid=812))["startup"] is None


def test_instance_without_unit_is_named_by_catalina_base():
    evidence = _evidence(_candidate(unit=None, pid=812))

    assert evidence["name"] == BASE
    assert evidence["unit"] is None
    assert evidence["running"] is True


def test_stopped_instance_is_not_running():
    assert _evidence(_candidate(pid=None))["running"] is False


def test_instance_without_paths_is_named_by_its_jvm():
    evidence = _evidence(
        _candidate(unit=None, pid=812), paths={"base": None, "home": None}
    )

    assert evidence["name"] == "pid 812"
    assert evidence["path"] is None


def test_server_info_properties_come_from_the_jar():
    evidence = _evidence(catalina_jar=_jar("SomeWebServer"))

    assert evidence["server_info"] == {
        "server.info": "SomeWebServer",
        "server.number": "10.1.60.0",
    }


@pytest.mark.parametrize("result", [{"msg": "Permission denied"}, _slurped(b"no zip")])
def test_unreadable_jar_has_no_server_info(result):
    assert _evidence(catalina_jar=result)["server_info"] is None


def test_extra_files_are_keyed_by_path_and_skipped_ones_left_out():
    web_xml = f"{BASE}/conf/web.xml"
    missing = f"{BASE}/webapps/shop/WEB-INF/web.xml"

    evidence = tomcat_instance_evidence(
        _candidate(),
        PATHS,
        {"msg": "skipped"},
        {"skipped": True},
        files=[
            _slurped(b"<web-app/>") | {"item": web_xml},
            {"msg": f"file not found: {missing}", "item": missing},
            {"skipped": True, "item": "/never"},
        ],
    )

    assert evidence["files"][web_xml] == {"content": "<web-app/>"}
    assert evidence["files"][missing] == {"error": f"file not found: {missing}"}
    assert "/never" not in evidence["files"]


def test_commands_keep_argv_rc_and_output_and_skipped_ones_left_out():
    found = {
        "cmd": ["find", f"{BASE}/webapps"],
        "rc": 1,
        "stdout": "",
        "stderr": "find: 'x': No such file or directory",
    }

    evidence = tomcat_instance_evidence(
        _candidate(),
        PATHS,
        {"msg": "skipped"},
        {"skipped": True},
        commands={"app_bases": found, "doc_bases": {"skipped": True}},
    )

    assert evidence["commands"] == {
        "app_bases": {
            "argv": ["find", f"{BASE}/webapps"],
            "rc": 1,
            "stdout": "",
            "stderr": "find: 'x': No such file or directory",
        }
    }


def test_commands_that_could_not_run_keep_argv_as_a_list():
    # ansible.builtin.command when the program is missing: errno as rc, the
    # command shell-quoted as one string.
    missing = {
        "cmd": f"find {BASE}/webapps",
        "rc": 2,
        "failed": True,
        "stdout": "",
        "stderr": "",
        "msg": "[Errno 2] No such file or directory: b'find'",
    }

    evidence = tomcat_instance_evidence(
        _candidate(),
        PATHS,
        {"msg": "skipped"},
        {"skipped": True},
        commands={"webapps": missing},
    )

    assert evidence["commands"]["webapps"] == {
        "argv": ["find", f"{BASE}/webapps"],
        "rc": None,
        "stdout": "",
        "stderr": "[Errno 2] No such file or directory: b'find'",
    }
