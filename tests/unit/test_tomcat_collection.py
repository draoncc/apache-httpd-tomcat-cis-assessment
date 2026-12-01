"""Evidence filters: registered task results in, bundle instance out."""

import base64
import io
import zipfile

import pytest
from ansible_collections.local.cis_audit.plugins.filter.tomcat_cis_audit import (
    tomcat_catalina_paths,
    tomcat_instance_evidence,
)

SHOW = {"stdout_lines": ["ActiveState=active", "MainPID=42", "Environment="]}
PATHS = {"base": "/var/lib/tomcat10", "home": "/usr/share/tomcat10"}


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


def _version(catalina_jar):
    evidence = tomcat_instance_evidence(
        "tomcat10.service", SHOW, PATHS, {"msg": "skipped"}, catalina_jar
    )
    return evidence["product_version"]


def test_version_from_the_jar_manifest():
    assert _version(_jar("Apache Tomcat/10.1.60 (Debian)")) == "10.1.60"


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
    show = {"stdout_lines": ["Environment=CATALINA_BASE=/x CATALINA_HOME=/y"]}

    assert tomcat_catalina_paths(show, cmdline) == {
        "base": "/srv/a",
        "home": "/opt/tomcat",
    }


def test_stopped_unit_paths_come_from_its_environment():
    show = {"stdout_lines": ["Environment=CATALINA_HOME=/opt/tomcat JAVA_OPTS=-Dx=1"]}

    paths = tomcat_catalina_paths(show, {"skipped": True})

    # Tomcat defaults CATALINA_BASE to CATALINA_HOME.
    assert paths == {"base": "/opt/tomcat", "home": "/opt/tomcat"}
