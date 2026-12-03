"""Keystore filters: which key files to stat, and their metadata as evidence."""

import base64

from ansible_collections.local.cis_audit.plugins.filter.tomcat_cis_audit import (
    tomcat_keystore_metadata,
    tomcat_keystore_paths,
)

HOME = "/opt/tomcat/apache-tomcat-10.1.60"
BASE = "/opt/tomcat/app1"
PATHS = {"base": BASE, "home": HOME}

SERVER_XML = """<Server>
  <Service name="Catalina">
    <Connector port="8443" SSLEnabled="true" keystoreFile="/etc/pki/a.jks">
      <SSLHostConfig truststoreFile="${catalina.home}/conf/trust.jks"
                     caCertificateFile="file:///etc/pki/ca.pem">
        <Certificate certificateKeystoreFile="conf/app1.p12"
                     certificateKeystorePassword="Keyst0rePass"/>
        <Certificate certificateFile="conf/../conf/cert.pem"
                     certificateKeyFile="classpath:key.pem"/>
      </SSLHostConfig>
    </Connector>
    <!-- <Connector keystoreFile="/etc/pki/commented.jks"/> -->
  </Service>
</Server>
"""


def _slurped(text):
    return {"content": base64.b64encode(text.encode()).decode()}


def test_key_files_resolve_against_catalina_base():
    assert tomcat_keystore_paths(_slurped(SERVER_XML), PATHS) == [
        "/etc/pki/a.jks",
        "/etc/pki/ca.pem",
        f"{HOME}/conf/trust.jks",
        f"{BASE}/conf/app1.p12",
        f"{BASE}/conf/cert.pem",
    ]


def test_unread_or_malformed_server_xml_names_no_key_file():
    assert tomcat_keystore_paths({"skipped": True}, PATHS) == []
    assert tomcat_keystore_paths(_slurped("<Server>"), PATHS) == []


def test_stat_results_become_metadata_by_path():
    stats = {
        "results": [
            {
                "item": "/etc/pki/a.jks",
                "stat": {
                    "exists": True,
                    "isdir": False,
                    "pw_name": "root",
                    "gr_name": "tomcat",
                    "mode": "0640",
                    "checksum": "ignored",
                },
            },
            {"item": "/etc/pki/gone.jks", "stat": {"exists": False}},
            {"item": "/etc/pki/denied.jks", "failed": True, "msg": "Permission denied"},
        ]
    }

    assert tomcat_keystore_metadata(stats) == {
        "/etc/pki/a.jks": {
            "exists": True,
            "isdir": False,
            "owner": "root",
            "group": "tomcat",
            "mode": "0640",
        },
        "/etc/pki/gone.jks": {"exists": False},
        "/etc/pki/denied.jks": {"error": "Permission denied"},
    }


def test_no_stat_loop_is_no_metadata():
    assert tomcat_keystore_metadata({"skipped": True}) == {}
