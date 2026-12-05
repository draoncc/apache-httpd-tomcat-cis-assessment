"""Hand-built Tomcat evidence bundles and record lookup, shared by the
evaluator and per-section tests (`test_tomcat_section<N>.py`)."""

from collected import collected

RUN = {"run_id": "20261201T120000Z", "timestamp": "2026-12-01T12:00:00Z"}
BASE = "/opt/tomcat/app1"
SERVER_XML = f"{BASE}/conf/server.xml"


def server_xml(shutdown="SHUTDOWN", body=""):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<Server port="8005" shutdown="{shutdown}">\n'
        f"{body}"
        "</Server>\n"
    )


def instance_bundle(config, version="10.1.60"):
    return {
        "schema_version": 2,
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
                "files": {SERVER_XML: {"content": config}},
            }
        ],
    }


# A secret in every attribute the redactor must mask.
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
SECRET_CONFIG = server_xml(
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


def tomcat_collected(platform, instance=""):
    """Tomcat bundle collected on `platform`; see `collected.collected`."""
    return collected(platform, instance, role="tomcat")


def control_records(report, control_id):
    return [r for r in report["records"] if r["control_id"] == control_id]


def control_record(report, control_id):
    [found] = control_records(report, control_id)
    return found
