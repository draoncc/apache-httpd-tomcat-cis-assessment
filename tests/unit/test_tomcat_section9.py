"""CIS Tomcat section 9: Application Deployment.

Tomcat 9 numbers its controls 9.1 (Security Manager), 9.2, 9.3; Tomcat 10.1
has no Security Manager control, so autoDeploy and deployOnStartup are 9.1
and 9.2 there.
"""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from collected import PLATFORMS
from policy import only_tomcat
from tomcat_bundle import RUN, control_record, server_xml, tomcat_collected
from tomcat_config_bundle import CONF, config_bundle

# (control id per version, Host attribute)
DEPLOY = [
    ("9.0.98", "9.2", "autoDeploy"),
    ("10.1.60", "9.1", "autoDeploy"),
    ("9.0.98", "9.3", "deployOnStartup"),
    ("10.1.60", "9.2", "deployOnStartup"),
]


def _hosts(*attributes):
    hosts = "".join(
        f'      <Host name="h{i}" appBase="webapps" {a}/>\n'
        for i, a in enumerate(attributes)
    )
    return server_xml(
        "k3Jx9q2Lw",
        f'  <Service name="Catalina">\n    <Engine name="Catalina" '
        f'defaultHost="h0">\n{hosts}    </Engine>\n  </Service>\n',
    )


def _record(bundle, control_id):
    report = evaluate(bundle, only_tomcat(control_id), [], RUN)
    return control_record(report, control_id)


@pytest.mark.parametrize(("version", "control_id", "attribute"), DEPLOY)
def test_deployment_off_on_every_host_passes(version, control_id, attribute):
    bundle = config_bundle(_hosts(f'{attribute}="false"'), version=version)

    assert _record(bundle, control_id)["status"] == "PASS"


@pytest.mark.parametrize(("version", "control_id", "attribute"), DEPLOY)
@pytest.mark.parametrize("value", ["", '{}="true"', '{}="TRUE"'])
def test_deployment_on_or_default_fails(version, control_id, attribute, value):
    server = _hosts(f'{attribute}="false"', value.format(attribute))

    record = _record(config_bundle(server, version=version), control_id)

    assert record["status"] == "FAIL"
    [host] = [h for h in record["evidence"]["hosts"] if h["name"] == "h1"]
    assert host[attribute] == ("true" if not value else value.split('"')[1])


def test_malformed_server_xml_is_an_error():
    assert _record(config_bundle("<Server>"), "9.1")["status"] == "ERROR"


def test_tomcat9_security_manager_is_manual_with_jvm_evidence():
    args = [
        "/usr/bin/java",
        "-Djava.security.manager",
        f"-Djava.security.policy=={CONF}/catalina.policy",
        "-Djavax.net.ssl.keyStorePassword=s3cret",
        "org.apache.catalina.startup.Bootstrap",
        "start",
    ]
    bundle = config_bundle(jvm_args=args, version="9.0.98")

    record = _record(bundle, "9.1")

    assert record["status"] == "MANUAL"
    assert record["evidence"]["jvm_args"] == args[1:3]
    assert record["evidence"]["catalina_policy"] == f"{CONF}/catalina.policy"


def test_tomcat10_has_no_security_manager_control():
    report = evaluate(config_bundle(version="10.1.60"), {}, [], RUN)

    assert control_record(report, "9.1")["title"].startswith("Disabling auto")


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_stock_hosts_deploy_automatically(platform):
    report = evaluate(tomcat_collected(platform), {}, [], RUN)

    assert control_record(report, "9.1")["status"] == "FAIL"
    assert control_record(report, "9.2")["status"] == "FAIL"


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_tomcat9_runs_without_security_manager(platform):
    report = evaluate(tomcat_collected(platform, "/opt/tomcat9"), {}, [], RUN)

    record = control_record(report, "9.1")
    assert record["status"] == "MANUAL"
    assert record["evidence"]["jvm_args"] == []
    assert control_record(report, "9.3")["status"] == "FAIL"


# 9.1 judges whether a Security Manager is in effect


def _security_record(jvm_args=None, files=None, startup=None, running=True):
    bundle = config_bundle(jvm_args=jvm_args, files=files, version="9.0.98")
    [instance] = bundle["instances"]
    instance["running"] = running
    instance["startup"] = startup
    record = _record(bundle, "9.1")
    return record["status"], record["verdict"], record


@pytest.mark.parametrize(
    "flag", ["-Djava.security.manager", "-Djava.security.manager=default"]
)
def test_running_with_security_manager_judged_pass(flag):
    status, verdict, _ = _security_record(["java", flag])

    assert (status, verdict) == ("MANUAL", "PASS")


@pytest.mark.parametrize(
    "args",
    [
        ["java", "-Djava.security.policy==/x/catalina.policy"],
        ["java", "-Djava.security.manager=disallow"],
        # Java 17+: `allow` lets an application install one later; none is.
        ["java", "-Djava.security.manager=allow"],
        ["java"],
    ],
)
def test_running_without_security_manager_judged_fail(args):
    status, verdict, record = _security_record(args)

    assert (status, verdict) == ("MANUAL", "FAIL")
    assert "Security Manager" in record["message"]


def test_stopped_instance_without_startup_config_not_judged():
    status, verdict, _ = _security_record(running=False)

    assert (status, verdict) == ("MANUAL", None)


def test_stopped_instance_starting_with_security_flag_in_its_unit_judged_pass():
    startup = {"exec": ["/opt/tomcat/bin/catalina.sh", "start", "-security"]}

    status, verdict, _ = _security_record(startup=startup, running=False)

    assert (status, verdict) == ("MANUAL", "PASS")


def test_stopped_instance_enabling_security_manager_in_setenv_sh_judged_pass():
    setenv = CONF.removesuffix("/conf") + "/bin/setenv.sh"
    files = {setenv: {"content": 'CATALINA_OPTS="-Djava.security.manager"\n'}}

    status, verdict, _ = _security_record(files=files, running=False)

    assert (status, verdict) == ("MANUAL", "PASS")


def test_stopped_instance_whose_startup_config_has_none_judged_fail():
    startup = {"exec": ["/opt/tomcat/bin/catalina.sh", "run"]}

    status, verdict, _ = _security_record(startup=startup, running=False)

    assert (status, verdict) == ("MANUAL", "FAIL")


ENV_FILE = "/etc/sysconfig/tomcat9"


def _unit_startup(env_file):
    """Stopped instance's unit starting catalina.sh with `env_file`
    (an entry of the bundle's `files`)."""
    startup = {
        "exec": ["/opt/tomcat/bin/catalina.sh", "run"],
        "environment": {},
        "environment_files": [ENV_FILE],
    }
    files = {ENV_FILE: env_file}
    return _security_record(files=files, startup=startup, running=False)


def test_stopped_instance_enabling_security_manager_in_an_environment_file_passes():
    env_file = {"content": 'JAVA_OPTS="-Djava.security.manager"\n'}

    status, verdict, record = _unit_startup(env_file)

    assert (status, verdict) == ("MANUAL", "PASS")
    assert ENV_FILE in record["evidence"]["sources"]


def test_no_security_manager_beside_an_unreadable_environment_file_not_judged():
    status, verdict, record = _unit_startup({"error": "Permission denied"})

    assert (status, verdict) == ("MANUAL", None)
    assert record["evidence"]["not_inspected"] == [ENV_FILE]
    assert ENV_FILE in record["message"]


def test_security_manager_variable_of_packaged_launchers_not_judged():
    # RHEL-family tomcat packages' launcher reads SECURITY_MANAGER;
    # catalina.sh does not.
    status, verdict, record = _unit_startup({"content": "SECURITY_MANAGER=true\n"})

    assert (status, verdict) == ("MANUAL", None)
    assert "SECURITY_MANAGER" in record["message"]
