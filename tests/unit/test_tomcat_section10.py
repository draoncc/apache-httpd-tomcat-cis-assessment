"""CIS Tomcat section 10: Miscellaneous Configuration Settings."""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from collected import PLATFORMS
from policy import only_tomcat
from records import verdict_of
from tomcat_bundle import (
    BASE,
    RUN,
    SERVER_XML,
    control_record,
    server_xml,
    tomcat_collected,
)
from tomcat_config_bundle import (
    APP_BASE,
    CONF,
    app_file,
    app_location,
    config_bundle,
)

MEMORY_LEAK = (
    '<Listener className="org.apache.catalina.core.JreMemoryLeakPreventionListener"/>'
)
SECURITY = '<Listener className="org.apache.catalina.security.SecurityListener" {}/>'
WEB_APP = (
    '<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" {attrs}>{body}</web-app>'
)
CONFIDENTIAL = (
    "<security-constraint><user-data-constraint>"
    "<transport-guarantee>CONFIDENTIAL</transport-guarantee>"
    "</user-data-constraint></security-constraint>"
)


def _server(connectors="", host="", listeners=""):
    return server_xml(
        "k3Jx9q2Lw",
        f"  {listeners}\n"
        f'  <Service name="Catalina">\n    {connectors}\n'
        '    <Engine name="Catalina" defaultHost="localhost">\n'
        f'      <Host name="localhost" appBase="webapps">{host}</Host>\n'
        "    </Engine>\n  </Service>\n",
    )


def _web(attrs="", body=""):
    return WEB_APP.format(attrs=attrs, body=body)


def _record(bundle, control_id, policy=None):
    report = evaluate(bundle, only_tomcat(control_id) | (policy or {}), [], RUN)
    return control_record(report, control_id)


def _status(bundle, control_id, policy=None):
    return _record(bundle, control_id, policy)["status"]


# 10.2 Restrict access to the web administration application


def test_remote_addr_valve_in_server_xml_passes():
    valve = '<Valve className="org.apache.catalina.valves.RemoteAddrValve" allow="127\\.0\\.0\\.1"/>'

    assert _status(config_bundle(_server(host=valve)), "10.2") == "PASS"


@pytest.mark.parametrize(
    "host",
    [
        "",
        '<!-- <Valve className="org.apache.catalina.valves.RemoteAddrValve" allow="x"/> -->',
    ],
)
def test_no_remote_addr_valve_fails(host):
    assert _status(config_bundle(_server(host=host)), "10.2") == "FAIL"


ADDR = "org.apache.catalina.valves.RemoteAddrValve"
CIDR = "org.apache.catalina.valves.RemoteCIDRValve"


def _valve(class_name, **attributes):
    attrs = " ".join(f'{k}="{v}"' for k, v in attributes.items())
    return f'<Valve className="{class_name}" {attrs}/>'


@pytest.mark.parametrize(
    "valve",
    [
        _valve(ADDR, allow="127\\.\\d+\\.\\d+\\.\\d+|::1|0:0:0:0:0:0:0:1"),
        _valve(ADDR, allow="10\\..*", deny="10\\.0\\.0\\.1"),
        _valve(CIDR, allow="127.0.0.0/8, ::1/128"),
        _valve(CIDR, allow="0.0.0.0/0, ::/0", deny="0.0.0.0/0, ::/0"),
    ],
)
def test_restricted_allow_list_passes(valve):
    assert _status(config_bundle(_server(host=valve)), "10.2") == "PASS"


@pytest.mark.parametrize(
    "valve",
    [
        _valve(ADDR, allow=".*"),
        _valve(ADDR, allow="127\\.0\\.0\\.1|.*:.*"),  # any IPv6
        _valve(ADDR, allow="\\d+\\.\\d+\\.\\d+\\.\\d+"),  # any IPv4
        _valve(CIDR, allow="0.0.0.0/0"),
        _valve(CIDR, allow="127.0.0.1, ::/0"),
    ],
)
def test_allow_list_matching_public_addresses_fails(valve):
    record = _record(config_bundle(_server(host=valve)), "10.2")

    assert record["status"] == "FAIL"
    assert record["evidence"]["open"][0]["allow"]


def test_one_open_valve_fails_beside_a_restricted_one():
    valves = _valve(CIDR, allow="127.0.0.1") + _valve(ADDR, allow=".*")

    assert _status(config_bundle(_server(host=valves)), "10.2") == "FAIL"


def test_invalid_allow_list_is_an_error():
    valve = _valve(CIDR, allow="not-a-network")

    assert _status(config_bundle(_server(host=valve)), "10.2") == "ERROR"


# 10.9 Configure connectionTimeout / 10.10 Configure maxHttpHeaderSize


@pytest.mark.parametrize(
    ("connector", "status"),
    [
        ('<Connector port="8080" connectionTimeout="20000"/>', "PASS"),
        ('<Connector port="8080"/>', "PASS"),  # default 60000
        ('<Connector port="8080" connectionTimeout="120000"/>', "FAIL"),
        ('<Connector port="8080" connectionTimeout="-1"/>', "FAIL"),
        ('<Connector port="8009" protocol="AJP/1.3"/>', "FAIL"),  # AJP: -1
    ],
)
def test_connection_timeout(connector, status):
    assert _status(config_bundle(_server(connector)), "10.9") == status


def test_connection_timeout_limit_is_policy():
    bundle = config_bundle(_server('<Connector connectionTimeout="120000"/>'))

    assert _status(bundle, "10.9", {"connection_timeout": 120000}) == "PASS"


@pytest.mark.parametrize(
    ("connector", "status"),
    [
        ('<Connector port="8080" maxHttpHeaderSize="8192"/>', "PASS"),
        ('<Connector port="8080"/>', "PASS"),  # default 8192
        ('<Connector port="8009" protocol="AJP/1.3"/>', "PASS"),  # no such attribute
        ('<Connector port="8080" maxHttpHeaderSize="65536"/>', "FAIL"),
    ],
)
def test_max_http_header_size(connector, status):
    assert _status(config_bundle(_server(connector)), "10.10") == status


def test_non_numeric_connector_value_is_an_error():
    bundle = config_bundle(_server('<Connector connectionTimeout="soon"/>'))

    assert _status(bundle, "10.9") == "ERROR"


# 10.11 Force SSL for all applications


def test_confidential_transport_in_conf_web_xml_passes():
    bundle = config_bundle(conf={"web.xml": _web(body=CONFIDENTIAL)})

    assert _status(bundle, "10.11") == "PASS"


def test_no_confidential_transport_fails():
    none = CONFIDENTIAL.replace("CONFIDENTIAL", "NONE")

    assert _status(config_bundle(conf={"web.xml": _web(body=none)}), "10.11") == "FAIL"


# 10.12-10.14 context.xml attributes


@pytest.mark.parametrize(
    ("control_id", "bad"),
    [
        ("10.12", '<Context><Resources allowLinking="true"/></Context>'),
        ("10.12", '<Context allowLinking="True"/>'),
        ("10.13", '<Context privileged="true"/>'),
        ("10.14", '<Context crossContext="true"/>'),
    ],
)
def test_context_attribute_on_fails(control_id, bad):
    bundle = config_bundle(apps={"shop": {"context": bad}})

    record = _record(bundle, control_id)

    assert record["status"] == "FAIL"
    assert record["evidence"]["on"][0]["file"] == app_file("shop", "context")


@pytest.mark.parametrize("control_id", ["10.12", "10.13", "10.14"])
def test_context_attribute_off_or_absent_passes(control_id):
    good = '<Context allowLinking="false" crossContext="false"/>'
    bundle = config_bundle(apps={"shop": {"context": good}})

    assert _status(bundle, control_id) == "PASS"


def test_context_descriptors_are_judged_too():
    descriptor = f"{CONF}/Catalina/localhost/shop.xml"
    bundle = config_bundle(
        files={descriptor: {"content": '<Context crossContext="true"/>'}}
    )

    record = _record(bundle, "10.14")

    assert record["status"] == "FAIL"
    assert record["evidence"]["on"][0]["file"] == descriptor


@pytest.mark.parametrize("control_id", ["10.12", "10.13", "10.14"])
def test_war_context_never_read_makes_context_attribute_manual(control_id):
    good = '<Context allowLinking="false" crossContext="false"/>'
    bundle = config_bundle(apps={"shop": {"context": good}, "api.war": {}})

    record = _record(bundle, control_id)

    assert record["status"] == "MANUAL"
    assert record["evidence"]["not_inspected"] == [app_location("api.war")]


def test_war_does_not_hide_a_context_attribute_on():
    bad = '<Context crossContext="true"/>'
    bundle = config_bundle(apps={"shop": {"context": bad}, "api.war": {}})

    assert _status(bundle, "10.14") == "FAIL"


def test_manager_may_run_privileged_by_policy():
    privileged = '<Context privileged="true"/>'
    bundle = config_bundle(apps={"manager": {"context": privileged}})

    assert _status(bundle, "10.13") == "PASS"
    assert _status(bundle, "10.13", {"privileged_apps": []}) == "FAIL"


@pytest.mark.parametrize(
    ("control_id", "bad"),
    [
        ("10.12", '<Context path="/shop"><Resources allowLinking="true"/></Context>'),
        ("10.12", '<Context path="/shop" allowLinking="true"/>'),
        ("10.13", '<Context path="/shop" privileged="true"/>'),
        ("10.14", '<Context path="/shop" crossContext="true"/>'),
    ],
)
def test_server_xml_context_attribute_on_fails(control_id, bad):
    bundle = config_bundle(_server(host=f"\n        {bad}\n      "))

    record = _record(bundle, control_id)

    assert record["status"] == "FAIL"
    # _server puts the Host on line 7; the Context sits on the next line.
    assert record["evidence"]["on"] == [
        record["evidence"]["on"][0] | {"file": SERVER_XML, "line": 8}
    ]


@pytest.mark.parametrize("control_id", ["10.12", "10.13", "10.14"])
def test_compliant_server_xml_context_passes(control_id):
    good = '<Context path="/shop" allowLinking="false" crossContext="false"/>'
    bundle = config_bundle(_server(host=good))

    record = _record(bundle, control_id)

    assert record["status"] == "PASS"
    assert SERVER_XML in record["evidence"]["files"]


def test_manager_in_server_xml_may_run_privileged_by_policy():
    host = '<Context path="/manager" privileged="true"/>'
    bundle = config_bundle(_server(host=host))

    assert _status(bundle, "10.13") == "PASS"
    assert _status(bundle, "10.13", {"privileged_apps": []}) == "FAIL"


def test_global_context_is_never_allowed_privileged():
    bundle = config_bundle(conf={"context.xml": '<Context privileged="true"/>'})

    assert _status(bundle, "10.13") == "FAIL"


# 10.15 Do not resolve hosts on logging valves


@pytest.mark.parametrize(
    ("connector", "status"),
    [
        ('<Connector port="8080"/>', "PASS"),
        ('<Connector port="8080" enableLookups="false"/>', "PASS"),
        ('<Connector port="8080" enableLookups="true"/>', "FAIL"),
    ],
)
def test_enable_lookups(connector, status):
    assert _status(config_bundle(_server(connector)), "10.15") == status


# 10.16 Enable memory leak listener


def test_memory_leak_listener_present_passes():
    assert _status(config_bundle(_server(listeners=MEMORY_LEAK)), "10.16") == "PASS"


def test_memory_leak_listener_commented_out_fails():
    server = _server(listeners=f"<!-- {MEMORY_LEAK} -->")

    assert _status(config_bundle(server), "10.16") == "FAIL"


# 10.17 Setting Security Lifecycle Listener


@pytest.mark.parametrize(
    ("attributes", "status"),
    [
        ('checkedOsUsers="root,bob" minimumUmask="0007"', "PASS"),
        ("", "PASS"),  # defaults: root, 0007
        ('minimumUmask="0077"', "PASS"),  # stricter
        ('minimumUmask="0002"', "FAIL"),
        ('checkedOsUsers="bob"', "FAIL"),
    ],
)
def test_security_listener(attributes, status):
    server = _server(listeners=SECURITY.format(attributes))

    assert _status(config_bundle(server), "10.17") == status


def test_no_security_listener_fails():
    assert _status(config_bundle(_server()), "10.17") == "FAIL"


def test_security_listener_expectations_are_policy():
    server = _server(listeners=SECURITY.format('checkedOsUsers="bob"'))
    policy = {"security_listener_checked_os_users": ["bob"]}

    assert _status(config_bundle(server), "10.17", policy) == "PASS"


# 10.18 logEffectiveWebXml and metadata-complete


def test_every_application_complete_and_logged_passes():
    bundle = config_bundle(
        apps={
            "shop": {
                "web": _web('metadata-complete="true"'),
                "context": '<Context logEffectiveWebXml="true"/>',
            }
        }
    )

    assert _status(bundle, "10.18") == "PASS"


def test_global_log_effective_web_xml_counts():
    bundle = config_bundle(
        conf={"context.xml": '<Context logEffectiveWebXml="true"/>'},
        apps={"shop": {"web": _web('metadata-complete="true"')}},
    )

    assert _status(bundle, "10.18") == "PASS"


@pytest.mark.parametrize(
    "own",
    [
        {"context": '<Context logEffectiveWebXml="true"/>'},  # no web.xml
        {"web": _web('metadata-complete="true"')},  # not logged
        {"web": _web(), "context": '<Context logEffectiveWebXml="true"/>'},
    ],
)
def test_application_incomplete_or_not_logged_fails(own):
    record = _record(config_bundle(apps={"shop": own}), "10.18")

    assert record["status"] == "FAIL"
    assert record["evidence"]["apps"][0]["app"] == "shop"


def test_no_applications_is_not_applicable_for_10_18():
    assert _status(config_bundle(), "10.18") == "NA"


# Applications in every Host, WARs and external docBases

TWO_HOSTS = server_xml(
    "k3Jx9q2Lw",
    """  <Service name="Catalina">
    <Engine name="Catalina" defaultHost="localhost">
      <Host name="localhost" appBase="webapps"/>
      <Host name="shop.example" appBase="/srv/shop"/>
    </Engine>
  </Service>
""",
)
COMPLETE = {
    "web": _web('metadata-complete="true"'),
    "context": '<Context logEffectiveWebXml="true"/>',
}


def test_application_in_another_host_incomplete_fails():
    apps = {"shop": COMPLETE, "/srv/shop/cart": {"web": _web()}}

    record = _record(config_bundle(TWO_HOSTS, apps=apps), "10.18")

    assert record["status"] == "FAIL"
    assert [a["location"] for a in record["evidence"]["apps"]] == ["/srv/shop/cart"]


def test_descriptor_logs_only_the_application_of_its_own_host():
    # shop.example's shop.xml says nothing of localhost's shop.
    apps = {
        "shop": {"web": _web('metadata-complete="true"')},
        "/srv/shop/shop": {"web": _web('metadata-complete="true"')},
    }
    conf = {"Catalina/shop.example/shop.xml": '<Context logEffectiveWebXml="true"/>'}

    record = _record(config_bundle(TWO_HOSTS, conf=conf, apps=apps), "10.18")

    assert record["status"] == "FAIL"
    assert [a["location"] for a in record["evidence"]["apps"]] == [app_location("shop")]


def test_server_xml_context_logs_its_own_application():
    host = '<Context path="/shop" docBase="shop" logEffectiveWebXml="true"/>'
    apps = {"shop": {"web": _web('metadata-complete="true"')}}

    assert _status(config_bundle(_server(host=host), apps=apps), "10.18") == "PASS"


def test_server_xml_context_logs_no_other_application():
    host = '<Context path="/blog" docBase="/srv/blog" logEffectiveWebXml="true"/>'
    apps = {"shop": {"web": _web('metadata-complete="true"')}}
    bundle = config_bundle(_server(host=host), apps=apps, doc_bases=["/srv/blog"])

    record = _record(bundle, "10.18")

    logged = {a["app"]: a["log_effective_web_xml"] for a in record["evidence"]["apps"]}
    assert record["status"] == "FAIL"
    assert logged == {"shop": False, "blog": True}


def test_descriptor_of_no_deployed_application_logs_none():
    # ghost.xml defines no application found; it says nothing of shop.
    apps = {"shop": {"web": _web('metadata-complete="true"')}}
    conf = {"Catalina/localhost/ghost.xml": '<Context logEffectiveWebXml="true"/>'}

    record = _record(config_bundle(conf=conf, apps=apps), "10.18")

    assert record["status"] == "FAIL"
    assert record["evidence"]["apps"][0]["log_effective_web_xml"] is False


def test_application_at_an_external_doc_base_is_judged_there():
    files = {app_file("/srv/ext", "web"): {"content": _web()}}
    bundle = config_bundle(
        conf={"Catalina/localhost/ext.xml": '<Context docBase="/srv/ext"/>'},
        files=files,
        doc_bases=["/srv/ext"],
    )

    record = _record(bundle, "10.18")

    assert record["status"] == "FAIL"
    assert record["evidence"]["apps"][0]["location"] == "/srv/ext"


def test_application_deeper_in_an_app_base_is_judged_at_its_doc_base():
    deep = f"{APP_BASE}/v2/shop"
    bundle = config_bundle(
        conf={"Catalina/localhost/shop.xml": f'<Context docBase="{deep}"/>'},
        files={app_file(deep, "web"): {"content": _web()}},
        doc_bases=[deep],
    )

    record = _record(bundle, "10.18")

    assert record["status"] == "FAIL"
    assert record["evidence"]["apps"][0]["location"] == deep


def test_application_of_a_server_xml_context_is_judged_at_its_doc_base():
    host = '<Context path="/shop" docBase="/srv/shop-app"/>'
    bundle = config_bundle(
        _server(host=host),
        files={app_file("/srv/shop-app", "web"): {"content": _web()}},
        doc_bases=["/srv/shop-app"],
    )

    record = _record(bundle, "10.18")

    assert record["status"] == "FAIL"
    assert record["evidence"]["apps"] == [
        record["evidence"]["apps"][0] | {"app": "shop", "location": "/srv/shop-app"}
    ]


def test_server_xml_context_in_the_app_base_is_that_application():
    host = '<Context path="/shop" docBase="shop"/>'
    apps = {"shop": {"web": _web('metadata-complete="true"')}}

    record = _record(config_bundle(_server(host=host), apps=apps), "10.18")

    assert [a["location"] for a in record["evidence"]["apps"]] == [app_location("shop")]


def test_war_is_not_inspected_for_10_18():
    record = _record(config_bundle(apps={"shop": COMPLETE, "api.war": {}}), "10.18")

    assert record["status"] == "MANUAL"
    assert record["evidence"]["not_inspected"] == [app_location("api.war")]
    assert _status(config_bundle(apps={"api.war": {}}), "10.18") == "MANUAL"


def test_manager_in_any_host_or_as_a_war_is_not_renamed():
    apps = {"manager.war": {}, "/srv/shop/manager": {}}

    record = _record(config_bundle(TWO_HOSTS, apps=apps), "10.5")

    assert sorted(record["evidence"]["present"]) == sorted(
        ["/srv/shop/manager", app_location("manager.war")]
    )


def test_manager_at_an_external_doc_base_may_run_privileged_by_policy():
    home_manager = "/opt/tomcat/apache-tomcat-10.1.34/webapps/manager"
    descriptor = f'<Context docBase="{home_manager}" privileged="true"/>'
    bundle = config_bundle(
        conf={"Catalina/localhost/manager.xml": descriptor}, doc_bases=[home_manager]
    )

    assert _status(bundle, "10.13") == "PASS"
    assert _status(bundle, "10.13", {"privileged_apps": []}) == "FAIL"


# Manual controls carry evidence


FLAGS = [
    "java",
    "-Dorg.apache.catalina.STRICT_SERVLET_COMPLIANCE=true",
    "-Dorg.apache.catalina.connector.RECYCLE_FACADES=true",
    "-Dorg.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH=false",
    "-Dpassword=s3cret",
]


def test_tomcat_9_strict_servlet_flags_are_manual_evidence():
    bundle = config_bundle(jvm_args=FLAGS, version="9.0.98")

    for control_id, expected in [
        ("10.6", {"org.apache.catalina.STRICT_SERVLET_COMPLIANCE": "true"}),
        ("10.7", {"org.apache.catalina.connector.RECYCLE_FACADES": "true"}),
        (
            "10.8",
            {
                "org.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH": "false",
                "org.apache.tomcat.util.buf.UDecoder.ALLOW_ENCODED_SLASH": None,
            },
        ),
    ]:
        record = _record(bundle, control_id)
        assert record["status"] == "MANUAL"
        assert record["evidence"]["properties"] == expected


def _connector_attributes(record):
    return [c["attributes"] for c in record["evidence"]["connectors"]]


def test_tomcat_10_1_facade_recycling_reports_discard_facades():
    connectors = (
        '<Connector port="8080"/><Connector port="8009" protocol="AJP/1.3" '
        'discardFacades="false"/>'
    )
    bundle = config_bundle(_server(connectors), version="10.1.60")

    record = _record(bundle, "10.7")

    assert record["status"] == "MANUAL"
    assert _connector_attributes(record) == [
        {"discardFacades": {"value": "true", "default": True}},
        {"discardFacades": {"value": "false", "default": False}},
    ]
    assert record["evidence"]["connectors"][1]["port"] == "8009"


def test_tomcat_10_1_path_delimiters_report_connector_attributes():
    connector = '<Connector port="8080" encodedSolidusHandling="decode"/>'
    bundle = config_bundle(_server(connector), version="10.1.60")

    record = _record(bundle, "10.8")

    assert record["status"] == "MANUAL"
    assert _connector_attributes(record) == [
        {
            "allowBackslash": {"value": "false", "default": True},
            "encodedSolidusHandling": {"value": "decode", "default": False},
        }
    ]


def test_tomcat_10_1_strict_servlet_compliance_is_still_a_system_property():
    record = _record(config_bundle(jvm_args=FLAGS, version="10.1.60"), "10.6")

    assert record["status"] == "MANUAL"
    assert record["evidence"]["properties"] == {
        "org.apache.catalina.STRICT_SERVLET_COMPLIANCE": "true"
    }


STRICT = "org.apache.catalina.STRICT_SERVLET_COMPLIANCE"
SETENV = f"{BASE}/bin/setenv.sh"
HOME_SETENV = "/opt/tomcat/apache-tomcat-10.1.34/bin/setenv.sh"
CATALINA_PROPERTIES = f"{CONF}/catalina.properties"
ENV_FILE = "/etc/sysconfig/tomcat-app1"
CATALINA_RUN = ["/opt/tomcat/bin/catalina.sh", "run"]


def _stopped(files=None, startup=None, version="10.1.60"):
    """Bundle of a stopped instance: no JVM arguments."""
    bundle = config_bundle(files=files, version=version)
    [instance] = bundle["instances"]
    instance["running"] = False
    instance["startup"] = startup
    return bundle


def test_stopped_instance_flags_come_from_its_setenv_sh():
    setenv = (
        "# CATALINA_OPTS=-Dorg.apache.catalina.STRICT_SERVLET_COMPLIANCE=false\n"
        f'CATALINA_OPTS="$CATALINA_OPTS -D{STRICT}=true -Xmx1g"\n'
    )
    bundle = _stopped({SETENV: {"content": setenv}})

    record = _record(bundle, "10.6")

    assert record["status"] == "MANUAL"
    assert record["evidence"]["properties"] == {STRICT: "true"}
    assert record["evidence"]["sources"] == [SETENV, CATALINA_PROPERTIES]


def test_stopped_instance_reads_catalina_home_setenv_without_a_base_one():
    bundle = _stopped(
        {
            SETENV: {"error": f"file not found: {SETENV}"},
            HOME_SETENV: {"content": f"JAVA_OPTS=-D{STRICT}=true\n"},
        }
    )

    record = _record(bundle, "10.6")

    assert record["evidence"]["properties"] == {STRICT: "true"}
    assert record["evidence"]["sources"] == [HOME_SETENV, CATALINA_PROPERTIES]


def test_stopped_instance_flags_come_from_its_unit():
    startup = {
        "exec": ["/opt/tomcat/bin/catalina.sh", "run"],
        "environment": {"JAVA_OPTS": f"-Xmx1g -D{STRICT}=false"},
    }

    record = _record(_stopped(startup=startup), "10.6")

    assert record["evidence"]["properties"] == {STRICT: "false"}
    assert record["evidence"]["sources"] == [
        "unit Environment",
        "unit ExecStart",
        CATALINA_PROPERTIES,
    ]


def test_stopped_instance_flags_come_from_its_units_environment_files():
    startup = {"exec": CATALINA_RUN, "environment": {}, "environment_files": [ENV_FILE]}
    env = f'# JAVA_OPTS="-D{STRICT}=false"\nJAVA_OPTS="-Xmx1g -D{STRICT}=true"\n'
    bundle = _stopped({ENV_FILE: {"content": env}}, startup)

    record = _record(bundle, "10.6")

    assert verdict_of(record) == ("MANUAL", "PASS")
    assert record["evidence"]["properties"] == {STRICT: "true"}
    assert record["evidence"]["sources"] == [
        ENV_FILE,
        "unit ExecStart",
        CATALINA_PROPERTIES,
    ]


def test_missing_environment_file_sets_no_flag():
    startup = {"exec": CATALINA_RUN, "environment": {}, "environment_files": [ENV_FILE]}
    bundle = _stopped({ENV_FILE: {"error": f"file not found: {ENV_FILE}"}}, startup)

    record = _record(bundle, "10.6")

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert record["evidence"]["not_inspected"] == []


@pytest.mark.parametrize(
    "files",
    [
        {ENV_FILE: {"error": "Permission denied"}},
        {},  # not collected
    ],
)
def test_flag_unset_beside_an_uninspected_environment_file_not_judged(files):
    startup = {"exec": CATALINA_RUN, "environment": {}, "environment_files": [ENV_FILE]}

    record = _record(_stopped(files, startup), "10.6")

    assert verdict_of(record) == ("MANUAL", None)
    assert record["evidence"]["not_inspected"] == [ENV_FILE]
    assert ENV_FILE in record["message"]


def test_flag_set_beside_an_uninspected_environment_file_judged():
    startup = {"exec": CATALINA_RUN, "environment": {}, "environment_files": [ENV_FILE]}
    files = {
        ENV_FILE: {"error": "Permission denied"},
        SETENV: {"content": f"CATALINA_OPTS=-D{STRICT}=false\n"},
    }

    assert verdict_of(_record(_stopped(files, startup), "10.6")) == ("MANUAL", "FAIL")


# Tomcat sets every catalina.properties entry as a system property, over
# the JVM's own.
def test_catalina_properties_sets_a_flag_of_a_running_instance():
    bundle = config_bundle(
        jvm_args=["java", f"-D{STRICT}=false"],
        conf={"catalina.properties": f"{STRICT}=true\n"},
    )

    record = _record(bundle, "10.6")

    assert verdict_of(record) == ("MANUAL", "PASS")
    assert record["evidence"]["sources"] == ["JVM arguments", CATALINA_PROPERTIES]


def test_flag_unset_beside_an_unreadable_catalina_properties_not_judged():
    bundle = config_bundle(jvm_args=["java"], version="9.0.98")
    bundle["instances"][0]["files"][CATALINA_PROPERTIES] = {
        "error": "Permission denied"
    }

    for control_id in ("10.6", "10.7", "10.8"):
        record = _record(bundle, control_id)
        assert verdict_of(record) == ("MANUAL", None), control_id
        assert record["evidence"]["not_inspected"] == [CATALINA_PROPERTIES]


def test_stopped_instance_without_startup_config_says_so():
    record = _record(_stopped(), "10.6")

    assert record["status"] == "MANUAL"
    assert record["evidence"] == {
        "running": False,
        "properties": None,
        "sources": [],
        "not_inspected": [],
    }
    assert "not running" in record["message"]


# 10.6-10.8 judge the flags in effect


def _flags(*flags):
    return config_bundle(jvm_args=["java", *flags], version="9.0.98")


RECYCLE = "org.apache.catalina.connector.RECYCLE_FACADES"
BACKSLASH = "org.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH"
SLASH = "org.apache.tomcat.util.buf.UDecoder.ALLOW_ENCODED_SLASH"


@pytest.mark.parametrize("version", ["9.0.98", "10.1.60"])
def test_strict_servlet_compliance_true_judged_pass(version):
    bundle = config_bundle(jvm_args=["java", f"-D{STRICT}=true"], version=version)

    assert verdict_of(_record(bundle, "10.6")) == ("MANUAL", "PASS")


@pytest.mark.parametrize("flags", [[], [f"-D{STRICT}=false"]])
def test_strict_servlet_compliance_off_or_unset_judged_fail(flags):
    record = _record(_flags(*flags), "10.6")

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert "STRICT_SERVLET_COMPLIANCE" in record["message"]


def test_strict_servlet_compliance_not_judged_without_startup_config():
    assert verdict_of(_record(_stopped(), "10.6")) == ("MANUAL", None)


def test_stopped_strict_servlet_compliance_judged_from_setenv_sh():
    bundle = _stopped({SETENV: {"content": f"CATALINA_OPTS=-D{STRICT}=true\n"}})

    assert verdict_of(_record(bundle, "10.6")) == ("MANUAL", "PASS")


def test_tomcat_9_recycled_facades_judged_pass():
    assert verdict_of(_record(_flags(f"-D{RECYCLE}=true"), "10.7")) == (
        "MANUAL",
        "PASS",
    )


# CIS 10.7 audit: ensure -D...RECYCLE_FACADES=true; Tomcat 9 defaults false.
@pytest.mark.parametrize("flags", [[], [f"-D{RECYCLE}=false"]])
def test_tomcat_9_facades_not_recycled_judged_fail(flags):
    record = _record(_flags(*flags), "10.7")

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert "RECYCLE_FACADES" in record["message"]


def test_tomcat_9_facades_not_judged_without_startup_config():
    bundle = _stopped(version="9.0.98")

    assert verdict_of(_record(bundle, "10.7")) == ("MANUAL", None)


@pytest.mark.parametrize("flags", [[], [f"-D{BACKSLASH}=false", f"-D{SLASH}=false"]])
def test_tomcat_9_no_delimiter_flags_judged_pass(flags):
    assert verdict_of(_record(_flags(*flags), "10.8")) == ("MANUAL", "PASS")


@pytest.mark.parametrize(
    ("flags", "named"),
    [
        ([f"-D{BACKSLASH}=true"], ["ALLOW_BACKSLASH"]),
        ([f"-D{SLASH}=true"], ["ALLOW_ENCODED_SLASH"]),
        (
            [f"-D{BACKSLASH}=true", f"-D{SLASH}=true"],
            ["ALLOW_BACKSLASH", "ALLOW_ENCODED_SLASH"],
        ),
    ],
)
def test_tomcat_9_allowed_delimiter_judged_fail_naming_it(flags, named):
    record = _record(_flags(*flags), "10.8")

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert all(name in record["message"] for name in named)


def test_tomcat_9_delimiters_not_judged_without_startup_config():
    bundle = _stopped(version="9.0.98")

    assert verdict_of(_record(bundle, "10.8")) == ("MANUAL", None)


def _connector_record(control_id, connectors):
    bundle = config_bundle(_server(connectors), version="10.1.60")
    return _record(bundle, control_id)


def test_tomcat_10_1_default_facades_judged_pass():
    record = _connector_record("10.7", '<Connector port="8080"/>')

    assert verdict_of(record) == ("MANUAL", "PASS")


def test_tomcat_10_1_recycled_facade_judged_fail_naming_the_connector():
    connectors = (
        '<Connector port="8080"/><Connector port="8443" discardFacades="false"/>'
    )

    record = _connector_record("10.7", connectors)

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert "port 8443" in record["message"]
    assert "port 8080" not in record["message"]


def test_tomcat_10_1_facades_not_judged_without_connectors():
    assert verdict_of(_connector_record("10.7", "")) == ("MANUAL", None)


def test_tomcat_10_1_facades_not_judged_for_a_property_value():
    connector = '<Connector port="8080" discardFacades="${facades}"/>'

    assert verdict_of(_connector_record("10.7", connector)) == ("MANUAL", None)


@pytest.mark.parametrize(
    "connector",
    ['<Connector port="8080"/>', '<Connector port="8080" allowBackslash="false"/>'],
)
def test_tomcat_10_1_default_delimiters_judged_pass(connector):
    assert verdict_of(_connector_record("10.8", connector)) == ("MANUAL", "PASS")


@pytest.mark.parametrize(
    ("attributes", "named"),
    [
        ('allowBackslash="true"', "allowBackslash"),
        ('encodedSolidusHandling="decode"', "encodedSolidusHandling"),
        ('encodedSolidusHandling="passthrough"', "encodedSolidusHandling"),
    ],
)
def test_tomcat_10_1_allowed_delimiter_judged_fail_naming_it(attributes, named):
    record = _connector_record("10.8", f'<Connector port="8080" {attributes}/>')

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert named in record["message"]
    assert "port 8080" in record["message"]


def test_tomcat_10_1_delimiters_not_judged_without_connectors():
    assert verdict_of(_connector_record("10.8", "")) == ("MANUAL", None)


def test_manager_evidence_is_manual():
    web = _web(
        body=CONFIDENTIAL + "<login-config><auth-method>BASIC</auth-method>"
        "</login-config>"
    )
    context = (
        '<Context privileged="true"><Valve className='
        '"org.apache.catalina.valves.RemoteAddrValve" allow="127\\.\\d+"/></Context>'
    )
    bundle = config_bundle(apps={"manager": {"web": web, "context": context}})

    restrict = _record(bundle, "10.3")
    ssl = _record(bundle, "10.4")
    rename = _record(bundle, "10.5")
    digest = _record(bundle, "10.19")

    assert {r["status"] for r in (restrict, ssl, rename, digest)} == {"MANUAL"}
    assert restrict["evidence"]["valves"][0]["allow"] == "127\\.\\d+"
    assert ssl["evidence"]["transport_guarantee"] == ["CONFIDENTIAL"]
    assert rename["evidence"]["present"] == [f"{BASE}/webapps/manager"]
    assert digest["evidence"]["auth_method"] == ["BASIC"]


def _manager_context(valve):
    return f"<Context>{valve}</Context>"


def _remote_addr(allow, cls="RemoteAddrValve"):
    return f'<Valve className="org.apache.catalina.valves.{cls}" allow="{allow}"/>'


def _manager(context=None, web=None):
    own = {}
    if context is not None:
        own["context"] = context
    if web is not None:
        own["web"] = web
    return config_bundle(apps={"manager": own})


def test_manager_restricted_to_loopback_judged_pass():
    record = _record(_manager(_manager_context(_remote_addr("127\\.\\d+"))), "10.3")

    assert verdict_of(record) == ("MANUAL", "PASS")
    assert "restricts" in record["message"]


def test_manager_cidr_valve_judged_pass():
    valve = _remote_addr("127.0.0.0/8, ::1/128", "RemoteCIDRValve")

    record = _record(_manager(_manager_context(valve)), "10.3")

    assert verdict_of(record) == ("MANUAL", "PASS")


def test_manager_valve_admitting_any_address_judged_fail_naming_it():
    record = _record(_manager(_manager_context(_remote_addr(".*"))), "10.3")

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert "admits public addresses" in record["message"]
    assert "context.xml:1" in record["message"]


def test_manager_without_a_valve_judged_fail():
    record = _record(_manager(_manager_context("")), "10.3")

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert "no RemoteAddrValve" in record["message"]


def test_manager_war_alone_not_judged_for_10_3():
    record = _record(config_bundle(apps={"manager.war": {}}), "10.3")

    assert verdict_of(record) == ("MANUAL", None)
    assert "not inspected" in record["message"]


def test_manager_not_deployed_is_na_for_10_3_and_10_4():
    bundle = config_bundle(apps={"shop": {}})

    assert _status(bundle, "10.3") == "NA"
    assert _status(bundle, "10.4") == "NA"


def test_manager_all_constraints_confidential_judged_pass():
    record = _record(_manager(web=_web(body=CONFIDENTIAL * 2)), "10.4")

    assert verdict_of(record) == ("MANUAL", "PASS")


def test_manager_constraint_without_confidential_judged_fail_naming_it():
    web = _web(body=CONFIDENTIAL + CONFIDENTIAL.replace("CONFIDENTIAL", "NONE"))

    record = _record(_manager(web=web), "10.4")

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert "1 security constraint(s) not CONFIDENTIAL: NONE" in record["message"]


def test_manager_constraint_without_a_guarantee_judged_fail():
    record = _record(_manager(web=_web(body="<security-constraint/>")), "10.4")

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert "no transport-guarantee" in record["message"]


def test_manager_without_a_constraint_judged_fail():
    record = _record(_manager(web=_web()), "10.4")

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert "no security constraint" in record["message"]


def test_manager_war_alone_not_judged_for_10_4():
    record = _record(config_bundle(apps={"manager.war": {}}), "10.4")

    assert verdict_of(record) == ("MANUAL", None)


def test_manager_application_judged_fail_for_10_5():
    record = _record(config_bundle(apps={"manager": {}}), "10.5")

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert f"{BASE}/webapps/manager" in record["message"]


def test_manager_descriptor_judged_fail_for_10_5():
    conf = {"Catalina/localhost/manager.xml": '<Context docBase="/opt/m"/>'}

    record = _record(config_bundle(conf=conf, doc_bases=[]), "10.5")

    assert verdict_of(record) == ("MANUAL", "FAIL")
    assert "manager.xml" in record["message"]


def test_no_manager_judged_pass_for_10_5():
    record = _record(config_bundle(apps={"shop": {}}), "10.5")

    assert verdict_of(record) == ("MANUAL", "PASS")


def test_unlisted_app_base_is_an_error_for_10_5():
    bundle = config_bundle()
    del bundle["instances"][0]["commands"]["app_bases"]

    assert _status(bundle, "10.5") == "ERROR"


USER_DATABASE = "org.apache.catalina.realm.UserDatabaseRealm"
LOCK_OUT = '<Realm className="org.apache.catalina.realm.LockOutRealm">{}</Realm>'
SHA256 = (
    '<CredentialHandler className="org.apache.catalina.realm.'
    'MessageDigestCredentialHandler" algorithm="SHA-256"/>'
)


def _realms(*realms):
    """server.xml with `realms` in the Engine."""
    return _server(host="").replace(
        'defaultHost="localhost">', 'defaultHost="localhost">' + "".join(realms)
    )


def _user_database(attrs="", body=""):
    return f'<Realm className="{USER_DATABASE}" {attrs}>{body}</Realm>'


@pytest.mark.parametrize(
    "realm",
    [
        _user_database(body=SHA256),
        _user_database('digest="SHA-256"'),
        LOCK_OUT.format(_user_database(body=SHA256)),
    ],
)
def test_realm_storing_digests_judged_pass(realm):
    record = _record(config_bundle(_realms(realm)), "10.19")

    assert (record["status"], record["verdict"]) == ("MANUAL", "PASS")


@pytest.mark.parametrize(
    "realm",
    [
        # Tomcat's stock server.xml.
        LOCK_OUT.format(_user_database()),
        _user_database('digest=""'),
        _user_database(body=SHA256.replace(' algorithm="SHA-256"', "")),
    ],
)
def test_realm_without_digest_judged_fail_naming_it(realm):
    record = _record(config_bundle(_realms(realm)), "10.19")

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert f"{USER_DATABASE} (line 6)" in record["message"]


def test_unparseable_server_xml_leaves_realms_unjudged():
    record = _record(config_bundle("<Server"), "10.19")

    assert (record["status"], record["verdict"]) == ("ERROR", None)


HOME = "/opt/tomcat/apache-tomcat-10.1.34"
SHOP_HOST = '<Host name="shop.example" appBase="/srv/shop"/>'


def _partitioned(devices, host=SHOP_HOST):
    server = _server().replace("</Engine>", f"  {host}\n    </Engine>")
    bundle = config_bundle(server)
    bundle["instances"][0]["devices"] = devices
    return _record(bundle, "10.1")


def test_every_app_base_on_its_own_filesystem_judged_pass():
    record = _partitioned(
        {HOME: {"dev": 1}, APP_BASE: {"dev": 2}, "/srv/shop": {"dev": 3}}
    )

    assert (record["status"], record["verdict"]) == ("MANUAL", "PASS")
    assert record["evidence"]["app_bases"] == [APP_BASE, "/srv/shop"]
    assert record["message"].endswith(
        "; every appBase on a filesystem apart from CATALINA_HOME"
    )


def test_app_base_on_catalina_homes_filesystem_judged_fail_naming_it():
    record = _partitioned(
        {HOME: {"dev": 1}, APP_BASE: {"dev": 2}, "/srv/shop": {"dev": 1}}
    )

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert record["message"].endswith(
        "; 1 appBase(s) on CATALINA_HOME's filesystem: /srv/shop"
    )


@pytest.mark.parametrize(
    ("devices", "finding"),
    [
        (None, f"{HOME}: device not inspected"),
        (
            {HOME: {"error": "Permission denied"}, APP_BASE: {"dev": 2}},
            f"{HOME}: device not inspected: insufficient privilege: Permission denied",
        ),
        (
            {HOME: {"dev": 1}, APP_BASE: {"dev": 2}, "/srv/shop": {"exists": False}},
            "/srv/shop: device not inspected: does not exist",
        ),
    ],
)
def test_unknown_device_not_judged(devices, finding):
    record = _partitioned(devices or {})

    assert (record["status"], record["verdict"]) == ("MANUAL", None)
    assert record["message"].endswith(f"; {finding}")


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_stock_config(platform):
    report = evaluate(tomcat_collected(platform), {}, [], RUN)
    status = {r["control_id"]: r["status"] for r in report["records"]}

    assert status["10.9"] == "PASS"  # connectionTimeout="20000"
    assert status["10.15"] == "PASS"
    assert status["10.16"] == "PASS"
    assert status["10.2"] == "FAIL"
    assert status["10.11"] == "FAIL"
    assert status["10.17"] == "FAIL"  # commented out
    assert status["10.18"] == "PASS"  # app1's shop (shop.example Host)
    # One container filesystem: both appBases share CATALINA_HOME's.
    record = control_record(report, "10.1")
    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert record["evidence"]["app_bases"] == [f"{BASE}/webapps", "/srv/app1-shop"]


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_stock_tomcat9_applications(platform):
    report = evaluate(tomcat_collected(platform, "/opt/tomcat9"), {}, [], RUN)
    status = {r["control_id"]: r["status"] for r in report["records"]}

    # Stock manager and host-manager run privileged: allowed by policy.
    assert status["10.13"] == "PASS"
    assert status["10.18"] == "FAIL"
