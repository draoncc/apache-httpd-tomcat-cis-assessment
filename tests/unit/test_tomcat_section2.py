"""CIS Tomcat section 2: Limit Server Platform Information Leaks."""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from collected import PLATFORMS
from tomcat_bundle import (
    BASE,
    RUN,
    control_record,
    instance_bundle,
    server_xml,
    tomcat_collected,
)
from tomcat_config_bundle import app_file, app_location, listing


def _connectors(*attributes, hosts='<Host name="localhost" appBase="webapps"/>'):
    """server.xml with one Connector per attribute string, and `hosts`."""
    body = "".join(f"  <Connector {a}/>\n" for a in attributes)
    engine = f'  <Engine name="Catalina" defaultHost="localhost">{hosts}</Engine>\n'
    return server_xml(
        "k3Jx9q2Lw", f'<Service name="Catalina">\n{body}{engine}</Service>\n'
    )


def _record(config, control_id, **bundle):
    return control_record(
        evaluate(instance_bundle(config, **bundle), {}, [], RUN), control_id
    )


def test_connectors_without_x_powered_by_pass():
    record = _record(
        _connectors('port="8080"', 'port="8443" xpoweredBy="false"'), "2.4"
    )

    assert record["status"] == "PASS"


def test_connector_with_x_powered_by_fails():
    record = _record(_connectors('port="8080"', 'port="8443" xpoweredBy="TRUE"'), "2.4")

    assert record["status"] == "FAIL"
    assert [c["port"] for c in record["evidence"]["connectors"]] == ["8443"]
    assert record["evidence"]["connectors"][0]["line"] == 5


def test_unreadable_server_xml_is_an_error_for_connector_checks():
    bundle = instance_bundle("")
    [instance] = bundle["instances"]
    instance["files"][instance["path"]] = {"error": "file is not readable"}

    record = control_record(evaluate(bundle, {}, [], RUN), "2.4")

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


def test_connectors_with_a_neutral_server_header_pass():
    # CIS's own example value.
    record = _record(_connectors('port="8080" server="Apache"'), "2.7")

    assert record["status"] == "PASS"


@pytest.mark.parametrize(
    "server", ["", 'server="Apache-Coyote/1.1"', 'server="Apache Tomcat/10.1.34"']
)
def test_connector_with_a_missing_or_revealing_server_header_fails(server):
    record = _record(
        _connectors('port="8080" server="Apache"', f'port="8009" {server}'), "2.7"
    )

    assert record["status"] == "FAIL"
    assert [c["port"] for c in record["evidence"]["connectors"]] == ["8009"]


WEB_XML = f"{BASE}/conf/web.xml"
JAKARTA_EE = "https://jakarta.ee/xml/ns/jakartaee"
JAVA_EE = "http://xmlns.jcp.org/xml/ns/javaee"
ERROR_PAGE = """  <error-page>
    <exception-type>java.lang.Throwable</exception-type>
    <location>/error.jsp</location>
  </error-page>
"""
TRACE_CONSTRAINT = """  <security-constraint>
    <web-resource-collection>
      <web-resource-name>restricted methods</web-resource-name>
      <url-pattern>/*</url-pattern>
      <http-method>TRACE</http-method>
    </web-resource-collection>
    <auth-constraint/>
  </security-constraint>
"""


def web_xml(body="", namespace=JAKARTA_EE):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<web-app xmlns="{namespace}" version="6.0">\n{body}</web-app>\n'
    )


def _app_web_xml(app):
    return app_file(app, "web")


def _web_bundle(conf, apps=None, server=None, version="10.1.60"):
    """Bundle with conf/web.xml `conf` and, per app (as `app_location` takes
    it; `.war`: a WAR, no file), its WEB-INF/web.xml evidence
    (`{"content": ...}` or `{"error": ...}`)."""
    bundle = instance_bundle(server or _connectors('port="8080"'), version=version)
    [instance] = bundle["instances"]
    apps = apps or {}
    instance["files"][WEB_XML] = conf
    instance["files"] |= {
        _app_web_xml(app): web for app, web in apps.items() if web is not None
    }
    instance["commands"] = {"app_bases": listing(app_location(a) for a in apps)}
    return bundle


def _web_record(control_id, conf, **bundle):
    return control_record(
        evaluate(_web_bundle(conf, **bundle), {}, [], RUN), control_id
    )


def test_throwable_error_page_in_conf_web_xml_passes():
    record = _web_record("2.5", {"content": web_xml(ERROR_PAGE)})

    assert record["status"] == "PASS"
    assert record["evidence"] == {"file": WEB_XML, "line": 3}


def test_throwable_error_page_in_java_ee_web_xml_passes():
    conf = {"content": web_xml(ERROR_PAGE, namespace=JAVA_EE)}

    assert _web_record("2.5", conf, version="9.0.98")["status"] == "PASS"


@pytest.mark.parametrize(
    "body",
    [
        "",
        ERROR_PAGE.replace("java.lang.Throwable", "java.io.IOException"),
        ERROR_PAGE.replace("    <location>/error.jsp</location>\n", ""),
    ],
)
def test_conf_web_xml_without_throwable_error_page_fails(body):
    # No application of its own to define one either.
    record = _web_record("2.5", {"content": web_xml(body)})

    assert record["status"] == "FAIL"
    assert record["evidence"] == {
        "file": WEB_XML,
        "line": None,
        "applications": [],
        "failing": [],
    }


def test_throwable_error_page_in_every_application_web_xml_passes():
    apps = {
        "shop": {"content": web_xml(ERROR_PAGE)},
        "api": {"content": web_xml(ERROR_PAGE)},
    }

    record = _web_record("2.5", {"content": web_xml()}, apps=apps)

    assert record["status"] == "PASS"
    assert record["evidence"]["failing"] == []


def test_application_without_throwable_error_page_fails():
    apps = {
        "shop": {"content": web_xml(ERROR_PAGE)},
        "api": {"content": web_xml()},
        "static": {"error": f"file not found: {_app_web_xml('static')}"},
    }

    record = _web_record("2.5", {"content": web_xml()}, apps=apps)

    assert record["status"] == "FAIL"
    assert record["evidence"]["failing"] == [
        _app_web_xml("api"),
        _app_web_xml("static"),
    ]


def test_throwable_error_page_in_conf_web_xml_covers_every_application():
    apps = {"api": {"content": web_xml()}}

    record = _web_record("2.5", {"content": web_xml(ERROR_PAGE)}, apps=apps)

    assert record["status"] == "PASS"


def test_unreadable_application_web_xml_is_an_error_for_stack_traces():
    apps = {"shop": {"error": "file is not readable"}}

    assert _web_record("2.5", {"content": web_xml()}, apps=apps)["status"] == "ERROR"


@pytest.mark.parametrize(
    "conf", [{"error": f"file not found: {WEB_XML}"}, {"content": "<web-app"}]
)
def test_missing_or_unparseable_conf_web_xml_is_an_error(conf):
    assert _web_record("2.5", conf)["status"] == "ERROR"


def test_trace_denied_in_every_application_passes():
    apps = {"shop": {"content": web_xml(TRACE_CONSTRAINT)}}

    record = _web_record("2.6", {"content": web_xml()}, apps=apps)

    assert record["status"] == "PASS"


def test_trace_denied_in_conf_web_xml_covers_every_application():
    apps = {"shop": {"content": web_xml()}}

    record = _web_record("2.6", {"content": web_xml(TRACE_CONSTRAINT)}, apps=apps)

    assert record["status"] == "PASS"


def test_application_without_web_xml_is_not_judged():
    apps = {"static": {"error": f"file not found: {_app_web_xml('static')}"}}

    record = _web_record("2.6", {"content": web_xml()}, apps=apps)

    assert record["status"] == "PASS"


def test_application_allowing_trace_fails():
    apps = {
        "shop": {"content": web_xml(TRACE_CONSTRAINT)},
        "api": {"content": web_xml(TRACE_CONSTRAINT.replace("TRACE", "PUT"))},
    }

    record = _web_record("2.6", {"content": web_xml()}, apps=apps)

    assert record["status"] == "FAIL"
    assert record["evidence"]["web_xml"] == [_app_web_xml("api")]


# A second Host with an absolute appBase.
TWO_HOSTS = _connectors(
    'port="8080"',
    hosts='<Host name="localhost" appBase="webapps"/>'
    '<Host name="shop.example" appBase="/srv/shop"/>',
)


@pytest.mark.parametrize(
    ("control_id", "compliant"), [("2.5", ERROR_PAGE), ("2.6", TRACE_CONSTRAINT)]
)
def test_applications_in_every_host_are_judged(control_id, compliant):
    apps = {
        "api": {"content": web_xml(compliant)},
        "/srv/shop/cart": {"content": web_xml()},
    }

    record = _web_record(
        control_id, {"content": web_xml()}, apps=apps, server=TWO_HOSTS
    )

    assert record["status"] == "FAIL"
    assert "/srv/shop/cart/WEB-INF/web.xml" in str(record["evidence"])


@pytest.mark.parametrize(
    ("control_id", "compliant"), [("2.5", ERROR_PAGE), ("2.6", TRACE_CONSTRAINT)]
)
def test_war_whose_web_xml_is_needed_is_not_inspected_and_manual(control_id, compliant):
    apps = {"api": {"content": web_xml(compliant)}, "shop.war": None}

    record = _web_record(control_id, {"content": web_xml()}, apps=apps)

    assert record["status"] == "MANUAL"
    assert record["evidence"]["not_inspected"] == [app_location("shop.war")]


@pytest.mark.parametrize("control_id", ["2.5", "2.6"])
def test_war_does_not_hide_another_applications_failure(control_id):
    apps = {"api": {"content": web_xml()}, "shop.war": None}

    record = _web_record(control_id, {"content": web_xml()}, apps=apps)

    assert record["status"] == "FAIL"
    assert record["evidence"]["not_inspected"] == [app_location("shop.war")]


@pytest.mark.parametrize(
    ("control_id", "conf"), [("2.5", ERROR_PAGE), ("2.6", TRACE_CONSTRAINT)]
)
def test_conf_web_xml_covers_wars_too(control_id, conf):
    record = _web_record(
        control_id, {"content": web_xml(conf)}, apps={"shop.war": None}
    )

    assert record["status"] == "PASS"


def test_connector_allowing_trace_fails():
    server = _connectors('port="8080"', 'port="8443" allowTrace="true"')

    record = _web_record("2.6", {"content": web_xml(TRACE_CONSTRAINT)}, server=server)

    assert record["status"] == "FAIL"
    assert [c["port"] for c in record["evidence"]["connectors"]] == ["8443"]


HOME = "/opt/tomcat/apache-tomcat-10.1.34"
SERVER_INFO = "lib/org/apache/catalina/util/ServerInfo.properties"
JAR_INFO = {
    "server.info": "Apache Tomcat/10.1.34",
    "server.number": "10.1.34.0",
    "server.built": "Dec 5 2024 19:46:55 UTC",
}


def _info_bundle(server_info=JAR_INFO, base=None, home=None):
    """Bundle with catalina.jar's ServerInfo.properties values `server_info`
    and override files `base` / `home` (evidence; default: not found)."""
    bundle = instance_bundle(_connectors('port="8080"'))
    [instance] = bundle["instances"]
    instance["server_info"] = server_info
    for root, found in ((BASE, base), (HOME, home)):
        path = f"{root}/{SERVER_INFO}"
        instance["files"][path] = found or {"error": f"file not found: {path}"}
    return bundle


INFO_CONTROLS = [
    ("2.1", "server.info"),
    ("2.2", "server.number"),
    ("2.3", "server.built"),
]
HARDENED = {
    "server.info": "Web Server",
    "server.number": "0.0",
    "server.built": "Jan 1 2000 00:00:00 UTC",
}


def _override(values):
    return {"content": "".join(f"{k}={v}\n" for k, v in values.items())}


def _info_record(control_id, **bundle):
    return control_record(evaluate(_info_bundle(**bundle), {}, [], RUN), control_id)


@pytest.mark.parametrize(("control_id", "key"), INFO_CONTROLS)
def test_stock_server_info_from_catalina_jar_judged_fail(control_id, key):
    record = _info_record(control_id)

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert record["evidence"] == {
        "source": f"{HOME}/lib/catalina.jar",
        key: JAR_INFO[key],
        "catalina_jar": {"stock": True, key: JAR_INFO[key]},
        "version": "10.1.60",
    }
    assert f"{JAR_INFO[key]!r} is catalina.jar's stock value" in record["message"]


@pytest.mark.parametrize(("control_id", "key"), INFO_CONTROLS)
def test_altered_server_info_override_judged_pass(control_id, key):
    record = _info_record(control_id, base=_override(HARDENED))

    assert (record["status"], record["verdict"]) == ("MANUAL", "PASS")
    assert record["evidence"]["source"] == f"{BASE}/{SERVER_INFO}"
    assert record["evidence"][key] == HARDENED[key]


@pytest.mark.parametrize(
    ("control_id", "key", "value"),
    [
        ("2.1", "server.info", "Web Server"),
        ("2.2", "server.number", "0.0"),
        ("2.3", "server.built", "unknown"),
    ],
)
def test_server_info_key_altered_in_catalina_jar_judged_pass(control_id, key, value):
    # CIS's remediation rewrites ServerInfo.properties inside the jar, here
    # only `key`.
    record = _info_record(control_id, server_info=JAR_INFO | {key: value})

    assert (record["status"], record["verdict"]) == ("MANUAL", "PASS")
    assert record["evidence"]["catalina_jar"] == {"stock": False, key: value}


@pytest.mark.parametrize(("control_id", "key"), INFO_CONTROLS[1:])
def test_stock_looking_key_in_an_altered_catalina_jar_is_not_judged(control_id, key):
    # server.info is altered, so whether the version-like server.number or
    # date-like server.built was rewritten too can't be told (10.1.34.0 would
    # reveal 10.1).
    jar = JAR_INFO | {"server.info": "Web Server", "server.number": "9.9.9.9"}

    record = _info_record(control_id, server_info=jar)

    assert (record["status"], record["verdict"]) == ("MANUAL", None)
    assert record["evidence"]["catalina_jar"] == {"stock": None, key: jar[key]}
    assert f"can't tell whether catalina.jar's {key} is stock" in record["message"]


@pytest.mark.parametrize(
    ("control_id", "key", "value"),
    [
        ("2.1", "server.info", "Web Server 10.1.60"),
        ("2.2", "server.number", "10.1"),
    ],
)
def test_server_info_revealing_the_version_judged_fail(control_id, key, value):
    record = _info_record(control_id, base=_override(HARDENED | {key: value}))

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert f"{value!r} reveals version 10.1.60" in record["message"]


def test_override_keeping_the_stock_value_judged_fail():
    record = _info_record("2.3", base=_override(HARDENED | JAR_INFO))

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")


def test_override_without_the_key_is_not_judged():
    override = _override({k: v for k, v in HARDENED.items() if k != "server.built"})

    record = _info_record("2.3", base=override)

    assert (record["status"], record["verdict"]) == ("MANUAL", None)
    assert "server.built not set" in record["message"]


def test_server_info_not_compared_when_catalina_jar_unread():
    record = _info_record("2.3", server_info=None, base=_override(HARDENED))

    assert (record["status"], record["verdict"]) == ("MANUAL", None)
    assert record["evidence"]["catalina_jar"] is None


@pytest.mark.parametrize(
    "bundle",
    [
        _info_bundle(server_info=None),
        _info_bundle(home={"error": "file is not readable"}),
    ],
)
def test_unreadable_server_info_is_an_error(bundle):
    assert control_record(evaluate(bundle, {}, [], RUN), "2.2")["status"] == "ERROR"


def test_unreadable_application_web_xml_is_an_error():
    apps = {"shop": {"error": "file is not readable"}}

    record = _web_record("2.6", {"content": web_xml()}, apps=apps)

    assert record["status"] == "ERROR"
    assert "insufficient privilege" in record["message"]


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_stock_config(platform):
    report = evaluate(tomcat_collected(platform), {}, [], RUN)
    statuses = {
        c: control_record(report, c)["status"]
        for c in ("2.1", "2.4", "2.5", "2.6", "2.7")
    }

    assert statuses == {
        "2.1": "MANUAL",
        "2.4": "PASS",
        # tomcat-app1's one application, shop in its shop.example Host
        # (molecule prepare), defines both.
        "2.5": "PASS",
        "2.6": "PASS",
        "2.7": "FAIL",
    }
    assert control_record(report, "2.1")["evidence"]["server.info"].startswith(
        "Apache Tomcat/10.1."
    )
