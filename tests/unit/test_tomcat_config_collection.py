"""Config beside server.xml (CIS sections 7-10): registered task results in,
bundle fields out."""

import base64

import pytest
from ansible_collections.local.cis_audit.plugins.filter.tomcat_cis_audit import (
    tomcat_access_log_dirs,
    tomcat_app_bases,
    tomcat_config_evidence,
    tomcat_config_paths,
    tomcat_descriptor_paths,
    tomcat_device_evidence,
    tomcat_doc_bases,
    tomcat_listed_app_bases,
    tomcat_log_dirs,
    tomcat_partition_paths,
)

BASE = "/opt/tomcat/app1"
HOME = "/opt/tomcat/apache-tomcat-10.1.60"
PATHS = {"base": BASE, "home": HOME}
# Where application config is looked for: appBases and external docBases.
ROOTS = [f"{BASE}/webapps", "/srv/shop", "/srv/ext"]
CONF_FILES = [
    f"{BASE}/bin/setenv.sh",
    f"{HOME}/bin/setenv.sh",
    f"{BASE}/lib/org/apache/catalina/util/ServerInfo.properties",
    f"{HOME}/lib/org/apache/catalina/util/ServerInfo.properties",
    f"{BASE}/conf/catalina.policy",
    f"{BASE}/conf/catalina.properties",
    f"{BASE}/conf/context.xml",
    f"{BASE}/conf/logging.properties",
    f"{BASE}/conf/web.xml",
]


def _found(*paths):
    return {"files": [{"path": p} for p in paths], "skipped_paths": {}}


def _slurped(path, text):
    return {"item": path, "content": base64.b64encode(text.encode()).decode()}


def _instance():
    return {
        "name": "tomcat-app1.service",
        "catalina_base": BASE,
        "files": {f"{BASE}/conf/server.xml": {}},
    }


def test_config_paths_are_conf_files_server_info_and_each_apps_own_config():
    found = _found(
        f"{BASE}/webapps/shop/WEB-INF/web.xml",
        f"{BASE}/webapps/shop/WEB-INF/classes/logging.properties",
        "/srv/shop/blog/META-INF/context.xml",
        "/srv/ext/WEB-INF/web.xml",
        # Not an application's own config.
        f"{BASE}/webapps/shop/WEB-INF/lib/web.xml",
        f"{BASE}/webapps/context.xml",
        "/srv/ext/sub/WEB-INF/web.xml",
    )
    app_bases = [f"{BASE}/webapps", "/srv/shop"]

    assert tomcat_config_paths(PATHS, found, app_bases, ["/srv/ext"]) == sorted(
        [
            *CONF_FILES,
            "/srv/ext/WEB-INF/web.xml",
            "/srv/shop/blog/META-INF/context.xml",
            f"{BASE}/webapps/shop/WEB-INF/classes/logging.properties",
            f"{BASE}/webapps/shop/WEB-INF/web.xml",
        ]
    )


def test_config_paths_include_the_units_environment_files():
    paths = tomcat_config_paths(
        PATHS, _found(), [], [], ["/etc/sysconfig/tomcat", "/etc/tomcat/app1.conf"]
    )

    assert {"/etc/sysconfig/tomcat", "/etc/tomcat/app1.conf"} <= set(paths)


def test_descriptor_paths_are_conf_engine_host_xml_files():
    conf = _found(
        f"{BASE}/conf/Catalina/localhost/manager.xml",
        f"{BASE}/conf/server.xml",
        f"{BASE}/conf/Catalina/tomcat-users.xml",
    )

    assert tomcat_descriptor_paths(PATHS, conf) == [
        f"{BASE}/conf/Catalina/localhost/manager.xml"
    ]


MULTI_HOST = """<Server>
  <Service name="Catalina">
    <Engine name="Catalina" defaultHost="localhost">
      <Host name="localhost" appBase="webapps"/>
      <Host name="shop.example" appBase="/srv/shop"/>
      <Host name="blog.example" appBase="${catalina.base}/blog/"/>
      <Host name="default.example"/>
    </Engine>
  </Service>
</Server>
"""


def test_app_bases_are_every_hosts_resolved_against_catalina_base():
    server = {"content": base64.b64encode(MULTI_HOST.encode()).decode()}

    # A Host without appBase uses webapps; the same appBase is listed once.
    assert tomcat_app_bases(server, PATHS) == [
        f"{BASE}/blog",
        f"{BASE}/webapps",
        "/srv/shop",
    ]


def test_listed_app_bases_add_catalina_home_webapps():
    # CIS 1.1 lists $CATALINA_HOME/webapps whether a Host deploys it or not.
    app_bases = [f"{BASE}/webapps", "/srv/shop"]

    assert tomcat_listed_app_bases(PATHS, app_bases) == sorted(
        [f"{BASE}/webapps", f"{HOME}/webapps", "/srv/shop"]
    )
    same = {"base": HOME, "home": HOME}
    assert tomcat_listed_app_bases(same, [f"{HOME}/webapps"]) == [f"{HOME}/webapps"]
    assert tomcat_listed_app_bases({"base": None, "home": None}, []) == []


@pytest.mark.parametrize(
    "server",
    [{"msg": "Permission denied"}, {"content": base64.b64encode(b"<Server").decode()}],
)
def test_no_app_bases_from_an_unreadable_server_xml(server):
    assert tomcat_app_bases(server, PATHS) == []


def _descriptor(host, app, attributes=""):
    return _slurped(
        f"{BASE}/conf/Catalina/{host}/{app}.xml", f"<Context {attributes}/>"
    )


def test_doc_bases_outside_every_app_base_are_listed():
    server = {"content": base64.b64encode(MULTI_HOST.encode()).decode()}
    descriptors = {
        "results": [
            _descriptor("localhost", "ext", 'docBase="/srv/ext"'),
            _descriptor("localhost", "legacy", 'docBase="/srv/legacy.war"'),
            # Relative to its Host's appBase.
            _descriptor("localhost", "up", 'docBase="../outside"'),
            _descriptor("shop.example", "rel", 'docBase="rel"'),
            # In another Host's appBase: an application there already.
            _descriptor("localhost", "cross", 'docBase="/srv/shop/cross"'),
            # Deeper in an appBase: no application of its listing.
            _descriptor("localhost", "deep", 'docBase="/srv/shop/v2/deep"'),
            _descriptor("localhost", "plain"),
            _descriptor("gone.example", "stale", 'docBase="/srv/stale"'),
            _slurped(f"{BASE}/conf/Catalina/localhost/bad.xml", "<Context"),
            {"item": f"{BASE}/conf/Catalina/localhost/x.xml", "msg": "denied"},
        ]
    }

    assert tomcat_doc_bases(PATHS, server, descriptors) == [
        f"{BASE}/outside",
        "/srv/ext",
        "/srv/legacy.war",
        "/srv/shop/v2/deep",
    ]


CONTEXTS = """<Server>
  <Service name="Catalina">
    <Engine name="Catalina" defaultHost="localhost">
      <Host name="localhost" appBase="webapps">
        <Context path="/legacy" docBase="/srv/legacy"/>
        <Context path="/old" docBase="../old"/>
        <Context path="/in" docBase="in"/>
        <Context path="/none"/>
      </Host>
    </Engine>
  </Service>
</Server>
"""


def test_doc_bases_of_server_xml_contexts_are_listed():
    server = {"content": base64.b64encode(CONTEXTS.encode()).decode()}

    # docBase relative to the Host's appBase; one in it is listed there.
    assert tomcat_doc_bases(PATHS, server, {"results": []}) == [
        f"{BASE}/old",
        "/srv/legacy",
    ]


def test_no_config_paths_without_catalina_base():
    skipped = {"skipped": True}

    assert tomcat_config_paths({"base": None, "home": None}, skipped, [], []) == []


def test_log_dirs_are_file_handler_directories_resolved():
    config = {
        "results": [
            _slurped(
                f"{BASE}/conf/logging.properties",
                "handlers = 1catalina.org.apache.juli.AsyncFileHandler, \\\n"
                "    2localhost.org.apache.juli.FileHandler, "
                "java.util.logging.ConsoleHandler\n"
                "1catalina.org.apache.juli.AsyncFileHandler.directory = "
                "${catalina.base}/logs\n",
            ),
            _slurped(
                f"{BASE}/webapps/shop/WEB-INF/classes/logging.properties",
                "handlers=org.apache.juli.FileHandler\n"
                "org.apache.juli.FileHandler.directory=${catalina.home}/shop-logs\n",
            ),
            _slurped(f"{BASE}/conf/context.xml", "<Context/>"),
        ]
    }

    # 2localhost sets no directory: JULI's default ${catalina.base}/logs.
    assert tomcat_log_dirs(PATHS, config) == [f"{BASE}/logs", f"{HOME}/shop-logs"]


def test_access_log_dirs_are_application_access_log_valve_directories_resolved():
    valves = (
        '<Context>\n  <Valve className="org.apache.catalina.valves.AccessLogValve"/>'
        '\n  <Valve className="org.apache.catalina.valves.ExtendedAccessLogValve"'
        ' directory="${catalina.home}/shop-access"/>'
        '\n  <Valve className="org.apache.catalina.valves.RemoteAddrValve"'
        ' directory="/not-a-log"/>\n</Context>\n'
    )
    absolute = (
        '<Context><Valve className="org.apache.catalina.valves.AccessLogValve"'
        ' directory="/var/log/ext"/></Context>'
    )
    config = {
        "results": [
            _slurped(f"{BASE}/webapps/shop/META-INF/context.xml", valves),
            _slurped("/srv/ext/META-INF/context.xml", absolute),
            _slurped(f"{BASE}/webapps/bad/META-INF/context.xml", "<Context"),
            # conf/context.xml is no application's own.
            _slurped(f"{BASE}/conf/context.xml", absolute.replace("ext", "conf")),
            {"item": f"{BASE}/webapps/denied/META-INF/context.xml", "msg": "denied"},
        ]
    }

    # No directory: "logs", relative to CATALINA_BASE.
    assert tomcat_access_log_dirs(PATHS, config) == [
        f"{BASE}/logs",
        f"{HOME}/shop-access",
        "/var/log/ext",
    ]


def test_no_access_log_dirs_without_catalina_base():
    config = {"results": [_slurped("/srv/ext/META-INF/context.xml", "<Context/>")]}

    assert tomcat_access_log_dirs({"base": None, "home": None}, config) == []


def test_partition_paths_are_catalina_home_and_each_app_base():
    app_bases = [f"{BASE}/webapps", "/srv/shop", HOME]

    assert tomcat_partition_paths(PATHS, app_bases) == [
        HOME,
        f"{BASE}/webapps",
        "/srv/shop",
    ]


def test_no_partition_paths_without_catalina_home():
    assert tomcat_partition_paths({"base": None, "home": None}, ["/srv"]) == ["/srv"]


def test_device_evidence_adds_each_paths_device_id():
    stats = {
        "results": [
            {"item": HOME, "stat": {"exists": True, "dev": 64769}},
            {"item": "/srv/shop", "stat": {"exists": True, "dev": 2049}},
            {"item": "/gone", "stat": {"exists": False}},
            {"item": "/denied", "msg": "Permission denied"},
        ]
    }

    evidence = tomcat_device_evidence(_instance(), stats)

    assert evidence["files"] == _instance()["files"]
    assert evidence["devices"] == {
        HOME: {"dev": 64769},
        "/srv/shop": {"dev": 2049},
        "/gone": {"exists": False},
        "/denied": {"error": "Permission denied"},
    }


def test_config_evidence_adds_log_dirs_and_jvm_arguments():
    stats = {
        "results": [
            {
                "item": f"{BASE}/logs",
                "stat": {
                    "exists": True,
                    "isdir": True,
                    "pw_name": "tomcat",
                    "gr_name": "tomcat",
                    "mode": "0750",
                },
            },
            {"item": "/gone", "stat": {"exists": False}},
            {"item": "/denied", "msg": "Permission denied"},
        ]
    }
    cmdline = {"content": base64.b64encode(b"java\0-Dx=1\0start\0").decode()}

    evidence = tomcat_config_evidence(
        _instance(), stats, cmdline, _found(), _found(), ROOTS
    )

    assert evidence["files"] == _instance()["files"]
    assert evidence["stats"] == {
        f"{BASE}/logs": {
            "exists": True,
            "isdir": True,
            "owner": "tomcat",
            "group": "tomcat",
            "mode": "0750",
        },
        "/gone": {"exists": False},
        "/denied": {"error": "Permission denied"},
    }
    assert evidence["jvm_args"] == ["java", "-Dx=1", "start"]


def test_directories_find_could_not_list_are_recorded():
    app_config = {
        "files": [],
        "skipped_paths": {f"{BASE}/webapps/shop/WEB-INF": "Permission denied"},
    }
    descriptors = {"failed": True, "msg": "find crashed"}

    evidence = tomcat_config_evidence(
        _instance(), {"results": []}, {"skipped": True}, app_config, descriptors, ROOTS
    )

    assert evidence["unlisted"] == {
        f"{BASE}/webapps/shop/WEB-INF": "Permission denied",
        f"{BASE}/conf": "find crashed",
    }


def test_every_application_root_is_unlisted_when_its_find_failed():
    evidence = tomcat_config_evidence(
        _instance(),
        {"results": []},
        {"skipped": True},
        {"failed": True, "msg": "find crashed"},
        _found(),
        ROOTS,
    )

    assert evidence["unlisted"] == {root: "find crashed" for root in ROOTS}


def test_fully_listed_config_has_nothing_unlisted():
    evidence = tomcat_config_evidence(
        _instance(), {"results": []}, {"skipped": True}, _found(), _found(), ROOTS
    )

    assert evidence["unlisted"] == {}


def test_stopped_jvm_has_no_arguments():
    evidence = tomcat_config_evidence(
        _instance(), {"results": []}, {"skipped": True}, _found(), _found(), ROOTS
    )

    assert evidence["jvm_args"] is None
