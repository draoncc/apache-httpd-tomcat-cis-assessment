"""Config beside server.xml (CIS sections 7-10): registered task results in,
bundle fields out."""

import base64

from ansible_collections.local.cis_audit.plugins.filter.tomcat_cis_audit import (
    tomcat_config_evidence,
    tomcat_config_paths,
    tomcat_log_dirs,
)

BASE = "/opt/tomcat/app1"
HOME = "/opt/tomcat/apache-tomcat-10.1.60"
PATHS = {"base": BASE, "home": HOME}
CONF_FILES = [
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
    return {"name": "tomcat-app1.service", "files": {f"{BASE}/conf/server.xml": {}}}


def test_config_paths_are_the_conf_files_and_each_apps_own_config():
    webapps = _found(
        f"{BASE}/webapps/shop/WEB-INF/web.xml",
        f"{BASE}/webapps/shop/WEB-INF/classes/logging.properties",
        f"{BASE}/webapps/shop/META-INF/context.xml",
        # Not an application's own config.
        f"{BASE}/webapps/shop/WEB-INF/lib/web.xml",
        f"{BASE}/webapps/context.xml",
    )
    conf = _found(
        f"{BASE}/conf/Catalina/localhost/manager.xml",
        f"{BASE}/conf/server.xml",
        f"{BASE}/conf/Catalina/tomcat-users.xml",
    )

    assert tomcat_config_paths(PATHS, webapps, conf) == sorted(
        [
            *CONF_FILES,
            f"{BASE}/conf/Catalina/localhost/manager.xml",
            f"{BASE}/webapps/shop/META-INF/context.xml",
            f"{BASE}/webapps/shop/WEB-INF/classes/logging.properties",
            f"{BASE}/webapps/shop/WEB-INF/web.xml",
        ]
    )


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


def test_config_evidence_adds_files_applications_dirs_and_jvm_arguments():
    webapps = _found(f"{BASE}/webapps/ROOT", f"{BASE}/webapps/shop")
    config = {
        "results": [
            _slurped(f"{BASE}/conf/context.xml", "<Context/>"),
            {"item": f"{BASE}/conf/web.xml", "msg": "file is not readable"},
        ]
    }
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

    evidence = tomcat_config_evidence(_instance(), webapps, config, stats, cmdline)

    assert evidence["files"] == {
        f"{BASE}/conf/server.xml": {},
        f"{BASE}/conf/context.xml": {"content": "<Context/>"},
        f"{BASE}/conf/web.xml": {"error": "file is not readable"},
    }
    assert evidence["webapps"] == ["ROOT", "shop"]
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


def test_unlisted_webapps_and_stopped_jvm_are_none():
    webapps = {"files": [], "skipped_paths": {f"{BASE}/webapps": "not found"}}

    evidence = tomcat_config_evidence(
        _instance(), webapps, {"results": []}, {"results": []}, {"skipped": True}
    )

    assert evidence["webapps"] is None
    assert evidence["jvm_args"] is None
