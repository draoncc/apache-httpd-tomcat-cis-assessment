"""Hand-built Tomcat bundles with the config beside server.xml (CIS
sections 7-10): conf files, applications, log directories, JVM arguments."""

from tomcat_bundle import BASE, instance_bundle, server_xml

CONF = f"{BASE}/conf"
LOGS = f"{BASE}/logs"
# conf/logging.properties as Tomcat ships it, cut down.
STOCK_LOGGING = """\
handlers = 1catalina.org.apache.juli.AsyncFileHandler, \\
    java.util.logging.ConsoleHandler
.handlers = 1catalina.org.apache.juli.AsyncFileHandler
1catalina.org.apache.juli.AsyncFileHandler.level = FINE
1catalina.org.apache.juli.AsyncFileHandler.directory = ${catalina.base}/logs
"""
STOCK_CONF = {
    "catalina.policy": "grant { permission java.security.AllPermission; };\n",
    "catalina.properties": "package.access=sun.,org.apache.catalina.,"
    "org.apache.coyote.,org.apache.jasper.,org.apache.tomcat.\n",
    "context.xml": "<Context>\n  <WatchedResource>WEB-INF/web.xml</WatchedResource>\n"
    "</Context>\n",
    "logging.properties": STOCK_LOGGING,
    "web.xml": '<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee"/>\n',
}
SECURE_LOGS = {
    LOGS: {
        "exists": True,
        "isdir": True,
        "owner": "tomcat_admin",
        "group": "tomcat",
        "mode": "0750",
    }
}


def app_file(app, kind):
    relative = {
        "logging": "WEB-INF/classes/logging.properties",
        "context": "META-INF/context.xml",
        "web": "WEB-INF/web.xml",
    }[kind]
    return f"{BASE}/webapps/{app}/{relative}"


def webapps_listing(apps):
    """`commands.webapps`: application directories `apps` in webapps."""
    stdout = "".join(f"root\troot\t755\td\t{BASE}/webapps/{a}\n" for a in apps)
    return {"argv": ["find"], "rc": 0, "stdout": stdout, "stderr": ""}


def config_bundle(
    server=None,
    conf=None,
    apps=None,
    files=None,
    stats=None,
    jvm_args=None,
    version="10.1.60",
):
    """Bundle with stock conf files (`conf` overrides by name; None drops
    one), applications `apps` ({app: {kind: content}}), extra `files`
    ({path: entry}), log directory `stats`, and `jvm_args`."""
    bundle = instance_bundle(server or server_xml("k3Jx9q2Lw"), version)
    [instance] = bundle["instances"]
    for name, content in (STOCK_CONF | (conf or {})).items():
        if content is not None:
            instance["files"][f"{CONF}/{name}"] = {"content": content}
    apps = apps or {}
    for app, own in apps.items():
        for kind, content in own.items():
            instance["files"][app_file(app, kind)] = {"content": content}
    instance["files"] |= files or {}
    instance["commands"] = {"webapps": webapps_listing(apps)}
    instance["stats"] = SECURE_LOGS if stats is None else stats
    instance["jvm_args"] = jvm_args
    instance["account"] = {"user": "tomcat", "group": "tomcat"}
    return bundle
