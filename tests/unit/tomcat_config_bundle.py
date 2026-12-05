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


# Where Tomcat looks for applications unless server.xml says otherwise.
APP_BASE = f"{BASE}/webapps"
# server.xml with the stock Engine and Host.
HOSTED = server_xml(
    "k3Jx9q2Lw",
    '  <Service name="Catalina">\n'
    '    <Engine name="Catalina" defaultHost="localhost">\n'
    '      <Host name="localhost" appBase="webapps"/>\n'
    "    </Engine>\n  </Service>\n",
)


def app_location(app):
    """Where application `app` is: a name in the stock appBase, or a path."""
    return app if app.startswith("/") else f"{APP_BASE}/{app}"


def app_file(app, kind):
    relative = {
        "logging": "WEB-INF/classes/logging.properties",
        "context": "META-INF/context.xml",
        "web": "WEB-INF/web.xml",
    }[kind]
    return f"{app_location(app)}/{relative}"


def listing(paths):
    """`find -printf` result listing `paths`: WARs (`.war`) as files, the
    rest as directories."""
    stdout = "".join(
        f"root\troot\t755\t{'f' if p.endswith('.war') else 'd'}\t{p}\n" for p in paths
    )
    return {"argv": ["find"], "rc": 0, "stdout": stdout, "stderr": ""}


def config_bundle(
    server=None,
    conf=None,
    apps=None,
    files=None,
    stats=None,
    jvm_args=None,
    version="10.1.60",
    doc_bases=None,
):
    """Bundle with stock conf files (`conf` overrides by name; None drops
    one), applications `apps` in the Hosts' appBases ({app: {kind:
    content}}, `app` as `app_location` takes it; a `.war` one is a WAR),
    extra `files` ({path: entry}), log directory `stats`, `jvm_args`, and
    the listing of external `doc_bases` (paths)."""
    bundle = instance_bundle(server or HOSTED, version)
    [instance] = bundle["instances"]
    for name, content in (STOCK_CONF | (conf or {})).items():
        if content is not None:
            instance["files"][f"{CONF}/{name}"] = {"content": content}
    apps = apps or {}
    for app, own in apps.items():
        for kind, content in own.items():
            instance["files"][app_file(app, kind)] = {"content": content}
    instance["files"] |= files or {}
    instance["commands"] = {"app_bases": listing(app_location(a) for a in apps)}
    if doc_bases is not None:
        instance["commands"]["doc_bases"] = listing(doc_bases)
    instance["stats"] = SECURE_LOGS if stats is None else stats
    instance["jvm_args"] = jvm_args
    instance["account"] = {"user": "tomcat", "group": "tomcat"}
    return bundle
