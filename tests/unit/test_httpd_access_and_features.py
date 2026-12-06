"""CIS HTTPD sections 4-5: scope-aware access control and features."""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    evaluate,
)
from collected import PLATFORMS, collected

RUN = {"run_id": "20261201T120000Z", "timestamp": "2026-12-01T12:00:00Z"}
CONF = "/etc/httpd/conf/httpd.conf"


RUN_CFG = 'ServerRoot: "/etc/httpd"\nMain DocumentRoot: "/var/www/html"\n'
MODULES = {
    "rc": 0,
    "stdout": "Loaded Modules:\n core_module (static)\n authz_core_module (shared)\n"
    " ssl_module (shared)\n",
    "stderr": "",
}


def _bundle(config, includes=None, **commands):
    """Instance whose main config includes `includes` {line: (path, content)},
    with `commands` results besides DUMP_INCLUDES and DUMP_RUN_CFG."""
    commands = {"run_cfg": {"rc": 0, "stdout": RUN_CFG, "stderr": ""}} | commands
    dump = f"Included configuration files:\n  (*) {CONF}\n"
    files = {CONF: {"content": config}}
    for line, (path, content) in sorted((includes or {}).items()):
        dump += f"    ({line}) {path}\n"
        files[path] = {"content": content}
    return {
        "schema_version": 1,
        "host": {
            "name": "web1",
            "os_family": "RedHat",
            "distribution": "RedHat",
            "os_version": "10.1",
            "python_version": "3.12.11",
        },
        "instances": [
            {
                "name": "httpd.service",
                "unit": "httpd.service",
                "path": CONF,
                "running": True,
                "product_version": "2.4.62",
                "commands": {"dump_includes": {"rc": 0, "stdout": dump, "stderr": ""}}
                | commands,
                "files": files,
            }
        ],
    }


def _record(config, control_id, includes=None, **commands):
    report = evaluate(_bundle(config, includes, **commands), {}, [], RUN)
    [record] = [r for r in report["records"] if r["control_id"] == control_id]
    return record


def _status(config, control_id, includes=None):
    return _record(config, control_id, includes)["status"]


ROOT_DENIED = "<Directory />\n    Require all denied\n</Directory>\n"


@pytest.mark.parametrize(
    "config",
    [
        ROOT_DENIED,
        '<Directory "/">\n  Require all denied\n</Directory>\n',
        "<Directory />\n  Order Deny,Allow\n  Deny from all\n</Directory>\n",
        "<Directory />\n  Order deny, allow\n  Deny from all\n</Directory>\n",
        "<IfModule authz_core_module>\n" + ROOT_DENIED + "</IfModule>\n",
    ],
)
def test_root_directory_denied_passes(config):
    assert _record(config, "4.1", modules=MODULES)["status"] == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "",
        "Require all denied\n",
        "<Directory /var/www>\n  Require all denied\n</Directory>\n",
        "<VirtualHost *:80>\n" + ROOT_DENIED + "</VirtualHost>\n",
        "<Directory />\n  <Limit GET>\n    Require all denied\n  </Limit>\n"
        "</Directory>\n",
        "<Directory />\n  Require all granted\n</Directory>\n",
        ROOT_DENIED + "<Directory />\n  Require all granted\n</Directory>\n",
        "<Directory />\n  Require all denied\n  Allow from all\n</Directory>\n",
        "<Directory />\n  Order Allow,Deny\n  Deny from all\n</Directory>\n",
        "<Directory />\n  Order Deny,Allow\n  Deny from all\n  Require all denied\n"
        "</Directory>\n",
    ],
)
def test_root_directory_not_denied_fails(config):
    assert _status(config, "4.1") == "FAIL"


def test_root_directory_evidence_lists_its_access_directives():
    record = _record(ROOT_DENIED, "4.1")

    assert record["evidence"] == {
        "Directory /": [{"directive": "Require all denied", "file": CONF, "line": 2}]
    }


def test_include_inside_a_section_inherits_its_scope():
    config = "<Directory />\n  Include conf.d/root.conf\n</Directory>\n"
    includes = {2: ("/etc/httpd/conf.d/root.conf", "Require all denied\n")}

    assert _status(config, "4.1", includes) == "PASS"


def test_directive_after_an_included_section_is_back_at_server_scope():
    config = "Include conf.d/root.conf\nRequire all denied\n"
    included = "<Directory />\n  Require all granted\n</Directory>\n"
    includes = {1: ("/etc/httpd/conf.d/root.conf", included)}

    assert _status(config, "4.1", includes) == "FAIL"


def test_nested_include_inherits_scope_through_each_level():
    bundle = _bundle("<Directory />\n  Include conf.d/a.conf\n</Directory>\n")
    instance = bundle["instances"][0]
    instance["commands"]["dump_includes"]["stdout"] += (
        "    (2) /etc/httpd/conf.d/a.conf\n      (1) /etc/httpd/conf.d/b.conf\n"
    )
    instance["files"]["/etc/httpd/conf.d/a.conf"] = {"content": "Include b.conf\n"}
    instance["files"]["/etc/httpd/conf.d/b.conf"] = {"content": "Require all denied\n"}

    report = evaluate(bundle, {}, [], RUN)

    [record] = [r for r in report["records"] if r["control_id"] == "4.1"]
    assert record["status"] == "PASS"
    assert record["evidence"]["Directory /"][0]["file"] == "/etc/httpd/conf.d/b.conf"


@pytest.mark.parametrize(
    ("a", "b", "status"), [("Full", "Prod", "PASS"), ("Prod", "Full", "FAIL")]
)
def test_sibling_includes_keep_their_order(a, b, status):
    # One wildcard Include expands to a.conf then b.conf, both at line 1.
    bundle = _bundle(
        "Include conf.d/*.conf\n",
        {1: ("/etc/httpd/conf.d/a.conf", f"ServerTokens {a}\n")},
    )
    instance = bundle["instances"][0]
    instance["commands"]["dump_includes"]["stdout"] += (
        "    (1) /etc/httpd/conf.d/b.conf\n"
    )
    instance["files"]["/etc/httpd/conf.d/b.conf"] = {"content": f"ServerTokens {b}\n"}

    report = evaluate(bundle, {}, [], RUN)

    [record] = [r for r in report["records"] if r["control_id"] == "8.1"]
    assert record["status"] == status
    assert record["evidence"]["file"] == "/etc/httpd/conf.d/b.conf"


@pytest.mark.parametrize(
    "config",
    ["<Directory />\n  Require all denied\n", "Require all denied\n</Directory>\n"],
)
def test_unbalanced_section_is_an_error(config):
    record = _record(config, "4.1")

    assert record["status"] == "ERROR"
    assert "Directory" in record["message"]


def _root(*lines):
    return (
        "<Directory />\n" + "".join(f"  {line}\n" for line in lines) + "</Directory>\n"
    )


def test_root_directory_override_disabled_passes():
    assert _status(_root("AllowOverride None"), "4.3") == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "",
        "AllowOverride None\n",
        "<Directory /var/www>\n  AllowOverride None\n</Directory>\n",
        _root("AllowOverride All"),
        _root("AllowOverride None", "AllowOverrideList Redirect"),
        _root("AllowOverride None", "AllowOverride None"),
    ],
)
def test_root_directory_override_not_disabled_fails(config):
    assert _status(config, "4.3") == "FAIL"


@pytest.mark.parametrize(
    "config",
    [
        "",
        _root("AllowOverride None"),
        "<VirtualHost *:80>\n<Directory /var/www>\n  AllowOverride none\n"
        "</Directory>\n</VirtualHost>\n",
    ],
)
def test_override_disabled_everywhere_passes(config):
    assert _status(config, "4.4") == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "<Directory /var/www>\n  AllowOverride All\n</Directory>\n",
        _root("AllowOverride None")
        + "<VirtualHost *:80>\n<Directory /srv>\n  AllowOverride FileInfo\n"
        "</Directory>\n</VirtualHost>\n",
        "<Directory /var/www>\n  AllowOverrideList Redirect\n</Directory>\n",
    ],
)
def test_override_enabled_anywhere_fails(config):
    record = _record(config, "4.4")

    assert record["status"] == "FAIL"
    assert record["evidence"]["AllowOverride"]


def test_root_directory_options_none_passes():
    assert _status(_root("Options None"), "5.1") == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "",
        "Options None\n",
        "<Directory /var/www>\n  Options None\n</Directory>\n",
        _root("Options FollowSymLinks"),
        _root("Options None", "Options +Indexes"),
    ],
)
def test_root_directory_options_not_none_fails(config):
    assert _status(config, "5.1") == "FAIL"


def _dir(path, *lines):
    body = "".join(f"  {line}\n" for line in lines)
    return f'<Directory "{path}">\n{body}</Directory>\n'


def _vhost(*parts):
    return "<VirtualHost *:80>\n" + "".join(parts) + "</VirtualHost>\n"


WEB = 'DocumentRoot "/var/www/html"\n'
SITE = "DocumentRoot /srv/site\n"


@pytest.mark.parametrize(
    "config",
    [
        WEB + _dir("/var/www/html", "Options None"),
        WEB + _dir("/var/www/html/", "Options MultiViews"),
        WEB
        + _dir("/var/www/html", "Options None")
        + _vhost(SITE, _dir("/srv/site", "Options None")),
        WEB
        + _dir("/var/www/html", "Options None")
        + _vhost(SITE)
        + _dir("/srv/site", "Options None"),
    ],
)
def test_web_root_options_restricted_passes(config):
    assert _status(config, "5.2") == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "",
        WEB,
        WEB + "Options None\n",
        WEB + '<Location "/">\n  Options None\n</Location>\n',
        WEB + _dir("/var/www", "Options None"),
        WEB + _dir("/var/www/html", "Options Indexes FollowSymLinks"),
        WEB + _dir("/var/www/html", "Options None", "Options +Indexes"),
        WEB + _dir("/var/www/html", "Options None") + _vhost(SITE),
        # The site's <Directory> sits in another virtual host.
        WEB
        + _dir("/var/www/html", "Options None")
        + _vhost(SITE)
        + _vhost(_dir("/srv/site", "Options None")),
    ],
)
def test_web_root_options_not_restricted_fails(config):
    assert _status(config, "5.2") == "FAIL"


def test_web_root_judges_compiled_in_default_when_unset():
    # RUN_CFG reports the compiled-in /var/www/html; no directive sets it.
    config = _dir("/var/www/html", "Options None")

    record = _record(config, "5.2")

    assert record["status"] == "PASS"
    assert record["evidence"]["DocumentRoot"] == [
        {
            "path": "/var/www/html",
            "file": None,
            "line": None,
            "default": True,
            "Options": [{"directive": "Options None", "file": CONF, "line": 2}],
        }
    ]


def test_web_root_compiled_in_default_unrestricted_fails():
    record = _record(_dir("/var/www/html", "Options Indexes"), "5.2")

    assert record["status"] == "FAIL"
    assert "/var/www/html" in record["message"]


def test_web_root_evidence_names_each_document_root():
    config = WEB + _dir("/var/www/html", "Options None")

    assert _record(config, "5.2")["evidence"] == {
        "DocumentRoot": [
            {
                "path": "/var/www/html",
                "file": CONF,
                "line": 1,
                "Options": [{"directive": "Options None", "file": CONF, "line": 3}],
            }
        ]
    }


@pytest.mark.parametrize(
    "config",
    [
        "",
        _dir("/var/www", "Options None"),
        _dir("/var/www", "Options IncludesNOEXEC"),
        _dir("/var/www", "Options -Includes"),
    ],
)
def test_options_without_includes_passes(config):
    assert _status(config, "5.3") == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        _dir("/var/www", "Options Includes"),
        _dir("/var/www", "Options +Includes"),
        _dir("/var/www", "Options All"),
        _vhost(_dir("/srv", "Options FollowSymLinks Includes")),
    ],
)
def test_options_with_includes_fails(config):
    assert _status(config, "5.3") == "FAIL"


@pytest.mark.parametrize(
    "config",
    ["TraceEnable off\n", "TraceEnable Off\n" + _vhost("TraceEnable off\n")],
)
def test_trace_disabled_passes(config):
    assert _status(config, "5.8") == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "",
        "TraceEnable on\n",
        "TraceEnable extended\nTraceEnable off\n",
        _vhost("TraceEnable off\n"),
        "TraceEnable off\n" + _vhost("TraceEnable on\n"),
    ],
)
def test_trace_not_disabled_fails(config):
    assert _status(config, "5.8") == "FAIL"


def _if(condition, *parts):
    return f"<IfModule {condition}>\n" + "".join(parts) + "</IfModule>\n"


def _trace_status(config, includes=None):
    return _record(config, "5.8", includes, modules=MODULES)["status"]


@pytest.mark.parametrize(
    "condition", ["ssl_module", "mod_ssl.c", "!rewrite_module", "!mod_rewrite.c"]
)
def test_directive_in_holding_ifmodule_counts(condition):
    assert _trace_status(_if(condition, "TraceEnable off\n")) == "PASS"


@pytest.mark.parametrize(
    "condition", ["rewrite_module", "mod_rewrite.c", "!ssl_module", "!mod_ssl.c"]
)
def test_directive_in_false_ifmodule_does_not_count(condition):
    assert _trace_status(_if(condition, "TraceEnable off\n")) == "FAIL"
    assert _trace_status("TraceEnable off\n" + _if(condition, "TraceEnable on\n")) == (
        "PASS"
    )


def test_core_module_resolves_by_its_source_file():
    assert _trace_status(_if("core.c", "TraceEnable off\n")) == "PASS"


@pytest.mark.parametrize(
    ("outer", "inner", "status"),
    [
        ("ssl_module", "core_module", "PASS"),
        ("ssl_module", "rewrite_module", "FAIL"),
        ("rewrite_module", "ssl_module", "FAIL"),
    ],
)
def test_nested_ifmodules_count_only_when_all_hold(outer, inner, status):
    config = _if(outer, _if(inner, "TraceEnable off\n"))

    assert _trace_status(config) == status


def test_section_in_false_ifmodule_does_not_count():
    config = "TraceEnable off\n" + _if("rewrite_module", _vhost("TraceEnable on\n"))

    assert _trace_status(config) == "PASS"


def test_include_under_false_ifmodule_does_not_count():
    config = "TraceEnable off\n" + _if("rewrite_module", "Include conf.d/t.conf\n")
    includes = {3: ("/etc/httpd/conf.d/t.conf", "TraceEnable on\n")}

    assert _trace_status(config, includes) == "PASS"


DEFINES = RUN_CFG + "Define: FOREGROUND\nDefine: SSL=on\nDefine: DUMP_RUN_CFG\n"


def _cond(container, condition, *parts):
    return f"<{container} {condition}>\n" + "".join(parts) + f"</{container}>\n"


def _conditional_status(config, includes=None):
    """5.8 status with defines FOREGROUND and SSL, httpd 2.4.62 (`_bundle`)."""
    run_cfg = {"rc": 0, "stdout": DEFINES, "stderr": ""}
    return _record(config, "5.8", includes, modules=MODULES, run_cfg=run_cfg)["status"]


@pytest.mark.parametrize("condition", ["FOREGROUND", "SSL", "!NEVER", "!DUMP_RUN_CFG"])
def test_directive_in_holding_ifdefine_counts(condition):
    config = _cond("IfDefine", condition, "TraceEnable off\n")

    assert _conditional_status(config) == "PASS"


@pytest.mark.parametrize("condition", ["NEVER", "!FOREGROUND", "DUMP_RUN_CFG"])
def test_directive_in_false_ifdefine_does_not_count(condition):
    false = _cond("IfDefine", condition, "TraceEnable off\n")
    overridden = "TraceEnable off\n" + _cond("IfDefine", condition, "TraceEnable on\n")

    assert _conditional_status(false) == "FAIL"
    assert _conditional_status(overridden) == "PASS"


@pytest.mark.parametrize(
    "condition",
    [
        "2.4.62",
        "= 2.4.62",
        "== 2.4.62",
        "!= 2.4",
        "> 2.4",
        ">= 2.4.62",
        "< 2.5",
        "<= 2.4.62",
        "~ ^2\\.4",
        "/^2\\.4\\./",
        "= /62$/",
        '"/^2\\.4/"',
        "!~ ^2\\.2",
    ],
)
def test_directive_in_holding_ifversion_counts(condition):
    config = _cond("IfVersion", condition, "TraceEnable off\n")

    assert _conditional_status(config) == "PASS"


@pytest.mark.parametrize(
    "condition",
    [
        "2.4",
        "= 2.2",
        "== 2.4.61",
        "!= 2.4.62",
        "> 2.4.62",
        ">= 2.5",
        "< 2.4",
        "<= 2.2.34",
        "~ ^2\\.2",
        "/^2\\.2/",
        "!~ ^2\\.4",
    ],
)
def test_directive_in_false_ifversion_does_not_count(condition):
    false = _cond("IfVersion", condition, "TraceEnable off\n")
    overridden = "TraceEnable off\n" + _cond("IfVersion", condition, "TraceEnable on\n")

    assert _conditional_status(false) == "FAIL"
    assert _conditional_status(overridden) == "PASS"


LEGACY = _cond("IfVersion", "< 2.4", "Order deny,allow\nDeny from all\n")


def test_legacy_httpd22_access_block_does_not_count():
    current = _cond("IfVersion", ">= 2.4", "Require all denied\n")

    assert _status(f"<Directory />\n{LEGACY}{current}</Directory>\n", "4.1") == "PASS"
    assert _status(f"<Directory />\n{LEGACY}</Directory>\n", "4.1") == "FAIL"


@pytest.mark.parametrize(
    ("outer", "inner", "status"),
    [
        (("IfModule", "ssl_module"), ("IfDefine", "SSL"), "PASS"),
        (("IfDefine", "SSL"), ("IfVersion", ">= 2.4"), "PASS"),
        (("IfVersion", ">= 2.4"), ("IfModule", "ssl_module"), "PASS"),
        (("IfModule", "ssl_module"), ("IfDefine", "NEVER"), "FAIL"),
        (("IfDefine", "NEVER"), ("IfModule", "ssl_module"), "FAIL"),
        (("IfVersion", "< 2.4"), ("IfDefine", "SSL"), "FAIL"),
        (("IfDefine", "SSL"), ("IfVersion", "< 2.4"), "FAIL"),
        (("IfModule", "rewrite_module"), ("IfVersion", ">= 2.4"), "FAIL"),
    ],
)
def test_conditional_containers_nest(outer, inner, status):
    config = _cond(*outer, _cond(*inner, "TraceEnable off\n"))

    assert _conditional_status(config) == status


def test_include_under_false_ifdefine_does_not_count():
    config = "TraceEnable off\n" + _cond("IfDefine", "NEVER", "Include conf.d/t.conf\n")
    includes = {3: ("/etc/httpd/conf.d/t.conf", "TraceEnable on\n")}

    assert _conditional_status(config, includes) == "PASS"


# Unresolvable without its evidence: read as holding, negated or not.


@pytest.mark.parametrize("version", [None, "2.4.x"])
@pytest.mark.parametrize("condition", [">= 2.4", "!~ ^2\\.2"])
def test_ifversion_without_product_version_counts_as_holding(version, condition):
    bundle = _bundle(_cond("IfVersion", condition, "TraceEnable off\n"))
    bundle["instances"][0]["product_version"] = version

    report = evaluate(bundle, {}, [], RUN)
    [record] = [r for r in report["records"] if r["control_id"] == "5.8"]

    assert record["status"] == "PASS"


@pytest.mark.parametrize("condition", ["SSL", "!SSL"])
def test_ifdefine_without_run_settings_counts_as_holding(condition):
    failed = {"rc": 1, "stdout": "", "stderr": "AH00526: Syntax error"}
    config = _cond("IfDefine", condition, "TraceEnable off\n")

    assert _record(config, "5.8", run_cfg=failed)["status"] == "PASS"


@pytest.mark.parametrize(
    "open_",
    [
        "<IfDefine A B>",
        "<IfDefine !>",
        "<IfVersion>",
        "<IfVersion >> 2.4>",
        "<IfVersion 2.x>",
        "<IfVersion < 2.4 2.5>",
        "<IfVersion ~ [>",
        "<IfFile /nonexistent>",
        "<IfDirective NoSuchDirective>",
        "<IfSection NoSuchSection>",
        "<IfModule a_module b_module>",
    ],
)
def test_unresolved_conditional_container_counts_as_holding(open_):
    name = open_[1:].split()[0]
    config = f"{open_}\nTraceEnable off\n</{name}>\n"

    assert _trace_status(config) == "PASS"


@pytest.mark.parametrize("condition", ["ssl_module", "!ssl_module"])
def test_ifmodule_without_module_evidence_counts_as_holding(condition):
    record = _record(_if(condition, "TraceEnable off\n"), "5.8")

    assert record["status"] == "PASS"


HTTP11 = r"""RewriteEngine On
RewriteCond %{THE_REQUEST} !(HTTP/1\.1|HTTP/2\.0)$
RewriteRule .* - [F]
"""
INHERIT = "RewriteEngine On\nRewriteOptions Inherit\n"


@pytest.mark.parametrize(
    "config",
    [
        HTTP11,
        r"RewriteEngine on"
        "\n"
        r"RewriteCond %{THE_REQUEST} !HTTP/1\.1$"
        "\n"
        r"RewriteRule .* - [forbidden,L]"
        "\n",
        HTTP11 + _vhost(INHERIT),
        HTTP11 + _vhost("RewriteEngine On\nRewriteOptions InheritBefore\n"),
    ],
)
def test_old_http_versions_disallowed_passes(config):
    assert _status(config, "5.9") == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "",
        _dir("/var/www", *HTTP11.splitlines()),
        _vhost(HTTP11, INHERIT),
        HTTP11 + _vhost("RewriteEngine On\n"),
        HTTP11 + _vhost(INHERIT) + _vhost("ServerName b\n"),
        HTTP11.replace("RewriteEngine On", "RewriteEngine Off"),
        HTTP11 + "RewriteEngine Off\n",
        HTTP11.replace(" !(", " ("),
        HTTP11.replace("[F]", "[L]"),
        HTTP11.replace("RewriteRule .*", "RewriteRule ^/never$"),
    ],
)
def test_old_http_versions_not_disallowed_fails(config):
    assert _status(config, "5.9") == "FAIL"


HOST_ONLY = r"""RewriteEngine On
RewriteCond %{HTTP_HOST} !^www\.example\.com [NC]
RewriteCond %{REQUEST_URI} !^/error [NC]
RewriteRule ^.(.*) - [L,F]
"""


@pytest.mark.parametrize(
    "config",
    [
        HOST_ONLY,
        HOST_ONLY + _vhost(INHERIT),
        HOST_ONLY + _vhost("RewriteEngine On\nRewriteOptions InheritBefore\n"),
    ],
)
def test_ip_based_requests_disallowed_passes(config):
    assert _status(config, "5.14") == "PASS"


def test_ip_based_requests_names_hosts_not_inheriting():
    record = _record(HOST_ONLY + _vhost(INHERIT) + _vhost("ServerName b\n"), "5.14")

    assert record["status"] == "FAIL"
    assert [h["inherits"] for h in record["evidence"]["VirtualHost"]] == [True, False]


@pytest.mark.parametrize(
    "config",
    [
        "",
        _vhost(HOST_ONLY),
        HOST_ONLY + _vhost("RewriteEngine On\n"),
        HOST_ONLY + _vhost("RewriteOptions Inherit\n"),
        HOST_ONLY + _vhost("RewriteEngine Off\nRewriteOptions Inherit\n"),
        HOST_ONLY.replace("RewriteEngine On", "RewriteEngine Off"),
        HOST_ONLY.replace("[L,F]", "[L]"),
        HOST_ONLY.replace("%{HTTP_HOST} !", "%{HTTP_HOST} "),
        # Blocks only requests without any Host header.
        HOST_ONLY.replace(r"!^www\.example\.com", "!^$"),
    ],
)
def test_ip_based_requests_not_disallowed_fails(config):
    assert _status(config, "5.14") == "FAIL"


@pytest.mark.parametrize(
    "config",
    [
        "Listen 10.0.0.1:80\n",
        "Listen [2001:db8::1]:443 https\nListen 192.168.1.5:8080\n",
    ],
)
def test_listen_on_specific_addresses_passes(config):
    assert _status(config, "5.15") == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "",
        "Listen 80\n",
        "Listen 0.0.0.0:80\n",
        "Listen [::]:443\n",
        "Listen 10.0.0.1:80\nListen 443 https\n",
        "Listen *:80\n",
    ],
)
def test_listen_on_any_address_fails(config):
    assert _status(config, "5.15") == "FAIL"


def _files_match(pattern, *lines):
    body = "".join(f"  {line}\n" for line in lines)
    return f'<FilesMatch "{pattern}">\n{body}</FilesMatch>\n'


HT_DENIED = _files_match(r"^\.ht", "Require all denied")


@pytest.mark.parametrize(
    "config",
    [
        HT_DENIED,
        _files_match(r"^\.ht.*", "Order allow,deny", "Deny from all"),
        _files_match(r"\.php$", "Require all granted") + HT_DENIED,
        '<Files ".ht*">\n  Require all denied\n</Files>\n',
        '<Files ~ "^\\.ht">\n  Require all denied\n</Files>\n',
    ],
)
def test_ht_files_denied_passes(config):
    assert _status(config, "5.10") == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "",
        _dir("/var/www", *HT_DENIED.splitlines()),
        _vhost(HT_DENIED),
        _files_match(r"^\.ht", "Require all granted"),
        _files_match(r"\.php$", "Require all denied"),
        _files_match(r"^\.ht(", "Require all denied"),
        '<Files ".htaccess">\n  Require all denied\n</Files>\n',
        _files_match(r"^\.ht", "Order Deny,Allow", "Deny from all", "Allow from all"),
    ],
)
def test_ht_files_not_denied_fails(config):
    assert _status(config, "5.10") == "FAIL"


@pytest.mark.parametrize(
    "config",
    [
        "Header always append Content-Security-Policy \"frame-ancestors 'self'\"\n",
        "Header always set Content-Security-Policy "
        "\"default-src 'self'; frame-ancestors 'none'\"\n",
        "Header always set X-Frame-Options SAMEORIGIN\n",
        "Header always append X-Frame-Options DENY\n",
    ],
)
def test_browser_framing_restricted_passes(config):
    assert _status(config, "5.16") == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "",
        "Header set X-Frame-Options SAMEORIGIN\n",
        "Header always set X-Frame-Options ALLOW-FROM https://example.com\n",
        "Header always unset X-Frame-Options\n",
        '<Location "/app">\n  Header always set X-Frame-Options DENY\n</Location>\n',
        "Header always set Content-Security-Policy \"default-src 'self'\"\n",
        'Header always set Content-Security-Policy "frame-ancestors *"\n',
        "Header always set X-Frame-Options DENY\nHeader always unset X-Frame-Options\n",
    ],
)
def test_browser_framing_not_restricted_fails(config):
    assert _status(config, "5.16") == "FAIL"


MANUAL = ("4.2", "5.4", "5.5", "5.6", "5.7", "5.11", "5.12", "5.13", "5.17", "5.18")
SECTIONS_4_5 = (
    *("4.1", "4.3", "4.4", "5.1", "5.2", "5.3", "5.8", "5.9", "5.10"),
    *("5.14", "5.15", "5.16", *MANUAL),
)


@pytest.mark.parametrize("control_id", MANUAL)
def test_non_automatable_control_reports_manual(control_id):
    record = _record(ROOT_DENIED, control_id)

    assert (record["status"], record["automated"]) == ("MANUAL", False)


@pytest.mark.parametrize("control_id", SECTIONS_4_5)
def test_unreadable_included_file_is_an_error(control_id):
    bundle = _bundle("Include conf.d/*.conf\n", {1: ("/etc/httpd/conf.d/a.conf", "")})
    bundle["instances"][0]["files"]["/etc/httpd/conf.d/a.conf"] = {
        "error": "Permission denied"
    }

    report = evaluate(bundle, {}, [], RUN)

    [record] = [r for r in report["records"] if r["control_id"] == control_id]
    assert (record["status"], record["verdict"]) == ("ERROR", None)
    assert "Permission denied" in record["message"]


def test_web_content_access_evidence_lists_directory_and_location_rules():
    config = ROOT_DENIED + '<Location "/app">\n  Require ip 10.0.0.0/8\n</Location>\n'

    assert _record(config, "4.2")["evidence"] == {
        "sections": [
            {
                "section": "<Directory />",
                "file": CONF,
                "line": 1,
                "access": [
                    {"directive": "Require all denied", "file": CONF, "line": 2}
                ],
            },
            {
                "section": "<Location /app>",
                "file": CONF,
                "line": 4,
                "access": [
                    {"directive": "Require ip 10.0.0.0/8", "file": CONF, "line": 5}
                ],
            },
        ]
    }


def test_default_content_evidence_lists_handlers_and_manual_aliases():
    config = (
        "<Location /server-status>\n  SetHandler server-status\n</Location>\n"
        'AliasMatch ^/manual(?:/(?:da|de|en))?(/.*)?$ "/usr/share/httpd/manual$1"\n'
    )

    evidence = _record(config, "5.4")["evidence"]

    assert [d["line"] for d in evidence["handlers"]] == [2]
    assert [d["line"] for d in evidence["aliases"]] == [4]


SCRIPT_ALIAS = 'ScriptAlias /cgi-bin/ "/var/www/cgi-bin/"\n'


def _samples(*paths, stderr="", rc=0):
    stdout = "".join(f"root\troot\t755\tf\t{p}\n" for p in paths)
    return {"rc": rc, "stdout": stdout, "stderr": stderr}


@pytest.mark.parametrize("control_id", ["5.5", "5.6"])
def test_default_cgi_evidence_lists_script_aliases(control_id):
    evidence = _record(SCRIPT_ALIAS, control_id, cgi_samples=_samples())["evidence"]

    assert evidence["cgi"] == [
        {
            "directive": "ScriptAlias /cgi-bin/ /var/www/cgi-bin/",
            "file": CONF,
            "line": 1,
        }
    ]
    assert evidence["directories"] == ["/var/www/cgi-bin"]


@pytest.mark.parametrize(
    ("config", "samples"),
    [
        (ROOT_DENIED, None),  # no CGI directory: nothing listed
        (SCRIPT_ALIAS, _samples()),
        # A mapped directory that does not exist holds nothing.
        (
            SCRIPT_ALIAS,
            _samples(
                stderr="find: '/var/www/cgi-bin': No such file or directory\n", rc=1
            ),
        ),
    ],
)
@pytest.mark.parametrize("control_id", ["5.5", "5.6"])
def test_no_cgi_sample_judged_pass(config, samples, control_id):
    commands = {"cgi_samples": samples} if samples else {}

    record = _record(config, control_id, **commands)

    assert _verdict(record) == ("MANUAL", "PASS")


@pytest.mark.parametrize(
    ("config", "control_id", "path"),
    [
        (SCRIPT_ALIAS, "5.5", "/var/www/cgi-bin/printenv"),
        (SCRIPT_ALIAS, "5.6", "/var/www/cgi-bin/test-cgi"),
        ('ScriptAliasMatch ^/cgi-bin(.*) "/srv/cgi$1"\n', "5.5", "/srv/cgi/printenv"),
        (
            'ScriptAlias /cgi/ "/srv/cgi/"\nScript PUT /cgi/put/handler\n',
            "5.6",
            "/srv/cgi/put/test-cgi",
        ),
    ],
)
def test_cgi_sample_in_a_mapped_directory_judged_fail_naming_it(
    config, control_id, path
):
    samples = _samples(path.rsplit("/", 1)[0] + "/other", path)

    record = _record(config, control_id, cgi_samples=samples)

    assert _verdict(record) == ("MANUAL", "FAIL")
    assert path in record["message"]
    assert path.rsplit("/", 1)[0] in record["evidence"]["directories"]


def test_only_the_named_cgi_sample_fails():
    samples = _samples("/var/www/cgi-bin/test-cgi")

    record = _record(SCRIPT_ALIAS, "5.5", cgi_samples=samples)

    assert _verdict(record) == ("MANUAL", "PASS")


@pytest.mark.parametrize(
    "samples",
    [
        None,  # not collected
        _samples(stderr="find: '/var/www/cgi-bin': Permission denied\n", rc=1),
    ],
)
@pytest.mark.parametrize("control_id", ["5.5", "5.6"])
def test_unlisted_cgi_directory_is_an_error(samples, control_id):
    commands = {"cgi_samples": samples} if samples else {}

    record = _record(SCRIPT_ALIAS, control_id, **commands)

    assert _verdict(record) == ("ERROR", None)


def test_version_control_evidence_lists_matching_sections():
    config = _files_match("/\\.git", "Require all denied") + _files_match(
        "/\\.svn", "Require all denied"
    )

    git = _record(config, "5.11")["evidence"]["sections"]
    svn = _record(config, "5.12")["evidence"]["sections"]

    assert [s["line"] for s in git] == [1]
    assert [s["line"] for s in svn] == [4]


@pytest.mark.parametrize(
    ("control_id", "header"),
    [("5.17", "Referrer-Policy"), ("5.18", "Permissions-Policy")],
)
def test_policy_header_evidence_lists_header_directives(control_id, header):
    config = f'Header always set {header} "x"\nHeader set Other y\n'

    evidence = _record(config, control_id)["evidence"]

    assert [d["line"] for d in evidence["Header"]] == [1]


def _dir_match(pattern, *lines):
    body = "".join(f"  {line}\n" for line in lines)
    return f'<DirectoryMatch "{pattern}">\n{body}</DirectoryMatch>\n'


def _judged(config, control_id, policy=None):
    report = evaluate(_bundle(config), policy or {}, [], RUN)
    [record] = [r for r in report["records"] if r["control_id"] == control_id]
    return record["status"], record["verdict"], record["message"]


DENY_HIDDEN_FILES = _files_match("^\\.{word}", "Require all denied")


@pytest.mark.parametrize(("control_id", "word"), [("5.11", "git"), ("5.12", "svn")])
@pytest.mark.parametrize(
    "config",
    [
        _dir_match("/\\.{word}", "Require all denied"),
        _dir_match("/\\.(git|svn)", "Order allow,deny", "Deny from all"),
        _dir_match("^/var/www/html/\\.{word}", "Require all denied")
        + DENY_HIDDEN_FILES,
        SITE + _dir_match("/\\.{word}(/|$)", "Require all denied"),
    ],
)
def test_version_control_files_denied_judged_pass(control_id, word, config):
    status, verdict, message = _judged(config.format(word=word), control_id)

    assert (status, verdict) == ("MANUAL", "PASS")
    assert f".{word}" in message


@pytest.mark.parametrize(("control_id", "word"), [("5.11", "git"), ("5.12", "svn")])
@pytest.mark.parametrize(
    ("config", "named"),
    [
        ("", "/var/www/html/.{word}"),
        (_dir_match("/\\.{word}", "Require all granted"), "/var/www/html/.{word}"),
        (
            _vhost(_dir_match("/\\.{word}", "Require all denied")),
            "/var/www/html/.{word}",
        ),
        (_files_match("\\.php$", "Require all denied"), "/var/www/html/.{word}"),
        (
            _files_match(
                "^\\.{word}", "Order Deny,Allow", "Deny from all", "Allow from all"
            ),
            "/var/www/html/.{word}",
        ),
        # Files sections match names: none covers what is inside .git, and
        # a name holds no `/`.
        (DENY_HIDDEN_FILES, "/var/www/html/.{word}/config"),
        (
            _files_match("/\\.{word}", "Require all denied"),
            "/var/www/html/.{word}",
        ),
        (
            '<Files ".{word}*">\n  Require all denied\n</Files>\n',
            "/var/www/html/.{word}/config",
        ),
        (
            SITE + _dir_match("^/var/www/html/\\.{word}", "Require all denied"),
            "/srv/site/.{word}",
        ),
    ],
)
def test_version_control_files_not_denied_judged_fail(control_id, word, config, named):
    status, verdict, message = _judged(config.format(word=word), control_id)

    assert (status, verdict) == ("MANUAL", "FAIL")
    assert f"denies {named.format(word=word)}" in message


@pytest.mark.parametrize(("control_id", "word"), [("5.11", "git"), ("5.12", "svn")])
def test_version_control_regex_python_cannot_read_is_not_judged(control_id, word):
    # PCRE possessive quantifier: valid for httpd, unreadable here.
    config = _dir_match(f"/\\.{word}(?<x>/)?+", "Require all denied")

    status, verdict, message = _judged(config, control_id)

    assert (status, verdict) == ("MANUAL", None)
    assert f"/\\.{word}" in message


DENY_ALL = _files_match("^.*$", "Require all denied")
# The CIS remediation's example.
GRANT_APPROVED = _files_match(
    "^.*\\.(css|html?|js|pdf|txt|xml|xsl|gif|ico|jpe?g|png)$", "Require all granted"
)


@pytest.mark.parametrize(
    ("config", "policy"),
    [
        (DENY_ALL + GRANT_APPROVED, {}),
        (
            _files_match(".*", "Order allow,deny", "Deny from all")
            + _files_match("\\.(html|css)$", "Require all granted"),
            {},
        ),
        (
            DENY_ALL + _files_match("\\.(html|woff2)$", "Require all granted"),
            {"approved_file_extensions": ["html", "woff2"]},
        ),
    ],
)
def test_only_approved_extensions_granted_judged_pass(config, policy):
    assert _judged(config, "5.13", policy)[:2] == ("MANUAL", "PASS")


@pytest.mark.parametrize(
    ("config", "named"),
    [
        ("", "denies every file"),
        (GRANT_APPROVED, "denies every file"),
        (_vhost(DENY_ALL) + GRANT_APPROVED, "denies every file"),
        (_files_match("\\.bak$", "Require all denied"), "denies every file"),
        (DENY_ALL, "grants"),
        (GRANT_APPROVED + DENY_ALL, "grants"),
        (
            DENY_ALL + _files_match("\\.(html|php)$", "Require all granted"),
            "\\.(html|php)$> grants php",
        ),
        (
            DENY_ALL + _files_match("\\.(html|woff2)$", "Require all granted"),
            "grants woff2",
        ),
        (DENY_ALL + _files_match(".*", "Require all granted"), "grants bak"),
        # Unanchored: x.css.bak matches.
        (DENY_ALL + _files_match("\\.(css|js)", "Require all granted"), "grants bak"),
        (
            DENY_ALL + _files_match("\\.(css|js|a\\w+)$", "Require all granted"),
            "grants asp",
        ),
    ],
)
def test_unapproved_extensions_reachable_judged_fail(config, named):
    status, verdict, message = _judged(config, "5.13")

    assert (status, verdict) == ("MANUAL", "FAIL")
    assert named in message


@pytest.mark.parametrize(
    "grant",
    [
        # Reaches only two-letter j* extensions, none of them probed.
        "\\.(css|j\\w)$",
        "(?i)\\.(css|js)$",
        "^index\\.html$",
    ],
)
def test_grant_not_shown_to_allow_only_approved_extensions_is_not_judged(grant):
    config = DENY_ALL + _files_match(grant, "Require all granted")

    status, verdict, message = _judged(config, "5.13")

    assert (status, verdict) == ("MANUAL", None)
    assert f"can't show <FilesMatch {grant}> grants only approved" in message


def test_extension_regex_python_cannot_read_is_not_judged():
    config = DENY_ALL + _files_match("\\.(?<ext>html)$", "Require all granted")

    status, verdict, message = _judged(config, "5.13")

    assert (status, verdict) == ("MANUAL", None)
    assert "(?<ext>html)" in message


@pytest.mark.parametrize(
    ("config", "policy"),
    [
        ('Header set Referrer-Policy "no-referrer"\n', {}),
        ("Header always set Referrer-Policy strict-origin-when-cross-origin\n", {}),
        ("Header set Referrer-Policy Same-Origin\n", {}),
        (
            "Header set Referrer-Policy origin\n",
            {"referrer_policies_approved": ["origin"]},
        ),
    ],
)
def test_approved_referrer_policy_judged_pass(config, policy):
    status, verdict, message = _judged(config, "5.17", policy)

    assert (status, verdict) == ("MANUAL", "PASS")
    assert "Referrer-Policy" in message


@pytest.mark.parametrize(
    ("config", "named"),
    [
        ("", "no server-level Header sets Referrer-Policy"),
        ("Header set Referrer-Policy unsafe-url\n", "unsafe-url"),
        (
            '<Location "/">\n  Header set Referrer-Policy no-referrer\n</Location>\n',
            "no server-level Header sets Referrer-Policy",
        ),
        (
            "Header set Referrer-Policy no-referrer\nHeader unset Referrer-Policy\n",
            "unset",
        ),
    ],
)
def test_unapproved_referrer_policy_judged_fail(config, named):
    status, verdict, message = _judged(config, "5.17")

    assert (status, verdict) == ("MANUAL", "FAIL")
    assert named in message


@pytest.mark.parametrize(
    ("control_id", "header"),
    [("5.17", "Referrer-Policy"), ("5.18", "Permissions-Policy")],
)
@pytest.mark.parametrize(
    "line",
    [
        'Header set {header} "%{{POLICY}}e"\n',
        'Header edit {header} "^(.*)$" "$1"\n',
        "Header set {header} expr=%{{reqenv:POLICY}}\n",
    ],
)
def test_policy_header_computed_at_request_time_is_not_judged(control_id, header, line):
    status, verdict, message = _judged(line.format(header=header), control_id)

    assert (status, verdict) == ("MANUAL", None)
    assert "can't judge" in message


PERMISSIONS = 'Header always set Permissions-Policy "geolocation=(), camera=()"\n'


@pytest.mark.parametrize(
    ("config", "policy"),
    [
        (PERMISSIONS, {}),
        (PERMISSIONS, {"permissions_policy_required": "geolocation=(), camera=()"}),
    ],
)
def test_permissions_policy_set_judged_pass(config, policy):
    status, verdict, message = _judged(config, "5.18", policy)

    assert (status, verdict) == ("MANUAL", "PASS")
    assert "Permissions-Policy" in message


@pytest.mark.parametrize(
    ("config", "policy", "named"),
    [
        ("", {}, "no server-level Header sets Permissions-Policy"),
        (_vhost(PERMISSIONS), {}, "no server-level Header sets Permissions-Policy"),
        (
            PERMISSIONS,
            {"permissions_policy_required": "geolocation=()"},
            "not the required 'geolocation=()'",
        ),
    ],
)
def test_permissions_policy_missing_or_different_judged_fail(config, policy, named):
    status, verdict, message = _judged(config, "5.18", policy)

    assert (status, verdict) == ("MANUAL", "FAIL")
    assert named in message


@pytest.mark.parametrize("control_id", ["5.11", "5.12", "5.13", "5.17", "5.18"])
def test_judged_control_without_readable_config_is_an_error(control_id):
    bundle = _bundle("Include conf.d/*.conf\n", {1: ("/etc/httpd/conf.d/a.conf", "")})
    bundle["instances"][0]["files"]["/etc/httpd/conf.d/a.conf"] = {
        "error": "Permission denied"
    }

    report = evaluate(bundle, {}, [], RUN)

    [record] = [r for r in report["records"] if r["control_id"] == control_id]
    assert (record["status"], record["verdict"]) == ("ERROR", None)


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_default_config_verdicts(platform):
    # The distro httpd.conf denies only .ht* files and sets no policy header.
    report = evaluate(collected(platform), {}, [], RUN)

    verdicts = {
        r["control_id"]: (r["status"], r["verdict"])
        for r in report["records"]
        if r["control_id"] in ("5.11", "5.12", "5.13", "5.17", "5.18")
    }
    assert verdicts == dict.fromkeys(
        ("5.11", "5.12", "5.13", "5.17", "5.18"), ("MANUAL", "FAIL")
    )


@pytest.mark.parametrize(
    ("control_id", "status"),
    [("4.1", "PASS"), ("4.3", "PASS"), ("5.1", "FAIL"), ("5.10", "PASS")],
)
@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_default_config(platform, control_id, status):
    report = evaluate(collected(platform), {}, [], RUN)

    [record] = [r for r in report["records"] if r["control_id"] == control_id]
    assert record["status"] == status


def _verdict(record):
    return record["status"], record["verdict"]


def test_no_default_content_judged_pass():
    record = _record(ROOT_DENIED, "5.4")

    assert _verdict(record) == ("MANUAL", "PASS")


@pytest.mark.parametrize(
    ("config", "named"),
    [
        (
            "<Location /server-status>\n  SetHandler server-status\n</Location>\n",
            f"SetHandler server-status at {CONF}:2",
        ),
        ("<Location /i>\n  SetHandler server-info\n</Location>\n", "server-info"),
        ("<Location /p>\n  SetHandler perl-status\n</Location>\n", "perl-status"),
        (
            'AliasMatch ^/manual(?:/(?:da|de|en))?(/.*)?$ "/usr/share/httpd/manual$1"\n',
            "AliasMatch ^/manual",
        ),
        # RHEL's welcome.conf.
        (
            '<LocationMatch "^/+$">\n  ErrorDocument 403 /.noindex.html\n'
            "</LocationMatch>\n"
            "Alias /.noindex.html /usr/share/httpd/noindex/index.html\n",
            "ErrorDocument 403 /.noindex.html",
        ),
        (
            "<Directory /usr/share/httpd/noindex>\n  Require all granted\n"
            "</Directory>\n",
            f"<Directory /usr/share/httpd/noindex> at {CONF}:1",
        ),
    ],
)
def test_default_content_in_effect_judged_fail_naming_it(config, named):
    record = _record(config, "5.4")

    assert _verdict(record) == ("MANUAL", "FAIL")
    assert named in record["message"]


def _modules(*names):
    lines = ["Loaded Modules:", " core_module (static)"]
    lines += [f" {n} (shared)" for n in names]
    return {"rc": 0, "stdout": "\n".join(lines) + "\n", "stderr": ""}


def _dirs(*bodies):
    return ROOT_DENIED + "".join(
        _dir(f"/srv/{n}", *body.splitlines()) for n, body in enumerate(bodies)
    )


LIMIT_EXCEPT = "<LimitExcept GET POST OPTIONS>\n  Require all denied\n</LimitExcept>"
ALLOW_METHODS = "AllowMethods GET POST OPTIONS"


@pytest.mark.parametrize(
    "config",
    [
        ROOT_DENIED,  # only the root directory
        _dirs(LIMIT_EXCEPT, ALLOW_METHODS),
        _dirs("<LimitExcept GET POST>\n  Deny from all\n</LimitExcept>"),
        _dirs("AllowMethods GET"),
    ],
)
def test_methods_limited_in_every_directory_judged_pass(config):
    record = _record(config, "5.7", modules=_modules("allowmethods_module"))

    assert _verdict(record) == ("MANUAL", "PASS")


@pytest.mark.parametrize(
    ("config", "modules"),
    [
        (_dirs(LIMIT_EXCEPT, "Options None"), ("allowmethods_module",)),
        (
            _dirs(
                LIMIT_EXCEPT,
                "<LimitExcept GET POST PUT>\n  Require all denied\n</LimitExcept>",
            ),
            (),
        ),
        (
            _dirs(
                LIMIT_EXCEPT, "<LimitExcept GET>\n  Require all granted\n</LimitExcept>"
            ),
            (),
        ),
        (_dirs(LIMIT_EXCEPT, "AllowMethods GET DELETE"), ("allowmethods_module",)),
        (_dirs(LIMIT_EXCEPT, ALLOW_METHODS), ()),  # module not loaded
    ],
)
def test_methods_not_limited_judged_fail_naming_the_directory(config, modules):
    record = _record(config, "5.7", modules=_modules(*modules))

    assert _verdict(record) == ("MANUAL", "FAIL")
    assert f"<Directory /srv/1> at {CONF}:" in record["message"]
    assert "/srv/0>" not in record["message"]


def test_methods_allowed_without_known_modules_not_judged():
    record = _record(_dirs(ALLOW_METHODS), "5.7")

    assert _verdict(record) == ("MANUAL", None)
    assert "httpd -M" in record["message"]


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_default_content_cgi_and_methods_verdicts(platform):
    report = evaluate(collected(platform), {}, [], RUN)

    verdicts = {
        r["control_id"]: _verdict(r)
        for r in report["records"]
        if r["control_id"] in ("5.4", "5.5", "5.6", "5.7")
    }
    assert verdicts == {
        "5.4": ("MANUAL", "FAIL"),  # welcome.conf
        "5.5": ("MANUAL", "FAIL"),  # molecule prepare's printenv
        "5.6": ("MANUAL", "PASS"),
        "5.7": ("MANUAL", "FAIL"),  # no <Directory> limits methods
    }
