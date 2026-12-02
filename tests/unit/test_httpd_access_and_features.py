"""CIS HTTPD sections 4-5: scope-aware access control and features."""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    evaluate,
)
from collected import PLATFORMS, collected

RUN = {"run_id": "20261201T120000Z", "timestamp": "2026-12-01T12:00:00Z"}
CONF = "/etc/httpd/conf/httpd.conf"


def _bundle(config, includes=None):
    """Instance whose main config includes `includes` {line: (path, content)}."""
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
                "commands": {"dump_includes": {"rc": 0, "stdout": dump, "stderr": ""}},
                "files": files,
            }
        ],
    }


def _record(config, control_id, includes=None):
    report = evaluate(_bundle(config, includes), {}, [], RUN)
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
    assert _status(config, "4.1") == "PASS"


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


def test_ip_based_requests_disallowed_passes():
    assert _status(HOST_ONLY, "5.14") == "PASS"


@pytest.mark.parametrize(
    "config",
    [
        "",
        _vhost(HOST_ONLY),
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
    assert record["status"] == "ERROR"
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


@pytest.mark.parametrize("control_id", ["5.5", "5.6"])
def test_default_cgi_evidence_lists_script_aliases(control_id):
    config = 'ScriptAlias /cgi-bin/ "/var/www/cgi-bin/"\n'

    evidence = _record(config, control_id)["evidence"]

    assert evidence == {
        "cgi": [
            {
                "directive": "ScriptAlias /cgi-bin/ /var/www/cgi-bin/",
                "file": CONF,
                "line": 1,
            }
        ]
    }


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


@pytest.mark.parametrize(
    ("control_id", "status"),
    [("4.1", "PASS"), ("4.3", "PASS"), ("5.1", "FAIL"), ("5.10", "PASS")],
)
@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_default_config(platform, control_id, status):
    report = evaluate(collected(platform), {}, [], RUN)

    [record] = [r for r in report["records"] if r["control_id"] == control_id]
    assert record["status"] == status
