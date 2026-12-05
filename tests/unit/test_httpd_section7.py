"""CIS HTTPD section 7: SSL/TLS configuration, judged per TLS context."""

import json

import pytest
from ansible_collections.local.cis_audit.plugins.filter.httpd_cis_audit import (
    httpd_report,
    httpd_tls_evidence,
    httpd_tls_files,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    evaluate,
)
from collected import PLATFORMS, collected
from policy import only

RUN = {"run_id": "20261201T120000Z", "timestamp": "2026-12-01T12:00:00Z"}
CONF = "/etc/httpd/conf/httpd.conf"
RUN_CFG = 'ServerRoot: "/etc/httpd"\nMain DocumentRoot: "/var/www/html"\n'
MODULES = ["core_module", "log_config_module", "ssl_module"]


def _ok(stdout=""):
    return {"rc": 0, "stdout": stdout, "stderr": ""}


def _modules(modules):
    return _ok("Loaded Modules:\n" + "".join(f" {m} (shared)\n" for m in modules))


def _bundle(config="", modules=MODULES, **commands):
    merged = {
        "dump_includes": _ok(f"Included configuration files:\n  (*) {CONF}\n"),
        "modules": None if modules is None else _modules(modules),
        "run_cfg": _ok(RUN_CFG),
    } | commands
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
                "commands": {k: v for k, v in merged.items() if v is not None},
                "files": {CONF: {"content": config}},
            }
        ],
    }


def _record(bundle, control_id, policy=None):
    report = evaluate(bundle, only(control_id) | (policy or {}), [], RUN)
    [record] = [r for r in report["records"] if r["control_id"] == control_id]
    return record


@pytest.mark.parametrize("module", ["ssl_module", "nss_module"])
def test_tls_module_loaded_passes(module):
    record = _record(_bundle(modules=["core_module", module]), "7.1")

    assert (record["status"], record["evidence"]) == ("PASS", {"loaded": [module]})


def test_no_tls_module_loaded_fails():
    record = _record(_bundle(modules=["core_module", "log_config_module"]), "7.1")

    assert (record["status"], record["evidence"]) == ("FAIL", {"loaded": []})


def test_unlisted_modules_are_an_error():
    bundle = _bundle(modules=None)

    assert _record(bundle, "7.1")["status"] == "ERROR"


def _vhost(address, *lines, engine="on"):
    body = "".join(f"  {line}\n" for line in (f"SSLEngine {engine}", *lines))
    return f"<VirtualHost {address}>\n{body}</VirtualHost>\n"


def _contexts(record):
    return {c["context"]: c["compliant"] for c in record["evidence"]["contexts"]}


def test_without_a_tls_context_protocols_do_not_apply():
    config = "<VirtualHost *:80>\n  SSLProtocol all\n</VirtualHost>\n"

    assert _record(_bundle(config), "7.4")["status"] == "NA"


@pytest.mark.parametrize(
    "value",
    ["-all +TLSv1.2 +TLSv1.3", "+TLSv1.2", "TLSv1.2", "all -SSLv3 -TLSv1 -TLSv1.1"],
)
def test_approved_protocols_are_compliant(value):
    record = _record(_bundle(_vhost("*:443", f"SSLProtocol {value}")), "7.4")

    assert record["status"] == "MANUAL"
    assert _contexts(record) == {"<VirtualHost *:443>": True}


@pytest.mark.parametrize(
    "value", ["all", "all -SSLv3", "+TLSv1.2 +TLSv1.1", "TLSv1 +TLSv1.2"]
)
def test_older_protocols_are_not_compliant(value):
    record = _record(_bundle(_vhost("*:443", f"SSLProtocol {value}")), "7.4")

    assert _contexts(record) == {"<VirtualHost *:443>": False}


def test_unset_protocol_defaults_to_all():
    record = _record(_bundle(_vhost("*:443")), "7.4")

    [context] = record["evidence"]["contexts"]
    assert context["SSLProtocol"] == {"value": "all", "default": True}
    assert not context["compliant"]


def test_virtual_host_inherits_server_level_protocols():
    config = "SSLProtocol -all +TLSv1.2\n" + _vhost("*:443")

    assert _contexts(_record(_bundle(config), "7.4")) == {"<VirtualHost *:443>": True}


def test_each_tls_virtual_host_is_judged_in_its_own_scope():
    config = (
        "SSLProtocol -all +TLSv1.2\n"
        + _vhost("a.example:443")
        + _vhost("b.example:443", "SSLProtocol all")
        + _vhost("*:80", "SSLProtocol all", engine="off")
    )

    record = _record(_bundle(config), "7.4")

    assert _contexts(record) == {
        "<VirtualHost a.example:443>": True,
        "<VirtualHost b.example:443>": False,
    }
    assert "<VirtualHost b.example:443>" in record["message"]


def test_server_level_engine_makes_the_main_server_a_tls_context():
    config = "SSLEngine on\nSSLProtocol all\n" + _vhost("*:8443", "SSLProtocol TLSv1.3")

    record = _record(_bundle(config), "7.4")

    assert _contexts(record) == {"server": False, "<VirtualHost *:8443>": True}


def test_approved_protocols_are_policy():
    vhost = _vhost("*:443", "SSLProtocol TLSv1.1 +TLSv1.2")
    policy = {"tls_protocols_approved": ["TLSv1.1", "TLSv1.2"]}

    record = _record(_bundle(vhost), "7.4", policy)

    assert _contexts(record) == {"<VirtualHost *:443>": True}
    assert record["evidence"]["approved"] == ["TLSv1.1", "TLSv1.2"]


@pytest.mark.parametrize(
    "approved", ["TLSv1.1,TLSv1.2", ["TLSv1.1", "TLSv1.2"]], ids=["extra-var", "list"]
)
def test_report_filter_takes_approved_protocols_as_list_or_extra_var(approved):
    # `-e httpd_cis_audit_tls_protocols_approved=TLSv1.1,TLSv1.2`
    policy = only("7.4") | {"tls_protocols_approved": approved}

    report = httpd_report(
        _bundle(_vhost("*:443", "SSLProtocol TLSv1.1")), policy, [], RUN
    )

    [record] = report["records"]
    assert record["evidence"]["approved"] == ["TLSv1.1", "TLSv1.2"]


def test_unknown_protocol_is_an_error():
    record = _record(_bundle(_vhost("*:443", "SSLProtocol +TLSv9")), "7.4")

    assert record["status"] == "ERROR"


CIS_WEAK = "ALL:!EXP:!NULL:!LOW:!SSLv2:!RC4:!aNULL"


def _cipher_record(control_id, *lines, policy=None):
    return _record(_bundle(_vhost("*:443", *lines)), control_id, policy)


@pytest.mark.parametrize(
    "lines",
    [
        ("SSLHonorCipherOrder On", f"SSLCipherSuite {CIS_WEAK}"),
        ("SSLHonorCipherOrder on", f'SSLCipherSuite "HIGH:{CIS_WEAK[4:]}:!3DES"'),
        ("SSLHonorCipherOrder on", "SSLCipherSuite SSL " + CIS_WEAK),
    ],
)
def test_weak_ciphers_excluded_are_compliant(lines):
    record = _cipher_record("7.5", *lines)

    assert record["status"] == "MANUAL"
    assert _contexts(record) == {"<VirtualHost *:443>": True}


@pytest.mark.parametrize(
    ("lines", "missing"),
    [
        ((f"SSLCipherSuite {CIS_WEAK}",), []),  # SSLHonorCipherOrder Off
        (("SSLHonorCipherOrder on",), None),  # no SSLCipherSuite
        (
            ("SSLHonorCipherOrder on", "SSLCipherSuite ALL:!EXP:!NULL:-LOW:!aNULL"),
            ["!LOW", "!SSLv2", "!RC4"],
        ),
        (
            ("SSLHonorCipherOrder on", "SSLCipherSuite PROFILE=SYSTEM"),
            ["!EXP", "!NULL", "!LOW", "!SSLv2", "!RC4", "!aNULL"],
        ),
    ],
)
def test_weak_ciphers_not_excluded_are_not_compliant(lines, missing):
    record = _cipher_record("7.5", *lines)

    [context] = record["evidence"]["contexts"]
    assert (context["compliant"], context["missing"]) == (False, missing)


def test_tls13_cipher_suites_do_not_set_the_tls12_suite():
    record = _cipher_record(
        "7.5",
        "SSLHonorCipherOrder on",
        f"SSLCipherSuite {CIS_WEAK}",
        "SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384",
    )

    [context] = record["evidence"]["contexts"]
    assert context["SSLCipherSuite"]["value"] == CIS_WEAK
    assert context["compliant"]


def test_approved_cipher_suite_is_compliant_whatever_it_excludes():
    policy = {"tls_cipher_suites_approved": ["PROFILE=SYSTEM"]}

    for control_id in ("7.5", "7.8", "7.12"):
        record = _cipher_record(
            control_id,
            "SSLHonorCipherOrder on",
            "SSLCipherSuite PROFILE=SYSTEM",
            policy=policy,
        )
        assert _contexts(record) == {"<VirtualHost *:443>": True}, control_id


def test_weak_cipher_exclusions_are_policy():
    policy = {"tls_weak_cipher_exclusions": ["!NULL", "!aNULL"]}

    record = _cipher_record(
        "7.5",
        "SSLHonorCipherOrder on",
        "SSLCipherSuite HIGH:!NULL:!aNULL",
        policy=policy,
    )

    assert _contexts(record) == {"<VirtualHost *:443>": True}
    assert record["evidence"]["required_exclusions"] == ["!NULL", "!aNULL"]


@pytest.mark.parametrize(
    ("suite", "compliant"),
    [
        (CIS_WEAK + ":!3DES:!IDEA", True),
        ("HIGH:!aNULL:!MD5:!IDEA:!3DES", True),
        (CIS_WEAK, False),
        (CIS_WEAK + ":!3DES", False),
    ],
)
def test_medium_ciphers_must_be_excluded(suite, compliant):
    record = _cipher_record("7.8", f"SSLCipherSuite {suite}")

    assert _contexts(record) == {"<VirtualHost *:443>": compliant}


@pytest.mark.parametrize(
    "suite",
    [
        "EECDH:EDH:!NULL:!SSLv2:!RC4:!3DES:!IDEA:!aNULL:!SHA1",
        "ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384",
        "ECDHE+AESGCM:DHE+AESGCM:@STRENGTH",
        "kEECDH:kEDH:!aNULL",
    ],
)
def test_forward_secret_only_suites_are_compliant(suite):
    record = _cipher_record("7.12", f"SSLCipherSuite {suite}")

    assert _contexts(record) == {"<VirtualHost *:443>": True}


@pytest.mark.parametrize(
    "suite",
    [
        CIS_WEAK,
        "EECDH:EDH:AES256-SHA",
        "ECDHE-RSA-AES256-GCM-SHA384:AES128-GCM-SHA256",
        "PROFILE=SYSTEM",
    ],
)
def test_suites_allowing_static_key_exchange_are_not_compliant(suite):
    record = _cipher_record("7.12", f"SSLCipherSuite {suite}")

    assert _contexts(record) == {"<VirtualHost *:443>": False}


@pytest.mark.parametrize(
    ("control_id", "name"),
    [("7.6", "SSLInsecureRenegotiation"), ("7.7", "SSLCompression")],
)
@pytest.mark.parametrize(
    ("lines", "compliant"),
    [((), True), (("{name} off",), True), (("{name} on",), False)],
)
def test_insecure_renegotiation_and_compression_must_be_off(
    control_id, name, lines, compliant
):
    record = _cipher_record(control_id, *(line.format(name=name) for line in lines))

    assert record["status"] == "MANUAL"
    assert _contexts(record) == {"<VirtualHost *:443>": compliant}


def test_server_level_insecure_renegotiation_reaches_virtual_hosts():
    config = "SSLInsecureRenegotiation on\n" + _vhost("*:443")

    assert _contexts(_record(_bundle(config), "7.6")) == {"<VirtualHost *:443>": False}


STAPLING_CACHE = "SSLStaplingCache shmcb:logs/ssl_staple_cache(512000)\n"


@pytest.mark.parametrize(
    ("config", "compliant"),
    [
        (STAPLING_CACHE + _vhost("*:443", "SSLUseStapling On"), True),
        (STAPLING_CACHE + "SSLUseStapling on\n" + _vhost("*:443"), True),
        (_vhost("*:443", "SSLUseStapling on"), False),
        (STAPLING_CACHE + _vhost("*:443"), False),
        (
            STAPLING_CACHE
            + "SSLUseStapling on\n"
            + _vhost("*:443", "SSLUseStapling off"),
            False,
        ),
    ],
)
def test_ocsp_stapling_needs_a_cache_and_stapling_on(config, compliant):
    record = _record(_bundle(config), "7.10")

    assert _contexts(record) == {"<VirtualHost *:443>": compliant}


@pytest.mark.parametrize(
    ("lines", "compliant"),
    [
        (('Header always set Strict-Transport-Security "max-age=600"',), True),
        (
            ('Header set Strict-Transport-Security "max-age=480; includeSubDomains"',),
            True,
        ),
        (('Header always set Strict-Transport-Security "max-age=479"',), False),
        (('Header always set X-Frame-Options "DENY"',), False),
        ((), False),
        (
            (
                'Header always set Strict-Transport-Security "max-age=600"',
                "Header always unset Strict-Transport-Security",
            ),
            False,
        ),
    ],
)
def test_hsts_needs_a_long_enough_max_age(lines, compliant):
    record = _cipher_record("7.11", *lines)

    assert _contexts(record) == {"<VirtualHost *:443>": compliant}


def test_server_level_hsts_reaches_virtual_hosts():
    config = 'Header always set Strict-Transport-Security "max-age=31536000"\n'

    record = _record(_bundle(config + _vhost("*:443")), "7.11")

    assert _contexts(record) == {"<VirtualHost *:443>": True}


def test_hsts_minimum_max_age_is_policy():
    header = 'Header always set Strict-Transport-Security "max-age=600"'

    record = _cipher_record("7.11", header, policy={"hsts_max_age_min": 3600})

    assert _contexts(record) == {"<VirtualHost *:443>": False}
    assert record["evidence"]["min"] == 3600


CERT = "/etc/pki/tls/certs/localhost.crt"
KEY = "/etc/pki/tls/private/localhost.key"
TLS_FILES = (f"SSLCertificateFile {CERT}", f"SSLCertificateKeyFile {KEY}")


def _key_files(*lines, stderr="", rc=0):
    return {
        "rc": rc,
        "stdout": "".join(f"{line}\n" for line in lines),
        "stderr": stderr,
    }


def test_certificate_files_of_each_context_are_verified():
    config = (
        f"SSLCertificateFile {CERT}\n"
        + _vhost(
            "*:443", "SSLCertificateFile /etc/pki/a.crt", "SSLCertificateFile b.crt"
        )
        + _vhost("*:8443")
    )
    bundle = _bundle(config)
    bundle["instances"][0]["certificate_verify"] = [
        _verified(c) for c in (CERT, "/etc/pki/a.crt", "/etc/httpd/b.crt")
    ]

    record = _record(bundle, "7.2")

    assert record["status"] == "MANUAL"
    assert {
        c["context"]: [f["path"] for f in c["SSLCertificateFile"]]
        for c in record["evidence"]["contexts"]
    } == {
        "<VirtualHost *:443>": ["/etc/pki/a.crt", "/etc/httpd/b.crt"],
        "<VirtualHost *:8443>": [CERT],
    }


def _key_record(*lines, key_files=None, certificates_with_keys=None):
    bundle = _bundle(
        _vhost("*:443", *lines),
        key_files=key_files,
        certificates_with_keys=certificates_with_keys,
    )
    return _record(bundle, "7.3")


def test_private_key_owned_by_root_and_read_only_is_compliant():
    record = _key_record(
        *TLS_FILES,
        key_files=_key_files(f"root\troot\t400\tf\t{KEY}"),
        certificates_with_keys=_key_files(rc=1),
    )

    assert record["status"] == "MANUAL"
    [context] = record["evidence"]["contexts"]
    assert context["SSLCertificateKeyFile"] == [
        {"path": KEY, "owner": "root", "group": "root", "mode": "0400", "type": "f"}
    ]
    assert context["SSLCertificateFile"] == [{"path": CERT, "private_key": False}]
    assert context["compliant"]


@pytest.mark.parametrize(
    ("listing", "with_keys"),
    [
        (f"root\troot\t600\tf\t{KEY}", ""),  # RHEL's sscg-made key
        (f"apache\troot\t400\tf\t{KEY}", ""),
        (f"root\tapache\t440\tf\t{KEY}", ""),
        (f"root\troot\t400\tf\t{KEY}", CERT),
    ],
)
def test_exposed_private_key_is_not_compliant(listing, with_keys):
    record = _key_record(
        *TLS_FILES,
        key_files=_key_files(listing),
        certificates_with_keys=_key_files(with_keys, rc=0 if with_keys else 1),
    )

    assert _contexts(record) == {"<VirtualHost *:443>": False}


def test_certificate_holding_its_key_is_not_compliant():
    record = _key_record(
        f"SSLCertificateFile {CERT}", certificates_with_keys=_key_files(CERT)
    )

    [context] = record["evidence"]["contexts"]
    assert context["SSLCertificateFile"] == [{"path": CERT, "private_key": True}]
    assert not context["compliant"]


def test_missing_key_file_is_reported_missing():
    record = _key_record(
        *TLS_FILES,
        key_files=_key_files(stderr=f"find: '{KEY}': No such file or directory", rc=1),
        certificates_with_keys=_key_files(
            stderr=f"grep: {CERT}: No such file or directory", rc=2
        ),
    )

    [context] = record["evidence"]["contexts"]
    assert context["SSLCertificateKeyFile"] == [{"path": KEY, "missing": True}]
    assert context["SSLCertificateFile"] == [{"path": CERT, "missing": True}]
    assert not context["compliant"]


@pytest.mark.parametrize(
    ("key_files", "certificates_with_keys"),
    [
        (None, _key_files(rc=1)),
        (_key_files(f"root\troot\t400\tf\t{KEY}"), None),
        (
            _key_files(stderr=f"find: '{KEY}': Permission denied", rc=1),
            _key_files(rc=1),
        ),
        (
            _key_files(f"root\troot\t400\tf\t{KEY}"),
            _key_files(stderr=f"grep: {CERT}: Permission denied", rc=2),
        ),
    ],
    ids=["keys-not-collected", "certs-not-collected", "find-denied", "grep-denied"],
)
def test_uncollected_or_unreadable_key_evidence_is_an_error(
    key_files, certificates_with_keys
):
    record = _key_record(
        *TLS_FILES, key_files=key_files, certificates_with_keys=certificates_with_keys
    )

    assert record["status"] == "ERROR"


def test_plain_http_addresses_and_virtual_hosts_are_listed_for_review():
    config = (
        "Listen 80\nListen 443 https\nListen 10.0.0.1:443\nListen 8080\n"
        + "<VirtualHost *:80>\n  Redirect permanent / https://example.com/\n"
        "</VirtualHost>\n" + _vhost("*:443")
    )

    record = _record(_bundle(config), "7.9")

    assert record["status"] == "MANUAL"
    assert [d["directive"] for d in record["evidence"]["Listen"]] == [
        "Listen 80",
        "Listen 8080",
    ]
    assert record["evidence"]["virtual_hosts"] == [
        {
            "context": "<VirtualHost *:80>",
            "file": CONF,
            "line": 5,
            "redirects": [
                {
                    "directive": "Redirect permanent / https://example.com/",
                    "file": CONF,
                    "line": 6,
                }
            ],
        }
    ]


SECTION7 = [f"7.{n}" for n in range(1, 13)]
PEM_KEY = (
    "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n"
    "-----END PRIVATE KEY-----\n"
)
PEM_CERT = (
    "-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUFADBa\n"
    "-----END CERTIFICATE-----\n"
)


def _tls_bundle(**commands):
    bundle = _bundle(
        _vhost("*:443", *TLS_FILES),
        key_files=_key_files(f"root\troot\t600\tf\t{KEY}"),
        certificates_with_keys=_key_files(CERT),
        **commands,
    )
    # Even were key material in the bundle, it never reaches the report.
    bundle["instances"][0]["files"] |= {
        KEY: {"content": PEM_KEY},
        CERT: {"content": PEM_CERT + PEM_KEY},
    }
    bundle["instances"][0]["certificate_verify"] = [_verified(CERT)]
    return bundle


@pytest.mark.parametrize("control_id", SECTION7[1:])
def test_non_automatable_controls_report_manual(control_id):
    record = _record(_tls_bundle(), control_id)

    assert (record["automated"], record["status"]) == (False, "MANUAL")
    assert record["evidence"]


def test_no_key_or_certificate_content_appears_in_the_report():
    report = evaluate(_tls_bundle(), only(*SECTION7), [], RUN)

    text = json.dumps(report)
    assert KEY in text
    for pem in (PEM_KEY, PEM_CERT):
        for line in pem.splitlines():
            assert line not in text


@pytest.mark.parametrize("control_id", SECTION7)
def test_unreadable_config_is_an_error(control_id):
    bundle = _tls_bundle()
    bundle["instances"][0]["files"][CONF] = {"error": "file is not readable"}

    record = _record(bundle, control_id)

    if control_id == "7.1":  # judged from httpd -M alone
        assert record["status"] == "PASS"
    else:
        assert record["status"] == "ERROR"
        assert "insufficient privilege" in record["message"]


def test_collection_targets_key_and_certificate_files_the_config_names():
    config = f"SSLCertificateFile {CERT}\n" + _vhost(
        "*:443", "SSLCertificateFile site.crt", "SSLCertificateKeyFile site.key"
    )
    instance = _bundle(config)["instances"][0]

    assert httpd_tls_files(instance) == {
        "key_files": ["/etc/httpd/site.key"],
        "certificate_files": [CERT, "/etc/httpd/site.crt"],
        "certificate_chains": [
            {"certificate": "/etc/httpd/site.crt", "untrusted": ["/etc/httpd/site.crt"]}
        ],
    }


def test_collection_targets_nothing_when_the_config_is_unreadable():
    instance = _bundle()["instances"][0]
    instance["files"][CONF] = {"error": "file is not readable"}

    assert httpd_tls_files(instance) == {
        "key_files": [],
        "certificate_files": [],
        "certificate_chains": [],
    }


def _registered(stdout, rc=0, stderr=""):
    result = {"cmd": ["x"], "rc": rc, "stdout": stdout, "stderr": stderr}
    # The command module says so when rc is non-zero.
    return result | ({"msg": "non-zero return code"} if rc else {})


def test_tls_file_evidence_feeds_the_evaluator():
    instance = _bundle(_vhost("*:443", *TLS_FILES))["instances"][0]

    evidence = httpd_tls_evidence(
        instance,
        _registered(f"root\troot\t400\tf\t{KEY}"),
        _registered("", rc=1),  # grep: no certificate holds a key
        {"results": []},
    )

    bundle = _bundle() | {"instances": [evidence]}
    assert _contexts(_record(bundle, "7.3")) == {"<VirtualHost *:443>": True}


@pytest.mark.parametrize("platform", PLATFORMS)
def test_collected_mod_ssl_default_config(platform):
    report = evaluate(collected(platform), only(*SECTION7), [], RUN)

    records = {r["control_id"]: r for r in report["records"]}
    assert records["7.1"]["status"] == "PASS"
    [context] = records["7.3"]["evidence"]["contexts"]
    assert context["context"] == "<VirtualHost _default_:443>"
    # sscg makes the key root:root 0600, not the 0400 CIS wants.
    assert [k["path"] for k in context["SSLCertificateKeyFile"]] == [
        "/etc/pki/tls/private/localhost.key"
    ]
    assert context["SSLCertificateFile"] == [
        {"path": "/etc/pki/tls/certs/localhost.crt", "private_key": False}
    ]
    assert {r["status"] for i, r in records.items() if i != "7.1"} == {"MANUAL"}
    # mod_ssl's defaults: no renegotiation or compression, nothing else
    # CIS's; sscg's certificate chains to its own CA, not the system bundle.
    assert {i: r["verdict"] for i, r in records.items()} == {
        "7.1": None,
        "7.9": None,
        "7.6": "PASS",
        "7.7": "PASS",
    } | {i: "FAIL" for i in ("7.2", "7.3", "7.4", "7.5", "7.8", "7.10", "7.11", "7.12")}
    assert "/etc/pki/tls/certs/localhost.crt untrusted: " in records["7.2"]["message"]
    [certificate] = records["7.2"]["evidence"]["contexts"][0]["SSLCertificateFile"]
    assert not certificate["expired"]


def test_skipped_tls_file_commands_are_left_out():
    instance = _bundle(_vhost("*:443"))["instances"][0]
    skipped = {"skipped": True}

    evidence = httpd_tls_evidence(instance, skipped, skipped, skipped)

    assert evidence["commands"] == instance["commands"]


def test_unset_cipher_suite_is_not_forward_secret():
    record = _cipher_record("7.12")

    [context] = record["evidence"]["contexts"]
    assert context["SSLCipherSuite"] == {"value": None, "default": True}
    assert not context["compliant"]


BAD_KEY = "/etc/pki/tls/private/bad.key"
# Per control judged per TLS context: (server-level config, a compliant
# context's lines, a non-compliant context's lines, commands).
JUDGED = {
    "7.3": (
        "",
        TLS_FILES,
        (f"SSLCertificateFile {CERT}", f"SSLCertificateKeyFile {BAD_KEY}"),
        {
            "key_files": _key_files(
                f"root\troot\t400\tf\t{KEY}", f"root\troot\t644\tf\t{BAD_KEY}"
            ),
            "certificates_with_keys": _key_files(rc=1),
        },
    ),
    "7.4": ("", ("SSLProtocol TLSv1.2",), ("SSLProtocol all",), {}),
    "7.5": (
        "",
        ("SSLHonorCipherOrder on", f"SSLCipherSuite {CIS_WEAK}"),
        ("SSLCipherSuite ALL",),
        {},
    ),
    "7.6": (
        "",
        ("SSLInsecureRenegotiation off",),
        ("SSLInsecureRenegotiation on",),
        {},
    ),
    "7.7": ("", ("SSLCompression off",), ("SSLCompression on",), {}),
    "7.8": (
        "",
        (f"SSLCipherSuite {CIS_WEAK}:!3DES:!IDEA",),
        ("SSLCipherSuite ALL",),
        {},
    ),
    "7.10": (STAPLING_CACHE, ("SSLUseStapling on",), ("SSLUseStapling off",), {}),
    "7.11": (
        "",
        ('Header always set Strict-Transport-Security "max-age=600"',),
        (),
        {},
    ),
    "7.12": (
        "",
        ("SSLCipherSuite ECDHE-RSA-AES256-GCM-SHA384",),
        ("SSLCipherSuite ALL",),
        {},
    ),
}


@pytest.mark.parametrize("control_id", JUDGED)
def test_every_tls_context_compliant_is_judged_pass(control_id):
    server, good, _, commands = JUDGED[control_id]
    config = server + _vhost("a.example:443", *good) + _vhost("b.example:443", *good)

    record = _record(_bundle(config, **commands), control_id)

    assert (record["status"], record["verdict"]) == ("MANUAL", "PASS")
    assert "all 2 TLS context(s) compliant" in record["message"]


@pytest.mark.parametrize("control_id", JUDGED)
def test_non_compliant_tls_context_is_judged_fail_naming_it(control_id):
    server, good, bad, commands = JUDGED[control_id]
    config = server + _vhost("a.example:443", *good) + _vhost("b.example:443", *bad)

    record = _record(_bundle(config, **commands), control_id)

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert record["message"].endswith(
        "1 of 2 TLS context(s) not compliant: <VirtualHost b.example:443>"
    )


@pytest.mark.parametrize("control_id", JUDGED)
def test_without_a_tls_context_there_is_no_verdict(control_id):
    record = _record(_bundle(_vhost("*:80", engine="off")), control_id)

    assert (record["status"], record["verdict"]) == ("NA", None)


def test_tls_control_the_tool_cannot_judge_has_no_verdict():
    record = _record(_tls_bundle(), "7.9")

    assert (record["status"], record["verdict"]) == ("MANUAL", None)


CHAIN = "/etc/pki/tls/certs/chain.pem"
NOT_AFTER = "notAfter=Dec  1 12:00:00 2027 GMT"


def _verified(certificate, *untrusted, result="OK", expired=False):
    """`certificate_verify` entry as collection records it."""
    will = "will expire" if expired else "will not expire"
    line = f"{certificate}: OK" if result == "OK" else f"error {result}"
    return {
        "certificate": certificate,
        "untrusted": [certificate, *untrusted],
        "rc": 0,
        "stdout": f"{NOT_AFTER}\nCertificate {will}\n{line}\n",
        "stderr": "",
    }


def _trust_record(*vhosts, verify=None, server=""):
    bundle = _bundle(server + "".join(vhosts))
    if verify is not None:
        bundle["instances"][0]["certificate_verify"] = verify
    return _record(bundle, "7.2")


def test_trusted_unexpired_certificates_are_judged_pass():
    record = _trust_record(
        _vhost("a.example:443", f"SSLCertificateFile {CERT}"),
        _vhost(
            "b.example:443",
            "SSLCertificateFile /etc/pki/b.crt",
            f"SSLCertificateChainFile {CHAIN}",
        ),
        verify=[_verified(CERT), _verified("/etc/pki/b.crt", CHAIN)],
    )

    assert (record["status"], record["verdict"]) == ("MANUAL", "PASS")
    assert "all 2 TLS context(s) compliant" in record["message"]
    assert record["evidence"]["contexts"][1]["SSLCertificateFile"] == [
        {
            "path": "/etc/pki/b.crt",
            "untrusted": ["/etc/pki/b.crt", CHAIN],
            "verify": "OK",
            "not_after": "Dec  1 12:00:00 2027 GMT",
            "expired": False,
        }
    ]


def test_untrusted_certificate_is_judged_fail_naming_it():
    reason = "20 at 0 depth lookup: unable to get local issuer certificate"
    record = _trust_record(
        _vhost("a.example:443", f"SSLCertificateFile {CERT}"),
        _vhost("b.example:443", "SSLCertificateFile /etc/pki/b.crt"),
        verify=[_verified(CERT), _verified("/etc/pki/b.crt", result=reason)],
    )

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert record["message"].endswith(
        "1 of 2 TLS context(s) not compliant: <VirtualHost b.example:443>"
        " (/etc/pki/b.crt untrusted: unable to get local issuer certificate)"
    )


def test_expired_certificate_is_judged_fail_naming_it():
    record = _trust_record(
        _vhost("*:443", f"SSLCertificateFile {CERT}"),
        verify=[_verified(CERT, expired=True)],
    )

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert record["message"].endswith(f"({CERT} expired: Dec  1 12:00:00 2027 GMT)")


def test_ca_certificate_file_is_untrusted_chain_too():
    record = _trust_record(
        _vhost(
            "*:443",
            f"SSLCertificateFile {CERT}",
            f"SSLCertificateChainFile {CHAIN}",
            "SSLCACertificateFile /etc/pki/ca.pem",
        ),
        verify=[_verified(CERT, CHAIN, "/etc/pki/ca.pem")],
    )

    assert record["verdict"] == "PASS"


def test_missing_certificate_file_is_judged_fail():
    record = _trust_record(
        _vhost("*:443", f"SSLCertificateFile {CERT}"),
        verify=[_verified(CERT) | {"stdout": "missing\n"}],
    )

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert record["message"].endswith(f"({CERT} missing)")


def test_context_without_a_certificate_is_judged_fail():
    record = _trust_record(_vhost("*:443"), verify=[])

    assert (record["status"], record["verdict"]) == ("MANUAL", "FAIL")
    assert record["message"].endswith("(no SSLCertificateFile)")


@pytest.mark.parametrize(
    "verify",
    [
        None,
        [],
        [_verified(CERT) | {"rc": 127, "stdout": ""}],
        [_verified(CERT) | {"stdout": f"{NOT_AFTER}\nCertificate will not expire\n"}],
        [_verified(CERT) | {"untrusted": [CERT, CHAIN]}],
    ],
    ids=["not-collected", "not-run", "no-openssl", "no-result", "other-chain"],
)
def test_unverified_certificate_is_an_error_not_fail(verify):
    record = _trust_record(_vhost("*:443", f"SSLCertificateFile {CERT}"), verify=verify)

    assert (record["status"], record["verdict"]) == ("ERROR", None)
    assert CERT in record["message"]


def test_collection_targets_each_certificate_with_its_context_chain():
    config = (
        f"SSLCertificateFile {CERT}\nSSLCertificateChainFile {CHAIN}\n"
        + _vhost("*:443", "SSLCertificateFile site.crt", "SSLCACertificateFile ca.pem")
        + _vhost("*:8443")
    )
    instance = _bundle(config)["instances"][0]

    assert httpd_tls_files(instance)["certificate_chains"] == [
        {
            "certificate": "/etc/httpd/site.crt",
            "untrusted": ["/etc/httpd/site.crt", CHAIN, "/etc/httpd/ca.pem"],
        },
        {"certificate": CERT, "untrusted": [CERT, CHAIN]},
    ]


def test_certificate_verification_feeds_the_evaluator():
    instance = _bundle(_vhost("*:443", f"SSLCertificateFile {CERT}"))["instances"][0]
    looped = {
        "results": [
            {
                "item": {"certificate": CERT, "untrusted": [CERT]},
                "cmd": ["sh", "-c", "..."],
                "rc": 0,
                "stdout": f"{NOT_AFTER}\nCertificate will not expire\n{CERT}: OK",
                "stderr": "",
            }
        ]
    }

    evidence = httpd_tls_evidence(
        instance, {"skipped": True}, {"skipped": True}, looped
    )

    assert _record(_bundle() | {"instances": [evidence]}, "7.2")["verdict"] == "PASS"


def test_verification_skipped_without_certificates_is_left_out():
    instance = _bundle(_vhost("*:443"))["instances"][0]
    skipped = {"skipped": True}

    evidence = httpd_tls_evidence(instance, skipped, skipped, {"results": []})

    assert "certificate_verify" not in evidence


def test_uncollected_key_evidence_is_no_verdict_not_fail():
    record = _key_record(*TLS_FILES)

    assert (record["status"], record["verdict"]) == ("ERROR", None)
