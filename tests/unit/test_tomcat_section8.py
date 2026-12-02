"""CIS Tomcat section 8: Configure Catalina Policy."""

import pytest
from ansible_collections.local.cis_audit.plugins.plugin_utils.tomcat_audit import (
    evaluate,
)
from collected import PLATFORMS
from policy import only_tomcat
from tomcat_bundle import RUN, control_record, tomcat_collected
from tomcat_config_bundle import CONF, config_bundle


def _record(bundle, policy=None):
    report = evaluate(bundle, only_tomcat("8.1") | (policy or {}), [], RUN)
    return control_record(report, "8.1")


def _properties(value):
    return {"catalina.properties": f"# Packages\npackage.access={value}\n"}


def test_every_sensitive_package_restricted_passes():
    value = "sun.,org.apache.catalina.,org.apache.coyote.,\\\n  org.apache.jasper.,org.apache.tomcat.,com.example."
    record = _record(config_bundle(conf=_properties(value)))

    assert record["status"] == "PASS"
    assert record["evidence"]["file"] == f"{CONF}/catalina.properties"


def test_unrestricted_sensitive_package_fails():
    record = _record(config_bundle(conf=_properties("sun.,org.apache.catalina.")))

    assert record["status"] == "FAIL"
    assert record["evidence"]["missing"] == [
        "org.apache.coyote.",
        "org.apache.jasper.",
        "org.apache.tomcat.",
    ]


def test_no_package_access_fails():
    record = _record(config_bundle(conf={"catalina.properties": "x=1\n"}))

    assert record["status"] == "FAIL"


def test_required_packages_are_policy():
    bundle = config_bundle(conf=_properties("sun."))

    assert _record(bundle, {"package_access": ["sun."]})["status"] == "PASS"


def test_unreadable_catalina_properties_is_an_error():
    bundle = config_bundle(conf={"catalina.properties": None})

    assert _record(bundle)["status"] == "ERROR"


@pytest.mark.parametrize("platform", PLATFORMS)
@pytest.mark.parametrize("instance", ["", "/opt/tomcat9"])
def test_collected_stock_config_passes(platform, instance):
    record = control_record(
        evaluate(tomcat_collected(platform, instance), {}, [], RUN), "8.1"
    )

    assert record["status"] == "PASS"
