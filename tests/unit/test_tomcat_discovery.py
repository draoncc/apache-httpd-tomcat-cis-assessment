"""Discovery filters, fed task results as recorded on RHEL 8.10 / 10."""

from ansible_collections.local.cis_audit.plugins.filter.tomcat_cis_audit import (
    FilterModule,
)

FILTERS = FilterModule().filters()
tomcat_candidates = FILTERS["tomcat_candidates"]


def _show(*blocks):
    """`systemctl show` stdout for units given as property dicts."""
    return "\n\n".join(
        "\n".join(f"{k}={v}" for k, v in block.items()) for block in blocks
    )


def _exec(argv):
    path = argv.split()[0]
    return (
        f"{{ path={path} ; argv[]={argv} ; ignore_errors=no ; "
        "start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
    )


def _unit(name, argv, state="inactive", pid=0, environment=""):
    return {
        "Id": name,
        "ActiveState": state,
        "MainPID": pid,
        "ExecStart": _exec(argv),
        "Environment": environment,
    }


HOME = "/opt/tomcat/apache-tomcat-10.1.60"
SSHD = _unit("sshd.service", "/usr/sbin/sshd -D $OPTIONS", "active", 40)
APP1 = _unit(
    "tomcat-app1.service",
    f"{HOME}/bin/catalina.sh run",
    "active",
    701,
    f"CATALINA_HOME={HOME} CATALINA_BASE=/opt/tomcat/app1",
)
APP2 = _unit(
    "tomcat-app2.service",
    f"{HOME}/bin/catalina.sh run",
    environment=f"CATALINA_HOME={HOME} CATALINA_BASE=/opt/tomcat/app2",
)
# Any name: found by what it runs, not what it is called.
JAVA_UNIT = _unit(
    "shop.service",
    "/usr/bin/java -Dcatalina.base=/srv/shop org.apache.catalina.startup.Bootstrap start",
)
STARTUP_UNIT = _unit("legacy.service", "/srv/legacy/bin/startup.sh")
ENV_ONLY = _unit(
    "wrapped.service", "/usr/local/bin/run-app", environment="CATALINA_BASE=/srv/w"
)
JAVA_OTHER = _unit("other.service", "/usr/bin/java -jar /srv/app.jar")

BOOTSTRAP = "org.apache.catalina.startup.Bootstrap start"
PS = f"""\
      1 /usr/lib/systemd/systemd
     40 /usr/sbin/sshd -D
    701 /usr/bin/java -Dcatalina.base=/opt/tomcat/app1 -Dcatalina.home={HOME} {BOOTSTRAP}
    812 /usr/bin/java -Dcatalina.base=/opt/tomcat9 -Dcatalina.home=/opt/tomcat9 {BOOTSTRAP}
    900 /usr/bin/java -jar /srv/app.jar
"""


def test_units_running_tomcat_are_candidates_whatever_their_name():
    show = _show(SSHD, APP1, APP2, JAVA_UNIT, STARTUP_UNIT, ENV_ONLY, JAVA_OTHER)

    found = tomcat_candidates(show, "")

    assert [c["unit"] for c in found] == [
        "tomcat-app1.service",
        "tomcat-app2.service",
        "shop.service",
        "legacy.service",
        "wrapped.service",
    ]


def test_unit_candidate_records_state_main_pid_exec_start_and_environment():
    [app1, app2] = tomcat_candidates(_show(APP1, APP2), PS)[:2]

    assert app1 == {
        "unit": "tomcat-app1.service",
        "running": True,
        "pid": 701,
        "exec": [f"{HOME}/bin/catalina.sh", "run"],
        "environment": {"CATALINA_HOME": HOME, "CATALINA_BASE": "/opt/tomcat/app1"},
        "options": {},
        "environment_files": [],
    }
    assert app2["running"] is False
    assert app2["pid"] is None


def test_jvm_outside_any_unit_is_a_running_candidate_of_its_own():
    found = tomcat_candidates(_show(APP1), PS)

    assert found[1:] == [
        {
            "unit": None,
            "running": True,
            "pid": 812,
            "exec": [
                "/usr/bin/java",
                "-Dcatalina.base=/opt/tomcat9",
                "-Dcatalina.home=/opt/tomcat9",
                "org.apache.catalina.startup.Bootstrap",
                "start",
            ],
            "environment": {},
            "options": {},
            "environment_files": [],
        }
    ]


def test_unit_candidate_records_jvm_options_from_its_environment():
    unit = APP2 | {
        "Environment": "CATALINA_BASE=/opt/tomcat/app2 "
        '"JAVA_OPTS=-Xmx1g -Dx=1" CATALINA_OPTS=-Dy=2 LANG=C'
    }

    [found] = tomcat_candidates(_show(unit), "")

    assert found["environment"] == {"CATALINA_BASE": "/opt/tomcat/app2"}
    assert found["options"] == {"JAVA_OPTS": "-Xmx1g -Dx=1", "CATALINA_OPTS": "-Dy=2"}


def test_unit_candidate_records_its_environment_files():
    # systemctl show prints one EnvironmentFiles= line per file.
    show = _show(APP2) + (
        "\nEnvironmentFiles=/etc/sysconfig/tomcat (ignore_errors=no)"
        "\nEnvironmentFiles=/etc/tomcat app2.conf (ignore_errors=yes)"
    )

    [found] = tomcat_candidates(show, "")

    assert found["environment_files"] == [
        "/etc/sysconfig/tomcat",
        "/etc/tomcat app2.conf",
    ]


def test_jvm_options_alone_do_not_make_a_unit_tomcat():
    unit = JAVA_OTHER | {"Environment": "JAVA_OPTS=-Xmx1g"}

    assert tomcat_candidates(_show(unit), "") == []


def test_jvm_of_a_units_catalina_base_is_that_units_whatever_its_pid():
    # Type=forking or a wrapper: MainPID is not the JVM's.
    forking = APP1 | {"MainPID": 650}

    found = tomcat_candidates(_show(forking), PS)

    # 701 runs /opt/tomcat/app1, the unit's base; only 812 is a JVM of its own.
    assert [(c["unit"], c["pid"]) for c in found] == [
        ("tomcat-app1.service", 701),
        (None, 812),
    ]


def test_stopped_unit_whose_base_runs_by_hand_is_running_with_that_jvm():
    stopped = APP1 | {"ActiveState": "inactive", "MainPID": 0}

    [app1, tomcat9] = tomcat_candidates(_show(stopped), PS)

    assert (app1["unit"], app1["running"], app1["pid"]) == (
        "tomcat-app1.service",
        True,
        701,
    )
    assert tomcat9["pid"] == 812


def test_no_tomcat_no_candidates():
    assert tomcat_candidates(_show(SSHD, JAVA_OTHER), "     40 /usr/sbin/sshd\n") == []
