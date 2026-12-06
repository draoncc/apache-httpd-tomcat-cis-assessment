"""Discovery filters, fed task results as recorded on RHEL 8.10 / 10."""

import base64

import pytest
from ansible_collections.local.cis_audit.plugins.filter.httpd_cis_audit import (
    FilterModule,
    httpd_instance_evidence,
    httpd_launch,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils import (
    httpd_discovery as discovery,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_config import (
    run_config,
)

FILTERS = FilterModule().filters()
httpd_candidates = FILTERS["httpd_candidates"]
httpd_launch_siblings = FILTERS["httpd_launch_siblings"]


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


def _unit(name, argv, state="inactive", pid=0):
    return {"Id": name, "ActiveState": state, "MainPID": pid, "ExecStart": _exec(argv)}


SSHD = _unit("sshd.service", "/usr/sbin/sshd -D $OPTIONS", "active", 40)
HTCACHECLEAN = _unit("htcacheclean.service", "/usr/sbin/htcacheclean -d 15")
HTTPD = _unit("httpd.service", "/usr/sbin/httpd $OPTIONS -DFOREGROUND", "active", 701)
APACHECTL = _unit("web.service", "/usr/sbin/apachectl start")
WEB2 = _unit(
    "web2.service", "/opt/web2/bin/httpd -DFOREGROUND -f /opt/web2/conf/httpd.conf"
)

PS = """\
      1       0 /usr/lib/systemd/systemd
     40       1 /usr/sbin/sshd -D
    701       1 /usr/sbin/httpd -DFOREGROUND
    702     701 /usr/sbin/httpd -DFOREGROUND
    703     701 /usr/sbin/httpd -DFOREGROUND
    128       1 /opt/web3/bin/httpd -f /opt/web3/conf/httpd.conf -k start
    130     128 /opt/web3/bin/httpd -f /opt/web3/conf/httpd.conf -k start
    900       1 /usr/bin/httpdump --all
"""


def test_units_running_httpd_or_apachectl_are_candidates():
    show = _show(SSHD, HTCACHECLEAN, HTTPD, WEB2, APACHECTL)

    found = httpd_candidates(show, "")

    assert [c["unit"] for c in found] == [
        "httpd.service",
        "web2.service",
        "web.service",
    ]


def test_unit_candidate_records_state_main_pid_and_exec_start():
    [httpd, web2] = httpd_candidates(_show(HTTPD, WEB2), PS)[:2]

    assert httpd == {
        "unit": "httpd.service",
        "running": True,
        "pid": 701,
        "exec": ["/usr/sbin/httpd", "$OPTIONS", "-DFOREGROUND"],
    }
    assert web2["running"] is False
    assert web2["pid"] is None


def test_master_process_outside_any_unit_is_a_candidate():
    found = httpd_candidates(_show(SSHD, HTTPD), PS)

    assert found[1:] == [
        {
            "unit": None,
            "running": True,
            "pid": 128,
            "exec": [
                "/opt/web3/bin/httpd",
                "-f",
                "/opt/web3/conf/httpd.conf",
                "-k",
                "start",
            ],
        }
    ]


def test_no_units_or_processes_gives_no_candidates():
    assert httpd_candidates(_show(SSHD), "      1       0 /sbin/init\n") == []


@pytest.mark.parametrize("state", ["reloading", "activating", "deactivating"])
def test_unit_claims_its_master_in_any_state(state):
    show = _show(HTTPD | {"ActiveState": state})

    found = httpd_candidates(show, PS)

    assert [c["unit"] for c in found] == ["httpd.service", None]
    assert found[0]["pid"] == 701


def test_reloading_unit_is_running():
    [found] = httpd_candidates(_show(HTTPD | {"ActiveState": "reloading"}), "")

    assert found["running"] is True


def _cmdline(*argv):
    return {"content": base64.b64encode(("\0".join(argv) + "\0").encode()).decode()}


SKIPPED = {"skipped": True}


def _stat(path, exists=True):
    return {"item": path, "stat": {"exists": exists}}


def test_running_instance_launches_with_its_master_argv_minus_k():
    candidate = httpd_candidates(_show(HTTPD), "")[0]
    cmdline = _cmdline(
        "/usr/sbin/httpd",
        "-C",
        "Include /etc/httpd/pre.conf",
        "-f",
        "/etc/httpd/conf/alt.conf",
        "-DFOREGROUND",
        "-k",
        "start",
    )

    launch = httpd_launch(candidate, cmdline, SKIPPED, {"results": []})

    assert launch["binary"] == "/usr/sbin/httpd"
    assert launch["args"] == [
        "-C",
        "Include /etc/httpd/pre.conf",
        "-f",
        "/etc/httpd/conf/alt.conf",
        "-DFOREGROUND",
    ]
    assert launch["argv"] == ["/usr/sbin/httpd", *launch["args"]]


def test_relative_argv0_resolves_through_proc_exe():
    candidate = httpd_candidates("", "    10     1 httpd -f /srv/conf/httpd.conf\n")[0]
    exe = {"stat": {"exists": True, "lnk_source": "/srv/bin/httpd"}}

    launch = httpd_launch(
        candidate, _cmdline("httpd", "-f", "/srv/conf/httpd.conf"), exe, {}
    )

    assert launch["binary"] == "/srv/bin/httpd"


def test_stopped_unit_launches_its_exec_start_without_unexpanded_variables():
    candidate = httpd_candidates(_show(HTTPD | {"ActiveState": "inactive"}), "")[0]

    launch = httpd_launch(candidate, SKIPPED, SKIPPED, {"results": []})

    assert launch["argv"] == ["/usr/sbin/httpd", "-DFOREGROUND"]


def test_unreadable_cmdline_falls_back_to_exec_start():
    candidate = httpd_candidates(
        _show(WEB2 | {"ActiveState": "active", "MainPID": 5}), ""
    )[0]
    denied = {"failed": True, "msg": "file is not readable: /proc/5/cmdline"}

    launch = httpd_launch(candidate, denied, SKIPPED, {"results": []})

    assert launch["binary"] == "/opt/web2/bin/httpd"


def test_stopped_apachectl_unit_uses_the_httpd_beside_it():
    candidate = httpd_candidates(_show(APACHECTL), "")[0]
    [path] = httpd_launch_siblings(candidate)

    launch = httpd_launch(candidate, SKIPPED, SKIPPED, {"results": [_stat(path)]})

    assert path == "/usr/sbin/httpd"
    assert launch["argv"] == ["/usr/sbin/httpd"]


def test_missing_sibling_leaves_no_binary():
    candidate = httpd_candidates(_show(APACHECTL), "")[0]
    [path] = httpd_launch_siblings(candidate)

    launch = httpd_launch(
        candidate, SKIPPED, SKIPPED, {"results": [_stat(path, False)]}
    )

    assert launch["binary"] is None


def test_server_binary_unit_needs_no_siblings():
    candidate = httpd_candidates(_show(HTTPD), "")[0]

    assert httpd_launch_siblings(candidate) == []


def _command(stdout, rc=0, cmd=None):
    return {"cmd": cmd or [], "rc": rc, "stdout": stdout, "stderr": ""}


VERSION = """\
Server version: Apache/2.4.63 (Red Hat Enterprise Linux)
 -D HTTPD_ROOT="/etc/httpd"
 -D SERVER_CONFIG_FILE="conf/httpd.conf"
"""


def _evidence(candidate, args=(), version=VERSION, run_cfg=""):
    trust = {"binary": None, "directories": [], "refused": None}
    launch = {"binary": "/usr/sbin/httpd", "args": list(args), "trust": trust}
    ok = _command("")
    return httpd_instance_evidence(
        candidate,
        launch,
        _command(version),
        ok,
        ok,
        ok,
        _command(run_cfg),
        {"results": []},
    )


def test_run_settings_expose_the_defines_httpd_runs_with():
    candidate = httpd_candidates(_show(HTTPD), "")[0]
    run_cfg = (
        'ServerRoot: "/etc/httpd"\n'
        "Define: FOREGROUND\nDefine: SSL=on\nDefine: DUMP_RUN_CFG\n"
        'User: name="apache" id=48\n'
    )

    evidence = _evidence(candidate, ["-D", "SSL"], run_cfg=run_cfg)

    # DUMP_RUN_CFG is defined only for the dump, not when httpd runs.
    assert run_config(evidence["commands"]).defines == {"FOREGROUND", "SSL"}


def test_process_without_resolvable_config_is_named_by_pid():
    candidate = httpd_candidates("", PS)[1]

    evidence = _evidence(candidate, version="")  # -V failed

    assert evidence["name"] == "pid 128"
    assert evidence["path"] is None


def test_unit_instance_is_named_by_unit():
    candidate = httpd_candidates(_show(HTTPD), "")[0]

    evidence = _evidence(candidate)

    assert evidence["name"] == "httpd.service"
    assert evidence["unit"] == "httpd.service"
    assert evidence["path"] == "/etc/httpd/conf/httpd.conf"
    assert evidence["running"] is True
    assert evidence["product_version"] == "2.4.63"


def test_process_instance_is_named_by_config_path():
    candidate = httpd_candidates("", PS)[1]

    evidence = _evidence(candidate, ["-f", "/opt/web3/conf/httpd.conf"])

    assert evidence["name"] == "/opt/web3/conf/httpd.conf"
    assert evidence["unit"] is None
    assert evidence["path"] == "/opt/web3/conf/httpd.conf"


@pytest.mark.parametrize(
    ("args", "path"),
    [
        (["-d", "/srv/www"], "/srv/www/conf/httpd.conf"),
        (["-d", "/srv/www", "-f", "my.conf"], "/srv/www/my.conf"),
        (["-f", "conf/web.conf"], "/etc/httpd/conf/web.conf"),
        (["-fconf/web.conf"], "/etc/httpd/conf/web.conf"),
    ],
)
def test_config_path_honours_server_root_and_config_args(args, path):
    candidate = httpd_candidates(_show(HTTPD), "")[0]

    assert _evidence(candidate, args)["path"] == path


def _owned(path, owner="root", group="root", mode="0755"):
    return {"path": path, "owner": owner, "group": group, "mode": mode}


LAUNCH = {
    "binary": "/usr/sbin/httpd",
    "args": ["-DFOREGROUND"],
    "argv": ["/usr/sbin/httpd", "-DFOREGROUND"],
}
BINARY = _owned("/usr/sbin/httpd")
SBIN = _owned("/usr/sbin", mode="0555")
# The directories above /usr/sbin.
ABOVE = [_owned("/usr"), _owned("/", mode="0555")]


def test_root_owned_binary_in_root_owned_directories_is_trusted():
    launch = discovery.trust(LAUNCH, BINARY, [SBIN, *ABOVE])

    assert launch["argv"] == ["/usr/sbin/httpd", "-DFOREGROUND"]
    assert launch["trust"] == {
        "binary": BINARY,
        "directories": [SBIN, *ABOVE],
        "refused": None,
    }


@pytest.mark.parametrize(
    ("ancestor", "refused"),
    [
        (_owned("/usr", owner="alice"), "/usr is owned by alice, not root"),
        (
            _owned("/usr", mode="0777"),
            "/usr is group- or other-writable (mode 0777)",
        ),
        # Sticky (/tmp): others may own entries in it.
        (_owned("/usr", mode="1755"), "/usr has the sticky bit set (mode 1755)"),
    ],
)
def test_ancestor_directory_a_non_root_user_could_change_is_refused(ancestor, refused):
    launch = discovery.trust(LAUNCH, BINARY, [SBIN, ancestor, ABOVE[1]])

    assert launch["trust"]["refused"] == refused


@pytest.mark.parametrize(
    ("binary", "directory", "refused"),
    [
        (
            _owned("/usr/sbin/httpd", owner="alice"),
            SBIN,
            "/usr/sbin/httpd is owned by alice, not root",
        ),
        (
            _owned("/usr/sbin/httpd", mode="0775"),
            SBIN,
            "/usr/sbin/httpd is group- or other-writable (mode 0775)",
        ),
        (
            _owned("/usr/sbin/httpd", mode="0757"),
            SBIN,
            "/usr/sbin/httpd is group- or other-writable (mode 0757)",
        ),
        (
            BINARY,
            _owned("/usr/sbin", owner="alice"),
            "/usr/sbin is owned by alice, not root",
        ),
        (
            BINARY,
            _owned("/usr/sbin", mode="1777"),
            "/usr/sbin is group- or other-writable (mode 1777)",
        ),
    ],
)
def test_binary_or_directory_writable_by_non_root_is_refused(
    binary, directory, refused
):
    launch = discovery.trust(LAUNCH, binary, [directory, *ABOVE])

    assert launch["trust"]["refused"] == refused


def test_group_owner_other_than_root_alone_is_trusted():
    binary = _owned("/opt/web/bin/httpd", group="web", mode="0750")

    directories = [_owned("/opt/web/bin", group="web"), _owned("/opt/web")]
    directories += [_owned("/opt"), _owned("/")]

    launch = discovery.trust(LAUNCH, binary, directories)

    assert launch["trust"]["refused"] is None


def test_binary_that_could_not_be_stat_ed_is_refused():
    missing = {"path": "/usr/sbin/httpd", "error": "not found"}

    launch = discovery.trust(LAUNCH, missing, [SBIN, *ABOVE])

    assert launch["trust"]["refused"] == "/usr/sbin/httpd: not found"


def test_launch_without_binary_is_refused():
    launch = {"binary": None, "args": [], "argv": [None]}

    trusted = discovery.trust(launch, None, [])

    assert trusted["trust"]["refused"] == "no server binary found"


def test_launch_runs_the_resolved_binary_it_vetted():
    real = _owned("/opt/httpd-2.4/bin/httpd")
    launch = LAUNCH | {"binary": "/usr/local/bin/httpd"}

    trusted = discovery.trust(launch, real, [_owned("/opt/httpd-2.4/bin")])

    assert trusted["binary"] == "/opt/httpd-2.4/bin/httpd"
    assert trusted["argv"] == ["/opt/httpd-2.4/bin/httpd", "-DFOREGROUND"]
