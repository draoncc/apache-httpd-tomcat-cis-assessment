import json
import re
from html.parser import HTMLParser

from ansible_collections.local.cis_audit.plugins.plugin_utils.httpd_audit import (
    evaluate,
)
from ansible_collections.local.cis_audit.plugins.plugin_utils.report_html import (
    host_html,
    index_html,
)
from collected import collected
from policy import only

RUN = {"run_id": "20261201T120000Z", "timestamp": "2026-12-01T12:00:00Z"}


def _report(name="rhel10"):
    bundle = collected(name)
    second = bundle["instances"][0] | {"name": "httpd-b.service"}
    bundle["instances"].append(second)
    return evaluate(bundle, only("8.1"), [], RUN)


class _Page(HTMLParser):
    """Record or host rows (<tr data-status|data-host>), filters, links and
    the visible text outside rows."""

    def __init__(self):
        super().__init__()
        self.rows = []
        self.outside = ""
        self._row = None
        self._script = False
        self._select = None
        self.filters = {}
        self.links = []

    def handle_starttag(self, tag, attrs):
        self._script = self._script or tag in ("script", "style")
        if tag == "td" and self._row is not None:
            self._row["text"] += " "
        if tag == "a":
            self.links.append(dict(attrs)["href"])
        if tag == "select":
            self._select = self.filters.setdefault(dict(attrs)["data-filter"], [])
        if tag == "option" and self._select is not None:
            self._select.append(dict(attrs)["value"])
        if tag == "tr" and {"data-status", "data-host"} & dict(attrs).keys():
            self._row = {"attrs": dict(attrs), "text": ""}

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._script = False
        if tag == "select":
            self._select = None
        if tag == "tr" and self._row is not None:
            self.rows.append(self._row)
            self._row = None

    def handle_data(self, data):
        if self._row is not None:
            self._row["text"] += data
        elif not self._script:
            self.outside += data


def _parse(html):
    page = _Page()
    page.feed(html)
    return page


def test_every_record_appears_in_host_html():
    report = _report()

    rows = _parse(host_html(report)).rows

    assert len(rows) == len(report["records"]) == 2
    for record, row in zip(report["records"], rows, strict=True):
        assert row["attrs"]["data-status"] == record["status"]
        assert row["attrs"]["data-instance"] == record["instance"]
        for value in (record["control_id"], record["title"], record["message"]):
            assert value in row["text"]
        assert json.dumps(record["evidence"], indent=2) in row["text"]


def test_waiver_and_level_appear_per_record():
    report = _report()
    waiver = {"justification": "Banner required by vendor", "expiration_date": None}
    report["records"][0] |= {"status": "WAIVED", "waiver": waiver}

    [waived, other] = _parse(host_html(report)).rows

    assert waived["attrs"]["data-level"] == "1"
    assert "Banner required by vendor" in waived["text"]
    assert "Banner required by vendor" not in other["text"]


def test_record_text_is_escaped():
    report = _report()
    report["records"][0]["message"] = "<script>alert(1)</script>"

    html = host_html(report)

    assert "<script>alert(1)" not in html
    assert "<script>alert(1)</script>" in _parse(html).rows[0]["text"]


def test_header_shows_host_run_timestamp_and_benchmark():
    page = _parse(host_html(_report()))

    for value in (
        "rhel10",
        "2026-12-01T12:00:00Z",
        "CIS Apache HTTP Server 2.4 Benchmark",
        "v2.4.0",
    ):
        assert value in page.outside


def _na_report(**host):
    in_spec = {
        "name": "db1",
        "os_family": "RedHat",
        "distribution": "RedHat",
        "os_version": "8.10",
        "python_version": "3.12.8",
    }
    return evaluate(
        {"schema_version": 1, "host": in_spec | host, "instances": []},
        {},
        {},
        RUN,
    )


def test_host_without_instances_renders_its_na_record():
    page = _parse(host_html(_na_report()))

    [row] = page.rows
    assert row["attrs"]["data-status"] == "NA"
    assert "No instances discovered" in row["text"]
    assert "v2.4.0" in page.outside


def test_out_of_spec_host_html_shows_banner_with_reasons():
    report = _na_report(os_version="9.6", python_version="3.9.18")

    page = _parse(host_html(report))

    assert "OUT OF SPEC (os: RedHat 9.6, python: 3.9.18)" in page.outside


def test_in_spec_host_html_has_no_banner():
    assert "OUT OF SPEC" not in host_html(_na_report())


def test_records_without_a_benchmark_add_none_to_the_header():
    # Tomcat NA / end-of-life records name no benchmark.
    report = _report()
    report["records"].append(
        report["records"][0] | {"benchmark_title": None, "benchmark_version": None}
    )

    page = _parse(host_html(report))

    assert "None" not in page.outside
    assert "CIS Apache HTTP Server 2.4 Benchmark v2.4.0" in page.outside
    assert ", " not in page.outside


# Report fixtures hold no URLs, so any is an external reference; links are
# checked separately via page.links.
EXTERNAL = re.compile(r"https?:|//[\w.-]+/|\bsrc\s*=", re.IGNORECASE)


def test_host_html_is_self_contained():
    html = host_html(_report())

    assert EXTERNAL.search(html) is None
    assert _parse(html).links == []
    assert "<script>" in html


def test_host_html_offers_filters_for_present_statuses_levels_and_instances():
    report = _report()
    report["records"][0]["status"] = "ERROR"

    page = _parse(host_html(report))

    assert page.filters == {
        "status": ["", "FAIL", "ERROR"],
        "verdict": [""],
        "level": ["", "1"],
        "instance": ["", "httpd.service", "httpd-b.service"],
    }


def _verdict_report():
    """Records MANUAL with verdict FAIL, MANUAL with none, MANUAL PASS."""
    report = _report()
    first = report["records"][0]
    report["records"] = [
        first | {"status": "MANUAL", "verdict": "FAIL", "control_id": "3.6"},
        first | {"status": "MANUAL", "verdict": None, "control_id": "3.13"},
        first | {"status": "MANUAL", "verdict": "PASS", "control_id": "3.11"},
    ]
    return report


def test_verdict_appears_per_record():
    rows = _parse(host_html(_verdict_report())).rows

    assert [r["attrs"]["data-verdict"] for r in rows] == ["FAIL", "null", "PASS"]
    assert "FAIL" in rows[0]["text"]
    assert "PASS" in rows[2]["text"]


def test_host_html_filters_by_present_verdicts():
    page = _parse(host_html(_verdict_report()))

    assert page.filters["verdict"] == ["", "PASS", "FAIL", "null"]
    assert "not judged" in page.outside


def test_records_with_no_verdict_to_give_are_not_offered_as_not_judged():
    report = _verdict_report()
    report["records"][1] |= {"status": "ERROR"}

    page = _parse(host_html(report))

    assert page.rows[1]["attrs"]["data-verdict"] == ""
    assert page.filters["verdict"] == ["", "PASS", "FAIL"]


def test_index_lists_every_host_with_counts_and_links():
    page = _parse(index_html([_report(), _na_report()]))

    [web, db] = page.rows
    assert web["attrs"]["data-host"] == "rhel10"
    assert db["attrs"]["data-host"] == "db1"
    assert web["text"].split() == [
        "rhel10",
        "0",
        "2",
        "0",
        "0",
        "0",
        "0",
        "HTML",
        "JSON",
    ]
    assert db["text"].split() == ["db1", "0", "0", "0", "1", "0", "0", "HTML", "JSON"]
    assert page.links == ["rhel10.html", "rhel10.json", "db1.html", "db1.json"]


def test_index_marks_out_of_spec_hosts():
    page = _parse(index_html([_report(), _na_report(distribution="CentOS")]))

    [web, db] = page.rows
    assert "OUT OF SPEC" not in web["text"]
    assert db["text"].split()[:4] == ["db1", "OUT", "OF", "SPEC"]


def test_index_shows_run_playbook_and_benchmark():
    html = index_html([_report(), _na_report()])

    for value in (
        "httpd",
        "2026-12-01T12:00:00Z",
        "CIS Apache HTTP Server 2.4 Benchmark v2.4.0",
    ):
        assert value in _parse(html).outside
    assert EXTERNAL.search(html) is None
