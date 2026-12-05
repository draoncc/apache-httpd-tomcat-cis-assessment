"""Self-contained HTML rendering of host reports, from the JSON report alone."""

import json
from html import escape
from urllib.parse import quote

from .report import STATUSES, VERDICTS

_CSS = """
body { font: 14px/1.4 system-ui, sans-serif; margin: 1rem; color: #1a1a1a; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: .2rem 1rem; }
dt { font-weight: 600; }
dd { margin: 0; }
table { border-collapse: collapse; width: 100%; }
th, td { border: 1px solid #ccc; padding: .3rem .5rem; text-align: left;
  vertical-align: top; }
pre { margin: 0; white-space: pre-wrap; font-size: 12px; }
tr[data-status="PASS"] .status { color: #116611; }
tr[data-status="FAIL"] .status { color: #b00020; font-weight: 600; }
tr[data-status="ERROR"] .status { color: #b35900; font-weight: 600; }
tr[data-verdict="PASS"] .verdict { color: #116611; }
tr[data-verdict="FAIL"] .verdict { color: #b00020; font-weight: 600; }
tr[hidden] { display: none; }
.filters label { margin-right: 1rem; }
.out-of-spec { color: #b00020; font-weight: 600; }
"""

# Hides rows not matching every non-empty filter.
_JS = """
const filters = document.querySelectorAll("select[data-filter]");
function apply() {
  for (const row of document.querySelectorAll("tr[data-status]")) {
    row.hidden = [...filters].some(
      (f) => f.value !== "" && row.dataset[f.dataset.filter] !== f.value);
  }
}
for (const f of filters) f.addEventListener("change", apply);
apply();  // selects restored by the browser
"""


def _text(value):
    return "" if value is None else escape(str(value))


def _json(value):
    return "" if value is None else f"<pre>{escape(json.dumps(value, indent=2))}</pre>"


# Filter value of a MANUAL record without a verdict, as the summary counts it.
_NOT_JUDGED = "null"


def _verdict(rec):
    """A record's verdict filter value: its verdict, `null` for a MANUAL
    record without one, else None."""
    if rec["verdict"] is None and rec["status"] == "MANUAL":
        return _NOT_JUDGED
    return rec["verdict"]


def _row(rec):
    return (
        f'<tr data-status="{_text(rec["status"])}"'
        f' data-verdict="{_text(_verdict(rec))}"'
        f' data-level="{_text(rec["level"])}"'
        f' data-instance="{_text(rec["instance"])}">'
        f"<td>{_text(rec['control_id'])}</td>"
        f"<td>{_text(rec['title'])}</td>"
        f"<td>{_text(rec['level'])}</td>"
        f"<td>{_text(rec['instance'])}</td>"
        f'<td class="status">{_text(rec["status"])}</td>'
        f'<td class="verdict">{_text(rec["verdict"])}</td>'
        f"<td>{_text(rec['message'])}</td>"
        f"<td>{_json(rec['evidence'])}</td>"
        f"<td>{_json(rec['waiver'])}</td>"
        "</tr>"
    )


def _filter(name, values, labels=None):
    labels = labels or {}
    options = "".join(
        f'<option value="{_text(v)}">{_text(labels.get(v, v))}</option>' for v in values
    )
    return (
        f"<label>{name.capitalize()} "
        f'<select data-filter="{name}"><option value="">all</option>{options}'
        "</select></label>"
    )


def _filters(records):
    """Filters offering the values present, in schema or record order."""

    def present(values):
        return [v for v in dict.fromkeys(values) if v is not None]

    statuses = present(r["status"] for r in records)
    verdicts = present(map(_verdict, records))
    return "".join(
        (
            _filter("status", [s for s in STATUSES if s in statuses]),
            _filter(
                "verdict",
                [v for v in (*VERDICTS, _NOT_JUDGED) if v in verdicts],
                {_NOT_JUDGED: "not judged"},
            ),
            _filter("level", sorted(present(r["level"] for r in records))),
            _filter("instance", present(r["instance"] for r in records)),
        )
    )


def _benchmarks(records):
    """Distinct benchmarks in record order (Tomcat hosts may mix versions)."""
    seen = dict.fromkeys(
        (rec["benchmark_title"], rec["benchmark_version"])
        for rec in records
        if rec["benchmark_title"] is not None
    )
    return ", ".join(f"{_text(title)} {_text(version)}" for title, version in seen)


def _run_meta(reports):
    """Run and benchmark lines shared by host and index pages."""
    first = reports[0]
    records = [rec for report in reports for rec in report["records"]]
    return (
        f"<dt>Run</dt><dd>{_text(first['timestamp'])} ({_text(first['run_id'])})</dd>"
        f"<dt>Benchmark</dt><dd>{_benchmarks(records)}</dd>"
    )


def _out_of_spec(report):
    """`OUT OF SPEC (<reasons>)`, or "" for a host in the design's scope."""
    reasons = report["summary"]["out_of_spec_reasons"]
    if not reasons:
        return ""
    return f"OUT OF SPEC ({_text(', '.join(reasons))})"


def _page(title, body):
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{title}</title><style>{_CSS}</style></head>\n"
        f"<body>\n{body}\n</body></html>\n"
    )


def host_html(report):
    """One host report as a single self-contained page."""
    rows = "\n".join(_row(rec) for rec in report["records"])
    host = _text(report["host"])
    playbook = _text(report["playbook"])
    out_of_spec = _out_of_spec(report)
    banner = f'<p class="out-of-spec">{out_of_spec}</p>\n' if out_of_spec else ""
    return _page(
        f"{host}: {playbook} CIS audit",
        f"<h1>{host}</h1>\n{banner}"
        f"<dl><dt>Playbook</dt><dd>{playbook}</dd>{_run_meta([report])}</dl>\n"
        f'<p class="filters">{_filters(report["records"])}</p>\n'
        "<table><thead><tr><th>Control</th><th>Title</th><th>Level</th>"
        "<th>Instance</th><th>Status</th><th>Verdict</th><th>Message</th><th>Evidence</th>"
        "<th>Waiver</th></tr></thead>\n"
        f"<tbody>\n{rows}\n</tbody></table>\n"
        f"<script>{_JS}</script>",
    )


def _index_row(report):
    host = report["host"]
    counts = "".join(f"<td>{report['summary']['status'][s]}</td>" for s in STATUSES)
    links = " ".join(
        f'<a href="{escape(quote(host))}.{ext}">{ext.upper()}</a>'
        for ext in ("html", "json")
    )
    out_of_spec = _out_of_spec(report)
    marker = f' <span class="out-of-spec">{out_of_spec}</span>' if out_of_spec else ""
    return (
        f'<tr data-host="{_text(host)}"><td>{_text(host)}{marker}</td>{counts}'
        f"<td>{links}</td></tr>"
    )


def index_html(reports):
    """One page per playbook per run listing every host report."""
    playbook = _text(reports[0]["playbook"])
    rows = "\n".join(_index_row(report) for report in reports)
    statuses = "".join(f"<th>{s}</th>" for s in STATUSES)
    return _page(
        f"{playbook} CIS audit {_text(reports[0]['run_id'])}",
        f"<h1>{playbook} CIS audit</h1>\n<dl>{_run_meta(reports)}</dl>\n"
        f"<table><thead><tr><th>Host</th>{statuses}<th>Reports</th></tr></thead>\n"
        f"<tbody>\n{rows}\n</tbody></table>",
    )
