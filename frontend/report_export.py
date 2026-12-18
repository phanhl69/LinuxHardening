"""Sanitized HTML and CSV reports for validated inputs.

All values are escaped (no raw HTML from data) and CSV cells are guarded
against spreadsheet formula injection (=, +, -, @ prefixes).
"""
import csv
import io
import re
from typing import Any

from comparison import denominators, verify_comparison
from formatting import (
    CIS_URL,
    DOMAIN_LABELS,
    STATUS_COLORS,
    STATUS_EXPLANATIONS,
    STATUS_ORDER,
    TENABLE_URL,
    display_timezone_name,
    fmt_local,
    fmt_pct,
    fmt_timestamp,
    report_generated_timestamp,
    safe_text,
    verification_note,
)

CSV_COLUMNS = [
    "check_id", "cis_id", "cis_title", "domain", "status", "reason", "expected_condition",
    "na_reason", "error_detail", "remediation_concept", "assessment_type",
    "verification_status", "partial_scan", "confirmed_violations",
    "supplemental_findings", "source_refs", "run_id", "data_origin", "host_fingerprint",
    "started_utc", "finished_utc", "benchmark_id", "benchmark_version", "profile",
    "tool_version", "rule_set_hash", "execution_euid_is_root", "scope",
    "started_local", "finished_local", "display_timezone", "report_generated",
]


def csv_safe(value: Any) -> str:
    """Prefix risky leading characters so spreadsheet apps treat cells as text."""
    s = "" if value is None else str(value)
    if re.match(r"^[\s\ufeff\u200b]*[=+@＝＋－＠-]", s) or s.startswith(("\t", "\n", "\r")):
        return "'" + s
    return s


def run_to_csv(run: dict) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(CSV_COLUMNS)
    generated = report_generated_timestamp()
    tz_name = display_timezone_name()
    started_local = fmt_local(run.get("started_utc"))
    finished_local = fmt_local(run.get("finished_utc"))
    for result in run["results"]:
        # Only columns in the explicit export list leave this function.
        row = {
            **run, **result,
            "scope": "Selected controls only. Supplemental findings are non-scored.",
            "domain": DOMAIN_LABELS[result["domain"]],
            "partial_scan": "yes" if result["partial_scan"] else "no",
            "started_local": started_local,
            "finished_local": finished_local,
            "display_timezone": tz_name,
            "report_generated": generated,
        }
        for key in ("confirmed_violations", "supplemental_findings", "source_refs"):
            row[key] = " | ".join(result[key])
        writer.writerow([csv_safe(row[key]) for key in CSV_COLUMNS])
    return buf.getvalue()


def _status_badge(status: str) -> str:
    color = STATUS_COLORS.get(status, "#555555")
    return (
        f'<span style="background:{color};color:#fff;padding:1px 8px;'
        f'border-radius:10px;font-size:0.85em">{safe_text(status)}</span>'
    )


def run_to_html(run: dict) -> str:
    """Readable standalone HTML summary. All dynamic values escaped."""
    s = run["scoring_summary"]
    counts = s["counts"]
    rows_html = []
    for r in run["results"]:
        na = (f'<div class="na">N/A reason: {safe_text(r["na_reason"])}</div>'
              if r["na_reason"] else "")
        err = (f'<div class="err">Error detail: {safe_text(r["error_detail"])}</div>'
               if r["error_detail"] else "")
        supp = ""
        if r["supplemental_findings"]:
            supp = ('<div class="supp">Supplemental (non-scored): '
                    + safe_text(" | ".join(r["supplemental_findings"])) + "</div>")
        if r["partial_scan"]:
            err += "<div><strong>Partial scan</strong></div>"
        if r["confirmed_violations"]:
            err += "<div>Confirmed violations · " + safe_text(" | ".join(r["confirmed_violations"])) + "</div>"
        rows_html.append(
            "<tr>"
            f"<td>{safe_text(r['check_id'])}</td>"
            f"<td>{safe_text(r['cis_id'])}</td>"
            f"<td>{safe_text(r['cis_title'])}</td>"
            f"<td>{safe_text(DOMAIN_LABELS[r['domain']])}</td>"
            f"<td>{_status_badge(r['status'])}</td>"
            f"<td>{safe_text(r['reason'])}{na}{err}{supp}<div>{safe_text(r['verification_status'])}</div></td>"
            f"<td>{safe_text(r['remediation_concept'])}</td>"
            "</tr>"
        )

    count_cells = "".join(
        f"<td>{safe_text(counts.get(st, 0))} {safe_text(st)}</td>" for st in STATUS_ORDER
    )
    origin = safe_text(run["data_origin"])
    demo_badge = "" if run["data_origin"] == "lab" else (
        '<span class="demo">DEMO / SYNTHETIC DATA</span>')
    disclaimer = (
        "<h2>Disclaimer</h2><p>This assessment covers selected controls only. "
        "It is <b>not</b> a full CIS compliance score or a risk score. "
        + safe_text(verification_note(run)) + "</p>"
    )
    binary, total, applicable = denominators(s)
    ts_kind = "Synthetic fixture timestamp" if run["data_origin"] != "lab" else "Lab assessment timestamp"
    generated = report_generated_timestamp()
    tz_name = display_timezone_name()
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>CLSA Assessment Report - {safe_text(run['run_id'])}</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1a1a1a}}
h1{{font-size:1.4rem}} h2{{font-size:1.1rem;margin-top:1.5rem}}
table{{border-collapse:collapse;width:100%;font-size:0.9rem}}
body{{overflow-wrap:anywhere}} tr{{break-inside:avoid}} th,td{{border:1px solid #ccc;padding:6px 8px;text-align:left;vertical-align:top}}
th{{background:#f2f2f2}} .na,.err,.supp{{font-size:0.8em;color:#555;margin-top:4px}}
.meta{{background:#f7f7f9;padding:10px 14px;border-radius:6px;font-size:0.9rem}}
.demo{{display:inline-block;background:#b71c1c;color:#fff;padding:2px 10px;border-radius:4px;font-weight:bold}}
</style></head><body>
<h1>CIS Linux Security Auditor (CLSA) &mdash; Assessment Report {demo_badge}</h1>
<div class="meta">
<b>Tool:</b> {safe_text(run['tool_version'])} &nbsp; <b>Started:</b> {safe_text(fmt_timestamp(run['started_utc']))} ({safe_text(ts_kind)})<br>
<b>Rule set:</b> {safe_text(run['rule_set_hash'])}<br>
<b>Run:</b> {safe_text(run['run_id'])} &nbsp; <b>Finished:</b> {safe_text(fmt_timestamp(run['finished_utc']))} ({safe_text(ts_kind)})<br>
<b>Report Generated:</b> {safe_text(generated)} &nbsp; <b>Display Timezone:</b> {safe_text(tz_name)}<br>
<b>Benchmark:</b> {safe_text(run['benchmark_id'])} v{safe_text(run['benchmark_version'])}
 &nbsp; <b>Profile:</b> {safe_text(run['profile'])}<br>
<b>Host:</b> {safe_text(run['host_fingerprint'])} &nbsp;
<b>OS:</b> {safe_text(run['os_release'])} &nbsp; <b>Kernel:</b> {safe_text(run['kernel_release'])}<br>
<b>Data origin:</b> {origin} &nbsp; <b>Collection mode:</b> {safe_text(run['collection_mode'])} &nbsp;
<b>Ran as root:</b> {safe_text(run['execution_euid_is_root'])}<br>
<b>Selected checks:</b> {safe_text(s['total'])} &nbsp;
<b>Pass rate (PASS/(PASS+FAIL)):</b> {safe_text(fmt_pct(s['pass_rate']))} &nbsp;
<b>Binary coverage ((PASS+FAIL)/total):</b> {safe_text(fmt_pct(s['binary_coverage']))} &nbsp;
<b>Applicable coverage ((PASS+FAIL)/(total-N/A)):</b> {safe_text(fmt_pct(s['applicable_coverage']))}
<br>Denominators · {binary} binary / {total} selected / {applicable} applicable<br>Status counts:
<table style="width:auto;margin-top:6px"><tr>{count_cells}</tr></table>
</div>
<h2>Results</h2>
<table><tr><th>check_id</th><th>CIS ID</th><th>Title</th><th>Domain</th><th>Status</th>
<th>Reason / notes</th><th>Remediation concept</th></tr>
{''.join(rows_html)}
</table>
<h2>Status definitions</h2>
<ul>{''.join(f'<li><b>{st}</b>: {safe_text(STATUS_EXPLANATIONS[st])}</li>' for st in STATUS_ORDER)}</ul>
<h2>References</h2>
<ul>
<li>Official CIS benchmark (primary): <a href="{CIS_URL}">{CIS_URL}</a></li>
<li>Tenable audit listing (secondary reference, not official): <a href="{TENABLE_URL}">{TENABLE_URL}</a></li>
</ul>
{disclaimer}
</body></html>"""


def comparison_to_csv(comparison, before, after):
    warnings = verify_comparison(before, after, comparison)
    buf = io.StringIO()
    writer = csv.writer(buf)

    def row(*values):
        writer.writerow([csv_safe(v) for v in values])

    row("CLSA comparison", before["data_origin"], "comparable", comparison["comparable"])
    row("Report Generated", report_generated_timestamp(), "Timezone", display_timezone_name())
    row("Scope", "Selected controls only. Only FAIL to PASS confirms remediation. Visibility gains reflect evidence or review.")
    row("Host", before["host_fingerprint"], before["benchmark_id"], before["benchmark_version"],
        before["profile"], before["rule_set_hash"])
    for warning in warnings:
        row("Warning", warning)
    row("Run", "ID", "Start UTC", "Finish UTC", "Start Local", "Finish Local", "Origin",
        "Binary", "Total", "Applicable", "Root", "Tool", "Verification")
    for phase, run in (("Before", before), ("After", after)):
        row(phase, run["run_id"], run["started_utc"], run["finished_utc"],
            fmt_local(run["started_utc"]), fmt_local(run["finished_utc"]), run["data_origin"],
            *denominators(run["scoring_summary"]), run["execution_euid_is_root"], run["tool_version"],
            verification_note(run))
    row("Metric", "Before %", "After %", "Change (pp)")
    for field in ("pass_rate", "binary_coverage", "applicable_coverage"):
        row(field, before["scoring_summary"][field], after["scoring_summary"][field],
            comparison["delta_" + field + "_pp"])
    m = comparison["matched_set"]
    row(f"Matched pass rate (n={m['count']})", m["before_pass_rate"], m["after_pass_rate"], m["delta_pp"])
    fields = ("check_id", "cis_id", "domain", "before_status", "after_status", "classification")
    row(*fields)
    for transition in comparison["transitions"]:
        row(*(transition[key] for key in fields))
    return buf.getvalue()
