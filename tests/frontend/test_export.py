"""Report export tests: correctness, escaping, formula injection, disclaimers."""
import csv
import io

from report_export import comparison_to_csv, csv_safe, run_to_csv, run_to_html


def test_csv_has_all_20_rows(demo_before):
    rows = list(csv.reader(io.StringIO(run_to_csv(demo_before))))
    assert len(rows) == 21  # header + 20 checks
    assert rows[0][0] == "check_id"


def test_csv_formula_injection_neutralized(demo_before):
    title = '=HYPERLINK("https://example.invalid","sample")'
    demo_before["results"][0]["cis_title"] = title
    demo_before["results"][1]["reason"] = "@SUM(A1:A2)"
    rows = list(csv.DictReader(io.StringIO(run_to_csv(demo_before))))
    assert rows[0]["cis_title"] == "'" + title
    assert rows[1]["reason"] == "'@SUM(A1:A2)"


def test_csv_safe_prefixes():
    assert csv_safe("=cmd") == "'=cmd"
    assert csv_safe("+1") == "'+1"
    assert csv_safe("-1") == "'-1"
    assert csv_safe("@x") == "'@x"
    assert csv_safe("plain") == "plain"
    assert csv_safe(None) == ""


def test_html_escapes_and_demo_label(demo_before):
    html = run_to_html(demo_before)
    assert "DEMO / SYNTHETIC DATA" in html
    assert "not</b> a full CIS compliance score" in html
    assert html.count("<script") == 0


def test_html_lab_data_no_demo_label(demo_before):
    demo_before["data_origin"] = "lab"
    assert "DEMO / SYNTHETIC DATA" not in run_to_html(demo_before)


def test_comparison_csv(demo_comparison, demo_before, demo_after):
    text = comparison_to_csv(demo_comparison, demo_before, demo_after)
    assert "comparable" in text
    assert "NET-01-SSH-ROOT" in text
    assert "remediated" in text


def test_report_preserves_partial_findings_and_provenance(demo_after):
    report = run_to_html(demo_after)
    partial = next(r for r in demo_after["results"] if r["partial_scan"])
    assert "Partial scan" in report and partial["confirmed_violations"][0] in report
    assert "non-scored" in report and "pending official PDF" in report
    rows = list(csv.DictReader(io.StringIO(run_to_csv(demo_after))))
    assert all(r["data_origin"] == "synthetic" and r["run_id"] == demo_after["run_id"] for r in rows)


def test_inert_report_content(demo_before):
    demo_before["results"][0]["reason"] = '<script>"unsafe"</script>'
    html = run_to_html(demo_before)
    assert "<script>" not in html and "&lt;script&gt;" in html
    for value in ["  =1", "\ufeff @x", "\r+1", "\n-1", "＝1"]:
        assert csv_safe(value).startswith("'")


def test_comparison_context(demo_before, demo_after, demo_comparison):
    text = comparison_to_csv(demo_comparison, demo_before, demo_after)
    for part in ("synthetic", "denominator", "Matched pass rate", "Change (pp)", "Applicable",
                 demo_before["started_utc"], demo_after["finished_utc"], "Visibility gains",
                 "Report Generated", "Asia/Ho_Chi_Minh"):
        assert part in text


def test_exports_preserve_historical_timestamps_and_distinguish_origin(demo_before, demo_after, demo_comparison):
    demo_before["started_utc"] = "2025-03-14T17:30:00Z"
    demo_before["finished_utc"] = "2025-03-14T17:45:00Z"

    html_synth = run_to_html(demo_before)
    assert "2025-03-15 00:30:00 +07 (2025-03-14 17:30:00 UTC)" in html_synth
    assert "2025-03-15 00:45:00 +07 (2025-03-14 17:45:00 UTC)" in html_synth
    assert "Synthetic fixture timestamp" in html_synth
    assert "Report Generated:" in html_synth

    csv_rows = list(csv.DictReader(io.StringIO(run_to_csv(demo_before))))
    assert csv_rows[0]["started_utc"] == "2025-03-14T17:30:00Z"
    assert csv_rows[0]["started_local"] == "2025-03-15 00:30:00 +07"
    assert csv_rows[0]["finished_local"] == "2025-03-15 00:45:00 +07"
    assert csv_rows[0]["display_timezone"] == "Asia/Ho_Chi_Minh"
    assert "+07" in csv_rows[0]["report_generated"]

    comp_csv = comparison_to_csv(demo_comparison, demo_before, demo_after)
    assert "2025-03-15 00:30:00 +07" in comp_csv
    assert "Report Generated" in comp_csv

    demo_before["data_origin"] = "lab"
    html_lab = run_to_html(demo_before)
    assert "Lab assessment timestamp" in html_lab
