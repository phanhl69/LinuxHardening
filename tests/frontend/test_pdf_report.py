"""Automated tests for A4 PDF assessment and comparison reports."""
import subprocess
from copy import deepcopy

import pytest

from data_loader import ValidationError, catalog
from helpers import revalidate_summary
from pdf_report import comparison_to_pdf, run_to_pdf


def _extract_text(pdf_bytes: bytes, tmp_path, name: str = "report.pdf") -> str:
    pdf_path = tmp_path / name
    pdf_path.write_bytes(pdf_bytes)
    proc = subprocess.run(
        ["pdftotext", str(pdf_path), "-"],
        capture_output=True, text=True, check=True,
    )
    return proc.stdout


def _pdf_info(pdf_bytes: bytes, tmp_path, name: str = "report.pdf") -> str:
    pdf_path = tmp_path / name
    pdf_path.write_bytes(pdf_bytes)
    proc = subprocess.run(
        ["pdfinfo", str(pdf_path)],
        capture_output=True, text=True, check=True,
    )
    return proc.stdout


def test_single_assessment_pdf_structure_and_a4(demo_before, tmp_path):
    rules = catalog().rules
    pdf = run_to_pdf(demo_before, rules)
    assert pdf.startswith(b"%PDF-1.")
    assert b"%%EOF" in pdf[-128:]

    info = _pdf_info(pdf, tmp_path, "single.pdf")
    assert "A4" in info

    text = _extract_text(pdf, tmp_path, "single.pdf")
    for expected in (
        "Linux System Hardening Assessment Report",
        "CIS Linux Security Auditor (CLSA)",
        "Single Assessment",
        "DEMONSTRATION / SYNTHETIC DATA",
        "1. Executive Summary",
        "2. Assessment Scope and Methodology",
        "3. Assessment Results",
        "4. Detailed Findings",
        "5. Recommendations",
        "6. Conclusion",
        "7. References",
        "Network Security",
        "Access Control",
        "Filesystem and Kernel Security",
        "Logging and Auditing",
        "pending official PDF review",
        "Not full CIS compliance",
    ):
        assert expected in text
    assert "Before/After Comparison" not in text
    # Security rationale from catalog should appear for failing checks.
    assert rules["NET-01-SSH-ROOT"]["security_rationale"][:40] in text


def test_single_assessment_lab_origin_omits_synthetic_banner(demo_before, tmp_path):
    lab = deepcopy(demo_before)
    lab["data_origin"] = "lab"
    lab["tool_version"] = "clsa-backend 0.1.0"
    pdf = run_to_pdf(lab)
    text = _extract_text(pdf, tmp_path, "lab_single.pdf")
    assert "DEMONSTRATION / SYNTHETIC DATA" not in text
    assert "Lab Assessment" in text


def test_comparison_pdf_contains_comparison_section_and_warnings(demo_before, demo_after, demo_comparison, tmp_path):
    rules = catalog().rules
    pdf = comparison_to_pdf(demo_before, demo_after, demo_comparison, rules)
    assert pdf.startswith(b"%PDF-1.")
    text = _extract_text(pdf, tmp_path, "compare.pdf")
    for expected in (
        "Before/After Comparison",
        "5. Before/After Comparison",
        "Comparison Warnings:",
        "The denominator changed.",
        "Successfully Remediated Checks",
        "Regressions",
        "Matched-set pass rate",
        "8. References",
    ):
        assert expected in text


def test_incomplete_results_and_all_na_pdf(demo_before, tmp_path):
    partial_run = deepcopy(demo_before)
    partial_run["results"] = partial_run["results"][:3]
    for row in partial_run["results"]:
        row.update(status="N/A", na_reason="Outside container scope", error_detail=None,
                   saved_evidence=[], runtime_evidence=[], confirmed_violations=[])
    partial_run["scoring_summary"] = revalidate_summary({
        **partial_run,
        "results": demo_before["results"],  # compute valid summary structure
    })["scoring_summary"]
    partial_run["scoring_summary"]["pass_rate"] = None
    pdf = run_to_pdf(partial_run)
    text = _extract_text(pdf, tmp_path, "incomplete.pdf")
    assert "Not evaluated" in text
    assert "No failed or unresolved" in text


def test_long_evidence_and_xml_characters_do_not_break_layout(demo_after, tmp_path):
    run = deepcopy(demo_after)
    long_token = "A" * 280
    long_sentence = " ".join(["Long evidence segment <unsafe> & \"quoted\""] * 30)
    target = next(r for r in run["results"] if r["status"] == "FAIL")
    target["reason"] = f"Failure with <tag> & special chars: {long_sentence}"
    target["runtime_evidence"] = [{
        "source": "long_source",
        "value": f"{long_token} {long_sentence}",
        "collected_utc": run["finished_utc"],
    }]
    target["confirmed_violations"] = [f"Violation {i}: {long_sentence}" for i in range(6)]
    pdf = run_to_pdf(run, catalog().rules)
    text = _extract_text(pdf, tmp_path, "long.pdf")
    assert "A" * 40 in text
    assert "<tag>" in text
    assert "Partial scan" in " ".join(text.split())


def test_missing_optional_fields_handled_gracefully(demo_before, tmp_path):
    run = deepcopy(demo_before)
    for row in run["results"]:
        row["na_reason"] = None
        row["error_detail"] = None
        row["limitation"] = None
        row["supplemental_findings"] = []
        row["confirmed_violations"] = []
        row["saved_evidence"] = []
        row["runtime_evidence"] = []
        row["source_refs"] = []
    pdf = run_to_pdf(run, rules=None)
    text = _extract_text(pdf, tmp_path, "minimal.pdf")
    assert "Security rationale not provided in supplied catalog metadata." in text
    assert "None recorded in snapshot." in text


@pytest.mark.parametrize("tamper", [
    lambda b, a, c: c.update(comparable="no", reasons=["Incompatible hosts"]),
    lambda b, a, c: c.update(before_run_id="00000000-0000-0000-0000-000000000000"),
    lambda b, a, c: a.update(host_fingerprint="different-host"),
    lambda b, a, c: c.update(delta_pass_rate_pp=99.0),
])
def test_invalid_comparison_data_rejected(demo_before, demo_after, demo_comparison, tamper):
    b, a, c = deepcopy(demo_before), deepcopy(demo_after), deepcopy(demo_comparison)
    tamper(b, a, c)
    with pytest.raises(ValidationError):
        comparison_to_pdf(b, a, c)


def test_non_dict_comparison_rejected(demo_before, demo_after):
    with pytest.raises(ValidationError):
        comparison_to_pdf(demo_before, demo_after, "not-a-dict")


def test_pdf_timezone_historical_preservation_and_origin_labels(demo_before, tmp_path):
    historical = deepcopy(demo_before)
    historical["started_utc"] = "2025-03-14T17:00:00Z"
    historical["finished_utc"] = "2025-03-14T17:15:00Z"
    for row in historical["results"]:
        for bucket in ("saved_evidence", "runtime_evidence"):
            for item in row[bucket]:
                item["collected_utc"] = "2025-03-14T17:10:00Z"

    synth_text = _extract_text(run_to_pdf(historical, catalog().rules), tmp_path, "hist_synth.pdf")
    assert "2025-03-15 00:15:00 +07 (2025-03-14 17:15:00 UTC)" in synth_text
    assert "Synthetic fixture timestamp" in synth_text
    assert "Report Generated" in synth_text
    assert "Asia/Ho_Chi_Minh" in synth_text
    assert "2025-03-15 00:10:00 +07 (2025-03-14 17:10:00 UTC)" in synth_text

    historical["data_origin"] = "lab"
    lab_text = _extract_text(run_to_pdf(historical, catalog().rules), tmp_path, "hist_lab.pdf")
    assert "Lab assessment timestamp" in lab_text
    assert "Synthetic fixture timestamp" not in lab_text


def test_pdf_unicode_vietnamese_rendering(demo_before, tmp_path):
    run = deepcopy(demo_before)
    target = next(r for r in run["results"] if r["status"] == "FAIL")
    note = "Đánh giá bảo mật hệ thống Linux — Hồ Chí Minh (UTC+7)"
    target["reason"] = note
    text = _extract_text(run_to_pdf(run, catalog().rules), tmp_path, "unicode.pdf")
    assert "Đánh giá bảo mật hệ thống Linux" in text
    assert "Hồ Chí Minh" in text


def test_all_fail_pdf_report(demo_before, tmp_path):
    run = deepcopy(demo_before)
    for row in run["results"]:
        row.update(
            status="FAIL",
            na_reason=None,
            error_detail=None,
            partial_scan=False,
            reason="Control requirement not met in synthetic all-FAIL test.",
            confirmed_violations=[f"{row['check_id']} failed requirement"],
        )
    run = revalidate_summary(run)
    pdf = run_to_pdf(run, catalog().rules)
    assert pdf.startswith(b"%PDF-1.")
    text = _extract_text(pdf, tmp_path, "all_fail.pdf")
    assert "0.0%" in text
    assert "100.0%" in text
    assert "Details for all 20 failed or unresolved check(s)" in text
    assert "0 PASS, 20 FAIL" in text or "20 failed" in text
