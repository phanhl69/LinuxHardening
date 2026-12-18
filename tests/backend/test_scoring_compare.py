import copy
import math

import pytest
from backend.compare import classify, compare_runs
from backend.demo import build
from backend.scoring import summarize

DOMAINS = ["network", "access_control", "filesystem_kernel", "logging_auditing"]


def rows(**counts):
    statuses = [status.replace("NA", "N/A") for status, n in counts.items() for _ in range(n)]
    return [{"status": s, "domain": DOMAINS[i % 4], "partial_scan": False, "confirmed_violations": [],
             "supplemental_findings": []} for i, s in enumerate(statuses)]


def test_scenario_a():
    s = summarize(rows(PASS=12, FAIL=4, ERROR=2, MANUAL=1, NA=1))
    assert s["pass_rate"] == 75.0 and s["binary_coverage"] == 80.0
    assert math.isclose(s["applicable_coverage"], 84.21052631578948)


def test_same_pass_rate_lower_coverage():
    s = summarize(rows(PASS=6, FAIL=2, ERROR=9, MANUAL=2, NA=1))
    assert s["pass_rate"] == 75.0 and s["binary_coverage"] == 40.0
    assert math.isclose(s["applicable_coverage"], 42.10526315789474)


def test_zero_denominators():
    assert summarize(rows(ERROR=20))["pass_rate"] is None
    assert summarize(rows(ERROR=20))["binary_coverage"] == 0.0
    all_na = summarize(rows(NA=20))
    assert all_na["applicable_coverage"] is None and all_na["pass_rate"] is None


def test_error_counters():
    data = rows(PASS=19, ERROR=1)
    data[-1].update(partial_scan=True, confirmed_violations=["x"], supplemental_findings=["a", "b"])
    s = summarize(data)
    assert (s["partial_scan_error_count"], s["confirmed_violations_on_error_count"],
            s["supplemental_findings_count"]) == (1, 1, 2)


@pytest.mark.parametrize("before,after,label", [
    ("FAIL", "PASS", "remediated"), ("PASS", "FAIL", "regression"), ("ERROR", "PASS", "visibility_gain"),
    ("MANUAL", "PASS", "visibility_gain"), ("PASS", "ERROR", "visibility_loss"), ("FAIL", "MANUAL", "visibility_loss"),
    ("N/A", "PASS", "scope_shift"), ("FAIL", "N/A", "scope_shift"), ("ERROR", "FAIL", "other"),
    ("MANUAL", "FAIL", "other"), ("PASS", "PASS", "unchanged"), ("N/A", "N/A", "unchanged"),
])
def test_classify(before, after, label):
    assert classify(before, after) == label


@pytest.fixture(scope="module")
def pair(catalog):
    before, after, _ = build(catalog)
    return before, after


def test_demo_comparison(pair):
    before, after = pair
    result = compare_runs(before, after)
    assert result["comparable"] == "partial_with_warning"
    assert any("denominator" in w for w in result["warnings"])
    counts = result["transition_counts"]
    assert sum(counts.values()) == 20 and counts["remediated"] == 6 and counts["regression"] == 1
    assert counts["visibility_gain"] == 5 and counts["visibility_loss"] == 1
    matched = result["matched_set"]
    binary = {r["check_id"] for r in before["results"] if r["status"] in ("PASS", "FAIL")} & \
             {r["check_id"] for r in after["results"] if r["status"] in ("PASS", "FAIL")}
    assert set(matched["check_ids"]) == binary and matched["count"] == len(binary)
    assert math.isclose(result["delta_pass_rate_pp"], after["scoring_summary"]["pass_rate"] -
                        before["scoring_summary"]["pass_rate"])


def test_compare_uses_check_id_not_position(pair):
    before, after = pair
    shuffled = copy.deepcopy(after)
    shuffled["results"].reverse()
    assert compare_runs(before, shuffled)["transitions"] == compare_runs(before, after)["transitions"]


@pytest.mark.parametrize("field,value", [
    ("host_fingerprint", "other-vm"), ("rule_set_hash", "a" * 64), ("data_origin", "lab"),
    ("benchmark_version", "2.0.0"), ("profile", "L2_Server"),
])
def test_incomparable_pairs_have_no_numbers(pair, field, value):
    before, after = pair
    changed = dict(after, **{field: value})
    result = compare_runs(before, changed)
    assert result["comparable"] == "no" and result["reasons"]
    assert result["delta_pass_rate_pp"] is None and result["transitions"] == []


def test_reversed_or_overlapping_timestamps(pair):
    before, after = pair
    assert compare_runs(after, before)["comparable"] == "no"
    overlap = dict(before, finished_utc="2026-12-17T11:30:00Z")
    assert compare_runs(overlap, after)["comparable"] == "no"


def test_privilege_change_is_warning(pair):
    before, after = pair
    result = compare_runs(before, dict(after, execution_euid_is_root=False))
    assert result["comparable"] == "partial_with_warning"
    assert any(w.startswith("execution_euid_is_root differs") for w in result["warnings"])
