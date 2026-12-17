"""Only supplied and independently consistent comparisons may be presented."""
import pytest

from comparison import check_pair, classify_transition, verify_comparison
from data_loader import ValidationError
from report_export import comparison_to_csv


@pytest.mark.parametrize("field,other", [
    ("benchmark_id", "CIS_Other"), ("benchmark_version", "1"), ("profile", "foreign"),
    ("host_fingerprint", "different-host"), ("rule_set_hash", "a" * 64), ("data_origin", "lab")
])
def test_mismatch(demo_before, demo_after, demo_comparison, field, other):
    demo_after[field] = other
    with pytest.raises(ValidationError, match=field):
        verify_comparison(demo_before, demo_after, demo_comparison)
    with pytest.raises(ValidationError):
        comparison_to_csv(demo_comparison, demo_before, demo_after)


def test_denominator_privilege_and_version_warnings(demo_before, demo_after, demo_comparison):
    demo_after.update(execution_euid_is_root=False, tool_version="test", kernel_release="test")
    notes = verify_comparison(demo_before, demo_after, demo_comparison)
    for field in ("execution_euid_is_root", "tool_version", "kernel_release", "denominator", "Coverage"):
        assert any(field in note for note in notes)


def test_timestamps(demo_before, demo_after):
    with pytest.raises(ValidationError, match="reversed"):
        check_pair(demo_after, demo_before)
    demo_before["finished_utc"] = demo_after["finished_utc"].replace("Z", ".2Z")
    with pytest.raises(ValidationError, match="overlap"):
        check_pair(demo_before, demo_after)


@pytest.mark.parametrize("a,b,expected", [
    ("FAIL", "PASS", "remediated"), ("PASS", "FAIL", "regression"),
    ("ERROR", "PASS", "visibility_gain"), ("MANUAL", "PASS", "visibility_gain"),
    ("PASS", "ERROR", "visibility_loss"), ("FAIL", "MANUAL", "visibility_loss"),
    ("N/A", "PASS", "scope_shift"), ("PASS", "N/A", "scope_shift"),
    ("N/A", "N/A", "unchanged"), ("ERROR", "FAIL", "other"),
])
def test_transition_labels(a, b, expected):
    assert classify_transition(a, b) == expected


def test_by_id_and_matched(demo_before, demo_after, demo_comparison):
    demo_after["results"].reverse()
    verify_comparison(demo_before, demo_after, demo_comparison)
    for name in ("remediated", "visibility_gain", "regression", "unchanged"):
        assert demo_comparison["transition_counts"][name] >= 1
    before, after = ({r["check_id"] for r in run["results"] if r["status"] in ("PASS", "FAIL")}
                     for run in (demo_before, demo_after))
    assert set(demo_comparison["matched_set"]["check_ids"]) == before & after


@pytest.mark.parametrize("tamper", [
    lambda c: c.update(before_run_id=c["after_run_id"]),
    lambda c: c.update(comparable="no"),
    lambda c: c.update(delta_pass_rate_pp=0),
    lambda c: c["before_summary"].update(total=1),
    lambda c: c["transition_counts"].update(visibility_gain=20),
    lambda c: c["transitions"].pop(),
    lambda c: c["transitions"][0].update(classification="unknown"),
    lambda c: c["matched_set"]["check_ids"].pop(),
    lambda c: c["matched_set"].update(delta_pp=100),
    lambda c: c["warnings"].append("<script>"),
])
def test_wrong_comparison_blocked(demo_before, demo_after, demo_comparison, tamper):
    tamper(demo_comparison)
    with pytest.raises(ValidationError):
        verify_comparison(demo_before, demo_after, demo_comparison)
