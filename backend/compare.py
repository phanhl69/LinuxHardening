"""Pure before/after comparison of two validated snapshots (shared with the frontend)."""
from . import SCHEMA_VERSION
from .models import ERROR, FAIL, MANUAL, NA, PASS
from .snapshot import parse_utc

IDENTITY_FIELDS = ("benchmark_id", "benchmark_version", "profile", "rule_set_hash", "host_fingerprint",
                   "data_origin")
WARNING_FIELDS = ("tool_version", "os_release", "kernel_release", "environment_type", "init_system",
                  "execution_euid_is_root")
CLASSES = ("remediated", "regression", "visibility_gain", "visibility_loss", "scope_shift", "other", "unchanged")
BINARY = (PASS, FAIL)


def classify(before, after):
    if before == after:
        return "unchanged"
    if (before, after) == (FAIL, PASS):
        return "remediated"
    if (before, after) == (PASS, FAIL):
        return "regression"
    if before in (ERROR, MANUAL) and after == PASS:
        return "visibility_gain"
    if before in BINARY and after in (ERROR, MANUAL):
        return "visibility_loss"
    if NA in (before, after):
        return "scope_shift"
    return "other"


def _delta(before, after):
    return None if before is None or after is None else after - before


def _denominators(summary):
    counts = summary["counts"]
    return counts[PASS] + counts[FAIL], summary["total"], summary["total"] - counts[NA]


def compare_runs(before, after):
    """Compare by check_id. Incomparable pairs get reasons and no numbers."""
    b_sum, a_sum = before["scoring_summary"], after["scoring_summary"]
    reasons = [f"{field} differs" for field in IDENTITY_FIELDS if before[field] != after[field]]
    if before["run_id"] == after["run_id"]:
        reasons.append("both snapshots are the same run")
    if not (parse_utc(before["finished_utc"]) <= parse_utc(after["started_utc"])
            and parse_utc(before["started_utc"]) < parse_utc(after["started_utc"])):
        reasons.append("run timestamps are reversed or overlap")
    result = {
        "schema_version": SCHEMA_VERSION,
        "before_run_id": before["run_id"],
        "after_run_id": after["run_id"],
        "comparable": "no",
        "reasons": reasons,
        "warnings": [],
        "before_summary": b_sum,
        "after_summary": a_sum,
        "delta_pass_rate_pp": None,
        "delta_binary_coverage_pp": None,
        "delta_applicable_coverage_pp": None,
        "matched_set": {"check_ids": [], "count": 0, "before_pass_rate": None, "after_pass_rate": None,
                        "delta_pp": None},
        "transitions": [],
        "transition_counts": {name: 0 for name in CLASSES},
    }
    if reasons:
        return result

    warnings = [f"{field} differs: {before[field]} -> {after[field]}"
                for field in WARNING_FIELDS if before[field] != after[field]]
    if _denominators(b_sum) != _denominators(a_sum):
        warnings.append("The denominator changed. Compare the matched set before interpreting the pass rate.")
    if any(b_sum[key] != a_sum[key] for key in ("binary_coverage", "applicable_coverage")):
        warnings.append("Coverage changed between runs.")
    after_rows = {row["check_id"]: row for row in after["results"]}
    transitions, matched = [], []
    for row in before["results"]:
        other = after_rows[row["check_id"]]
        label = classify(row["status"], other["status"])
        transitions.append({"check_id": row["check_id"], "cis_id": row["cis_id"], "domain": row["domain"],
                            "before_status": row["status"], "after_status": other["status"],
                            "classification": label})
        result["transition_counts"][label] += 1
        if row["status"] in BINARY and other["status"] in BINARY:
            matched.append(row["check_id"])

    def matched_rate(rows):
        return 100 * sum(rows[key]["status"] == PASS for key in matched) / len(matched) if matched else None

    before_rows = {row["check_id"]: row for row in before["results"]}
    rate_before, rate_after = matched_rate(before_rows), matched_rate(after_rows)
    result.update(
        comparable="partial_with_warning" if warnings else "yes",
        warnings=warnings,
        delta_pass_rate_pp=_delta(b_sum["pass_rate"], a_sum["pass_rate"]),
        delta_binary_coverage_pp=_delta(b_sum["binary_coverage"], a_sum["binary_coverage"]),
        delta_applicable_coverage_pp=_delta(b_sum["applicable_coverage"], a_sum["applicable_coverage"]),
        matched_set={"check_ids": matched, "count": len(matched), "before_pass_rate": rate_before,
                     "after_pass_rate": rate_after, "delta_pp": _delta(rate_before, rate_after)},
        transitions=transitions,
    )
    return result
