"""Cross-check a supplied comparison. Never generate a comparison from runs."""
from collections import Counter
from uuid import UUID

from data_loader import _keys, metric, require, utc, validate_comparison, validate_summary

BINARY_STATUSES = ("PASS", "FAIL")
IDENTITY_FIELDS = ("benchmark_id", "benchmark_version", "profile", "rule_set_hash",
                   "host_fingerprint", "data_origin")
WARNING_FIELDS = ("tool_version", "os_release", "kernel_release", "environment_type",
                  "init_system", "execution_euid_is_root")


def denominators(summary):
    counts = summary["counts"]
    n = summary["total"]
    return counts["PASS"] + counts["FAIL"], n, n - counts["N/A"]


def check_pair(before, after):
    for field in IDENTITY_FIELDS:
        require(before[field] == after[field], f"Cannot compare runs with different {field}.")
    require(UUID(before["run_id"]) != UUID(after["run_id"]), "Select two different runs.")
    require(utc(before["finished_utc"]) <= utc(after["started_utc"])
            and utc(before["started_utc"]) < utc(after["started_utc"]),
            "Run timestamps are reversed or overlap.")
    warnings = [f"{k} differs · {before[k]} → {after[k]}"
                for k in WARNING_FIELDS if before[k] != after[k]]
    b, a = (run["scoring_summary"] for run in (before, after))
    if denominators(b) != denominators(a):
        warnings.append("The denominator changed. Compare the matched set before interpreting the pass rate.")
    if any(b[key] != a[key] for key in ("binary_coverage", "applicable_coverage")):
        warnings.append("Coverage changed between runs.")
    return warnings


def classify_transition(before, after):
    """Expected label for validation only."""
    if before == after:
        return "unchanged"
    if (before, after) == ("FAIL", "PASS"):
        return "remediated"
    if (before, after) == ("PASS", "FAIL"):
        return "regression"
    if before in ("ERROR", "MANUAL") and after == "PASS":
        return "visibility_gain"
    if before in BINARY_STATUSES and after in ("ERROR", "MANUAL"):
        return "visibility_loss"
    if "N/A" in (before, after):
        return "scope_shift"
    return "other"


def _difference(b, a):
    return None if b is None or a is None else a - b


def verify_comparison(before, after, data):
    """Bind every displayed number and transition to both validated snapshots."""
    warnings = check_pair(before, after)
    validate_comparison(data)
    for phase, run in (("before", before), ("after", after)):
        require(data[phase + "_run_id"] == run["run_id"], "Comparison references another run.")
    require(data["comparable"] != "no", " • ".join(["Backend marked this pair incomparable.", *data["reasons"]]))
    require(not data["reasons"], "Conflicting comparison reasons.")
    for phase, run in (("before", before), ("after", after)):
        summary = data[phase + "_summary"]
        require(summary == run["scoring_summary"], "Comparison summary conflicts with snapshot.")
        # JSON boolean equality with 0 or 1 must not bypass validation.
        validate_summary(summary, run["results"])
    for key in ("pass_rate", "binary_coverage", "applicable_coverage"):
        expected = _difference(data["before_summary"][key], data["after_summary"][key])
        metric(data["delta_" + key + "_pp"], expected, key + " delta")

    left, right = ({r["check_id"]: r for r in run["results"]} for run in (before, after))
    pending = set(left)
    matched = set()
    counts = Counter()
    for t in data["transitions"]:
        _keys(t, "check_id cis_id domain before_status after_status classification", "transition")
        key = t["check_id"]
        require(isinstance(key, str) and key in pending and key in right, "Invalid transition check_id.")
        pending.remove(key)
        b, a = left[key]["status"], right[key]["status"]
        require(t["before_status"] == b and t["after_status"] == a
                and t["domain"] == left[key]["domain"] and t["cis_id"] == left[key]["cis_id"]
                and t["classification"] == classify_transition(b, a), "Incorrect transition or classification.")
        counts[t["classification"]] += 1
        if b in BINARY_STATUSES and a in BINARY_STATUSES:
            matched.add(key)
    require(not pending and Counter(data["transition_counts"]) == counts, "Inconsistent transition counts.")
    ms = data["matched_set"]
    _keys(ms, "count check_ids before_pass_rate after_pass_rate delta_pp", "matched_set")
    ids = ms["check_ids"]
    require(isinstance(ids, list) and all(isinstance(k, str) for k in ids)
            and type(ms["count"]) is int and ms["count"] == len(ids) == len(matched)
            and set(ids) == matched, "Incorrect matched set.")
    for name, rows in (("before_pass_rate", left), ("after_pass_rate", right)):
        passes = sum(rows[k]["status"] == "PASS" for k in matched)
        metric(ms[name], 100 * passes / len(matched) if matched else None, name)
    metric(ms["delta_pp"], _difference(ms["before_pass_rate"], ms["after_pass_rate"]), "matched delta")
    return warnings + data["warnings"]
