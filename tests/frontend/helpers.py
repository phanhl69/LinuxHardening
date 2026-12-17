"""Test helpers: mutation and summary revalidation."""
import copy


def mutate(base: dict, **overrides) -> dict:
    """Deep-copy a run and apply overrides (supports 'scoring_summary.x' keys)."""
    data = copy.deepcopy(base)
    for key, value in overrides.items():
        parts = key.split(".", 1)
        if len(parts) == 2:
            data[parts[0]][parts[1]] = value
        else:
            data[key] = value
    return data


def revalidate_summary(data: dict) -> dict:
    """Recompute scoring_summary from results so mutated runs stay consistent."""
    from data_loader import VALID_STATUSES
    results = data["results"]
    counts = {s: sum(1 for r in results if r["status"] == s) for s in VALID_STATUSES}
    n = len(results)
    d = counts["PASS"] + counts["FAIL"]
    a = counts["N/A"]
    domains = {}
    for dom in ("network", "access_control", "filesystem_kernel", "logging_auditing"):
        st = [r["status"] for r in results if r["domain"] == dom]
        dd = st.count("PASS") + st.count("FAIL")
        domains[dom] = {
            "total": len(st),
            "counts": {s: st.count(s) for s in VALID_STATUSES},
            "pass_rate": round(100.0 * st.count("PASS") / dd, 10) if dd > 0 else None,
            "binary_coverage": round(100.0 * dd / len(st), 10) if st else None,
            "applicable_coverage": (
                round(100.0 * dd / (len(st) - st.count("N/A")), 10)
                if len(st) - st.count("N/A") > 0 else None
            ),
        }
    data["scoring_summary"] = {
        "total": n, "counts": counts,
        "pass_rate": round(100.0 * counts["PASS"] / d, 10) if d > 0 else None,
        "binary_coverage": round(100.0 * d / n, 10) if n > 0 else None,
        "applicable_coverage": round(100.0 * d / (n - a), 10) if n - a > 0 else None,
        "domains": domains,
        "partial_scan_error_count": sum(1 for r in results if r["status"] == "ERROR" and r["partial_scan"]),
        "confirmed_violations_on_error_count": sum(
            1 for r in results if r["status"] == "ERROR" and r["confirmed_violations"]),
        "supplemental_findings_count": sum(len(r["supplemental_findings"]) for r in results),
    }
    return data
