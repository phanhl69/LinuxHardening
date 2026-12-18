"""Independent expected summaries for test-only scenarios."""
from collections import Counter

from data_loader import CATALOG, DEMO, ROOT
from formatting import DOMAIN_ORDER, STATUS_ORDER

FIXTURES = ROOT / "fixtures" if CATALOG.exists() else DEMO
APP = ROOT / "frontend" / "app.py"


def _summary(rows):
    statuses = Counter(r["status"] for r in rows)
    n = len(rows)
    binary = statuses["PASS"] + statuses["FAIL"]
    applicable = n - statuses["N/A"]
    return {
        "total": n,
        "counts": {s: statuses[s] for s in STATUS_ORDER},
        "pass_rate": 100 * statuses["PASS"] / binary if binary else None,
        "binary_coverage": 100 * binary / n if n else None,
        "applicable_coverage": 100 * binary / applicable if applicable else None,
    }


def revalidate_summary(data):
    rows = data["results"]
    errors = [r for r in rows if r["status"] == "ERROR"]
    data["scoring_summary"] = {
        **_summary(rows),
        "domains": {d: _summary([r for r in rows if r["domain"] == d]) for d in DOMAIN_ORDER},
        "partial_scan_error_count": sum(r["partial_scan"] for r in errors),
        "confirmed_violations_on_error_count": sum(bool(r["confirmed_violations"]) for r in errors),
        "supplemental_findings_count": sum(len(r["supplemental_findings"]) for r in rows),
    }
    return data
