"""Subset scoring. Not a CIS compliance score, risk score or Lynis Hardening Index."""
from .models import DOMAINS, ERROR, FAIL, NA, PASS, STATUSES


def _metrics(results):
    counts = {status: sum(r["status"] == status for r in results) for status in STATUSES}
    total = len(results)
    binary = counts[PASS] + counts[FAIL]
    applicable = total - counts[NA]
    return {
        "total": total,
        "counts": counts,
        "pass_rate": 100 * counts[PASS] / binary if binary else None,
        "binary_coverage": 100 * binary / total if total else None,
        "applicable_coverage": 100 * binary / applicable if applicable else None,
    }


def summarize(results):
    errors = [r for r in results if r["status"] == ERROR]
    return {
        **_metrics(results),
        "domains": {domain: _metrics([r for r in results if r["domain"] == domain]) for domain in DOMAINS},
        "partial_scan_error_count": sum(r["partial_scan"] for r in errors),
        "confirmed_violations_on_error_count": sum(bool(r["confirmed_violations"]) for r in errors),
        "supplemental_findings_count": sum(len(r["supplemental_findings"]) for r in results),
    }
