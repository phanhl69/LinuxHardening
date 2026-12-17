"""Pure display-formatting helpers (no Streamlit imports, fully testable)."""
from __future__ import annotations

from html import escape
from typing import Any

STATUS_ORDER = ["PASS", "FAIL", "ERROR", "MANUAL", "N/A"]

DOMAIN_LABELS = {
    "network": "Network",
    "access_control": "Access Control",
    "filesystem_kernel": "Filesystem & Kernel",
    "logging_auditing": "Logging & Integrity",
}

DOMAIN_ORDER = ["network", "access_control", "filesystem_kernel", "logging_auditing"]

STATUS_ICONS = {
    "PASS": "✓",
    "FAIL": "×",
    "ERROR": "!",
    "MANUAL": "?",
    "N/A": "–",
}

STATUS_COLORS = {
    "PASS": "#08786C",   # green
    "FAIL": "#C23B52",   # red
    "ERROR": "#AB5908",  # orange
    "MANUAL": "#6751AE", # purple
    "N/A": "#59697F",    # blue-grey (neutral)
}

STATUS_EXPLANATIONS = {
    "PASS": "Sufficient evidence that all applicable audit conditions are met.",
    "FAIL": "Sufficient evidence of at least one confirmed violation of the audit condition.",
    "ERROR": "Collection, access or parse failure. The check could not be evaluated.",
    "MANUAL": "Unresolved policy question or materially unverified audit criteria. Needs human review.",
    "N/A": "Genuinely not applicable to this host, with a documented reason.",
}

TRANSITION_CLASS_LABELS = {
    "remediated": "Remediated (FAIL→PASS, confirmed)",
    "regression": "Regression (PASS→FAIL)",
    "visibility_gain": "Visibility / adjudication gain (ERROR or MANUAL → PASS)",
    "visibility_loss": "Visibility loss (binary → ERROR or MANUAL)",
    "scope_shift": "Scope / applicability shift (N/A involved)",
    "other": "Other transition",
    "unchanged": "Unchanged",
}


def fmt_pct(value: Any, digits: int = 1) -> str:
    """Format a 0-100 percentage; 'Not evaluated' for None/NaN."""
    if value is None:
        return "Not evaluated"
    try:
        v = float(value)
    except (TypeError, ValueError):
        return "Not evaluated"
    if v != v or v in (float("inf"), float("-inf")):
        return "Not evaluated"
    return f"{v:.{digits}f}%"


def fmt_pp(value: Any, digits: int = 1) -> str:
    """Format a percentage-point delta with explicit sign and unit."""
    if value is None:
        return "Not evaluated"
    try:
        v = float(value)
    except (TypeError, ValueError):
        return "Not evaluated"
    if v != v or abs(v) == float("inf"):
        return "Not evaluated"
    sign = "+" if v > 0 else ""
    return f"{sign}{v:.{digits}f} pp"


def fmt_utc(ts: Any) -> str:
    """Human-readable UTC timestamp, safe for missing values."""
    if not isinstance(ts, str) or not ts:
        return "unavailable"
    return ts.replace("T", " ").removesuffix("+00:00").rstrip("Z") + " UTC"


def safe_text(value: Any) -> str:
    """Escape untrusted text for HTML embedding (reports/exports)."""
    if value is None:
        return ""
    return escape(str(value))


def status_label(status: Any) -> str:
    """Icon + text label, so state is distinguishable without colour."""
    s = str(status) if status else "?"
    icon = STATUS_ICONS.get(s, "•")
    return f"{icon} {s}"


def evidence_line(ev: dict) -> str:
    """Plain text only. Use st.text to prevent Markdown interpretation."""
    return f"{ev['source']}   ·   {ev['value']}   ·   {fmt_utc(ev['collected_utc'])}"


def verification_note(run):
    pending = sum(r["verification_status"].endswith("_pending") for r in run["results"])
    return f"{pending} of {len(run['results'])} checks pending official PDF review. Verification labels come from the snapshot."
