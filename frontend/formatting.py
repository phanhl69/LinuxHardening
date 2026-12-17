"""Pure display-formatting helpers (no Streamlit imports, fully testable)."""
from html import escape
from math import isfinite
from typing import Any

CIS_URL = "https://www.cisecurity.org/benchmark/ubuntu_linux"
TENABLE_URL = "https://www.tenable.com/audits/CIS_Ubuntu_Linux_22.04_LTS_v3.0.0_L1_Server"

VERIFICATION_LABELS = {
    "tenable_v3.0.0_verified_pdf_pending": "PDF pending",
    "official_pdf_verified": "PDF verified",
}

DOMAIN_LABELS = {
    "network": "Network",
    "access_control": "Access Control",
    "filesystem_kernel": "Filesystem & Kernel",
    "logging_auditing": "Logging & Integrity",
}

DOMAIN_ORDER = list(DOMAIN_LABELS)

STATUS_ICONS = {
    "PASS": "✓",
    "FAIL": "×",
    "ERROR": "!",
    "MANUAL": "?",
    "N/A": "–",
}

STATUS_ORDER = list(STATUS_ICONS)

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


def _finite(value):
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if isfinite(number) else None


def fmt_pct(value: Any) -> str:
    number = _finite(value)
    return "Not evaluated" if number is None else f"{number:.1f}%"


def fmt_pp(value: Any) -> str:
    number = _finite(value)
    if number is None:
        return "Not evaluated"
    sign = "+" if number > 0 else ""
    return f"{sign}{number:.1f} pp"


def fmt_utc(ts: Any) -> str:
    """Human-readable UTC timestamp, safe for missing values."""
    if not isinstance(ts, str) or not ts:
        return "unavailable"
    return ts.replace("T", " ").removesuffix("+00:00").rstrip("Z") + " UTC"


def safe_text(value: Any) -> str:
    """Escape untrusted text for HTML embedding (reports/exports)."""
    return "" if value is None else escape(str(value))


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
