"""Pure display-formatting helpers (no Streamlit imports, fully testable)."""
from datetime import datetime, timedelta, timezone
from html import escape
import os
from math import isfinite
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULT_TIMEZONE = "Asia/Ho_Chi_Minh"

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


def resolve_timezone(tz_name: str | None = None) -> ZoneInfo:
    """Resolve explicit or configured CLSA_TIMEZONE, falling back to Asia/Ho_Chi_Minh."""
    candidate = (tz_name or os.environ.get("CLSA_TIMEZONE", "")).strip() or DEFAULT_TIMEZONE
    try:
        return ZoneInfo(candidate)
    except (ZoneInfoNotFoundError, ValueError, KeyError):
        return ZoneInfo(DEFAULT_TIMEZONE)


def display_timezone_name(tz_name: str | None = None) -> str:
    """Canonical IANA name for the active display timezone."""
    return resolve_timezone(tz_name).key


def _parse_utc(ts: Any) -> datetime | None:
    if not isinstance(ts, str):
        return None
    text = ts.strip()
    if not text or ":" not in text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _tz_label(local_dt: datetime) -> str:
    name = local_dt.tzname()
    if name:
        return name
    offset = local_dt.utcoffset() or timedelta(0)
    total_minutes = int(offset.total_seconds() // 60)
    if total_minutes == 0:
        return "UTC"
    sign = "+" if total_minutes >= 0 else "-"
    hours, mins = divmod(abs(total_minutes), 60)
    return f"{sign}{hours:02d}:{mins:02d}"


def fmt_utc(ts: Any) -> str:
    """Human-readable UTC timestamp, safe for missing values."""
    if not isinstance(ts, str) or not ts:
        return "unavailable"
    return ts.replace("T", " ").removesuffix("+00:00").rstrip("Z") + " UTC"


def fmt_local(ts: Any, tz_name: str | None = None) -> str:
    """Convert an ISO-8601 UTC timestamp to the configured local timezone (default UTC+7)."""
    utc_dt = _parse_utc(ts)
    if utc_dt is None:
        return "unavailable"
    local_dt = utc_dt.astimezone(resolve_timezone(tz_name))
    return f"{local_dt:%Y-%m-%d %H:%M:%S} {_tz_label(local_dt)}"


def fmt_timestamp(ts: Any, tz_name: str | None = None) -> str:
    """Format timestamp in local timezone alongside UTC (e.g., across midnight rollover)."""
    utc_dt = _parse_utc(ts)
    if utc_dt is None:
        return "unavailable"
    local_dt = utc_dt.astimezone(resolve_timezone(tz_name))
    local_str = f"{local_dt:%Y-%m-%d %H:%M:%S} {_tz_label(local_dt)}"
    utc_str = f"{utc_dt:%Y-%m-%d %H:%M:%S} UTC"
    if local_dt.utcoffset() == timedelta(0) and (local_dt.tzname() or "").upper() == "UTC":
        return utc_str
    return f"{local_str} ({utc_str})"


def report_generated_timestamp(tz_name: str | None = None) -> str:
    """Current wall-clock report generation timestamp in local timezone + UTC."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return fmt_timestamp(now_utc, tz_name=tz_name)


def safe_text(value: Any) -> str:
    """Escape untrusted text for HTML embedding (reports/exports)."""
    return "" if value is None else escape(str(value))


def status_label(status: Any) -> str:
    """Icon + text label, so state is distinguishable without colour."""
    s = str(status) if status else "?"
    icon = STATUS_ICONS.get(s, "•")
    return f"{icon} {s}"


def evidence_line(ev: dict, tz_name: str | None = None) -> str:
    """Plain text only. Use st.text to prevent Markdown interpretation."""
    return f"{ev['source']}   ·   {ev['value']}   ·   {fmt_timestamp(ev['collected_utc'], tz_name=tz_name)}"


def verification_note(run):
    pending = sum(r["verification_status"].endswith("_pending") for r in run["results"])
    return f"{pending} of {len(run['results'])} checks pending official PDF review. Verification labels come from the snapshot."
