"""Formatting helper tests: null metrics, units, escaping, and timezone conversion."""
from formatting import (
    DEFAULT_TIMEZONE,
    display_timezone_name,
    evidence_line,
    fmt_local,
    fmt_pct,
    fmt_pp,
    fmt_timestamp,
    fmt_utc,
    report_generated_timestamp,
    safe_text,
)


def test_fmt_pct_none():
    assert fmt_pct(None) == "Not evaluated"
    assert fmt_pct(float("nan")) == "Not evaluated"
    assert fmt_pct(float("inf")) == "Not evaluated"


def test_fmt_pct_value():
    assert fmt_pct(55.555) == "55.6%"
    assert fmt_pct(0) == "0.0%"


def test_fmt_pp_none():
    assert fmt_pp(None) == "Not evaluated"


def test_fmt_pp_sign_and_unit():
    assert fmt_pp(12.34) == "+12.3 pp"
    assert fmt_pp(-7.89) == "-7.9 pp"
    assert fmt_pp(0) == "0.0 pp"


def test_safe_text_escapes_html():
    assert "<script>" not in safe_text("<script>alert(1)</script>")
    assert "&lt;script&gt;" in safe_text("<script>alert(1)</script>")


def test_utc_to_asia_ho_chi_minh_and_midnight_rollover(monkeypatch):
    monkeypatch.delenv("CLSA_TIMEZONE", raising=False)
    assert DEFAULT_TIMEZONE == "Asia/Ho_Chi_Minh"
    assert display_timezone_name() == "Asia/Ho_Chi_Minh"
    assert fmt_utc("2026-12-18T17:15:00Z") == "2026-12-18 17:15:00 UTC"
    assert fmt_local("2026-12-18T17:15:00Z") == "2026-12-19 00:15:00 +07"
    assert fmt_local("2026-12-18T17:00:00+00:00") == "2026-12-19 00:00:00 +07"
    assert fmt_timestamp("2026-12-18T17:15:00Z") == "2026-12-19 00:15:00 +07 (2026-12-18 17:15:00 UTC)"


def test_configurable_timezone_and_invalid_fallback(monkeypatch):
    assert fmt_local("2026-12-18T17:15:00Z", tz_name="Asia/Tokyo") == "2026-12-19 02:15:00 JST"
    assert fmt_timestamp("2026-12-18T17:15:00Z", tz_name="UTC") == "2026-12-18 17:15:00 UTC"

    monkeypatch.setenv("CLSA_TIMEZONE", "America/New_York")
    assert display_timezone_name() == "America/New_York"
    assert fmt_local("2026-12-18T17:15:00Z") == "2026-12-18 12:15:00 EST"

    monkeypatch.setenv("CLSA_TIMEZONE", "Invalid/Zone")
    assert display_timezone_name() == "Asia/Ho_Chi_Minh"
    assert fmt_local("2026-12-18T17:15:00Z") == "2026-12-19 00:15:00 +07"
    assert fmt_local("2026-12-18T17:15:00Z", tz_name="NoSuch/TZ") == "2026-12-19 00:15:00 +07"


def test_invalid_or_empty_timestamps_and_evidence_line():
    for bad in (None, "", "   ", "not-a-date", "2026-02-30T12:00:00Z", "2026-12-18", 12345):
        assert fmt_local(bad) == "unavailable"
        assert fmt_timestamp(bad) == "unavailable"
    assert fmt_utc(None) == "unavailable"
    assert fmt_utc("") == "unavailable"

    gen = report_generated_timestamp()
    assert gen != "unavailable" and "+07" in gen and "UTC" in gen

    line = evidence_line({"source": "sshd -T", "value": "permitrootlogin no", "collected_utc": "2026-12-18T17:15:00Z"})
    assert "2026-12-19 00:15:00 +07 (2026-12-18 17:15:00 UTC)" in line
