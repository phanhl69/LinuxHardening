"""Formatting helper tests: null metrics, units, escaping."""
from formatting import fmt_pct, fmt_pp, safe_text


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
