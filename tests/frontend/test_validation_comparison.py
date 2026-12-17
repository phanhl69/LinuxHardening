"""Comparison envelope validation tests."""
import pytest

from data_loader import ValidationError, validate_comparison


def test_valid_comparison(demo_comparison):
    validate_comparison(demo_comparison)


def test_bad_comparable_rejected(demo_comparison):
    data = dict(demo_comparison)
    data["comparable"] = "maybe"
    with pytest.raises(ValidationError):
        validate_comparison(data)


def test_bad_run_id_rejected(demo_comparison):
    data = dict(demo_comparison)
    data["before_run_id"] = "not-a-uuid"
    with pytest.raises(ValidationError):
        validate_comparison(data)


def test_nan_delta_rejected(demo_comparison):
    data = dict(demo_comparison)
    data["delta_pass_rate_pp"] = float("nan")
    with pytest.raises(ValidationError):
        validate_comparison(data)
