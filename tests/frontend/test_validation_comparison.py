"""Check comparison envelopes independently of the run pair."""
import pytest

from data_loader import ValidationError, validate_comparison


def test_valid_comparison(demo_comparison):
    assert validate_comparison(demo_comparison) is demo_comparison


@pytest.mark.parametrize("field,value", [
    ("comparable", "maybe"),
    ("before_run_id", "not-a-uuid"),
    ("delta_pass_rate_pp", float("nan")),
])
def test_invalid_comparison(demo_comparison, field, value):
    demo_comparison[field] = value
    with pytest.raises(ValidationError):
        validate_comparison(demo_comparison)
