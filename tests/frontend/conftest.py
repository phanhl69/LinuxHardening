"""Exercise the frozen frontend scenario independently of backend development."""
import sys
from pathlib import Path

import pytest

FRONTEND = str(Path(__file__).resolve().parents[2] / "frontend")
if FRONTEND not in sys.path:
    sys.path.insert(0, FRONTEND)

from data_loader import DEMO, load_json_bytes, read_bytes


def fixture(name):
    return load_json_bytes(read_bytes(DEMO / f"demo_{name}.json"))


@pytest.fixture
def demo_before():
    return fixture("before")


@pytest.fixture
def demo_after():
    return fixture("after")


@pytest.fixture
def demo_comparison():
    return fixture("comparison")
