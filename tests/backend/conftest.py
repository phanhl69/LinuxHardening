"""Offline backend tests. No test reads or changes the real host."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend import catalog as catalog_module  # noqa: E402
from backend.demo import ubuntu_host  # noqa: E402
from backend.evaluators import EVALUATORS  # noqa: E402


@pytest.fixture(scope="session")
def catalog():
    return catalog_module.load(known_checks=EVALUATORS)


@pytest.fixture
def host():
    return ubuntu_host()

