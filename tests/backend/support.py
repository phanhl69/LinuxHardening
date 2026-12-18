"""Shared helpers for backend tests (named to avoid clashing with frontend test helpers)."""
from pathlib import Path

from backend.collectors import Context
from backend.evaluators import EVALUATORS

ROOT = Path(__file__).resolve().parents[2]


def evaluate(check_id, host, environment_type="vm", init_system="systemd"):
    return EVALUATORS[check_id](Context(host, environment_type, init_system))


class RecordingHost:
    """Wraps a host and records every file whose contents were read."""

    def __init__(self, inner):
        self.inner = inner
        self.read = []

    def read_text(self, path):
        self.read.append(path)
        return self.inner.read_text(path)

    def __getattr__(self, name):
        return getattr(self.inner, name)
