"""Typed records shared by collectors, evaluators and the engine."""
from dataclasses import dataclass, field
from typing import List, Optional, Tuple, Union

PASS, FAIL, ERROR, MANUAL, NA = "PASS", "FAIL", "ERROR", "MANUAL", "N/A"
STATUSES = (PASS, FAIL, ERROR, MANUAL, NA)
DOMAINS = ("network", "access_control", "filesystem_kernel", "logging_auditing")

Scalar = Union[str, int, float, bool]
Evidence = Tuple[str, Scalar]  # (source label, safe value); the engine adds the timestamp


class CollectionError(Exception):
    """Evidence could not be collected. The message is safe to publish."""


@dataclass
class Outcome:
    """What an evaluator decided, before catalog metadata is attached."""
    status: str
    reason: str
    saved: List[Evidence] = field(default_factory=list)
    runtime: List[Evidence] = field(default_factory=list)
    na_reason: Optional[str] = None
    error_detail: Optional[str] = None
    partial_scan: bool = False
    violations: List[str] = field(default_factory=list)
    supplemental: List[str] = field(default_factory=list)

    def __post_init__(self):
        assert self.status in STATUSES
        assert self.status != NA or self.na_reason
        assert self.status != ERROR or self.error_detail
        assert not self.partial_scan or self.status == ERROR


def error(reason, detail, **kw):
    return Outcome(ERROR, reason, error_detail=detail, **kw)


def not_applicable(reason, **kw):
    return Outcome(NA, reason, na_reason=reason, **kw)
