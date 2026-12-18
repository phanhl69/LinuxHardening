"""Snapshot validation and atomic, non-overwriting persistence (standard library only).

contracts/*.schema.json is the published contract; this module enforces the same
structure plus the cross-field invariants a schema cannot express.
"""
import ipaddress
import json
import math
import os
import re
import tempfile
from datetime import datetime
from pathlib import Path

from . import SCHEMA_VERSION
from .models import DOMAINS, ERROR, NA, STATUSES
from .scoring import summarize

MAX_BYTES = 2 * 1024 * 1024
UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)")
RUN_FIELDS = ["schema_version", "run_id", "tool_version", "benchmark_id", "benchmark_version", "profile",
              "rule_set_hash", "host_fingerprint", "os_release", "kernel_release", "environment_type",
              "init_system", "execution_euid_is_root", "collection_mode", "data_origin", "started_utc",
              "finished_utc", "scoring_summary", "results"]
RESULT_FIELDS = ["check_id", "legacy_alias", "domain", "cis_id", "cis_title", "profile", "assessment_type",
                 "verification_status", "evaluation_basis", "status", "na_reason", "saved_evidence",
                 "runtime_evidence", "expected_condition", "reason", "error_detail", "partial_scan",
                 "confirmed_violations", "supplemental_findings", "evidence_redacted", "requires_root",
                 "limitation", "remediation_concept", "source_refs"]
CATALOG_COPIED = ("legacy_alias", "domain", "cis_id", "cis_title", "profile", "assessment_type",
                  "verification_status", "evaluation_basis", "requires_root")


class SnapshotError(ValueError):
    pass


def _require(condition, message):
    if not condition:
        raise SnapshotError(message)


def parse_utc(value):
    _require(isinstance(value, str) and UTC.fullmatch(value), "Expected an ISO-8601 UTC timestamp.")
    base, _, rest = value.replace("Z", "+00:00").partition(".")
    fraction = rest[:-6].ljust(6, "0") if rest else "000000"  # Python 3.10 needs exactly 6 digits
    try:
        return datetime.fromisoformat(f"{base[:19]}.{fraction}+00:00")
    except ValueError:
        raise SnapshotError("Invalid UTC calendar date or time.") from None


def _same_metrics(actual, expected):
    if actual.keys() != expected.keys():
        return False
    for key, value in expected.items():
        if isinstance(value, dict):
            if not isinstance(actual[key], dict) or not _same_metrics(actual[key], value):
                return False
        elif isinstance(value, float) or isinstance(actual[key], float):
            if value is None or actual[key] is None or isinstance(actual[key], bool) \
                    or not isinstance(actual[key], (int, float)) \
                    or not math.isfinite(actual[key]) \
                    or not math.isclose(actual[key], value, rel_tol=0, abs_tol=1e-9):
                return False
        elif type(actual[key]) is not type(value) or actual[key] != value:
            return False
    return True


def validate_run(doc, catalog):
    """Raise SnapshotError unless doc is a complete, consistent snapshot for this catalog."""
    _require(isinstance(doc, dict) and set(doc) == set(RUN_FIELDS), "Snapshot has missing or unexpected fields.")
    _require(doc["schema_version"] == SCHEMA_VERSION, "Unsupported schema_version.")
    for key in ("benchmark_id", "benchmark_version", "profile", "rule_set_hash"):
        _require(doc[key] == catalog[key], f"Snapshot {key} does not match the pinned catalog.")
    _require(isinstance(doc["run_id"], str) and UUID.fullmatch(doc["run_id"]), "Invalid run_id.")
    _require(doc["environment_type"] in ("bare_metal", "vm", "container"), "Invalid environment_type.")
    _require(doc["init_system"] in ("systemd", "other"), "Invalid init_system.")
    _require(doc["collection_mode"] == "read_only", "collection_mode must be read_only.")
    _require(doc["data_origin"] in ("synthetic", "lab"), "Invalid data_origin.")
    _require(isinstance(doc["execution_euid_is_root"], bool), "execution_euid_is_root must be boolean.")
    for key in ("tool_version", "host_fingerprint", "os_release", "kernel_release"):
        _require(isinstance(doc[key], str) and doc[key].strip(), f"Missing {key}.")
    try:
        ipaddress.ip_address(doc["host_fingerprint"])
    except ValueError:
        pass
    else:
        raise SnapshotError("host_fingerprint must be a pseudonym, not an IP address.")
    started, finished = parse_utc(doc["started_utc"]), parse_utc(doc["finished_utc"])
    _require(started <= finished, "finished_utc precedes started_utc.")
    rules = {rule["check_id"]: rule for rule in catalog["rules"]}
    results = doc["results"]
    _require(isinstance(results, list) and len(results) == len(rules) and all(isinstance(r, dict) for r in results),
             "Expected one result per catalog rule.")
    for row in results:
        _require(set(row) == set(RESULT_FIELDS), "A result has missing or unexpected fields.")
        _require(isinstance(row["check_id"], str) and row["check_id"] in rules,
                 "Results must cover every catalog check_id exactly once.")
    _require(len({row["check_id"] for row in results}) == len(rules),
             "Results must cover every catalog check_id exactly once.")
    for row in results:
        rule = rules[row["check_id"]]
        for key in CATALOG_COPIED:
            _require(type(row[key]) is type(rule[key]) and row[key] == rule[key],
                     f"{row['check_id']} {key} conflicts with the catalog.")
        _require(isinstance(row["status"], str) and row["status"] in STATUSES, "Invalid status.")
        for key in ("expected_condition", "reason", "remediation_concept"):
            _require(isinstance(row[key], str) and row[key].strip(), f"Invalid {key}.")
        for key in ("na_reason", "error_detail", "limitation"):
            _require(row[key] is None or isinstance(row[key], str), f"Invalid {key}.")
        _require(row["status"] != NA or (isinstance(row["na_reason"], str) and row["na_reason"].strip()),
                 "N/A requires na_reason.")
        _require(row["status"] != ERROR or (isinstance(row["error_detail"], str) and row["error_detail"].strip()),
                 "ERROR requires error_detail.")
        _require(isinstance(row["partial_scan"], bool) and (not row["partial_scan"] or row["status"] == ERROR),
                 "partial_scan requires ERROR.")
        _require(row["evidence_redacted"] is True, "Only redacted evidence is accepted.")
        for key in ("confirmed_violations", "supplemental_findings", "source_refs"):
            _require(isinstance(row[key], list) and all(isinstance(s, str) for s in row[key]),
                     f"{key} must be a list of strings.")
        for key in ("saved_evidence", "runtime_evidence"):
            _require(isinstance(row[key], list), f"{key} must be a list.")
            for item in row[key]:
                _require(isinstance(item, dict) and set(item) == {"source", "value", "collected_utc"},
                         "Invalid evidence item.")
                _require(isinstance(item["source"], str) and item["source"].strip(), "Invalid evidence source.")
                val = item["value"]
                _require(isinstance(val, (str, int, float, bool))
                         and (not isinstance(val, float) or math.isfinite(val)),
                         "Evidence values must be scalar.")
                _require(started <= parse_utc(item["collected_utc"]) <= finished,
                         "Evidence collected outside the run window.")
    _require({r["domain"] for r in results} == set(DOMAINS), "Results must cover the four domains.")
    _require(isinstance(doc["scoring_summary"], dict) and _same_metrics(doc["scoring_summary"], summarize(results)),
             "scoring_summary is inconsistent with the results.")
    return doc


def load_json(path):
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError:
        raise SnapshotError(f"{path.name} is missing or unreadable.") from None
    _require(len(raw) <= MAX_BYTES, f"{path.name} exceeds 2 MiB.")
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=lambda _: _require(False, "Non-finite number."))
    except (UnicodeDecodeError, ValueError):
        raise SnapshotError(f"{path.name} is not valid UTF-8 JSON.") from None


def write_json(path, doc, overwrite=False):
    """Write atomically; refuse to replace an existing file unless overwrite is set."""
    path = Path(path)
    _require(path.parent.is_dir(), f"Output directory does not exist: {path.parent}")
    data = (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    descriptor, temp = tempfile.mkstemp(prefix=".clsa-", dir=path.parent)
    try:
        # Sanitized output: readable by the operator after a sudo run (mkstemp defaults to 0600).
        os.chmod(temp, 0o644)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if overwrite:
            os.replace(temp, path)
        else:
            os.link(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    return path
