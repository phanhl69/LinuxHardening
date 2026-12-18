"""Offline validation boundary for sanitized CLSA documents."""
import ipaddress
import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from pathlib import Path

from jsonschema import validators
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from formatting import DOMAIN_ORDER, STATUS_ORDER, TRANSITION_CLASS_LABELS, VERIFICATION_LABELS

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "frontend/demo"
CATALOG = ROOT / "rules/cis_ubuntu_22_04_v3_l1_server.json"
MAX_UPLOAD_BYTES = 2 * 1024 * 1024
SCHEMA_VERSION = "1.0"
BENCHMARK_ID = "CIS_Ubuntu_Linux_22.04_LTS"
BENCHMARK_VERSION = "3.0.0"
PROFILE = "L1_Server"
EXPECTED_TOTAL = 20
UUID = r"[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12}"
SHA = r"[a-fA-F0-9]{64}"
UNSAFE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\ud800-\udfff\u202a-\u202e\u2066-\u2069]|"
    r"<\s*[/!a-z]|\b(?:javascript|data|file|vbscript)\s*:|\]\s*\(|"
    r"\b(?:user(?:name)?|login|uid|email|client[_-]?secret|access[_-]?key)\s*[:=]|"
    r"\b(?:ssh-rsa|ssh-ed25519|authorization:|[a-z]+\[\d+\]:)|"
    r"\b(?:[a-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+|"
    r"-----BEGIN |\$(?:[156]|2[aby]|y|argon2\w*)\$|\bbearer\s+|"
    r"\b(?:password|passwd|token|secret|api[_-]?key|authorization|cookie)\s*[:=]|"
    r"(?:gh[pousr]_|sk-proj-|AKIA|eyJ)[a-z0-9_-]{12,}|"
    r"[\w.+-]+@[\w.-]+|"
    r"(?:^|[\s:(='\"])/(?!etc/(?:passwd|group|shadow|gshadow)\b|tmp\b)[\w.]|"
    r"/(?:home|root|var/log|proc|run|tmp)/|\.\./|\\",
    re.I,
)


class ValidationError(ValueError):
    """A diagnostic safe to display without echoing untrusted values."""


def require(condition, message):
    if not condition:
        raise ValidationError(message)


def _unique(items):
    obj = dict(items)
    require(len(items) == len(obj), "Duplicate JSON key.")
    return obj


def _number(value):
    n = float(value)
    require(math.isfinite(n), "Non-finite JSON number.")
    return n


def _check_depth(value, level=0):
    require(level < 64, "JSON exceeds nesting limit.")
    if isinstance(value, (list, dict)):
        children = value.values() if isinstance(value, dict) else value
        for child in children:
            _check_depth(child, level + 1)


def load_json_bytes(raw):
    require(isinstance(raw, bytes) and raw, "Missing or empty JSON file.")
    require(len(raw) <= MAX_UPLOAD_BYTES, "JSON file too large (2 MiB limit).")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                         parse_float=_number, parse_constant=_number)
        _check_depth(obj)
        return obj
    except ValidationError:
        raise
    except (ValueError, RecursionError, OverflowError):
        raise ValidationError("Rejected malformed JSON or excessive nesting.") from None


def read_bytes(path):
    try:
        with Path(path).open("rb") as stream:
            return stream.read(MAX_UPLOAD_BYTES + 1)
    except OSError:
        raise ValidationError("Required local JSON file missing or unreadable.") from None


def _schema(kind, data):
    """Only repository schemas are trusted. Registry has no remote retrieval."""
    path = ROOT / "contracts" / f"{kind}.schema.json"
    if not path.exists():
        return
    try:
        registry = Registry()
        for file in path.parent.glob("*.schema.json"):
            doc = load_json_bytes(read_bytes(file))
            resource = Resource.from_contents(doc, default_specification=DRAFT202012)
            registry = registry.with_resource(file.name, resource)
            if resource.id():
                registry = registry.with_resource(resource.id(), resource)
        schema = registry.contents(path.name)
        validator = validators.validator_for(schema)
        validator.check_schema(schema)
        ok = validator(schema, registry=registry).is_valid(data)
    except Exception:
        raise ValidationError(f"Cannot validate the local {kind} schema or its references.") from None
    require(ok, f"Document conflicts with contracts/{kind}.schema.json.")


def _text(value):
    require(isinstance(value, str) and value.strip() and len(value) <= 2048,
            "Missing, blank or oversized text field.")
    require(not UNSAFE.search(value), "Rejected unsafe markup or potentially sensitive text.")


def _strings(items):
    require(isinstance(items, list) and len(items) <= 128, "Expected a bounded list of strings.")
    for item in items:
        _text(item)


def _keys(obj, fields, name):
    require(isinstance(obj, dict) and obj.keys() == set(fields.split()),
            f"Missing or unexpected fields in {name}.")


def _enum(value, choices, name):
    require(isinstance(value, str) and value in choices, f"Invalid {name}.")


def utc(value):
    require(isinstance(value, str) and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)", value),
        "Expected an ISO-8601 UTC timestamp.")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValidationError("Invalid UTC calendar date or time.") from None


def metric(actual, expected, name):
    if expected is None:
        require(actual is None, f"{name} must be null.")
    else:
        require(type(actual) in (float, int) and -100 <= actual <= 100
                and math.isclose(actual, expected, rel_tol=0, abs_tol=1e-9),
                f"Inconsistent {name}.")


def _count(actual, expected, name):
    require(type(actual) is int and actual == expected, f"Inconsistent {name}.")


def validate_summary(s, rows, overall=True):
    fields = "total counts pass_rate binary_coverage applicable_coverage"
    if overall:
        fields += " domains partial_scan_error_count confirmed_violations_on_error_count supplemental_findings_count"
    _keys(s, fields, "scoring_summary")
    counts = Counter(r["status"] for r in rows)
    _keys(s["counts"], " ".join(STATUS_ORDER), "counts")
    for status in STATUS_ORDER:
        _count(s["counts"][status], counts[status], "status counts")
    n = len(rows)
    _count(s["total"], n, "total")
    p = counts["PASS"]
    d = p + counts["FAIL"]
    applicable = n - counts["N/A"]
    metric(s["pass_rate"], 100 * p / d if d else None, "pass_rate")
    metric(s["binary_coverage"], 100 * d / n if n else None, "binary_coverage")
    metric(s["applicable_coverage"], 100 * d / applicable if applicable else None, "applicable_coverage")
    if overall:
        _keys(s["domains"], " ".join(DOMAIN_ORDER), "domains")
        for domain in DOMAIN_ORDER:
            subset = [r for r in rows if r["domain"] == domain]
            require(len(subset) == EXPECTED_TOTAL // len(DOMAIN_ORDER), "Wrong domain size.")
            validate_summary(s["domains"][domain], subset, False)
        errors = [r for r in rows if r["status"] == "ERROR"]
        _count(s["partial_scan_error_count"], sum(r["partial_scan"] for r in errors), "partial scan count")
        _count(s["confirmed_violations_on_error_count"],
               sum(bool(r["confirmed_violations"]) for r in errors), "ERROR checks with violations")
        _count(s["supplemental_findings_count"],
               sum(len(r["supplemental_findings"]) for r in rows), "supplemental findings count")


@dataclass(frozen=True)
class Catalog:
    rules: dict
    digest: str | None
    published: bool


def catalog() -> Catalog:
    published = CATALOG.exists()
    doc = load_json_bytes(read_bytes(CATALOG if published else DEMO / "catalog.json"))
    if published:
        _schema("catalog", doc)
    require(isinstance(doc, dict) and isinstance(doc.get("rules"), list)
            and len(doc["rules"]) == EXPECTED_TOTAL, "Expected a catalog with a rules array.")
    rules = {}
    for rule in doc["rules"]:
        require(isinstance(rule, dict), "Invalid catalog rule.")
        for key in ("check_id", "domain", "cis_id", "cis_title"):
            _text(rule.get(key))
        for key in ("rationale", "security_rationale"):
            if rule.get(key) is not None:
                _text(rule[key])
        rules[rule["check_id"]] = rule
    require(len(rules) == EXPECTED_TOTAL, "Duplicate catalog IDs.")
    digest = doc.get("rule_set_hash")
    require(digest is None or isinstance(digest, str) and re.fullmatch(SHA, digest),
            "Invalid catalog hash.")
    if not published:
        unsigned = {k: v for k, v in doc.items() if k != "rule_set_hash"}
        canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        require(sha256(canonical.encode()).hexdigest() == digest, "Demo catalog digest mismatch.")
    return Catalog(rules, digest, published)


RUN_FIELDS = ("schema_version run_id tool_version benchmark_id benchmark_version profile rule_set_hash "
              "host_fingerprint os_release kernel_release environment_type init_system execution_euid_is_root "
              "collection_mode data_origin started_utc finished_utc scoring_summary results")
RESULT_FIELDS = ("check_id legacy_alias domain cis_id cis_title profile assessment_type verification_status "
                 "evaluation_basis status na_reason saved_evidence runtime_evidence expected_condition reason "
                 "error_detail partial_scan confirmed_violations supplemental_findings evidence_redacted "
                 "requires_root limitation remediation_concept source_refs")


def _result(row, rules, seen, start, end):
    _keys(row, RESULT_FIELDS, "result")
    for name in ("check_id", "legacy_alias", "cis_id", "cis_title", "evaluation_basis",
                 "reason", "expected_condition", "remediation_concept"):
        _text(row[name])
    cid = row["check_id"]
    require(cid not in seen, "duplicate check_id.")
    seen.add(cid)
    require(cid in rules, "Unknown check_id in pinned catalog.")
    rule = rules[cid]
    for field in ("domain", "cis_id", "cis_title", "verification_status", "assessment_type", "legacy_alias"):
        if field in rule:
            require(row[field] == rule[field], f"{field} conflicts with pinned catalog.")
    require(row["profile"] == PROFILE, "Invalid result profile.")
    _enum(row["domain"], DOMAIN_ORDER, "domain")
    _enum(row["status"], STATUS_ORDER, "status")
    _enum(row["verification_status"], VERIFICATION_LABELS, "verification_status")
    _enum(row["assessment_type"], {"Automated", "Manual", "TBD_PDF_Check"}, "assessment_type")
    require(row["evidence_redacted"] is True, "Only redacted evidence is accepted.")
    for name in ("partial_scan", "requires_root"):
        require(type(row[name]) is bool, f"{name} must be boolean.")
    require(not row["partial_scan"] or row["status"] == "ERROR", "Partial scan requires ERROR.")
    for name in ("na_reason", "error_detail", "limitation"):
        if row[name] is not None:
            _text(row[name])
    require(row["status"] != "N/A" or row["na_reason"], "N/A requires na_reason.")
    require(row["status"] != "ERROR" or row["error_detail"], "ERROR requires error_detail.")
    for name in ("confirmed_violations", "supplemental_findings", "source_refs"):
        _strings(row[name])
    for name in ("saved_evidence", "runtime_evidence"):
        items = row[name]
        require(isinstance(items, list) and len(items) <= 256, "Invalid evidence array.")
        for item in items:
            _keys(item, "source value collected_utc", "evidence")
            _text(item["source"])
            val = item["value"]
            if isinstance(val, str):
                _text(val)
                require(not re.search(r"(?<![\d.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\d.])", val)
                        and not re.fullmatch(r"[A-Fa-f0-9]{32,}", val), "Sensitive evidence value.")
            else:
                require(type(val) in (int, float, bool) and abs(val) <= 1e100, "Invalid evidence value.")
            require(start <= utc(item["collected_utc"]) <= end, "Evidence outside collection window.")


def validate_snapshot(data, *, pinned: Catalog | None = None):
    _keys(data, RUN_FIELDS, "run")
    for key, expected in (("schema_version", SCHEMA_VERSION), ("benchmark_id", BENCHMARK_ID),
                          ("benchmark_version", BENCHMARK_VERSION), ("profile", PROFILE),
                          ("collection_mode", "read_only")):
        require(data[key] == expected, f"Unsupported {key}.")
    for key, pattern in (("run_id", UUID), ("rule_set_hash", SHA),
                         ("host_fingerprint", r"[a-zA-Z0-9_.:-]{1,128}")):
        _text(data[key])
        require(re.fullmatch(pattern, data[key]), f"Invalid {key}.")
    try:
        ipaddress.ip_address(data["host_fingerprint"])
    except ValueError:
        pass
    else:
        raise ValidationError("Use a host pseudonym.")
    for key in ("os_release", "kernel_release", "tool_version"):
        _text(data[key])
    _enum(data["environment_type"], {"bare_metal", "vm", "container"}, "environment_type")
    _enum(data["init_system"], {"systemd", "other"}, "init_system")
    _enum(data["data_origin"], {"synthetic", "lab"}, "data_origin")
    require(type(data["execution_euid_is_root"]) is bool, "Expected boolean privilege field.")
    start, end = utc(data["started_utc"]), utc(data["finished_utc"])
    require(start <= end, "finished_utc precedes started_utc.")
    rows = data["results"]
    require(isinstance(rows, list) and len(rows) == EXPECTED_TOTAL, "Expected 20 results for this release.")
    pinned = pinned or catalog()
    if pinned.digest and (pinned.published or data["tool_version"] == "synthetic-fixture"):
        require(pinned.digest == data["rule_set_hash"], "Wrong catalog rule_set_hash.")
    if data["data_origin"] == "lab":
        require(data["tool_version"] != "synthetic-fixture" and
                (pinned.published or data["rule_set_hash"] != pinned.digest), "Demo markers conflict with lab origin.")
    seen = set()
    for row in rows:
        _result(row, pinned.rules, seen, start, end)
    validate_summary(data["scoring_summary"], rows)
    _schema("run", data)
    return data


def validate_comparison(data):
    _keys(data, "schema_version before_run_id after_run_id comparable reasons warnings before_summary "
          "after_summary delta_pass_rate_pp delta_binary_coverage_pp delta_applicable_coverage_pp "
          "matched_set transitions transition_counts", "comparison")
    require(data["schema_version"] == SCHEMA_VERSION, "Unsupported comparison schema_version.")
    _enum(data["comparable"], {"yes", "no", "partial_with_warning"}, "comparable")
    for key in ("before_run_id", "after_run_id"):
        require(isinstance(data[key], str) and re.fullmatch(UUID, data[key]), "Invalid comparison UUID.")
    for key in ("warnings", "reasons"):
        _strings(data[key])
    for key in ("delta_pass_rate_pp", "delta_binary_coverage_pp", "delta_applicable_coverage_pp"):
        if data[key] is not None:
            metric(data[key], data[key], key)
    require(isinstance(data["transitions"], list), "Invalid transitions.")
    counts = data["transition_counts"]
    require(isinstance(counts, dict) and counts.keys() <= TRANSITION_CLASS_LABELS.keys()
            and all(type(v) is int and v >= 0 for v in counts.values()), "Invalid transition counts.")
    _schema("comparison", data)
    return data
