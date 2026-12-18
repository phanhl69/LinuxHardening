"""Snapshot validation tests: happy paths, mixed statuses, malformed inputs."""

import json
from copy import deepcopy

import pytest

import data_loader
from data_loader import MAX_UPLOAD_BYTES, ValidationError, load_json_bytes, read_bytes, validate_snapshot
from helpers import revalidate_summary


def test_demo_fixtures_validate(demo_before, demo_after):
    validate_snapshot(demo_before)
    validate_snapshot(demo_after)


def test_twenty_unique_ids_four_domains(demo_before):
    ids = [r["check_id"] for r in demo_before["results"]]
    assert len(ids) == 20 and len(set(ids)) == 20
    domains = {r["domain"] for r in demo_before["results"]}
    assert len(domains) == 4
    for d in domains:
        assert sum(1 for r in demo_before["results"] if r["domain"] == d) == 5


def test_mixed_statuses_present(demo_before):
    statuses = {r["status"] for r in demo_before["results"]}
    assert {"PASS", "FAIL", "ERROR", "MANUAL", "N/A"} <= statuses


@pytest.mark.parametrize("updates,reason", [
    ({"schema_version": "9.9"}, "schema_version"),
    ({"profile": "L2_Workstation"}, "profile"),
    ({"benchmark_id": "another"}, "benchmark_id"),
    ({"started_utc": "2026-12-16T00:00:00Z", "finished_utc": "2026-12-15T00:00:00Z"}, "finished_utc"),
    ({"host_fingerprint": "192.0.2.1"}, "pseudonym"),
    ({"host_fingerprint": "2001:db8::1"}, "pseudonym"),
])
def test_invalid_run_metadata(demo_before, updates, reason):
    demo_before.update(updates)
    with pytest.raises(ValidationError, match=reason):
        validate_snapshot(demo_before)


def test_duplicate_check_id_rejected(demo_before):
    rows = demo_before["results"]
    rows[1]["check_id"] = rows[0]["check_id"]
    with pytest.raises(ValidationError, match="duplicate"):
        validate_snapshot(demo_before)


def test_na_without_reason_rejected(demo_before):
    na = next(r for r in demo_before["results"] if r["status"] == "N/A")
    na["na_reason"] = None
    with pytest.raises(ValidationError, match="na_reason"):
        validate_snapshot(demo_before)


def test_summary_count_mismatch_rejected(demo_before):
    demo_before["scoring_summary"]["counts"]["PASS"] += 1
    with pytest.raises(ValidationError, match="counts"):
        validate_snapshot(demo_before)


@pytest.mark.parametrize("scenario", ["all_error", "all_na", "mixed_error_na"])
def test_no_binary_results(demo_before, scenario):
    for r in demo_before["results"]:
        na = scenario == "all_na" or (scenario == "mixed_error_na" and r["status"] == "N/A")
        r.update(status="N/A" if na else "ERROR", na_reason="Outside scope" if na else None,
                 error_detail=None if na else "Interrupted", confirmed_violations=[])
    summary = validate_snapshot(revalidate_summary(demo_before))["scoring_summary"]
    assert summary["pass_rate"] is None
    assert summary["binary_coverage"] == 0
    assert summary["applicable_coverage"] == (None if scenario == "all_na" else 0)


def test_all_fail_snapshot_validates(demo_before):
    for r in demo_before["results"]:
        r.update(
            status="FAIL",
            na_reason=None,
            error_detail=None,
            partial_scan=False,
            reason="All checks failed in synthetic scenario.",
            confirmed_violations=[f"{r['check_id']} violation"],
        )
    summary = validate_snapshot(revalidate_summary(demo_before))["scoring_summary"]
    assert summary["counts"]["FAIL"] == 20
    assert summary["pass_rate"] == 0
    assert summary["binary_coverage"] == 100
    assert summary["applicable_coverage"] == 100


def test_backend_redaction_compatible_with_frontend_validation(demo_before):
    import sys
    if str(data_loader.ROOT) not in sys.path:
        sys.path.append(str(data_loader.ROOT))
    from backend.redaction import REDACTED, clean_result

    row = demo_before["results"][0]
    row["reason"] = "token=secretvalue123"
    row["confirmed_violations"] = ["192.0.2.44", "admin@example.invalid", "/home/alice/secret"]
    row["supplemental_findings"] = ["-----BEGIN RSA PRIVATE KEY-----", "/var/log/auth.log\nline2"]
    row["runtime_evidence"] = [{
        "source": "/root/.ssh/id_rsa",
        "value": "password=hunter2",
        "collected_utc": demo_before["finished_utc"],
    }]
    cleaned = clean_result(row)
    assert cleaned["reason"] == REDACTED
    assert cleaned["confirmed_violations"] == [REDACTED, REDACTED, REDACTED]
    assert cleaned["supplemental_findings"] == [REDACTED, REDACTED]
    assert cleaned["runtime_evidence"][0]["source"] == REDACTED
    assert cleaned["runtime_evidence"][0]["value"] == REDACTED
    assert validate_snapshot(revalidate_summary(demo_before)) is demo_before


def test_same_pass_rate_different_coverage(demo_before):
    """Same pass rate, different denominators -> different coverage (coverage matters)."""
    first, second = demo_before, deepcopy(demo_before)
    for run, limit in ((first, 8), (second, 16)):
        for i, row in enumerate(run["results"]):
            status = ("PASS" if i % 2 else "FAIL") if i < limit else "MANUAL"
            row.update(status=status, na_reason=None, error_detail=None, confirmed_violations=[])
        validate_snapshot(revalidate_summary(run))
    a, b = (r["scoring_summary"] for r in (first, second))
    assert a["pass_rate"] == b["pass_rate"] == 50
    assert a["binary_coverage"] != b["binary_coverage"]


def test_partial_scan_error_with_violations(demo_after):
    errs = [r for r in demo_after["results"] if r["status"] == "ERROR"]
    assert any(r["partial_scan"] and r["confirmed_violations"] for r in errs)
    assert demo_after["scoring_summary"]["partial_scan_error_count"] >= 1


def test_oversize_upload_rejected():
    with pytest.raises(ValidationError, match="too large"):
        load_json_bytes(b"x" * (MAX_UPLOAD_BYTES + 1))


def test_malformed_json_rejected():
    with pytest.raises(ValidationError, match="malformed JSON"):
        load_json_bytes(b"{not json")


def test_non_object_rejected():
    with pytest.raises(ValidationError):
        validate_snapshot([1, 2, 3])


def test_malicious_string_flagged(demo_before):
    demo_before["results"][0]["reason"] = "<script>alert(1)</script>"
    with pytest.raises(ValidationError, match="unsafe markup"):
        validate_snapshot(demo_before)


@pytest.mark.parametrize("raw", [
    b"", b"\xff", b'{"x":1,"x":2}', b"NaN", b"-Infinity", b"1e912",
    b"[" * 1400 + b"]" * 1400,
])
def test_bad_transport(raw):
    with pytest.raises(ValidationError):
        load_json_bytes(raw)


@pytest.mark.parametrize("change", [
    lambda r: r["results"].pop(),
    lambda r: r["results"][0].pop("check_id"),
    lambda r: r["results"][0].update(status="WARN"),
    lambda r: r["scoring_summary"].update(pass_rate=99.9),
    lambda r: r["results"].__setitem__(0, []),
    lambda r: r["results"][0].update(status={}),
    lambda r: r["results"][0].update(check_id="foreign"),
    lambda r: r["results"][0].update(cis_id="9.9.9"),
    lambda r: r["results"][0].update(domain="access_control"),
    lambda r: r["results"][0].update(profile="foreign"),
    lambda r: r["results"][0].update(evidence_redacted=False),
    lambda r: r["results"][0].update(partial_scan=True),
    lambda r: r["results"][0].update(confirmed_violations=[{}]),
    lambda r: r["results"][0].update(source_refs=["javascript:void(0)"]),
    lambda r: r["results"][0].update(unapproved_field="private"),
    lambda r: r["results"][0]["runtime_evidence"][0].pop("collected_utc"),
    lambda r: r.update(environment_type=[]),
    lambda r: r.update(data_origin="lab"),
    lambda r: r.update(rule_set_hash="0"*64),
    lambda r: r.update(finished_utc="2026-02-30T12:20:00Z"),
    lambda r: r.update(started_utc="2026-02-20T12:00:00+01:00"),
    lambda r: r["scoring_summary"]["domains"]["network"].update(binary_coverage=12),
    lambda r: r["scoring_summary"]["domains"]["network"]["counts"].update(PASS=True),
    lambda r: r["scoring_summary"].update(binary_coverage=float("nan")),
    lambda r: r["scoring_summary"].update(total=True),
    lambda r: r["scoring_summary"].update(supplemental_findings_count=400),
])
def test_reject_bad_shape_or_inconsistent_metadata(demo_before, change):
    change(demo_before)
    with pytest.raises(ValidationError):
        validate_snapshot(demo_before)


@pytest.mark.parametrize("value", [
    "/home/example/private", "token=example", "user=example", "-----BEGIN EXAMPLE-----",
    "![image](https://example.invalid)", "192.0.2.1", "first\nsecond", "<img src=x>",
    "Jan 01 12:00:00 example", "x@example.invalid", "a" * 64,
])
def test_untrusted_evidence_is_not_echoed(demo_before, value):
    demo_before["results"][0]["runtime_evidence"][0]["value"] = value
    with pytest.raises(ValidationError) as exc:
        validate_snapshot(demo_before)
    assert value not in str(exc.value)


def test_missing_file(tmp_path):
    with pytest.raises(ValidationError):
        read_bytes(tmp_path / "absent.json")


def test_backend_schema_and_catalog(monkeypatch, tmp_path, demo_before):
    monkeypatch.setattr(data_loader, "ROOT", tmp_path)
    contracts = tmp_path / "contracts"
    contracts.mkdir()
    rules = tmp_path / "rules"
    rules.mkdir()
    doc = json.loads((data_loader.DEMO / "catalog.json").read_bytes())
    doc["rule_set_hash"] = "e" * 64
    monkeypatch.setattr(data_loader, "CATALOG", rules / "catalog.json")
    data_loader.CATALOG.write_text(json.dumps(doc))
    with pytest.raises(ValidationError, match="rule_set_hash"):
        validate_snapshot(demo_before)
    demo_before.update(rule_set_hash=doc["rule_set_hash"], tool_version="test-only")
    (contracts / "run.schema.json").write_text('{"$ref":"common.schema.json"}')
    common = contracts / "common.schema.json"
    common.write_text('{"type":"object","required":["not_in_snapshot"]}')
    with pytest.raises(ValidationError, match="run.schema.json"):
        validate_snapshot(demo_before)
    common.write_text('{"required":["data_origin"]}')
    assert validate_snapshot(demo_before) is demo_before
    (contracts / "catalog.schema.json").write_text('{"required":["missing"]}')
    with pytest.raises(ValidationError, match="catalog.schema.json"):
        validate_snapshot(demo_before)
