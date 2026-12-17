"""Snapshot validation tests: happy paths, mixed statuses, malformed inputs."""

from helpers import mutate, revalidate_summary
import pytest
from data_loader import ValidationError, load_json_bytes, validate_snapshot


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


def test_unknown_schema_version_rejected(demo_before):
    with pytest.raises(ValidationError) as e:
        validate_snapshot(mutate(demo_before, schema_version="9.9"))
    assert any("schema_version" in p for p in e.value.problems)


def test_duplicate_check_id_rejected(demo_before):
    data = mutate(demo_before)
    data["results"][1]["check_id"] = data["results"][0]["check_id"]
    with pytest.raises(ValidationError) as e:
        validate_snapshot(data)
    assert any("duplicate" in p for p in e.value.problems)


def test_missing_check_id_rejected(demo_before):
    data = mutate(demo_before)
    del data["results"][0]["check_id"]
    with pytest.raises(ValidationError):
        validate_snapshot(data)


def test_bad_status_rejected(demo_before):
    data = mutate(demo_before)
    data["results"][0]["status"] = "WARN"
    with pytest.raises(ValidationError):
        validate_snapshot(data)


def test_na_without_reason_rejected(demo_before):
    data = mutate(demo_before)
    na = next(r for r in data["results"] if r["status"] == "N/A")
    na["na_reason"] = None
    with pytest.raises(ValidationError) as e:
        validate_snapshot(data)
    assert any("na_reason" in p for p in e.value.problems)


def test_summary_count_mismatch_rejected(demo_before):
    data = mutate(demo_before)
    data["scoring_summary"]["counts"]["PASS"] += 1
    with pytest.raises(ValidationError) as e:
        validate_snapshot(data)
    assert any("counts" in p for p in e.value.problems)


def test_summary_metric_mismatch_rejected(demo_before):
    data = mutate(demo_before)
    data["scoring_summary"]["pass_rate"] = 99.9
    with pytest.raises(ValidationError):
        validate_snapshot(data)


def test_null_pass_rate_when_no_binary(demo_before):
    """All ERROR / all N/A run: pass_rate must be null, not 0."""
    data = mutate(demo_before)
    for r in data["results"]:
        r["status"] = "N/A" if r["status"] == "N/A" else "ERROR"
        if r["status"] == "N/A":
            r["na_reason"] = "not applicable"
        else:
            r["error_detail"] = "collection failure"
            r["confirmed_violations"] = []
    revalidate_summary(data)
    validate_snapshot(data)
    s = data["scoring_summary"]
    assert s["pass_rate"] is None
    assert s["binary_coverage"] == 0.0
    assert s["applicable_coverage"] == 0.0


def test_same_pass_rate_different_coverage(demo_before):
    """Same pass rate, different denominators -> different coverage (coverage matters)."""
    first, second = mutate(demo_before), mutate(demo_before)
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


def test_timestamps_reversed_rejected(demo_before):
    with pytest.raises(ValidationError) as e:
        validate_snapshot(mutate(demo_before, started_utc="2026-12-16T00:00:00Z",
                                 finished_utc="2026-12-15T00:00:00Z"))
    assert any("finished_utc" in p for p in e.value.problems)


def test_oversize_upload_rejected(demo_before):
    big = b"x" * (21 * 1024 * 1024)
    with pytest.raises(ValidationError):
        load_json_bytes(big)


def test_malformed_json_rejected():
    with pytest.raises(ValidationError) as e:
        load_json_bytes(b"{not json")
    assert any("malformed JSON" in p for p in e.value.problems)


def test_non_object_rejected():
    with pytest.raises(ValidationError):
        validate_snapshot([1, 2, 3])


def test_wrong_benchmark_profile_rejected(demo_before):
    with pytest.raises(ValidationError):
        validate_snapshot(mutate(demo_before, profile="L2_Workstation"))


def test_malicious_string_flagged(demo_before):
    data = mutate(demo_before)
    data["results"][0]["reason"] = "<script>alert(1)</script>"
    with pytest.raises(ValidationError) as e:
        validate_snapshot(data)
    assert any("unsafe markup" in p for p in e.value.problems)


def test_all_na_run_validates(demo_before):
    data = mutate(demo_before)
    for r in data["results"]:
        r["status"] = "N/A"
        r["na_reason"] = "host does not expose this component"
    revalidate_summary(data)
    validate_snapshot(data)
    assert data["scoring_summary"]["pass_rate"] is None
    assert data["scoring_summary"]["applicable_coverage"] is None


@pytest.mark.parametrize("raw", [
    b"", b"\xff", b'{"x":1,"x":2}', b"NaN", b"-Infinity", b"1e912",
    b"[" * 1400 + b"]" * 1400,
])
def test_bad_transport(raw):
    with pytest.raises(ValidationError):
        load_json_bytes(raw)


@pytest.mark.parametrize("change", [
    lambda r: r["results"].pop(),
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


def test_all_errors(demo_before):
    for r in demo_before["results"]:
        r.update(status="ERROR", error_detail="Test interruption", na_reason=None, confirmed_violations=[])
    s = validate_snapshot(revalidate_summary(demo_before))["scoring_summary"]
    assert s["pass_rate"] is None
    assert s["applicable_coverage"] == s["binary_coverage"] == 0


def test_missing_file(tmp_path):
    from data_loader import load_run_file
    with pytest.raises(ValidationError):
        load_run_file(tmp_path / "absent.json")


def test_backend_schema_and_catalog(monkeypatch, tmp_path, demo_before):
    import data_loader
    import json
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
