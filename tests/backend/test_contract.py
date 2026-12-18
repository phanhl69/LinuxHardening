"""Catalog, snapshot, schema, redaction, allowlist and CLI behaviour."""
import copy
import importlib
import json
import subprocess

import pytest
from backend import catalog as catalog_module
from backend import cli, host as host_module
from backend.demo import baseline_host, build, hardened_host, ubuntu_host
from backend.engine import PreflightError, run_audit
from backend.redaction import MAX_TEXT, REDACTED, clean_result, clean_text, clean_value
from backend.scoring import summarize
from backend.snapshot import SnapshotError, validate_run, write_json
from support import ROOT

jsonschema = pytest.importorskip("jsonschema")
from referencing import Registry, Resource  # noqa: E402


def schema_validator(kind):
    registry = Registry()
    for path in (ROOT / "contracts").glob("*.schema.json"):
        resource = Resource.from_contents(json.loads(path.read_text()))
        registry = registry.with_resource(resource.id(), resource)
    schema = json.loads((ROOT / "contracts" / f"{kind}.schema.json").read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema, registry=registry)


def test_catalog_matches_schema_and_evaluators(catalog):
    schema_validator("catalog").validate(catalog)
    assert [r["check_id"][:3] for r in catalog["rules"]].count("NET") == 5


@pytest.mark.parametrize("tamper,message", [
    (lambda d: d["rules"][1].update(check_id=d["rules"][0]["check_id"]), "Duplicate"),
    (lambda d: d.update(benchmark_version="2.0.0"), "benchmark_version"),
    (lambda d: d["rules"][0].update(profile="L2_Server"), "profile"),
    (lambda d: d["rules"][0].update(read_only_collectors=["shell"]), "collector"),
    (lambda d: d["rules"][0].update(cis_title="Changed"), "rule_set_hash"),
    (lambda d: d["rules"].pop(), "20 rules"),
    (lambda d: d["rules"][0].update(extra="x"), "unexpected"),
])
def test_catalog_rejections(catalog, tamper, message):
    doc = copy.deepcopy(catalog)
    tamper(doc)
    if message != "rule_set_hash":
        doc["rule_set_hash"] = catalog_module.rule_set_hash(doc)
    with pytest.raises(catalog_module.CatalogError, match=message):
        catalog_module.validate(doc)


def test_fixtures_are_current_and_valid(catalog):
    before, after, comparison = build(catalog)
    for name, doc in (("before", before), ("after", after), ("comparison", comparison)):
        on_disk = json.loads((ROOT / "fixtures" / f"demo_{name}.json").read_text())
        assert on_disk == json.loads(json.dumps(doc)), f"regenerate fixtures: demo_{name}.json is stale"
    for doc in (before, after):
        validate_run(doc, catalog)
        schema_validator("run").validate(doc)
        assert doc["data_origin"] == "synthetic" and doc["tool_version"] == "synthetic-fixture"
    schema_validator("comparison").validate(comparison)
    assert after["scoring_summary"]["partial_scan_error_count"] == 1
    assert any(r["supplemental_findings"] for r in after["results"])


@pytest.mark.parametrize("make_host,environment", [
    (ubuntu_host, "vm"), (baseline_host, "vm"), (hardened_host, "vm"),
])
def test_audit_snapshots_validate(catalog, make_host, environment):
    doc = run_audit(make_host(), catalog, "lab-vm-01")
    validate_run(doc, catalog)
    schema_validator("run").validate(doc)
    assert doc["environment_type"] == environment and doc["data_origin"] == "lab"


def test_container_and_unprivileged_runs(catalog):
    host = ubuntu_host()
    host.cmd(("systemd-detect-virt", "--container"), "docker\n")
    doc = run_audit(host, catalog, "lab-ct-01")
    statuses = {r["check_id"]: r["status"] for r in doc["results"]}
    assert doc["environment_type"] == "container" and statuses["FSK-05-ASLR"] == "N/A"
    unprivileged = ubuntu_host()
    unprivileged._euid = 1000
    unprivileged.cmd(("sshd", "-T"), "", rc=255).cmd(("passwd", "-S", "-a"), "", rc=1)
    doc = run_audit(unprivileged, catalog, "lab-vm-01")
    statuses = {r["check_id"]: r["status"] for r in doc["results"]}
    assert not doc["execution_euid_is_root"]
    assert statuses["NET-01-SSH-ROOT"] == statuses["ACC-04-PW-EXP"] == "ERROR"


@pytest.mark.parametrize("release", ['ID=debian\nVERSION_ID="12"\n', 'ID=ubuntu\nVERSION_ID="24.04"\n'])
def test_preflight_fails_closed(catalog, release):
    host = ubuntu_host().file("/etc/os-release", release)
    with pytest.raises(PreflightError):
        run_audit(host, catalog, "lab-vm-01")


@pytest.mark.parametrize("label", [
    "192.0.2.10", "::1", "2001:db8::1", "::ffff:192.0.2.1", "", "has space", "x" * 65,
])
def test_lab_id_must_be_pseudonym(catalog, label):
    with pytest.raises(ValueError):
        run_audit(ubuntu_host(), catalog, label)


@pytest.mark.parametrize("tamper,message", [
    (lambda d: d["scoring_summary"]["counts"].update(PASS=0), "scoring_summary"),
    (lambda d: d["results"][0].update(status="N/A", na_reason=None), "na_reason"),
    (lambda d: d["results"][0].update(partial_scan=True), "partial_scan"),
    (lambda d: d["results"][0]["runtime_evidence"][0].update(collected_utc="2020-01-01T00:00:00Z"), "window"),
    (lambda d: d["results"][0].update(cis_title="Other"), "conflicts"),
    (lambda d: d["results"][0].update(requires_root=1), "conflicts"),
    (lambda d: d["results"].__setitem__(0, []), "Expected one result"),
    (lambda d: d["results"][0].update(check_id=["NET-01-SSH-ROOT"]), "check_id"),
    (lambda d: d["results"][0].update(status={}), "Invalid status"),
    (lambda d: d["results"][0].update(saved_evidence=123), "must be a list"),
    (lambda d: d["scoring_summary"].update(pass_rate="75.0"), "scoring_summary"),
    (lambda d: d.update(host_fingerprint="2001:db8::1"), "pseudonym"),
    (lambda d: d.update(extra=1), "unexpected"),
    (lambda d: d.update(rule_set_hash="b" * 64), "rule_set_hash"),
    (lambda d: d["results"].pop(), "one result"),
])
def test_snapshot_rejections(catalog, tamper, message):
    doc = copy.deepcopy(build(catalog)[0])
    tamper(doc)
    with pytest.raises(SnapshotError, match=message):
        validate_run(doc, catalog)


@pytest.mark.parametrize("value", [
    "$6$saltsalt$inerthashplaceholder", "$y$j9T$inert$placeholder", "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN CERTIFICATE-----", "ssh-rsa AAAAB3Nza", "sshd[123]: auth failure", "Jan  1 12:00:00 host msg",
    "token=inert-placeholder", "Bearer secret-token", "ghp_1234567890abcdef", "sk-proj-1234567890abcdef",
    "AKIA1234567890ABCDEF", "eyJhbGciOiJIUzI1NiJ9.abcdef",
    "user=alice", "username: bob", "login=root", "uid=1000", "email: x", "client_secret=abc", "access_key=abc",
    "192.0.2.15", "admin@example.invalid", "/home/labuser/notes", "/root/key", "/var/log/syslog",
    "/tmp/secret", "/etc/sudoers", "/opt/custom", "line\nbreak", "bidi\u202eevil", "bidi\u2066ctrl", "ctrl\x85x",
    "<script>alert(1)", "javascript:alert(1)", "data:text/plain,x", "[click](https://example.invalid)",
    "../etc/shadow", "C:\\temp\\secret",
])
def test_redaction_gate(value):
    assert clean_text(f"value {value}") == REDACTED


def test_redaction_keeps_safe_text():
    for safe in (
        "mode 0640 owner root",
        "/etc/passwd is a regular file",
        "/etc/group is a regular file",
        "/etc/shadow is a regular file",
        "/etc/gshadow is a regular file",
        "/tmp is not a separate mount",
        "var/log regular files checked (metadata only)",
        "22/tcp ALLOW IN",
        "stat /etc/passwd owner uid",
    ):
        assert clean_text(safe) == safe


def test_redaction_checks_before_truncating_and_redacts_hex_values():
    assert clean_text("x" * 2044 + " token=secret") == REDACTED
    assert clean_text("x" * 2048 + " AKIA1234567890ABCDEF") == REDACTED
    assert len(clean_text("x" * 2100)) == MAX_TEXT
    assert clean_value("a" * 32) == REDACTED
    assert clean_value("0123456789abcdef" * 3) == REDACTED
    assert clean_value(42) == 42
    assert clean_value(True) is True
    assert clean_value("22/tcp") == "22/tcp"


def test_backend_redaction_satisfies_frontend_loader(catalog, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "frontend"))
    data_loader = importlib.import_module("data_loader")
    samples = [
        "Bearer abcdef123", "user=alice", "login: bob", "uid=1000", "ghp_1234567890abcdef",
        "AKIA1234567890ABCDEF", "eyJhbGciOiJIUzI1NiJ9.abcdef", "<img src=x>", "javascript:x",
        "[a](b)", "../etc/shadow", "a\\b", "\u202ebidi", "/etc/sudoers", "/tmp/file",
        "x" * 2045 + " uid=0",
    ]
    for sample in samples:
        assert not data_loader.UNSAFE.search(clean_text(sample))
    doc = copy.deepcopy(build(catalog)[0])
    row = doc["results"][0]
    row["reason"] = "x" * 2045 + " Bearer secret"
    row["confirmed_violations"] = ["user=alice", "../etc/shadow", "a\\b", "\u202ebidi"]
    row["supplemental_findings"] = ["ghp_1234567890abcdef", "<script>", "uid=1000"]
    row["saved_evidence"] = [{"source": "/opt/custom", "value": "deadbeef" * 4, "collected_utc": doc["started_utc"]}]
    clean_result(row)
    doc["scoring_summary"] = summarize(doc["results"])
    data_loader.validate_snapshot(doc)


def test_snapshot_never_contains_account_names_or_hashes(catalog):
    host = (ubuntu_host()
            .cmd(("passwd", "-S", "-a"), "labadmin P 12/01/2026 0 99999 7 -1\n")
            .file("/var/log/syslog", mode=0o666, uid=1000, gid=1000))
    text = json.dumps(run_audit(host, catalog, "lab-vm-01"))
    assert "labadmin" not in text and "$6$" not in text


@pytest.mark.parametrize("argv", [
    ("rm", "-rf", "/"), ("sh", "-c", "id"), ("systemctl", "start", "ufw.service"),
    ("systemctl", "is-active", "ufw.service;id"), ("ufw", "enable"), ("sysctl", "-w", "x=1"),
    ("dpkg-query", "-W", host_module.DPKG_FORMAT, "bash"), ("aide", "--check"),
])
def test_allowlist_rejects(argv):
    assert not host_module.allowed(argv)
    with pytest.raises(ValueError):
        host_module.LocalHost().run(argv)


def test_read_text_uses_bounded_chunks_and_caps_at_4mib(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_text("a" * (70 * 1024), encoding="utf-8")
    assert len(host_module.LocalHost().read_text(str(sample))) == 70 * 1024

    large = tmp_path / "large.txt"
    large.write_text("x" * (4 * 1024 * 1024 + 500), encoding="utf-8")
    assert len(host_module.LocalHost().read_text(str(large))) == 4 * 1024 * 1024


def test_timeout_becomes_unavailable(monkeypatch):
    def slow(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], 1)

    monkeypatch.setattr(host_module.subprocess, "run", slow)
    with pytest.raises(host_module.CommandUnavailable):
        host_module.LocalHost().run(("sshd", "-T"))


def test_write_never_overwrites(tmp_path):
    target = tmp_path / "run.json"
    write_json(target, {"a": 1})
    with pytest.raises(FileExistsError):
        write_json(target, {"a": 2})
    assert json.loads(target.read_text()) == {"a": 1}
    assert target.stat().st_mode & 0o777 == 0o644
    assert [p.name for p in tmp_path.iterdir()] == ["run.json"]


def test_cli_audit(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli, "LocalHost", hardened_host)
    out = tmp_path / "after.json"
    assert cli.main(["audit", "--output", str(out), "--lab-id", "lab-vm-01"]) == cli.REFUSED
    assert not out.exists()
    assert cli.main(["audit", "--output", str(out), "--lab-id", "lab-vm-01", "--confirm-authorized"]) == cli.FINDINGS
    assert "pass rate" in capsys.readouterr().out
    assert cli.main(["audit", "--output", str(out), "--lab-id", "lab-vm-01", "--confirm-authorized"]) == cli.INVALID
    monkeypatch.setattr(cli, "LocalHost", lambda: ubuntu_host().file("/etc/os-release", "ID=debian\n"))
    assert cli.main(["audit", "--output", str(tmp_path / "x.json"), "--lab-id", "a", "--confirm-authorized"]) == cli.REFUSED


def test_cli_compare(tmp_path):
    fixtures = ROOT / "fixtures"
    out = tmp_path / "cmp.json"
    args = ["compare", "--before", str(fixtures / "demo_before.json"), "--after", str(fixtures / "demo_after.json")]
    assert cli.main(args + ["--output", str(out)]) == cli.OK
    assert json.loads(out.read_text()) == json.loads((fixtures / "demo_comparison.json").read_text())
    other = json.loads((fixtures / "demo_after.json").read_text())
    other["host_fingerprint"] = "other-vm"
    (tmp_path / "other.json").write_text(json.dumps(other))
    assert cli.main(["compare", "--before", str(fixtures / "demo_before.json"), "--after",
                     str(tmp_path / "other.json"), "--output", str(tmp_path / "no.json")]) == cli.FINDINGS
    (tmp_path / "bad.json").write_text("{")
    assert cli.main(["compare", "--before", str(tmp_path / "bad.json"), "--after",
                     str(fixtures / "demo_after.json"), "--output", str(tmp_path / "x.json")]) == cli.INVALID


def test_write_missing_directory_fails_cleanly(tmp_path):
    missing = tmp_path / "missing" / "run.json"
    with pytest.raises(SnapshotError, match="Output directory"):
        write_json(missing, {"a": 1})
    assert cli.main(["audit", "--output", str(missing), "--lab-id", "lab-vm-01", "--confirm-authorized"]) == cli.INVALID
    fixtures = ROOT / "fixtures"
    assert cli.main(["compare", "--before", str(fixtures / "demo_before.json"), "--after",
                     str(fixtures / "demo_after.json"), "--output", str(missing)]) == cli.INVALID


def test_cli_demo_creates_missing_output_dir(tmp_path):
    target = tmp_path / "nested" / "demo"
    assert cli.main(["demo", "--output-dir", str(target)]) == cli.OK
    for name in ("demo_before.json", "demo_after.json", "demo_comparison.json"):
        assert (target / name).is_file()


def test_cli_catalog(capsys):
    assert cli.main(["catalog"]) == cli.OK
    assert "20 rules" in capsys.readouterr().out
