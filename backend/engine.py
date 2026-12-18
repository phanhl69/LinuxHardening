"""Preflight, evaluation of the 20 checks and assembly of the run snapshot."""
import ipaddress
import re
import uuid
from datetime import datetime, timezone

from . import SCHEMA_VERSION, TOOL_VERSION
from .collectors import Context
from .evaluators import EVALUATORS
from .host import CommandUnavailable
from .redaction import clean_result
from .scoring import summarize

PSEUDONYM = re.compile(r"[a-zA-Z0-9_.:-]{1,64}")


def is_ip_address(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class PreflightError(Exception):
    """The host is outside the supported scope; the audit refuses to run."""


def utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _os_release(host):
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        try:
            text = host.read_text(path)
        except OSError:
            continue
        fields = {}
        for line in text.splitlines():
            key, sep, value = line.partition("=")
            if sep:
                fields[key.strip()] = value.strip().strip('"')
        return fields
    raise PreflightError("os-release is unreadable; the host cannot be identified.")


def preflight(host):
    """Identify the host and fail closed outside Ubuntu 22.04."""
    release = _os_release(host)
    if release.get("ID") != "ubuntu" or release.get("VERSION_ID") != "22.04":
        raise PreflightError("Unsupported host: this catalog applies to Ubuntu 22.04 LTS only.")
    try:
        kernel = host.read_text("/proc/sys/kernel/osrelease").strip()
        container = host.run(("systemd-detect-virt", "--container")).rc == 0
        vm = not container and host.run(("systemd-detect-virt", "--vm")).rc == 0
    except (OSError, CommandUnavailable):
        raise PreflightError("Kernel release or virtualization type could not be determined.") from None
    try:
        systemd = host.lstat("/run/systemd/system").kind == "dir"
    except OSError:
        systemd = False
    return {
        "os_release": release.get("PRETTY_NAME") or "Ubuntu 22.04",
        "kernel_release": kernel,
        "environment_type": "container" if container else "vm" if vm else "bare_metal",
        "init_system": "systemd" if systemd else "other",
        "execution_euid_is_root": host.euid() == 0,
    }


def check_pseudonym(label):
    if not isinstance(label, str) or not PSEUDONYM.fullmatch(label) or is_ip_address(label):
        raise ValueError("lab-id must be a pseudonym of 1-64 letters, digits, '.', '_', ':' or '-', not an address.")
    return label


def build_result(rule, outcome, collected_utc):
    def evidence(items):
        return [{"source": source, "value": value, "collected_utc": collected_utc} for source, value in items]

    return {
        "check_id": rule["check_id"],
        "legacy_alias": rule["legacy_alias"],
        "domain": rule["domain"],
        "cis_id": rule["cis_id"],
        "cis_title": rule["cis_title"],
        "profile": rule["profile"],
        "assessment_type": rule["assessment_type"],
        "verification_status": rule["verification_status"],
        "evaluation_basis": rule["evaluation_basis"],
        "status": outcome.status,
        "na_reason": outcome.na_reason,
        "saved_evidence": evidence(outcome.saved),
        "runtime_evidence": evidence(outcome.runtime),
        "expected_condition": rule["expected_condition"],
        "reason": outcome.reason,
        "error_detail": outcome.error_detail,
        "partial_scan": outcome.partial_scan,
        "confirmed_violations": list(outcome.violations),
        "supplemental_findings": list(outcome.supplemental),
        "evidence_redacted": True,
        "requires_root": rule["requires_root"],
        "limitation": " ".join(rule["limitations_and_fp"]),
        "remediation_concept": rule["remediation_concept"],
        "source_refs": list(rule["source_refs"]),
    }


def run_audit(host, catalog, lab_id, data_origin="lab", tool_version=TOOL_VERSION, run_id=None, clock=utc_now):
    """Evaluate every catalog rule read-only and return a sanitized snapshot."""
    check_pseudonym(lab_id)
    facts = preflight(host)
    ctx = Context(host, facts["environment_type"], facts["init_system"])
    started = clock()
    results = []
    for rule in catalog["rules"]:
        outcome = EVALUATORS[rule["check_id"]](ctx)
        results.append(clean_result(build_result(rule, outcome, clock())))
    finished = clock()
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id or str(uuid.uuid4()),
        "tool_version": tool_version,
        "benchmark_id": catalog["benchmark_id"],
        "benchmark_version": catalog["benchmark_version"],
        "profile": catalog["profile"],
        "rule_set_hash": catalog["rule_set_hash"],
        "host_fingerprint": lab_id,
        "os_release": facts["os_release"],
        "kernel_release": facts["kernel_release"],
        "environment_type": facts["environment_type"],
        "init_system": facts["init_system"],
        "execution_euid_is_root": facts["execution_euid_is_root"],
        "collection_mode": "read_only",
        "data_origin": data_origin,
        "started_utc": started,
        "finished_utc": finished,
        "scoring_summary": summarize(results),
        "results": results,
    }
