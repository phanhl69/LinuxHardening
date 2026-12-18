"""Load and validate the pinned rule catalog. The catalog is data, never code."""
import hashlib
import json
import re
from pathlib import Path

from .models import DOMAINS

ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = ROOT / "rules" / "cis_ubuntu_22_04_v3_l1_server.json"
BENCHMARK = {"benchmark_id": "CIS_Ubuntu_Linux_22.04_LTS", "benchmark_version": "3.0.0", "profile": "L1_Server"}
CHECKS_PER_DOMAIN = 5
COLLECTORS = {
    "pkg_status", "sshd_effective", "sshd_match_blocks", "systemd_unit_state", "ufw_status", "sysctl_resolve",
    "kernel_cmdline", "file_meta", "group_db", "passwd_db", "login_defs", "account_aging_status",
    "nsswitch_sources", "visudo_check", "sudoers_resolve", "tmp_mounts", "fstab_tmp", "tmp_mount_unit",
    "journald_config", "logfile_tree_meta", "aide_timers", "cron_sources", "aide_database_meta",
}
RULE_FIELDS = {
    "check_id", "legacy_alias", "domain", "benchmark_id", "benchmark_version", "profile", "cis_id", "cis_title",
    "assessment_type", "verification_status", "evaluation_basis", "applicability", "depends_on",
    "requires_root", "read_only_collectors", "saved_evidence_spec", "runtime_evidence_spec",
    "expected_condition", "decision_rules", "partial_scan_policy", "supplemental_checks", "redaction_rules",
    "security_rationale", "limitations_and_fp", "remediation_concept", "source_refs",
}
TOP_FIELDS = {"catalog_id", "benchmark_id", "benchmark_version", "profile", "evaluation_revision", "rules",
              "rule_set_hash"}
ENUMS = {
    "assessment_type": {"Automated", "Manual", "TBD_PDF_Check"},
    "verification_status": {"tenable_v3.0.0_verified_pdf_pending", "official_pdf_verified"},
    "evaluation_basis": {"dual_persistent_effective", "effective_only", "disk_resolved_plus_runtime_supp",
                         "metadata_only", "package_syntax_policy"},
    "partial_scan_policy": {"single_object", "multi_object_error_with_violations"},
}


class CatalogError(ValueError):
    pass


def rule_set_hash(doc):
    """SHA-256 of the catalog without its hash, sorted keys, compact, UTF-8."""
    unsigned = {key: value for key, value in doc.items() if key != "rule_set_hash"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate(doc, known_checks=None):
    def require(condition, message):
        if not condition:
            raise CatalogError(message)

    require(isinstance(doc, dict) and set(doc) == TOP_FIELDS, "Catalog has missing or unexpected fields.")
    for key, value in BENCHMARK.items():
        require(doc[key] == value, f"Catalog {key} must be {value}.")
    rules = doc["rules"]
    require(isinstance(rules, list) and len(rules) == len(DOMAINS) * CHECKS_PER_DOMAIN,
            "Catalog must contain exactly 20 rules.")
    ids = [rule.get("check_id") for rule in rules if isinstance(rule, dict)]
    require(len(set(ids)) == len(rules), "Duplicate or missing check_id in catalog.")
    require(len({rule.get("cis_id") for rule in rules}) == len(rules), "Duplicate cis_id in catalog.")
    for rule in rules:
        require(set(rule) == RULE_FIELDS, f"Rule {rule['check_id']} has missing or unexpected fields.")
        require(re.fullmatch(r"(NET|ACC|FSK|LOG)-\d{2}-[A-Z0-9-]+", rule["check_id"]), "Invalid check_id.")
        for key, value in BENCHMARK.items():
            require(rule[key] == value, f"Rule {rule['check_id']} has a wrong {key}.")
        require(rule["domain"] in DOMAINS, f"Rule {rule['check_id']} has an unknown domain.")
        for key, allowed in ENUMS.items():
            require(rule[key] in allowed, f"Rule {rule['check_id']} has an invalid {key}.")
        require(isinstance(rule["requires_root"], bool), f"Rule {rule['check_id']} requires_root must be boolean.")
        require(set(rule["read_only_collectors"]) <= COLLECTORS,
                f"Rule {rule['check_id']} names an unknown collector.")
        require(set(rule["decision_rules"]) == {"PASS", "FAIL", "ERROR", "MANUAL", "NA"},
                f"Rule {rule['check_id']} must define all five decision rules.")
        for parent in rule["depends_on"]:
            require(parent.get("parent_check_id") in ids, f"Rule {rule['check_id']} depends on an unknown check.")
        for key in ("expected_condition", "security_rationale", "remediation_concept", "cis_title"):
            require(isinstance(rule[key], str) and rule[key].strip(), f"Rule {rule['check_id']} lacks {key}.")
        require(all(isinstance(ref, str) and ref for ref in rule["source_refs"]),
                f"Rule {rule['check_id']} has invalid source_refs.")
    for domain in DOMAINS:
        require(sum(rule["domain"] == domain for rule in rules) == CHECKS_PER_DOMAIN,
                f"Domain {domain} must have five rules.")
    require(re.fullmatch(r"[0-9a-f]{64}", str(doc["rule_set_hash"])) and doc["rule_set_hash"] == rule_set_hash(doc),
            "Catalog rule_set_hash does not match its content.")
    if known_checks is not None:
        require(set(ids) == set(known_checks), "Catalog IDs do not match the implemented evaluators.")
    return doc


def load(path=CATALOG_PATH, known_checks=None):
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise CatalogError("Catalog file is missing or is not valid JSON.") from None
    return validate(doc, known_checks)
