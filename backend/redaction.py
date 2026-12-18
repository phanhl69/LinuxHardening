"""Evidence gate applied before anything is stored or printed.

Evaluators already avoid sensitive values; this gate is the final guard. Any text
that still looks like a secret, address, personal identifier or raw path under
a home or log directory is replaced, never published.
"""
import re

REDACTED = "[redacted]"
MAX_TEXT = 2048
SENSITIVE = re.compile(
    r"\$(?:1|2[aby]|5|6|y|gy|7|argon2\w*)\$"                 # password hash prefixes
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----|ssh-(?:rsa|ed25519|dss) "
    r"|\b(?:password|passwd|token|secret|api[_-]?key|authorization|cookie)\s*[:=]"
    r"|(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"            # IPv4 address
    r"|\b[\w.+-]+@[\w-]+\.[\w.-]+\b"                         # e-mail address
    r"|/(?:home|root|var/log|proc|run)/"                     # raw paths under sensitive trees
    r"|[\x00-\x1f\x7f]",
    re.I,
)


def clean_text(value):
    text = str(value)[:MAX_TEXT]
    return REDACTED if SENSITIVE.search(text) else text


def clean_value(value):
    if isinstance(value, bool) or isinstance(value, (int, float)):
        return value
    return clean_text(value)


def clean_result(result):
    for key in ("reason", "na_reason", "error_detail"):
        if result[key] is not None:
            result[key] = clean_text(result[key])
    for key in ("confirmed_violations", "supplemental_findings"):
        result[key] = [clean_text(item) for item in result[key]][:128]
    for key in ("saved_evidence", "runtime_evidence"):
        for item in result[key]:
            item["source"] = clean_text(item["source"])
            item["value"] = clean_value(item["value"])
    result["evidence_redacted"] = True
    return result
