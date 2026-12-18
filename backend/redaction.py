"""Evidence gate applied before anything is stored or printed.

Evaluators already avoid sensitive values; this gate is the final guard. Any text
that still looks like a secret, address, personal identifier or raw path under
a home or log directory is replaced, never published.
"""
import re

REDACTED = "[redacted]"
MAX_TEXT = 2048
HEX_SECRET = re.compile(r"[A-Fa-f0-9]{32,}")
SENSITIVE = re.compile(
    r"\$(?:1|2[aby]|5|6|y|gy|7|argon2\w*)\$"                 # password hash prefixes
    r"|-----BEGIN |\b(?:ssh-(?:rsa|ed25519|dss)\b|authorization:|[a-z]+\[\d+\]:)"
    r"|\b(?:[a-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"      # syslog timestamp prefix
    r"|\bbearer\s+|(?:gh[pousr]_|sk-proj-|AKIA|eyJ)[a-z0-9_-]{12,}"
    r"|\b(?:password|passwd|token|secret|api[_-]?key|authorization|cookie"
    r"|user(?:name)?|login|uid|email|client[_-]?secret|access[_-]?key)\s*[:=]"
    r"|(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"            # IPv4 address
    r"|[\w.+-]+@[\w.-]+"                                      # e-mail address
    r"|(?:^|[\s:(='\"])/(?!etc/(?:passwd|group|shadow|gshadow)\b|tmp\b)[\w.]"
    r"|/(?:home|root|var/log|proc|run|tmp)/"                  # raw paths under sensitive trees
    r"|<\s*[/!a-z]|\b(?:javascript|data|file|vbscript)\s*:|\]\s*\(|\.\./|\\"
    r"|[\x00-\x1f\x7f-\x9f\ud800-\udfff\u202a-\u202e\u2066-\u2069]",
    re.I,
)


def clean_text(value):
    raw = str(value)
    return REDACTED if SENSITIVE.search(raw) else raw[:MAX_TEXT]


def clean_value(value):
    if isinstance(value, bool) or isinstance(value, (int, float)):
        return value
    raw = str(value)
    if HEX_SECRET.fullmatch(raw):
        return REDACTED
    return clean_text(raw)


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
