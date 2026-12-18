"""NET-01 to NET-05: SSH, UFW and TCP SYN cookies."""
import re

from .. import collectors as c
from ..models import FAIL, MANUAL, PASS, CollectionError, Outcome, error, not_applicable
from .common import sysctl_check

SAFE_RULE = re.compile(r"[0-9]{1,5}(?::[0-9]{1,5})?(?:/(?:tcp|udp))?|[A-Za-z][A-Za-z0-9 _-]{0,40}")


def _ssh(ctx, keyword, expected, label):
    try:
        if not ctx.once("pkg:openssh-server", lambda h: c.package_installed(h, "openssh-server")):
            return not_applicable("openssh-server is not installed on this host.")
        settings = ctx.once("sshd", c.sshd_effective)
    except CollectionError as exc:
        return error("The effective SSH configuration could not be collected.", str(exc))
    value = settings.get(keyword)
    if value is None:
        return error("sshd -T output has no " + keyword + " line.", "Unparseable sshd -T output.")
    runtime = [(f"sshd -T effective {keyword}", value)]
    if value != expected:
        return Outcome(FAIL, f"Effective {label} is {value}; required {expected}.", runtime=runtime)
    try:
        match_keywords = ctx.once("sshd-match", c.sshd_match_keywords)
    except CollectionError as exc:
        return error("sshd_config Match blocks could not be inspected.", str(exc), runtime=runtime)
    saved = [(f"sshd_config Match blocks setting {label}", keyword in match_keywords)]
    if keyword in match_keywords:
        return Outcome(MANUAL, f"Global {label} is {expected}, but a Match block sets {label} for some "
                       "connections; the effective policy for those contexts needs review.",
                       saved=saved, runtime=runtime)
    return Outcome(PASS, f"Effective {label} is {expected}.", saved=saved, runtime=runtime)


def ssh_root_login(ctx):
    return _ssh(ctx, "permitrootlogin", "no", "PermitRootLogin")


def ssh_pam(ctx):
    return _ssh(ctx, "usepam", "yes", "UsePAM")


def ufw_service(ctx):
    problems, errors, saved, runtime = [], [], [], []
    try:
        installed = ctx.once("pkg:ufw", lambda h: c.package_installed(h, "ufw"))
    except CollectionError as exc:
        return error("The ufw package state could not be collected.", str(exc))
    saved.append(("dpkg-query ufw installed", installed))
    if not installed:
        return Outcome(FAIL, "ufw is not installed; UFW is the selected lab firewall.", saved=saved)
    for verb, good, label, bucket in (("is-enabled", "enabled", "unit file state", saved),
                                      ("is-active", "active", "active state", runtime)):
        try:
            state = c.unit_state(ctx.host, verb, "ufw.service")
        except CollectionError as exc:
            errors.append(str(exc))
            continue
        bucket.append((f"ufw.service {label}", state))
        if state != good:
            problems.append(f"ufw.service {label} is {state}")
    try:
        status = ctx.once("ufw", c.ufw_status)["status"]
        runtime.append(("ufw status", status))
        if status != "active":
            problems.append(f"ufw reports Status {status}")
    except CollectionError as exc:
        errors.append(str(exc))
    if problems:
        return Outcome(FAIL, "; ".join(problems) + ".", saved=saved, runtime=runtime,
                       violations=problems)
    if errors:
        return error("ufw service state could not be fully collected.", " ".join(errors),
                     saved=saved, runtime=runtime)
    return Outcome(PASS, "ufw is installed, enabled, active and filtering.", saved=saved, runtime=runtime)


def ufw_incoming(ctx):
    context = "NET-03 is evaluated separately; this check does not become N/A when it fails."
    try:
        status = ctx.once("ufw", c.ufw_status)
    except CollectionError as exc:
        try:
            installed = ctx.once("pkg:ufw", lambda h: c.package_installed(h, "ufw"))
        except CollectionError:
            installed = True
        if not installed:
            return Outcome(FAIL, "ufw is not installed, so no default incoming policy is enforced. " + context,
                           saved=[("dpkg-query ufw installed", False)])
        return error("The ufw default policy could not be collected.", str(exc))
    runtime = [("ufw status", status["status"])]
    if status["status"] != "active":
        return Outcome(FAIL, "ufw is inactive, so no default incoming policy is enforced. " + context,
                       runtime=runtime)
    if status["incoming"] is None:
        return error("ufw status has no default incoming policy.", "Unparseable ufw status output.",
                     runtime=runtime)
    runtime.append(("ufw default incoming policy", status["incoming"]))
    rules = sorted({rule for rule in status["allow_in"] if SAFE_RULE.fullmatch(rule)})
    supplemental = []
    if status["allow_in"]:
        shown = ", ".join(rules[:20]) or "rules with address details"
        supplemental.append(f"{len(status['allow_in'])} incoming allow rule(s) for: {shown}. "
                            "Review each against the approved services (non-scored).")
    if status["incoming"] == "deny":
        return Outcome(PASS, "ufw is active and the default incoming policy is deny.",
                       runtime=runtime, supplemental=supplemental)
    if status["incoming"] == "reject":
        return Outcome(MANUAL, "Default incoming policy is reject; whether CIS accepts reject is pending "
                       "PDF verification.", runtime=runtime, supplemental=supplemental)
    return Outcome(FAIL, f"Default incoming policy is {status['incoming']}; required deny.",
                   runtime=runtime, supplemental=supplemental,
                   violations=[f"default incoming policy {status['incoming']}"])


def syn_cookies(ctx):
    return sysctl_check(ctx, "net.ipv4.tcp_syncookies", 1)


CHECKS = {
    "NET-01-SSH-ROOT": ssh_root_login,
    "NET-02-SSH-PAM": ssh_pam,
    "NET-03-UFW-SVC": ufw_service,
    "NET-04-UFW-IN": ufw_incoming,
    "NET-05-SYNCOOK": syn_cookies,
}
