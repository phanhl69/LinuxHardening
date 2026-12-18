"""Evaluation helpers shared by several domains."""
from .. import collectors as c
from ..models import FAIL, MANUAL, PASS, CollectionError, Outcome, error, not_applicable

WHO = (("owner", 6), ("group", 3), ("other", 0))


def excess_bits(mode, ceiling):
    """Describe permission bits above the 3-digit CIS ceiling, or '' if none."""
    extra = mode & 0o777 & ~ceiling
    parts = []
    for who, shift in WHO:
        bits = (extra >> shift) & 0o7
        if bits:
            letters = "".join(letter for letter, bit in (("r", 4), ("w", 2), ("x", 1)) if bits & bit)
            parts.append(f"{who} permission {letters}")
    return ", ".join(parts)


def special_bits_note(label, mode):
    """Special bits are stricter than the CIS 3-digit mask: report, never score."""
    if mode & 0o7000:
        return (f"{label} has special bits {mode & 0o7000:04o} set; outside the CIS 3-digit mask, "
                "reported for review only (non-scored).")
    return None


def sysctl_check(ctx, key, expected):
    if ctx.environment_type == "container":
        return not_applicable("Container shares the host kernel; kernel parameters belong to the host.")
    try:
        facts = ctx.once("sysctl:" + key, lambda h: c.sysctl(h, key))
    except CollectionError as exc:
        return error(f"{key} could not be collected.", str(exc))
    if facts["runtime"] is None:
        return not_applicable(f"The running kernel does not expose {key}.")
    runtime = [(f"procfs {key}", facts["runtime"])]
    saved = [(f"sysctl.d resolution {key}",
              "not set" if facts["persisted"] is None else facts["persisted"])]
    if facts["winner"]:
        saved.append(("sysctl.d winning file", facts["winner"]))
    problems = []
    if facts["runtime"] != expected:
        problems.append(f"runtime value is {facts['runtime']}")
    if facts["persisted"] is not None and facts["persisted"] != expected:
        problems.append(f"effective persistent value is {facts['persisted']} ({facts['winner']})")
    if problems:
        return Outcome(FAIL, f"{key} must be {expected}: " + "; ".join(problems) + ".",
                       saved=saved, runtime=runtime)
    if facts["persisted"] is None:
        return Outcome(MANUAL, f"Runtime {key} is {expected} but no persistent setting exists; whether CIS "
                       "accepts the kernel default is pending PDF verification.", saved=saved, runtime=runtime)
    return Outcome(PASS, f"Runtime and persistent {key} are both {expected}.", saved=saved, runtime=runtime)
