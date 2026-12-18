"""FSK-01 to FSK-05: /tmp isolation, its mount options and ASLR.

FSK-02 to FSK-04 are evaluated on their own evidence. A failed FSK-01 never turns
them into N/A; it is reported as dependency context instead.
"""
from .. import collectors as c
from ..models import FAIL, MANUAL, NA, PASS, CollectionError, Outcome, error, not_applicable
from .common import sysctl_check

PERSISTENT_UNIT_STATES = {"enabled", "static", "generated", "alias", "indirect"}


def _scope(ctx):
    if ctx.environment_type == "container":
        return not_applicable("Container: mounts are managed by the host, outside this assessment.")
    if ctx.init_system != "systemd":
        return not_applicable("Host is not booted with systemd; the /tmp mount checks assume systemd.")
    return None


def _tmp_facts(host):
    mounts = c.tmp_mounts(host)
    fstab = c.fstab_tmp(host)
    unit = None if fstab else c.unit_state(host, "is-enabled", "tmp.mount")
    unit_options = c.tmp_mount_unit_options(host) if not fstab and unit in PERSISTENT_UNIT_STATES else None
    return {"mounts": mounts, "fstab": fstab, "unit": unit, "unit_options": unit_options}


def _facts(ctx):
    return ctx.once("tmp", _tmp_facts)


def _ambiguous(mounts):
    if len(mounts) > 1:
        return f"{len(mounts)} mounts are stacked on /tmp"
    if mounts and mounts[0]["root"] != "/":
        return "/tmp is a bind mount of a subdirectory"
    return None


def tmp_separate(ctx):
    out_of_scope = _scope(ctx)
    if out_of_scope:
        return out_of_scope
    try:
        facts = _facts(ctx)
    except CollectionError as exc:
        return error("/tmp mount evidence could not be collected.", str(exc))
    mounts = facts["mounts"]
    runtime = [("kernel mount table entries for /tmp", len(mounts))]
    if mounts:
        runtime.append(("live /tmp filesystem type", mounts[0]["fstype"] or "unknown"))
    saved = [("fstab entries for /tmp", len(facts["fstab"]))]
    if facts["unit"] is not None:
        saved.append(("tmp.mount unit file state", facts["unit"]))
    ambiguous = _ambiguous(mounts)
    if ambiguous:
        return Outcome(MANUAL, ambiguous + "; the effective /tmp mount needs review.", saved=saved, runtime=runtime)
    if not mounts:
        return Outcome(FAIL, "/tmp is not a separate mount; it shares the parent filesystem.",
                       saved=saved, runtime=runtime)
    if facts["fstab"] or facts["unit"] in PERSISTENT_UNIT_STATES:
        source = "fstab" if facts["fstab"] else f"tmp.mount ({facts['unit']})"
        return Outcome(PASS, f"/tmp is a separate {mounts[0]['fstype'] or 'filesystem'} mount, persisted by {source}.",
                       saved=saved, runtime=runtime)
    return Outcome(FAIL, "/tmp is mounted now, but neither fstab nor an enabled tmp.mount applies it at boot.",
                   saved=saved, runtime=runtime)


def _tmp_option(ctx, option):
    out_of_scope = _scope(ctx)
    if out_of_scope:
        return out_of_scope
    try:
        facts = _facts(ctx)
    except CollectionError as exc:
        return error("/tmp mount evidence could not be collected.", str(exc))
    mounts = facts["mounts"]
    ambiguous = _ambiguous(mounts)
    if ambiguous:
        return Outcome(MANUAL, ambiguous + f"; {option} cannot be matched to one mount.",
                       runtime=[("kernel mount table entries for /tmp", len(mounts))])
    if not mounts:
        return Outcome(MANUAL, f"No separate /tmp mount exists (see FSK-01). Whether the {option} check is "
                       "not applicable or failed without a separate partition is pending PDF verification.",
                       runtime=[("kernel mount table entries for /tmp", 0)])
    live = option in mounts[0]["options"]
    runtime = [(f"live /tmp options include {option}", live)]
    if len(facts["fstab"]) > 1:
        return Outcome(MANUAL, "fstab has several /tmp entries; the persistent options are ambiguous.",
                       saved=[("fstab entries for /tmp", len(facts["fstab"]))], runtime=runtime)
    persistent = facts["fstab"][0] if facts["fstab"] else facts["unit_options"]
    source = "fstab" if facts["fstab"] else "tmp.mount"
    if not live:
        return Outcome(FAIL, f"The live /tmp mount lacks {option}.", runtime=runtime)
    if persistent is None:
        return Outcome(MANUAL, f"The live /tmp mount has {option}, but no persistent /tmp configuration exists "
                       "to verify it survives a reboot (see FSK-01).", runtime=runtime)
    saved = [(f"{source} /tmp options include {option}", option in persistent)]
    if option not in persistent:
        return Outcome(FAIL, f"The live /tmp mount has {option}, but the persistent {source} options lack it; "
                       "the protection is lost after a reboot.", saved=saved, runtime=runtime)
    return Outcome(PASS, f"{option} is set on the live /tmp mount and in {source}.", saved=saved, runtime=runtime)


def tmp_nodev(ctx):
    return _tmp_option(ctx, "nodev")


def tmp_nosuid(ctx):
    return _tmp_option(ctx, "nosuid")


def tmp_noexec(ctx):
    return _tmp_option(ctx, "noexec")


def aslr(ctx):
    outcome = sysctl_check(ctx, "kernel.randomize_va_space", 2)
    if outcome.status == NA:
        return outcome
    try:
        if "norandmaps" in ctx.host.read_text("/proc/cmdline").split():
            outcome.supplemental.append("The kernel command line contains norandmaps, which disables "
                                        "randomisation at boot (non-scored context).")
    except OSError:
        outcome.supplemental.append("The kernel command line could not be read (non-scored).")
    return outcome


CHECKS = {
    "FSK-01-TMP-SEP": tmp_separate,
    "FSK-02-TMP-NDEV": tmp_nodev,
    "FSK-03-TMP-NSUID": tmp_nosuid,
    "FSK-04-TMP-NEXEC": tmp_noexec,
    "FSK-05-ASLR": aslr,
}
