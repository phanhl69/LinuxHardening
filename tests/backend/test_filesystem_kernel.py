import pytest
from backend.demo import ROOT_MOUNT, TMP_MOUNT
from support import evaluate

FULL = TMP_MOUNT.replace("nodev,relatime", "nodev,noexec,relatime")
OPTION_CHECKS = ("FSK-02-TMP-NDEV", "FSK-03-TMP-NSUID", "FSK-04-TMP-NEXEC")


def mounts(host, *lines):
    host.file("/proc/self/mountinfo", ROOT_MOUNT + "".join(lines))


def no_fstab(host, unit_state=None):
    host.file("/etc/fstab", "UUID=demo / ext4 defaults 0 1\n")
    host.unit("tmp.mount", "active" if unit_state else "inactive", unit_state)


@pytest.mark.parametrize("change,expected", [
    (lambda h: None, "PASS"),
    (lambda h: (mounts(h), no_fstab(h)), "FAIL"),
    (lambda h: no_fstab(h), "FAIL"),
    (lambda h: no_fstab(h, "masked"), "FAIL"),
    (lambda h: no_fstab(h, "enabled"), "PASS"),
    (lambda h: mounts(h, FULL, FULL.replace("31 25", "32 31")), "MANUAL"),
    (lambda h: mounts(h, FULL.replace(" / /tmp", " /srv/tmp /tmp")), "MANUAL"),
    (lambda h: h.deny("/proc/self"), "ERROR"),
    (lambda h: h.file("/proc/self/mountinfo", "garbage\n"), "ERROR"),
])
def test_tmp_separate(host, change, expected):
    change(host)
    assert evaluate("FSK-01-TMP-SEP", host).status == expected


@pytest.mark.parametrize("environment,init", [("container", "systemd"), ("vm", "other")])
def test_tmp_checks_out_of_scope(host, environment, init):
    for check in ("FSK-01-TMP-SEP",) + OPTION_CHECKS:
        assert evaluate(check, host, environment, init).status == "N/A"


def test_options_pass_when_live_and_persistent_agree(host):
    assert [evaluate(c, host).status for c in OPTION_CHECKS] == ["PASS"] * 3


def test_missing_tmp_mount_is_never_na(host):
    """Regression guard: FSK-01 FAIL must not turn FSK-02..04 into N/A."""
    mounts(host)
    no_fstab(host)
    assert evaluate("FSK-01-TMP-SEP", host).status == "FAIL"
    assert [evaluate(c, host).status for c in OPTION_CHECKS] == ["MANUAL"] * 3


def test_effective_mount_with_wrong_persistence_is_still_evaluated(host):
    no_fstab(host)
    mounts(host, TMP_MOUNT)
    assert evaluate("FSK-01-TMP-SEP", host).status == "FAIL"
    assert [evaluate(c, host).status for c in OPTION_CHECKS] == ["MANUAL", "MANUAL", "FAIL"]


@pytest.mark.parametrize("live,saved,expected", [
    ("rw,nosuid,nodev,noexec", "defaults,nosuid,nodev,noexec", ("PASS", "PASS", "PASS")),
    ("rw,nosuid,nodev", "defaults,nosuid,nodev,noexec", ("PASS", "PASS", "FAIL")),
    ("rw,nosuid,nodev,noexec", "defaults,nosuid,noexec", ("FAIL", "PASS", "PASS")),
    ("rw,nosuid,nodev,noexec", "defaults", ("FAIL", "FAIL", "FAIL")),
])
def test_live_and_persistent_options(host, live, saved, expected):
    mounts(host, FULL.replace("rw,nosuid,nodev,noexec,relatime", live))
    host.file("/etc/fstab", f"tmpfs /tmp tmpfs {saved} 0 0\n")
    assert tuple(evaluate(c, host).status for c in OPTION_CHECKS) == expected


def test_tmp_mount_unit_options_are_persistent_source(host):
    no_fstab(host, "enabled")
    host.file("/etc/systemd/system/tmp.mount", "[Mount]\nWhat=tmpfs\nWhere=/tmp\nOptions=mode=1777,nosuid,nodev\n")
    assert tuple(evaluate(c, host).status for c in OPTION_CHECKS) == ("PASS", "PASS", "FAIL")


def test_options_match_whole_tokens_only(host):
    mounts(host, FULL.replace("nodev,", "nodevfoo,"))
    assert evaluate("FSK-02-TMP-NDEV", host).status == "FAIL"


@pytest.mark.parametrize("change,expected", [
    (lambda h: None, "PASS"),
    (lambda h: h.file("/proc/sys/kernel/randomize_va_space", "1\n"), "FAIL"),
    (lambda h: h.file("/proc/sys/kernel/randomize_va_space", "0\n"), "FAIL"),
    (lambda h: h.file("/etc/sysctl.d/99-b.conf", "kernel.randomize_va_space = 0\n"), "FAIL"),
    (lambda h: h.remove("/etc/sysctl.d/60-hardening.conf"), "MANUAL"),
    (lambda h: h.deny("/proc/sys/kernel"), "ERROR"),
])
def test_aslr(host, change, expected):
    change(host)
    assert evaluate("FSK-05-ASLR", host).status == expected


def test_aslr_norandmaps_context(host):
    host.file("/proc/sys/kernel/randomize_va_space", "0\n")
    host.file("/proc/cmdline", "ro quiet norandmaps\n")
    outcome = evaluate("FSK-05-ASLR", host)
    assert outcome.status == "FAIL" and "norandmaps" in outcome.supplemental[0]
    assert evaluate("FSK-05-ASLR", host, environment_type="container").status == "N/A"
