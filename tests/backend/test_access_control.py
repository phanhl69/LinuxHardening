import pytest
from support import RecordingHost, evaluate

SUDOERS = "Defaults env_reset\n@includedir /etc/sudoers.d\n"


@pytest.mark.parametrize("check,path", [("ACC-01-PASSWD", "/etc/passwd"), ("ACC-03-GROUP", "/etc/group")])
@pytest.mark.parametrize("mode,uid,gid,expected", [
    (0o644, 0, 0, "PASS"), (0o600, 0, 0, "PASS"), (0o664, 0, 0, "FAIL"), (0o646, 0, 0, "FAIL"),
    (0o744, 0, 0, "FAIL"), (0o644, 1000, 0, "FAIL"), (0o644, 0, 1000, "FAIL"),
])
def test_identity_file_ceiling(host, check, path, mode, uid, gid, expected):
    host.file(path, host.nodes[path]["content"], mode=mode, uid=uid, gid=gid)
    assert evaluate(check, host).status == expected


def test_special_bit_only_is_supplemental(host):
    host.file("/etc/passwd", host.nodes["/etc/passwd"]["content"], mode=0o4644)
    outcome = evaluate("ACC-01-PASSWD", host)
    assert outcome.status == "PASS"
    assert "special bits" in outcome.supplemental[0]


@pytest.mark.parametrize("target_mode,expected", [(0o644, "MANUAL"), (0o666, "FAIL")])
def test_symlink(host, target_mode, expected):
    content = host.nodes["/etc/passwd"]["content"]
    host.file("/etc/alt/passwd", content, mode=target_mode)
    host.link("/etc/passwd", "alt/passwd")
    assert evaluate("ACC-01-PASSWD", host).status == expected


@pytest.mark.parametrize("change", [
    lambda h: h.link("/etc/passwd", "missing"),
    lambda h: h.remove("/etc/passwd"),
    lambda h: h.dir("/etc/passwd"),
    lambda h: h.deny("/etc"),
])
def test_identity_file_errors(host, change):
    change(host)
    assert evaluate("ACC-01-PASSWD", host).status == "ERROR"


@pytest.mark.parametrize("mode,gid,expected", [
    (0o640, 42, "PASS"), (0o600, 0, "PASS"), (0o000, 0, "PASS"), (0o644, 42, "FAIL"),
    (0o660, 42, "FAIL"), (0o640, 4, "FAIL"), (0o640, 999, "ERROR"),
])
def test_shadow(host, mode, gid, expected):
    host.file("/etc/shadow", "", mode=mode, gid=gid)
    assert evaluate("ACC-02-SHADOW", host).status == expected


def test_shadow_is_never_opened(host):
    recording = RecordingHost(host)
    evaluate("ACC-02-SHADOW", recording)
    evaluate("ACC-04-PW-EXP", recording)
    assert "/etc/shadow" not in recording.read


@pytest.mark.parametrize("change,expected", [
    (lambda h: None, "PASS"),
    (lambda h: h.file("/etc/login.defs", "PASS_MAX_DAYS 99999\n"), "FAIL"),
    (lambda h: h.file("/etc/login.defs", "PASS_MAX_DAYS 0\n"), "FAIL"),
    (lambda h: h.file("/etc/login.defs", "# PASS_MAX_DAYS 365\n"), "FAIL"),
    (lambda h: h.file("/etc/login.defs", "PASS_MAX_DAYS 365\nPASS_MAX_DAYS 90\n"), "ERROR"),
    (lambda h: h.remove("/etc/login.defs"), "ERROR"),
    (lambda h: h.cmd(("passwd", "-S", "-a"), "labadmin P 12/01/2026 0 99999 7 -1\n"), "FAIL"),
    (lambda h: h.cmd(("passwd", "-S", "-a"), "labadmin P 12/01/2026 0 -1 7 -1\n"), "FAIL"),
    (lambda h: h.cmd(("passwd", "-S", "-a"), "labadmin L 12/01/2026 0 99999 7 -1\n"), "PASS"),
    (lambda h: h.cmd(("passwd", "-S", "-a"), "", rc=1, err="passwd: Permission denied.\n"), "ERROR"),
    (lambda h: h.file("/etc/nsswitch.conf", "passwd: files sss\nshadow: files sss\n"), "MANUAL"),
    (lambda h: (h.file("/etc/login.defs", "PASS_MAX_DAYS 99999\n"), h.cmd(("passwd", "-S", "-a"), "", rc=1)),
     "FAIL"),
])
def test_password_expiry(host, change, expected):
    change(host)
    assert evaluate("ACC-04-PW-EXP", host).status == expected


def test_password_expiry_reports_categories_not_names(host):
    host.cmd(("passwd", "-S", "-a"), "root P 12/01/2026 0 99999 7 -1\nlabadmin P 12/01/2026 0 99999 7 -1\n")
    outcome = evaluate("ACC-04-PW-EXP", host)
    text = repr(outcome)
    assert outcome.status == "FAIL" and "1 regular" in text and "1 root" in text
    assert "labadmin" not in text


def sudo_host(host, sudoers=SUDOERS, **dropins):
    host.package("sudo")
    host.cmd(("visudo", "-c"), "/etc/sudoers: parsed OK\n")
    host.file("/etc/sudoers", sudoers, mode=0o440)
    host.dir("/etc/sudoers.d", 0o750)
    for name, text in dropins.items():
        host.file("/etc/sudoers.d/" + name, text, mode=0o440)
    return host


@pytest.mark.parametrize("sudoers,dropins,expected", [
    (SUDOERS + 'Defaults logfile="/var/log/sudo.log"\n', {}, "PASS"),
    ("Defaults env_reset, logfile=/var/log/sudo.log, use_pty\n", {}, "PASS"),
    (SUDOERS, {"10_log": 'Defaults logfile="/var/log/sudo.log"\n'}, "PASS"),
    (SUDOERS, {}, "FAIL"),
    (SUDOERS, {"cis.conf": 'Defaults logfile="/var/log/sudo.log"\n'}, "FAIL"),
    (SUDOERS, {"10_log~": 'Defaults logfile="/var/log/sudo.log"\n'}, "FAIL"),
    (SUDOERS, {"10_log": 'Defaults logfile="/var/log/sudo.log"\n', "20_off": "Defaults !logfile\n"}, "FAIL"),
    (SUDOERS, {"10_log": 'Defaults:alice logfile="/var/log/alice.log"\n'}, "FAIL"),
    ('Defaults env_reset\n#Defaults logfile="/var/log/sudo.log"\n', {}, "FAIL"),
    ('Defaults env_reset\n', {"10_log": 'Defaults logfile="/var/log/sudo.log"\n'}, "FAIL"),
])
def test_sudo_logfile(host, sudoers, dropins, expected):
    assert evaluate("ACC-05-SUDO-LOG", sudo_host(host, sudoers, **dropins)).status == expected


def test_ignored_dropin_is_reported(host):
    outcome = evaluate("ACC-05-SUDO-LOG", sudo_host(host, SUDOERS, **{"cis.conf": "Defaults logfile=/x\n"}))
    assert outcome.status == "FAIL" and "ignores" in outcome.supplemental[0]


def test_sudo_errors_and_scope(host):
    assert evaluate("ACC-05-SUDO-LOG", host).status == "N/A"
    sudo_host(host)
    host.cmd(("visudo", "-c"), "", rc=1, err="visudo: /etc/sudoers: Permission denied\n")
    assert evaluate("ACC-05-SUDO-LOG", host).status == "ERROR"
    host.cmd(("visudo", "-c"), "/etc/sudoers: parsed OK\n")
    host.deny("/etc/sudoers.d")
    assert evaluate("ACC-05-SUDO-LOG", host).status == "ERROR"


def test_sudoers_skips_directories_and_broken_symlinks(host):
    sudo_host(host, SUDOERS, **{"10_log": 'Defaults logfile="/var/log/sudo.log"\n'})
    host.dir("/etc/sudoers.d/backup", 0o750)
    host.dir("/etc/sudoers.d/backup.d", 0o750)
    host.link("/etc/sudoers.d/broken", "does_not_exist")
    assert evaluate("ACC-05-SUDO-LOG", host).status == "PASS"


def test_sudoers_unreadable_dropin_errors(host):
    sudo_host(host, SUDOERS, **{"10_log": 'Defaults logfile="/var/log/sudo.log"\n'})
    host.deny("/etc/sudoers.d/10_log")
    assert evaluate("ACC-05-SUDO-LOG", host).status == "ERROR"


@pytest.mark.parametrize("sudoers,dropins", [
    (SUDOERS, {}),
    (SUDOERS, {"10_log": "Defaults !logfile\n"}),
    (SUDOERS, {"10_log": 'Defaults:alice logfile="/var/log/alice.log"\n'}),
])
def test_sudo_logfile_fail_populates_violations(host, sudoers, dropins):
    outcome = evaluate("ACC-05-SUDO-LOG", sudo_host(host, sudoers, **dropins))
    assert outcome.status == "FAIL"
    assert len(outcome.violations) == 1 and outcome.violations[0] in outcome.reason
