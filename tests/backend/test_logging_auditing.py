import pytest
from support import RecordingHost, evaluate

DROPIN = "/etc/systemd/journald.conf.d/60-journald.conf"
TIMERS = ("systemctl", "list-unit-files", "--type=timer", "--no-legend", "--no-pager")


@pytest.mark.parametrize("change,expected", [
    (lambda h: None, "PASS"),
    (lambda h: h.file("/etc/systemd/journald.conf.d/99-override.conf", "[Journal]\nForwardToSyslog=yes\n"), "FAIL"),
    (lambda h: h.remove("/etc/systemd/journald.conf.d"), "FAIL"),
    (lambda h: h.file(DROPIN, "[Journal]\n#ForwardToSyslog=no\nStorage=persistent\n"), "FAIL"),
    (lambda h: h.file(DROPIN, "[Upload]\nForwardToSyslog=no\n"), "FAIL"),
    (lambda h: h.file(DROPIN, "[Journal]\nForwardToSyslog=maybe\n"), "ERROR"),
    (lambda h: h.deny("/etc/systemd/journald.conf.d"), "ERROR"),
    (lambda h: h.file(DROPIN, "[Journal]\nForwardToSyslog=false\n"), "PASS"),
])
def test_forward_to_syslog(host, change, expected):
    change(host)
    assert evaluate("LOG-01-JRN-FWD", host).status == expected


def test_etc_dropin_replaces_same_name_in_usr_lib(host):
    host.file("/usr/lib/systemd/journald.conf.d/60-journald.conf", "[Journal]\nForwardToSyslog=yes\n")
    assert evaluate("LOG-01-JRN-FWD", host).status == "PASS"


def test_coexisting_rsyslog_does_not_fail(host):
    host.unit("rsyslog.service", "active", "enabled")
    assert evaluate("LOG-01-JRN-FWD", host).status == "PASS"


def test_reload_lag_is_supplemental_only(host):
    host.file(DROPIN, "[Journal]\nForwardToSyslog=no\nStorage=persistent\n", mtime=500.0)
    outcome = evaluate("LOG-01-JRN-FWD", host)
    assert outcome.status == "PASS" and "restart may be required" in outcome.supplemental[0]


def test_journald_checks_need_systemd(host):
    for check in ("LOG-01-JRN-FWD", "LOG-02-JRN-ACT", "LOG-04-JRN-STOR"):
        assert evaluate(check, host, init_system="other").status == "N/A"


@pytest.mark.parametrize("active,enabled,expected", [
    ("active", "static", "PASS"), ("inactive", "static", "FAIL"), ("failed", "static", "FAIL"),
    ("activating", "static", "MANUAL"), ("unknown-state", "static", "ERROR"),
])
def test_journald_active(host, active, enabled, expected):
    host.unit("systemd-journald.service", active, enabled)
    assert evaluate("LOG-02-JRN-ACT", host).status == expected


def test_journald_active_errors_and_masked(host):
    host.unit("systemd-journald.service", "active", "masked")
    outcome = evaluate("LOG-02-JRN-ACT", host)
    assert outcome.status == "PASS" and "masked" in outcome.supplemental[0]
    host.cmd(("systemctl", "is-active", "systemd-journald.service"), "", rc=1, err="Failed to connect to bus")
    assert evaluate("LOG-02-JRN-ACT", host).status == "ERROR"


@pytest.mark.parametrize("value,expected", [
    ("persistent", "PASS"), ("volatile", "FAIL"), ("none", "FAIL"), ("auto", "FAIL"), ("disk", "ERROR"),
])
def test_journald_storage(host, value, expected):
    host.file(DROPIN, f"[Journal]\nForwardToSyslog=no\nStorage={value}\n")
    assert evaluate("LOG-04-JRN-STOR", host).status == expected


def test_storage_absent_fails_and_directory_is_supplemental(host):
    host.remove("/var/log/journal")
    assert evaluate("LOG-04-JRN-STOR", host).supplemental == ["The persistent journal directory does not exist "
                                                              "(non-scored)."]
    host.remove("/etc/systemd/journald.conf.d")
    assert evaluate("LOG-04-JRN-STOR", host).status == "FAIL"


@pytest.mark.parametrize("change,expected", [
    (lambda h: None, "PASS"),
    (lambda h: h.file("/var/log/custom.log", mode=0o666, uid=0, gid=4), "FAIL"),
    (lambda h: h.file("/var/log/syslog", mode=0o640, uid=104, gid=1000), "FAIL"),
    (lambda h: h.file("/var/log/wtmp", mode=0o666, uid=0, gid=43), "FAIL"),
    (lambda h: h.file("/var/log/cloud-init.log", mode=0o644, uid=0, gid=4), "PASS"),
    (lambda h: h.file("/var/log/sssd/sssd.log", mode=0o660, uid=0, gid=0), "PASS"),
    (lambda h: h.file("/var/log/app/daemon.log", mode=0o640, uid=1, gid=110), "PASS"),
    (lambda h: h.file("/var/log/vendor.log", mode=0o640, uid=1000, gid=4), "MANUAL"),
    (lambda h: (h.file("/opt/x.log", mode=0o640), h.link("/var/log/x.log", "../../opt/x.log")), "MANUAL"),
    (lambda h: h.link("/var/log/stale.log", "gone.log"), "ERROR"),
    (lambda h: h.file("/var/log/orphan.log", mode=0o640, uid=4242, gid=0), "ERROR"),
    (lambda h: h.remove("/var/log"), "ERROR"),
])
def test_logfile_access(host, change, expected):
    change(host)
    assert evaluate("LOG-03-LOG-PERM", host).status == expected


def test_partial_scan_keeps_violations(host):
    host.file("/var/log/test_open.log", mode=0o666, uid=0, gid=4)
    host.dir("/var/log/private", 0o700).deny("/var/log/private")
    outcome = evaluate("LOG-03-LOG-PERM", host)
    assert outcome.status == "ERROR" and outcome.partial_scan
    assert outcome.violations == ["test_open.log: mode 0666 exceeds 0640 (extra group permission w, other permission rw)"]


def test_special_bits_on_log_are_supplemental(host):
    host.file("/var/log/syslog", mode=0o2640, uid=104, gid=4)
    outcome = evaluate("LOG-03-LOG-PERM", host)
    assert outcome.status == "PASS" and "special bits" in outcome.supplemental[0]


def test_log_contents_are_never_read_and_paths_are_relative(host):
    host.file("/var/log/we ird@name.log", "secret line", mode=0o666, uid=0, gid=4)
    recording = RecordingHost(host)
    outcome = evaluate("LOG-03-LOG-PERM", recording)
    assert not [path for path in recording.read if path.startswith("/var/log")]
    assert outcome.violations[0].startswith("we_ird_name.log:")


def test_logfile_violations_do_not_expose_account_or_group_names(host):
    host.file("/var/log/syslog", mode=0o666, uid=1000, gid=1000)
    outcome = evaluate("LOG-03-LOG-PERM", host)
    assert outcome.status == "FAIL"
    joined = " ".join(outcome.violations)
    assert "labadmin" not in joined
    assert "regular account" in joined and "non-system group" in joined


def test_readme_symlink_exemption_is_root_only(host):
    assert evaluate("LOG-03-LOG-PERM", host).status == "PASS"
    host.file("/opt/x.log", mode=0o640)
    host.link("/var/log/sub/README", "../../../opt/x.log")
    outcome = evaluate("LOG-03-LOG-PERM", host)
    assert outcome.status == "MANUAL" and "sub/README" in outcome.reason


def test_logfile_label_masks_identifier_segments_only(host):
    for path in ("/var/log/user=alice.log", "/var/log/sub/uid_1000.log",
                 "/var/log/login-bob.log", "/var/log/user.log", "/var/log/custom_app.log"):
        host.file(path, mode=0o666, uid=0, gid=4)
    outcome = evaluate("LOG-03-LOG-PERM", host)
    assert outcome.status == "FAIL"
    joined = " ".join(outcome.violations)
    assert "alice" not in joined and "1000" not in joined and "bob" not in joined
    assert "[redacted-id]:" in joined and "sub/[redacted-id]:" in joined
    assert "user.log:" in joined and "custom_app.log:" in joined


def aide_cron(host, line, cron_state="active"):
    host.cmd(TIMERS, "apt-daily.timer enabled enabled\n")
    host.file("/etc/cron.d/aide", line)
    host.unit("cron.service", cron_state, "enabled")


@pytest.mark.parametrize("change,expected", [
    (lambda h: None, "PASS"),
    (lambda h: aide_cron(h, "0 5 * * * root /usr/bin/aide.wrapper --config /etc/aide/aide.conf --check\n"), "PASS"),
    (lambda h: aide_cron(h, "0 5 * * * root /usr/bin/aide --check\n", "inactive"), "FAIL"),
    (lambda h: aide_cron(h, "#0 5 * * * root /usr/bin/aide --check\n"), "FAIL"),
    (lambda h: h.unit("dailyaidecheck.timer", "inactive", "disabled"), "FAIL"),
    (lambda h: h.unit("dailyaidecheck.service", "inactive", "masked"), "FAIL"),
    (lambda h: h.cmd(("systemctl", "show", "--timestamp=unix", "-p", "ExecStart", "--value", "dailyaidecheck.service"),
                     "{ path=/opt/fim/run ; }\n"), "MANUAL"),
    (lambda h: (h.cmd(TIMERS, ""), h.deny("/var/spool/cron/crontabs")), "ERROR"),
    (lambda h: (h.cmd(TIMERS, "", rc=1, err="Failed to connect to bus")), "ERROR"),
])
def test_aide_schedule(host, change, expected):
    change(host)
    assert evaluate("LOG-05-AIDE-CHK", host).status == expected


def test_missing_aide_is_fail_not_na(host):
    host.package("aide", installed=False)
    host.cmd(TIMERS, "")
    outcome = evaluate("LOG-05-AIDE-CHK", host)
    assert outcome.status == "FAIL" and "6.3.1" in outcome.reason


def test_schedule_and_database_are_separate(host):
    host.remove("/var/lib/aide/aide.db")
    outcome = evaluate("LOG-05-AIDE-CHK", host)
    assert outcome.status == "PASS" and "No AIDE baseline database" in outcome.supplemental[0]


def test_unreadable_root_crontab_is_partial_error(host):
    host.cmd(TIMERS, "")
    host.deny("/var/spool/cron/crontabs")
    outcome = evaluate("LOG-05-AIDE-CHK", host)
    assert outcome.status == "ERROR" and outcome.partial_scan
