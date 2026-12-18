import pytest
from support import evaluate

UFW_RULES = "Status: active\nDefault: {} (incoming), allow (outgoing), disabled (routed)\n"


def sshd(host, text):
    host.cmd(("sshd", "-T"), text)


@pytest.mark.parametrize("change,expected", [
    (lambda h: None, "PASS"),
    (lambda h: sshd(h, "permitrootlogin yes\nusepam yes\n"), "FAIL"),
    (lambda h: sshd(h, "permitrootlogin prohibit-password\nusepam yes\n"), "FAIL"),
    (lambda h: h.cmd(("sshd", "-T"), "", rc=255, err="no hostkeys available"), "ERROR"),
    (lambda h: sshd(h, "usepam yes\n"), "ERROR"),
    (lambda h: h.missing_cmd(("sshd", "-T")), "ERROR"),
    (lambda h: h.package("openssh-server", installed=False), "N/A"),
    (lambda h: h.file("/etc/ssh/sshd_config", "PermitRootLogin no\nMatch Address 192.0.2.0/24\n  PermitRootLogin yes\n"),
     "MANUAL"),
    (lambda h: h.file("/etc/ssh/sshd_config.d/50-lab.conf", "Match User backup\n PermitRootLogin yes\n"), "MANUAL"),
    (lambda h: h.file("/etc/ssh/sshd_config.d/50-lab.conf", "Match User backup\n X11Forwarding no\n"), "PASS"),
    (lambda h: h.deny("/etc/ssh/sshd_config"), "ERROR"),
])
def test_root_login(host, change, expected):
    change(host)
    assert evaluate("NET-01-SSH-ROOT", host).status == expected


def test_root_login_evidence_is_runtime(host):
    outcome = evaluate("NET-01-SSH-ROOT", host)
    assert outcome.runtime == [("sshd -T effective permitrootlogin", "no")]


@pytest.mark.parametrize("text,expected", [
    ("permitrootlogin no\nusepam yes\npasswordauthentication yes\n", "PASS"),
    ("permitrootlogin no\nusepam yes\npasswordauthentication no\npubkeyauthentication yes\n", "PASS"),
    ("permitrootlogin no\nusepam no\n", "FAIL"),
])
def test_use_pam_does_not_imply_key_only(host, text, expected):
    sshd(host, text)
    assert evaluate("NET-02-SSH-PAM", host).status == expected


@pytest.mark.parametrize("change,expected", [
    (lambda h: None, "PASS"),
    (lambda h: h.package("ufw", installed=False), "FAIL"),
    (lambda h: h.unit("ufw.service", "inactive", "masked"), "FAIL"),
    (lambda h: h.unit("ufw.service", "active", "disabled"), "FAIL"),
    (lambda h: h.cmd(("ufw", "status", "verbose"), "Status: inactive\n"), "FAIL"),
    (lambda h: h.cmd(("ufw", "status", "verbose"), "ERROR: You need to be root\n", rc=1), "ERROR"),
    (lambda h: h.cmd(("systemctl", "is-enabled", "ufw.service"), "", rc=1, err="Failed to connect to bus"), "ERROR"),
])
def test_ufw_service(host, change, expected):
    change(host)
    assert evaluate("NET-03-UFW-SVC", host).status == expected


def test_ufw_service_keeps_confirmed_violation_when_status_errors(host):
    host.unit("ufw.service", "inactive", "disabled")
    host.cmd(("ufw", "status", "verbose"), "", rc=1)
    outcome = evaluate("NET-03-UFW-SVC", host)
    assert outcome.status == "FAIL" and "disabled" in outcome.reason


@pytest.mark.parametrize("change,expected", [
    (lambda h: None, "PASS"),
    (lambda h: h.cmd(("ufw", "status", "verbose"), UFW_RULES.format("allow")), "FAIL"),
    (lambda h: h.cmd(("ufw", "status", "verbose"), UFW_RULES.format("reject")), "MANUAL"),
    (lambda h: h.cmd(("ufw", "status", "verbose"), "Status: active\n"), "ERROR"),
    (lambda h: h.cmd(("ufw", "status", "verbose"), "", rc=1), "ERROR"),
    (lambda h: (h.missing_cmd(("ufw", "status", "verbose")), h.package("ufw", installed=False)), "FAIL"),
])
def test_ufw_incoming(host, change, expected):
    change(host)
    assert evaluate("NET-04-UFW-IN", host).status == expected


def test_inactive_ufw_is_not_converted_to_na(host):
    """Regression guard: a failed NET-03 must never turn NET-04 into N/A."""
    host.unit("ufw.service", "inactive", "disabled")
    host.cmd(("ufw", "status", "verbose"), "Status: inactive\n")
    assert evaluate("NET-03-UFW-SVC", host).status == "FAIL"
    assert evaluate("NET-04-UFW-IN", host).status == "FAIL"


def test_allow_rules_are_supplemental_without_addresses(host):
    host.cmd(("ufw", "status", "verbose"), UFW_RULES.format("deny") +
             "To Action From\n3306/tcp ALLOW IN Anywhere\n192.0.2.7 22/tcp ALLOW IN 192.0.2.0/24\n")
    outcome = evaluate("NET-04-UFW-IN", host)
    assert outcome.status == "PASS"
    assert "3306/tcp" in outcome.supplemental[0] and "192.0.2" not in outcome.supplemental[0]


@pytest.mark.parametrize("change,expected", [
    (lambda h: None, "PASS"),
    (lambda h: h.file("/proc/sys/net/ipv4/tcp_syncookies", "0\n"), "FAIL"),
    (lambda h: h.file("/etc/sysctl.d/99-late.conf", "net.ipv4.tcp_syncookies = 0\n"), "FAIL"),
    (lambda h: h.file("/etc/sysctl.conf", "net/ipv4/tcp_syncookies=0\n"), "FAIL"),
    (lambda h: h.remove("/etc/sysctl.d/10-network-security.conf"), "MANUAL"),
    (lambda h: h.remove("/proc/sys/net/ipv4/tcp_syncookies"), "N/A"),
    (lambda h: h.deny("/proc/sys/net"), "ERROR"),
    (lambda h: h.deny("/etc/sysctl.d"), "ERROR"),
    (lambda h: h.file("/etc/sysctl.d/99-late.conf", "net.ipv4.tcp_syncookies = on\n"), "ERROR"),
])
def test_syn_cookies(host, change, expected):
    change(host)
    assert evaluate("NET-05-SYNCOOK", host).status == expected


def test_etc_file_replaces_same_name_in_usr_lib(host):
    host.remove("/etc/sysctl.d/10-network-security.conf")
    host.file("/usr/lib/sysctl.d/50-x.conf", "net.ipv4.tcp_syncookies = 0\n")
    host.file("/etc/sysctl.d/50-x.conf", "net.ipv4.tcp_syncookies = 1\n")
    assert evaluate("NET-05-SYNCOOK", host).status == "PASS"


def test_container_shares_kernel(host):
    assert evaluate("NET-05-SYNCOOK", host, environment_type="container").status == "N/A"
