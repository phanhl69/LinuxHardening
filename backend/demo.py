"""Synthetic demo: two fake Ubuntu 22.04 hosts (baseline and after manual hardening).

The fixtures in fixtures/ are produced by running the real engine against these
in-memory hosts, so they exercise the same evaluators as a lab audit. They are
marked data_origin "synthetic" and tool_version "synthetic-fixture" and must
never be presented as measured results.
"""
import uuid

from .compare import compare_runs
from .engine import run_audit
from .synthetic import FakeHost

DEMO_HOST = "demo-vm-01"
DEMO_TOOL = "synthetic-fixture"
BEFORE_ID = str(uuid.uuid5(uuid.NAMESPACE_URL, "clsa-demo-before"))
AFTER_ID = str(uuid.uuid5(uuid.NAMESPACE_URL, "clsa-demo-after"))
ROOT_MOUNT = "25 1 252:1 / / rw,relatime shared:1 - ext4 vda1 rw\n"
TMP_MOUNT = "31 25 0:31 / /tmp rw,nosuid,nodev,relatime shared:9 - tmpfs tmpfs rw,size=1024m\n"
TIMER_EXEC = "{ path=/usr/share/aide/bin/dailyaidecheck ; argv[]=/usr/share/aide/bin/dailyaidecheck ; }"
UFW_ACTIVE = """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
"""


def ubuntu_host():
    """A compliant-leaning baseline; scenario functions change it."""
    h = FakeHost(euid=0)
    h.file("/etc/os-release", 'NAME="Ubuntu"\nVERSION_ID="22.04"\nID=ubuntu\nPRETTY_NAME="Ubuntu 22.04.5 LTS"\n')
    h.file("/proc/sys/kernel/osrelease", "5.15.0-126-generic\n")
    h.file("/proc/cmdline", "BOOT_IMAGE=/vmlinuz-5.15.0-126-generic ro quiet\n")
    h.cmd(("systemd-detect-virt", "--container"), "none\n", rc=1)
    h.cmd(("systemd-detect-virt", "--vm"), "kvm\n")
    h.dir("/run/systemd/system")
    h.file("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
           "syslog:x:104:110::/home/syslog:/usr/sbin/nologin\nsshd:x:105:65534::/run/sshd:/usr/sbin/nologin\n"
           "labadmin:x:1000:1000::/home/labadmin:/bin/bash\n")
    h.file("/etc/group", "root:x:0:\nadm:x:4:syslog\nutmp:x:43:\nshadow:x:42:\nsudo:x:27:labadmin\n"
           "systemd-journal:x:101:\nsyslog:x:110:\nlabadmin:x:1000:\n")
    h.file("/etc/shadow", "", mode=0o640, gid=42)
    h.file("/etc/login.defs", "PASS_MAX_DAYS\t365\nPASS_MIN_DAYS\t1\nUID_MIN\t\t\t 1000\n")
    h.file("/etc/nsswitch.conf", "passwd: files systemd\ngroup: files systemd\nshadow: files\n")
    h.cmd(("passwd", "-S", "-a"), "root L 12/01/2026 0 99999 7 -1\nlabadmin P 12/01/2026 1 365 7 -1\n")
    # OpenSSH
    h.package("openssh-server")
    h.file("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nUsePAM yes\n")
    h.dir("/etc/ssh/sshd_config.d")
    h.cmd(("sshd", "-T"), "port 22\npermitrootlogin no\nusepam yes\npasswordauthentication yes\n")
    # UFW
    h.package("ufw")
    h.unit("ufw.service", "active", "enabled")
    h.cmd(("ufw", "status", "verbose"), UFW_ACTIVE)
    # sysctl
    h.file("/proc/sys/net/ipv4/tcp_syncookies", "1\n")
    h.file("/proc/sys/kernel/randomize_va_space", "2\n")
    h.file("/etc/sysctl.d/10-network-security.conf", "net.ipv4.conf.default.rp_filter=2\nnet.ipv4.tcp_syncookies=1\n")
    h.file("/etc/sysctl.d/60-hardening.conf", "kernel.randomize_va_space = 2\n")
    h.file("/etc/sysctl.conf", "# defaults only\n")
    # sudo is absent in this minimal synthetic appliance
    h.package("sudo", installed=False).package("sudo-ldap", installed=False)
    # /tmp as tmpfs from fstab
    h.file("/proc/self/mountinfo", ROOT_MOUNT + TMP_MOUNT.replace("nodev,relatime", "nodev,noexec,relatime"))
    h.file("/etc/fstab", "UUID=demo / ext4 defaults 0 1\ntmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0\n")
    # journald
    h.file("/etc/systemd/journald.conf", "[Journal]\n#Storage=auto\n#ForwardToSyslog=yes\n", mtime=100.0)
    h.file("/etc/systemd/journald.conf.d/60-journald.conf", "[Journal]\nForwardToSyslog=no\nStorage=persistent\n",
           mtime=100.0)
    h.unit("systemd-journald.service", "active", "static")
    h.cmd(("systemctl", "show", "--timestamp=unix", "-p", "ActiveEnterTimestamp", "--value",
           "systemd-journald.service"), "@200\n")
    # /var/log metadata (contents are never read)
    h.dir("/var/log", 0o775, 0, 110)
    h.dir("/var/log/journal", 0o2755, 0, 101)
    h.file("/var/log/journal/0a1b/system.journal", mode=0o640, uid=0, gid=101)
    h.file("/var/log/syslog", mode=0o640, uid=104, gid=4)
    h.file("/var/log/auth.log", mode=0o640, uid=104, gid=4)
    h.file("/var/log/wtmp", mode=0o664, uid=0, gid=43)
    h.file("/var/log/btmp", mode=0o660, uid=0, gid=43)
    h.file("/var/log/lastlog", mode=0o664, uid=0, gid=43)
    h.file("/usr/share/doc/systemd/README.logs", mode=0o644)
    h.link("/var/log/README", "../../usr/share/doc/systemd/README.logs")
    h.file("/var/log/apt/history.log", mode=0o640, uid=0, gid=4)
    # AIDE through the packaged daily timer
    h.package("aide")
    h.file("/etc/aide/aide.conf", "@@define DBDIR /var/lib/aide\ndatabase_in=file:@@{DBDIR}/aide.db\n")
    h.file("/var/lib/aide/aide.db", mode=0o600)
    h.cmd(("systemctl", "list-unit-files", "--type=timer", "--no-legend", "--no-pager"),
          "apt-daily.timer enabled enabled\ndailyaidecheck.timer enabled enabled\n")
    h.unit("dailyaidecheck.timer", "active", "enabled")
    h.unit("dailyaidecheck.service", "inactive", "static")
    h.cmd(("systemctl", "show", "--timestamp=unix", "-p", "ExecStart", "--value", "dailyaidecheck.service"),
          TIMER_EXEC + "\n")
    h.file("/etc/crontab", "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n")
    h.dir("/etc/cron.d").dir("/etc/cron.daily").dir("/etc/cron.hourly").dir("/etc/cron.weekly")
    h.dir("/etc/cron.monthly").dir("/var/spool/cron/crontabs", 0o1730, 0, 0)
    return h


def baseline_host():
    """Synthetic state before manual hardening."""
    h = ubuntu_host()
    h.file("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nUsePAM yes\n")
    h.cmd(("sshd", "-T"), "port 22\npermitrootlogin yes\nusepam yes\npasswordauthentication yes\n")
    h.unit("ufw.service", "inactive", "disabled")
    h.cmd(("ufw", "status", "verbose"), "Status: inactive\n")
    h.file("/etc/nsswitch.conf", "passwd: files sss\ngroup: files sss\nshadow: files sss\n")
    h.remove("/etc/sysctl.d/60-hardening.conf")
    h.file("/proc/self/mountinfo", ROOT_MOUNT)
    h.file("/etc/fstab", "UUID=demo / ext4 defaults 0 1\n")
    h.unit("tmp.mount", "inactive", None)
    h.remove("/etc/systemd/journald.conf.d").remove("/var/log/journal")
    h.file("/var/log/apt/history.log", mode=0o644, uid=0, gid=0)
    h.cmd(("systemctl", "list-unit-files", "--type=timer", "--no-legend", "--no-pager"), "", rc=1,
          err="Failed to connect to bus\n")
    h.remove("/var/lib/aide/aide.db")
    return h


def hardened_host():
    """Synthetic state after administrator-approved hardening outside the app."""
    h = ubuntu_host()
    h.file("/etc/group", h.nodes["/etc/group"]["content"], mode=0o664)
    h.file("/proc/self/mountinfo", ROOT_MOUNT + TMP_MOUNT)
    h.file("/etc/fstab", "UUID=demo / ext4 defaults 0 1\ntmpfs /tmp tmpfs defaults,rw,nosuid,nodev,relatime 0 0\n")
    h.file("/var/log/custom_app.log", mode=0o664, uid=0, gid=4)
    h.dir("/var/log/private", 0o700)
    h.deny("/var/log/private")
    return h


def fixed_clock(value):
    return lambda: value


def build(catalog):
    before = run_audit(baseline_host(), catalog, DEMO_HOST, data_origin="synthetic", tool_version=DEMO_TOOL,
                       run_id=BEFORE_ID, clock=fixed_clock("2026-12-17T09:00:00Z"))
    after = run_audit(hardened_host(), catalog, DEMO_HOST, data_origin="synthetic", tool_version=DEMO_TOOL,
                      run_id=AFTER_ID, clock=fixed_clock("2026-12-17T11:00:00Z"))
    return before, after, compare_runs(before, after)
