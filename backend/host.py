"""Read-only access to the local host.

Evaluators never touch the operating system directly: they go through a Host.
LocalHost reads the real machine; synthetic.FakeHost serves tests and demo data.
Commands are fixed argument vectors checked against an allowlist and run without
a shell, so no string from JSON, the frontend or a user can become a command.
"""
import os
import re
import stat
import subprocess
from dataclasses import dataclass

TIMEOUT_SECONDS = 20
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C"}
DPKG_FORMAT = "-f=${Package} ${Status}\\n"
PACKAGES = {"openssh-server", "ufw", "sudo", "sudo-ldap", "aide", "aide-common"}
UNIT = re.compile(r"[A-Za-z0-9_.-]+\.(?:service|timer|mount)")
FIXED = {
    ("sshd", "-T"),
    ("ufw", "status", "verbose"),
    ("passwd", "-S", "-a"),
    ("visudo", "-c"),
    ("systemd-detect-virt", "--container"),
    ("systemd-detect-virt", "--vm"),
    ("systemctl", "list-unit-files", "--type=timer", "--no-legend", "--no-pager"),
}


def allowed(argv):
    argv = tuple(argv)
    if argv in FIXED:
        return True
    if len(argv) == 4 and argv[:3] == ("dpkg-query", "-W", DPKG_FORMAT):
        return argv[3] in PACKAGES
    if len(argv) == 3 and argv[:2] in (("systemctl", "is-active"), ("systemctl", "is-enabled")):
        return bool(UNIT.fullmatch(argv[2]))
    if len(argv) == 7 and argv[:3] == ("systemctl", "show", "--timestamp=unix") and argv[3:6] in (
            ("-p", "ExecStart", "--value"), ("-p", "ActiveEnterTimestamp", "--value")):
        return bool(UNIT.fullmatch(argv[6]))
    return False


@dataclass(frozen=True)
class Meta:
    kind: str   # file, dir, link or other
    mode: int   # permission and special bits (st_mode & 0o7777)
    uid: int
    gid: int
    mtime: float


@dataclass(frozen=True)
class Result:
    rc: int
    out: str
    err: str


class CommandUnavailable(Exception):
    """The program is not installed or did not finish in time."""


def _meta(st):
    if stat.S_ISREG(st.st_mode):
        kind = "file"
    elif stat.S_ISDIR(st.st_mode):
        kind = "dir"
    elif stat.S_ISLNK(st.st_mode):
        kind = "link"
    else:
        kind = "other"
    return Meta(kind, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_mtime)


class LocalHost:
    """The machine this process runs on. Every method only reads."""

    def euid(self):
        return os.geteuid()

    def read_text(self, path):
        # Read in 64 KiB chunks so /proc/sys/* does not hit Linux 5.15's 4 MiB kmalloc ENOMEM.
        limit = 4 * 1024 * 1024
        chunks, total = [], 0
        with open(path, encoding="utf-8", errors="replace") as handle:
            while total < limit:
                chunk = handle.read(min(65536, limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
        return "".join(chunks)

    def lstat(self, path):
        return _meta(os.lstat(path))

    def stat(self, path):
        return _meta(os.stat(path))

    def listdir(self, path):
        return sorted(os.listdir(path))

    def realpath(self, path):
        return os.path.realpath(path)

    def run(self, argv):
        if not allowed(argv):
            raise ValueError("command is not on the read-only allowlist")
        try:
            proc = subprocess.run(list(argv), capture_output=True, text=True, env=ENV,
                                  timeout=TIMEOUT_SECONDS, stdin=subprocess.DEVNULL, check=False)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            raise CommandUnavailable(argv[0]) from None
        return Result(proc.returncode, proc.stdout, proc.stderr)
