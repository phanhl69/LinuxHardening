"""Snapshots produced by the backend engine must pass the viewer's validation boundary."""
import json
import sys

import pytest

from data_loader import CATALOG, ROOT, catalog, load_json_bytes, validate_snapshot

if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))
from backend import catalog as backend_catalog  # noqa: E402
from backend.demo import baseline_host, hardened_host, ubuntu_host  # noqa: E402
from backend.engine import run_audit  # noqa: E402

pytestmark = pytest.mark.skipif(not CATALOG.exists(), reason="backend catalog not published")


def unprivileged():
    host = ubuntu_host()
    host._euid = 1000
    host.cmd(("sshd", "-T"), "", rc=255).cmd(("passwd", "-S", "-a"), "", rc=1)
    host.cmd(("ufw", "status", "verbose"), "", rc=1).deny("/var/log/private").dir("/var/log/private", 0o700)
    return host.deny("/var/spool/cron/crontabs")


def container():
    return ubuntu_host().cmd(("systemd-detect-virt", "--container"), "docker\n")


def degraded():
    host = baseline_host()
    host.file("/var/log/we ird@name.log", mode=0o666, uid=0, gid=4).link("/var/log/stale.log", "gone")
    host.package("sudo").cmd(("visudo", "-c"), "parsed OK\n").file("/etc/sudoers", "Defaults:alice logfile=/x\n")
    host.file("/etc/systemd/journald.conf", "[Journal]\nStorage=weird\nForwardToSyslog=maybe\n")
    host.file("/etc/passwd", host.nodes["/etc/passwd"]["content"], mode=0o4666, uid=1000)
    return host.cmd(("ufw", "status", "verbose"), "Status: active\nDefault: reject (incoming)\n")


@pytest.mark.parametrize("make_host", [ubuntu_host, baseline_host, hardened_host, unprivileged, container, degraded])
def test_viewer_accepts_backend_snapshots(make_host):
    doc = run_audit(make_host(), backend_catalog.load(), "lab-vm-01")
    raw = json.dumps(doc).encode()
    assert validate_snapshot(load_json_bytes(raw), pinned=catalog())["run_id"] == doc["run_id"]
