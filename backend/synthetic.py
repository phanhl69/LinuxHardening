"""In-memory host for offline tests and the synthetic demo fixtures.

FakeHost implements the same read-only interface as host.LocalHost. Nothing here
touches the real machine.
"""
import errno
import posixpath

from .host import DPKG_FORMAT, CommandUnavailable, Meta, Result, allowed


class FakeHost:
    def __init__(self, euid=0):
        self._euid = euid
        self.nodes = {"/": {"kind": "dir", "mode": 0o755, "uid": 0, "gid": 0, "mtime": 0.0}}
        self.commands = {}
        self.denied = set()

    # Building the fake machine -------------------------------------------------
    def _parents(self, path):
        parent = posixpath.dirname(path)
        if parent not in self.nodes:
            self._parents(parent)
            self.nodes[parent] = {"kind": "dir", "mode": 0o755, "uid": 0, "gid": 0, "mtime": 0.0}

    def dir(self, path, mode=0o755, uid=0, gid=0):
        self._parents(path)
        self.nodes[path] = {"kind": "dir", "mode": mode, "uid": uid, "gid": gid, "mtime": 0.0}
        return self

    def file(self, path, content="", mode=0o644, uid=0, gid=0, mtime=0.0):
        self._parents(path)
        self.nodes[path] = {"kind": "file", "content": content, "mode": mode, "uid": uid, "gid": gid,
                            "mtime": mtime}
        return self

    def link(self, path, target):
        self._parents(path)
        self.nodes[path] = {"kind": "link", "target": target, "mode": 0o777, "uid": 0, "gid": 0, "mtime": 0.0}
        return self

    def remove(self, path):
        for key in [k for k in self.nodes if k == path or k.startswith(path.rstrip("/") + "/")]:
            del self.nodes[key]
        return self

    def deny(self, path):
        self.denied.add(path)
        return self

    def cmd(self, argv, out="", rc=0, err=""):
        assert allowed(argv), argv
        self.commands[tuple(argv)] = Result(rc, out, err)
        return self

    def missing_cmd(self, argv):
        self.commands[tuple(argv)] = None
        return self

    def package(self, name, installed=True):
        argv = ("dpkg-query", "-W", DPKG_FORMAT, name)
        if installed:
            return self.cmd(argv, f"{name} install ok installed\n")
        return self.cmd(argv, "", rc=1, err=f"dpkg-query: no packages found matching {name}\n")

    def unit(self, name, active="active", enabled="enabled"):
        self.cmd(("systemctl", "is-active", name), active + "\n", rc=0 if active == "active" else 3)
        if enabled is None:
            return self.cmd(("systemctl", "is-enabled", name), "", rc=1,
                            err=f"Failed to get unit file state for {name}: No such file or directory\n")
        return self.cmd(("systemctl", "is-enabled", name), enabled + "\n",
                        rc=0 if enabled in ("enabled", "static", "generated", "alias") else 1)

    # Host interface ------------------------------------------------------------
    def euid(self):
        return self._euid

    def _guard(self, path, include_self):
        parts = path.split("/")
        prefixes = ["/".join(parts[:i]) or "/" for i in range(1, len(parts) + (1 if include_self else 0))]
        if any(p in self.denied for p in prefixes):
            raise PermissionError(errno.EACCES, "Permission denied", path)

    def _node(self, path):
        node = self.nodes.get(path)
        if node is None:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", path)
        return node

    def _resolve(self, path, depth=0):
        if depth > 8:
            raise OSError(errno.ELOOP, "Too many levels of symbolic links", path)
        node = self._node(path)
        if node["kind"] != "link":
            return path
        target = posixpath.normpath(posixpath.join(posixpath.dirname(path), node["target"]))
        return self._resolve(target, depth + 1)

    @staticmethod
    def _meta(node):
        return Meta(node["kind"], node["mode"], node["uid"], node["gid"], node["mtime"])

    def read_text(self, path):
        self._guard(path, True)
        node = self._node(self._resolve(path))
        if node["kind"] != "file":
            raise IsADirectoryError(errno.EISDIR, "Is a directory", path)
        return node["content"]

    def lstat(self, path):
        self._guard(path, False)
        return self._meta(self._node(path))

    def stat(self, path):
        self._guard(path, False)
        return self._meta(self._node(self._resolve(path)))

    def listdir(self, path):
        self._guard(path, True)
        real = self._resolve(path)
        if self._node(real)["kind"] != "dir":
            raise NotADirectoryError(errno.ENOTDIR, "Not a directory", path)
        prefix = real.rstrip("/") + "/"
        return sorted({k[len(prefix):].split("/")[0] for k in self.nodes
                       if k.startswith(prefix) and k != real})

    def realpath(self, path):
        try:
            return self._resolve(path)
        except FileNotFoundError:
            return path

    def run(self, argv):
        if not allowed(argv):
            raise ValueError("command is not on the read-only allowlist")
        argv = tuple(argv)
        if argv not in self.commands or self.commands[argv] is None:
            raise CommandUnavailable(argv[0])
        return self.commands[argv]
