"""Shared read-only collector primitives.

Each function returns parsed facts or raises CollectionError with a message that
is safe to publish. Results that several checks need are cached per run by
Context.once so that related checks see one consistent observation.
"""
import fnmatch
import posixpath
import re

from .host import DPKG_FORMAT, CommandUnavailable
from .models import CollectionError

SYSCTL_DIRS = ("/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d")
JOURNALD_MAIN = "/etc/systemd/journald.conf"
JOURNALD_DROPIN_DIRS = ("/etc/systemd/journald.conf.d", "/run/systemd/journald.conf.d",
                        "/usr/local/lib/systemd/journald.conf.d", "/usr/lib/systemd/journald.conf.d")
TMP_MOUNT_UNITS = ("/etc/systemd/system/tmp.mount", "/run/systemd/system/tmp.mount",
                   "/usr/lib/systemd/system/tmp.mount", "/lib/systemd/system/tmp.mount")
EXTERNAL_NSS = {"sss", "ldap", "winbind", "nis", "nisplus"}


class Context:
    """Per-run facts: the host, preflight data and a cache of shared collections."""

    def __init__(self, host, environment_type="vm", init_system="systemd"):
        self.host = host
        self.environment_type = environment_type
        self.init_system = init_system
        self._cache = {}

    def once(self, key, function):
        if key not in self._cache:
            try:
                self._cache[key] = (True, function(self.host))
            except CollectionError as exc:
                self._cache[key] = (False, exc)
        ok, value = self._cache[key]
        if not ok:
            raise value
        return value


def _read(host, path, what):
    try:
        return host.read_text(path)
    except FileNotFoundError:
        raise CollectionError(f"{what} is missing.") from None
    except PermissionError:
        raise CollectionError(f"Permission denied reading {what}.") from None
    except OSError:
        raise CollectionError(f"{what} could not be read.") from None


def _read_optional(host, path, what):
    try:
        return host.read_text(path)
    except FileNotFoundError:
        return None
    except PermissionError:
        raise CollectionError(f"Permission denied reading {what}.") from None
    except OSError:
        raise CollectionError(f"{what} could not be read.") from None


def _listdir_optional(host, path, what):
    try:
        return host.listdir(path)
    except (FileNotFoundError, NotADirectoryError):
        return []
    except PermissionError:
        raise CollectionError(f"Permission denied listing {what}.") from None
    except OSError:
        raise CollectionError(f"{what} could not be listed.") from None


def run(host, argv, what):
    try:
        return host.run(argv)
    except CommandUnavailable:
        raise CollectionError(f"{what} is unavailable (command missing or timed out).") from None


def config_lines(text):
    """Non-empty lines with # comments removed."""
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            yield line


# Packages and systemd units ------------------------------------------------------

def package_installed(host, name):
    result = run(host, ("dpkg-query", "-W", DPKG_FORMAT, name), "dpkg-query")
    if result.rc == 1 and "no packages found" in result.err:
        return False
    if result.rc != 0:
        raise CollectionError("dpkg-query failed.")
    return f"{name} install ok installed" in result.out.splitlines()


def unit_state(host, verb, unit):
    """systemctl is-active / is-enabled. Returns the state word, or not-found."""
    result = run(host, ("systemctl", verb, unit), "systemctl")
    word = result.out.strip().splitlines()[0] if result.out.strip() else ""
    if word:
        return word
    if "No such file" in result.err or "not loaded" in result.err or "not-found" in result.err:
        return "not-found"
    raise CollectionError("systemctl returned no state (bus or permission error).")


def unit_property(host, prop, unit):
    result = run(host, ("systemctl", "show", "--timestamp=unix", "-p", prop, "--value", unit), "systemctl show")
    if result.rc != 0:
        raise CollectionError("systemctl show failed.")
    return result.out.strip()


# Account databases ---------------------------------------------------------------

def passwd_db(host):
    """[(name, uid, gid)] from /etc/passwd (identity metadata only)."""
    rows = []
    for line in _read(host, "/etc/passwd", "/etc/passwd").splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[2].isdigit() and parts[3].isdigit():
            rows.append((parts[0], int(parts[2]), int(parts[3])))
    return rows


def group_db(host):
    """[(name, gid, members)] from /etc/group."""
    rows = []
    for line in _read(host, "/etc/group", "/etc/group").splitlines():
        parts = line.split(":")
        if len(parts) >= 4 and parts[2].isdigit():
            rows.append((parts[0], int(parts[2]), [m for m in parts[3].split(",") if m]))
    return rows


def login_defs(host):
    """{'PASS_MAX_DAYS': [values...], 'UID_MIN': [values...]} from login.defs."""
    values = {}
    for line in config_lines(_read(host, "/etc/login.defs", "login.defs")):
        parts = line.split()
        if len(parts) >= 2:
            values.setdefault(parts[0], []).append(parts[1])
    return values


def uid_min(host):
    values = login_defs(host).get("UID_MIN", ["1000"])
    return int(values[-1]) if values[-1].isdigit() else 1000


def account_aging(host):
    """[(name, status, max_days)] from passwd -S -a. No password field is ever read."""
    result = run(host, ("passwd", "-S", "-a"), "passwd -S -a")
    if result.rc != 0:
        raise CollectionError("Account aging status is unavailable (root is required).")
    rows = []
    for line in result.out.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        try:
            rows.append((parts[0], parts[1], int(parts[4])))
        except ValueError:
            raise CollectionError("Account aging status could not be parsed.") from None
    return rows


def external_identity_sources(host):
    text = _read_optional(host, "/etc/nsswitch.conf", "nsswitch.conf") or ""
    found = set()
    for line in config_lines(text):
        database, _, sources = line.partition(":")
        if database.strip() in ("passwd", "shadow"):
            found |= {word for word in re.split(r"[\s\[\]=]+", sources) if word in EXTERNAL_NSS}
    return sorted(found)


# sysctl ---------------------------------------------------------------------------

def sysctl(host, key):
    """Runtime and effective persistent value of one sysctl key (sysctl.d(5) order)."""
    runtime_path = "/proc/sys/" + key.replace(".", "/")
    try:
        raw = host.read_text(runtime_path).strip()
        runtime = int(raw)
    except FileNotFoundError:
        runtime = None
    except PermissionError:
        raise CollectionError("Permission denied reading the runtime sysctl value.") from None
    except (OSError, ValueError):
        raise CollectionError("The runtime sysctl value could not be read or parsed.") from None

    chosen = {}
    for directory in SYSCTL_DIRS:
        for name in _listdir_optional(host, directory, "a sysctl.d directory"):
            if name.endswith(".conf") and name not in chosen:
                chosen[name] = posixpath.join(directory, name)
    files = [(name, chosen[name]) for name in sorted(chosen)] + [("sysctl.conf", "/etc/sysctl.conf")]
    persisted, winner = None, None
    for name, path in files:
        text = _read_optional(host, path, "a sysctl configuration file")
        for line in (text or "").splitlines():
            line = line.strip()
            if not line or line[0] in "#;":
                continue
            name_part, sep, value = line.lstrip("-").partition("=")
            if sep and name_part.strip().replace("/", ".") == key:
                try:
                    persisted, winner = int(value.strip()), name
                except ValueError:
                    raise CollectionError("A persistent sysctl value could not be parsed.") from None
    return {"runtime": runtime, "persisted": persisted, "winner": winner}


# journald --------------------------------------------------------------------------

def journald_config(host):
    """Resolved [Journal] settings plus the newest configuration mtime."""
    files = [JOURNALD_MAIN]
    chosen = {}
    for directory in JOURNALD_DROPIN_DIRS:
        for name in _listdir_optional(host, directory, "a journald drop-in directory"):
            if name.endswith(".conf") and name not in chosen:
                chosen[name] = posixpath.join(directory, name)
    files += [chosen[name] for name in sorted(chosen)]
    settings, newest, used = {}, 0.0, 0
    for path in files:
        text = _read_optional(host, path, "a journald configuration file")
        if text is None:
            continue
        used += 1
        try:
            newest = max(newest, host.stat(path).mtime)
        except OSError:
            pass
        section = None
        for line in text.splitlines():
            line = line.strip()
            if not line or line[0] in "#;":
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].strip()
            elif section == "Journal" and "=" in line:
                key, _, value = line.partition("=")
                settings[key.strip()] = value.strip()
    return {"settings": settings, "files": used, "newest_mtime": newest}


def boolean(value):
    lowered = value.lower()
    if lowered in ("1", "yes", "true", "on"):
        return True
    if lowered in ("0", "no", "false", "off"):
        return False
    return None


# /tmp mounts -------------------------------------------------------------------------

def tmp_mounts(host):
    """Kernel mount table entries whose mount point is /tmp."""
    text = _read(host, "/proc/self/mountinfo", "the kernel mount table")
    entries = []
    for line in text.splitlines():
        left, sep, right = line.partition(" - ")
        fields = left.split()
        if not sep or len(fields) < 6:
            raise CollectionError("The kernel mount table could not be parsed.")
        if fields[4].replace("\\040", " ") == "/tmp":
            fstype = right.split()[0] if right.split() else ""
            entries.append({"root": fields[3], "options": fields[5].split(","), "fstype": fstype})
    return entries


def fstab_tmp(host):
    """Option lists of fstab entries for /tmp."""
    text = _read_optional(host, "/etc/fstab", "fstab") or ""
    return [line.split()[3].split(",") for line in config_lines(text)
            if len(line.split()) >= 4 and line.split()[1] == "/tmp"]


def tmp_mount_unit_options(host):
    """Options= of the first tmp.mount unit file found, or None."""
    for path in TMP_MOUNT_UNITS:
        text = _read_optional(host, path, "the tmp.mount unit file")
        if text is None:
            continue
        options = None
        for line in config_lines(text):
            if line.startswith("Options="):
                options = line.split("=", 1)[1].split(",")
        return options or []
    return None


# sudoers --------------------------------------------------------------------------------

def _strip_comment(line):
    quoted = False
    for index, char in enumerate(line):
        if char == '"':
            quoted = not quoted
        elif char == "#" and not quoted:
            return line[:index]
    return line


def _split_options(text):
    parts, current, quoted = [], "", False
    for char in text:
        if char == '"':
            quoted = not quoted
        if char == "," and not quoted:
            parts.append(current)
            current = ""
        else:
            current += char
    return parts + [current]


def sudoers(host):
    """Resolve Defaults logfile across sudoers and includes, as sudo reads them."""
    state = {"logfile": None, "scoped": False, "ignored_with_logfile": 0, "files": 0}

    def parse(path, depth):
        if depth > 8:
            raise CollectionError("sudoers include depth exceeded.")
        text = _read(host, path, "sudoers")
        state["files"] += 1
        for line in text.replace("\\\n", " ").splitlines():
            stripped = line.strip()
            include = re.match(r"[@#]include(dir)?\s+(\S+)\s*$", stripped)
            if include:
                target = include.group(2).strip('"')
                if not target.startswith("/"):
                    target = posixpath.join(posixpath.dirname(path), target)
                if include.group(1):
                    for name in _listdir_optional(host, target, "a sudoers include directory"):
                        child = posixpath.join(target, name)
                        try:
                            if host.stat(child).kind != "file":
                                continue
                        except FileNotFoundError:
                            continue
                        except PermissionError:
                            raise CollectionError("Permission denied reading sudoers.") from None
                        except OSError:
                            raise CollectionError("sudoers could not be read.") from None
                        if "." in name or name.endswith("~"):
                            text_ignored = _read_optional(host, child, "an ignored sudoers drop-in") or ""
                            if "logfile" in text_ignored:
                                state["ignored_with_logfile"] += 1
                            continue
                        parse(child, depth + 1)
                else:
                    parse(target, depth + 1)
                continue
            defaults = re.match(r"Defaults([:@>!]\S+)?\s+(.*)$", _strip_comment(stripped).strip())
            if not defaults:
                continue
            for option in _split_options(defaults.group(2)):
                option = option.strip()
                if re.fullmatch(r"!+\s*logfile", option):
                    value = False
                else:
                    match = re.fullmatch(r"logfile\s*=\s*(.*)", option)
                    if not match:
                        continue
                    value = match.group(1).strip().strip("\"'") or False
                if defaults.group(1):
                    state["scoped"] = True
                else:
                    state["logfile"] = value

    parse("/etc/sudoers", 0)
    return state


# OpenSSH and UFW ----------------------------------------------------------------------------

def sshd_effective(host):
    result = run(host, ("sshd", "-T"), "sshd -T")
    if result.rc != 0:
        raise CollectionError("sshd -T failed (root is required to load host keys).")
    settings = {}
    for line in result.out.splitlines():
        key, _, value = line.strip().partition(" ")
        if key:
            settings.setdefault(key.lower(), value.strip().lower())
    return settings


def _glob(host, pattern):
    directory, name = posixpath.split(pattern)
    if not any(char in name for char in "*?["):
        return [pattern]
    return [posixpath.join(directory, entry) for entry in _listdir_optional(host, directory, "an sshd include directory")
            if fnmatch.fnmatch(entry, name)]


def sshd_match_keywords(host):
    """Lower-case keywords set inside Match blocks of sshd_config and its includes."""
    keywords = set()

    def parse(path, depth):
        if depth > 8:
            raise CollectionError("sshd include depth exceeded.")
        in_match = False
        for line in config_lines(_read(host, path, "sshd_config")):
            words = line.replace("=", " ").split()
            keyword = words[0].lower()
            if keyword == "include":
                for pattern in words[1:]:
                    pattern = pattern if pattern.startswith("/") else posixpath.join("/etc/ssh", pattern)
                    for child in _glob(host, pattern):
                        parse(child, depth + 1)
            elif keyword == "match":
                in_match = True
            elif in_match:
                keywords.add(keyword)

    parse("/etc/ssh/sshd_config", 0)
    return keywords


def ufw_status(host):
    result = run(host, ("ufw", "status", "verbose"), "ufw")
    if result.rc != 0:
        raise CollectionError("ufw status failed (root is required).")
    status, incoming, allow_in = None, None, []
    for line in result.out.splitlines():
        line = line.strip()
        if line.startswith("Status:"):
            status = line.split(":", 1)[1].strip()
        elif line.startswith("Default:"):
            match = re.search(r"(\w+) \(incoming\)", line)
            incoming = match.group(1) if match else None
        elif " ALLOW IN " in f" {line} ":
            target = line.split("ALLOW IN")[0].split()
            if target:
                allow_in.append(target[0])
    if status is None:
        raise CollectionError("ufw status output could not be parsed.")
    return {"status": status, "incoming": incoming, "allow_in": allow_in}
