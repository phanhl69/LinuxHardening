"""LOG-01 to LOG-05: journald settings, log file access and AIDE scheduling.

Log contents are never opened: LOG-03 collects metadata only, and LOG-05 reads
schedule definitions, not AIDE output or its database.
"""
import posixpath
import re

from .. import collectors as c
from ..models import ERROR, FAIL, MANUAL, PASS, CollectionError, Outcome, error, not_applicable
from .common import excess_bits

LOG_ROOT = "/var/log"
MAX_ENTRIES = 50000
MAX_LISTED = 40
SAFE_NAME = re.compile(r"[^A-Za-z0-9._+/-]")
ID_SEGMENT = re.compile(r"\b(?:user(?:name)?|login|uid)[_-][A-Za-z0-9._-]+", re.I)
AIDE_COMMAND = re.compile(r"(?:^|[\s/])aide(?:\.wrapper)?\s+(?:[^#\n]*\s)?(?:--check|--update|-C|\$AIDEARGS)\b")
CRON_TABLES = ("/etc/crontab",)
CRON_TABLE_DIRS = ("/etc/cron.d",)
CRON_SCRIPT_DIRS = ("/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly")
ROOT_CRONTAB = "/var/spool/cron/crontabs/root"


def _systemd_scope(ctx):
    if ctx.init_system != "systemd":
        return not_applicable("Host is not booted with systemd, so systemd-journald is not in use.")
    return None


def _journald(ctx):
    return ctx.once("journald", c.journald_config)


def _reload_note(ctx, config):
    try:
        started = c.unit_property(ctx.host, "ActiveEnterTimestamp", "systemd-journald.service")
        started = float(started.lstrip("@"))
    except (CollectionError, ValueError):
        return "Whether journald reloaded the current configuration could not be determined (non-scored)."
    if config["newest_mtime"] > started:
        return ("journald configuration changed after systemd-journald last started; a restart may be "
                "required for the running daemon to apply it (non-scored).")
    return None


def forward_to_syslog(ctx):
    out_of_scope = _systemd_scope(ctx)
    if out_of_scope:
        return out_of_scope
    try:
        config = _journald(ctx)
    except CollectionError as exc:
        return error("journald configuration could not be read.", str(exc))
    raw = config["settings"].get("ForwardToSyslog")
    saved = [("journald.conf resolved [Journal] ForwardToSyslog", raw if raw is not None else "not set"),
             ("journald configuration files read", config["files"])]
    supplemental = [note for note in [_reload_note(ctx, config)] if note]
    if raw is None:
        return Outcome(FAIL, "ForwardToSyslog is not explicitly set to no in the resolved journald configuration.",
                       saved=saved, supplemental=supplemental)
    value = c.boolean(raw)
    if value is None:
        return error("ForwardToSyslog has an unrecognised value.", "Unparseable journald setting.", saved=saved)
    if value:
        return Outcome(FAIL, "The resolved ForwardToSyslog value enables forwarding.", saved=saved,
                       supplemental=supplemental)
    return Outcome(PASS, "The resolved ForwardToSyslog value is no.", saved=saved, supplemental=supplemental)


def journald_active(ctx):
    out_of_scope = _systemd_scope(ctx)
    if out_of_scope:
        return out_of_scope
    try:
        state = c.unit_state(ctx.host, "is-active", "systemd-journald.service")
    except CollectionError as exc:
        return error("The systemd-journald state could not be collected.", str(exc))
    runtime = [("systemd-journald.service active state", state)]
    supplemental = []
    try:
        enabled = c.unit_state(ctx.host, "is-enabled", "systemd-journald.service")
        if enabled == "masked":
            supplemental.append("systemd-journald.service is masked (non-scored).")
    except CollectionError:
        supplemental.append("The unit file state could not be collected (non-scored).")
    if state == "active":
        return Outcome(PASS, "systemd-journald.service is active.", runtime=runtime, supplemental=supplemental)
    if state in ("activating", "reloading"):
        return Outcome(MANUAL, f"systemd-journald.service is {state}; a stable state could not be confirmed.",
                       runtime=runtime, supplemental=supplemental)
    if state in ("inactive", "failed", "deactivating"):
        return Outcome(FAIL, f"systemd-journald.service is {state}.", runtime=runtime, supplemental=supplemental)
    return error("systemctl returned an unknown state for systemd-journald.", "Unexpected unit state.",
                 runtime=runtime)


def journald_storage(ctx):
    out_of_scope = _systemd_scope(ctx)
    if out_of_scope:
        return out_of_scope
    try:
        config = _journald(ctx)
    except CollectionError as exc:
        return error("journald configuration could not be read.", str(exc))
    raw = config["settings"].get("Storage")
    saved = [("journald.conf resolved [Journal] Storage", raw if raw is not None else "not set"),
             ("journald configuration files read", config["files"])]
    supplemental = [note for note in [_reload_note(ctx, config)] if note]
    try:
        present = ctx.host.stat(LOG_ROOT + "/journal").kind == "dir"
    except FileNotFoundError:
        present = False
    except OSError:
        present = None
    if present is None:
        supplemental.append("The persistent journal directory could not be inspected (non-scored).")
    elif not present:
        supplemental.append("The persistent journal directory does not exist (non-scored).")
    if raw is None:
        return Outcome(FAIL, "Storage is not explicitly set; the default auto does not enforce persistence.",
                       saved=saved, supplemental=supplemental)
    if raw not in ("persistent", "volatile", "none", "auto"):
        return error("Storage has an unrecognised value.", "Unparseable journald setting.", saved=saved)
    if raw != "persistent":
        return Outcome(FAIL, f"The resolved Storage value is {raw}; required persistent.", saved=saved,
                       supplemental=supplemental)
    return Outcome(PASS, "The resolved Storage value is persistent.", saved=saved, supplemental=supplemental)


# LOG-03 -------------------------------------------------------------------------------

def _rule(relative):
    base = posixpath.basename(relative)
    folders = set(relative.split("/")[:-1])
    if base.endswith((".journal", ".journal~")):
        return 0o640, {"root"}, {"root", "systemd-journal"}, False
    if base in ("lastlog", "wtmp", "btmp", "README") or base.startswith(
            ("lastlog.", "wtmp.", "wtmp-", "btmp.", "btmp-")):
        return 0o664, {"root"}, {"root", "utmp"}, False
    if base.startswith(("cloud-init.log", "localmessages", "waagent.log")):
        return 0o644, {"root", "syslog"}, {"root", "adm"}, False
    if folders & {"sssd", "SSSD"} or base.startswith(("sssd", "SSSD")):
        return 0o660, {"root", "sssd", "SSSD"}, {"root", "sssd", "SSSD"}, False
    if folders & {"gdm", "gdm3"}:
        return 0o660, {"root"}, {"root", "gdm", "gdm3"}, False
    return 0o640, {"root", "syslog"}, {"root", "adm"}, True


def _label(relative):
    sanitized = SAFE_NAME.sub("_", relative)
    return ID_SEGMENT.sub("[redacted-id]", sanitized)[:200]


def _identity(host):
    users = {uid: name for name, uid, _ in c.passwd_db(host)}
    first = c.uid_min(host)
    interactive = {name for name, uid, _ in c.passwd_db(host) if uid >= first}
    primary = {gid for name, uid, gid in c.passwd_db(host) if uid >= first}
    groups = {gid: (name, members) for name, gid, members in c.group_db(host)}
    system_groups = {gid for gid, (_, members) in groups.items()
                     if gid not in primary and not interactive & set(members)}
    return users, groups, first, system_groups


def logfile_access(ctx):
    host = ctx.host
    try:
        users, groups, first_regular, system_groups = ctx.once("identity", _identity)
    except CollectionError as exc:
        return error("Account databases needed to resolve owners could not be read.", str(exc))
    try:
        if host.lstat(LOG_ROOT).kind != "dir":
            return error("The log directory is not a directory.", "Unexpected file type.")
    except FileNotFoundError:
        return error("The log directory is missing.", "ENOENT on the log directory.")
    except OSError:
        return error("The log directory could not be inspected.", "lstat failed.")

    stack, checked, unreadable, broken, unresolved = [LOG_ROOT], 0, 0, 0, 0
    violations, review, special = [], [], 0
    while stack:
        directory = stack.pop()
        try:
            names = host.listdir(directory)
        except OSError:
            unreadable += 1
            continue
        for name in names:
            path = posixpath.join(directory, name)
            relative = path[len(LOG_ROOT) + 1:]
            try:
                meta = host.lstat(path)
            except OSError:
                unreadable += 1
                continue
            if meta.kind == "dir":
                stack.append(path)
                continue
            outside = False
            if meta.kind == "link":
                try:
                    meta = host.stat(path)
                except FileNotFoundError:
                    broken += 1
                    continue
                except OSError:
                    unreadable += 1
                    continue
                if meta.kind != "file":
                    continue
                outside = not host.realpath(path).startswith(LOG_ROOT + "/") and relative != "README"
            elif meta.kind != "file":
                continue
            checked += 1
            if checked > MAX_ENTRIES:
                unreadable += 1
                stack = []
                break
            ceiling, owners, group_names, default_rule = _rule(relative)
            owner = users.get(meta.uid)
            group = groups.get(meta.gid, (None, []))[0]
            if owner is None or group is None:
                unresolved += 1
                continue
            problems = []
            extra = excess_bits(meta.mode, ceiling)
            if extra:
                problems.append(f"mode {meta.mode & 0o777:04o} exceeds {ceiling:04o} (extra {extra})")
            if meta.mode & 0o7000:
                special += 1
            owner_ok = owner in owners or (default_rule and meta.uid < first_regular)
            group_ok = group in group_names or (default_rule and meta.gid in system_groups)
            if not owner_ok and not (default_rule and not problems):
                owner_kind = "root" if meta.uid == 0 else "regular" if meta.uid >= first_regular else "system"
                problems.append(f"owner ({owner_kind} account) not allowed")
            if not group_ok:
                group_kind = "root" if meta.gid == 0 else "system" if meta.gid in system_groups else "non-system"
                problems.append(f"group ({group_kind} group) not allowed")
            if problems:
                violations.append(f"{_label(relative)}: " + "; ".join(problems))
            elif not owner_ok or outside:
                review.append(_label(relative))

    runtime = [("var/log regular files checked (metadata only)", checked),
               ("unreadable directories or entries", unreadable),
               ("broken symbolic links", broken),
               ("files with unresolvable owner or group", unresolved)]
    violations.sort()
    listed = violations[:MAX_LISTED]
    if len(violations) > MAX_LISTED:
        listed.append(f"{len(violations) - MAX_LISTED} further violation(s) not listed")
    supplemental = []
    if special:
        supplemental.append(f"{special} log file(s) have special bits set; outside the CIS 3-digit mask, "
                            "reported for review only (non-scored).")
    if unreadable or broken or unresolved:
        causes = [text for count, text in ((unreadable, f"{unreadable} unreadable item(s)"),
                                           (broken, f"{broken} broken symlink(s)"),
                                           (unresolved, f"{unresolved} file(s) with unresolvable owner or group"))
                  if count]
        return Outcome(ERROR, "The log file scan is incomplete: " + ", ".join(causes) + ". "
                       f"{len(violations)} confirmed violation(s) on readable files are retained.",
                       runtime=runtime, error_detail="Incomplete traversal or unresolved metadata; "
                       "re-run with root privileges.", partial_scan=bool(unreadable), violations=listed,
                       supplemental=supplemental)
    if violations:
        return Outcome(FAIL, f"{len(violations)} of {checked} log file(s) exceed their access ceiling.",
                       runtime=runtime, violations=listed, supplemental=supplemental)
    if review:
        return Outcome(MANUAL, f"{len(review)} compliant file(s) need review (non-system owner or out-of-tree "
                       "symlink): " + ", ".join(review[:MAX_LISTED]) + ".", runtime=runtime,
                       supplemental=supplemental)
    return Outcome(PASS, f"All {checked} log file(s) are within their access ceiling.", runtime=runtime,
                   supplemental=supplemental)


# LOG-05 -------------------------------------------------------------------------------

def _aide_timers(host):
    result = c.run(host, ("systemctl", "list-unit-files", "--type=timer", "--no-legend", "--no-pager"),
                   "systemctl list-unit-files")
    if result.rc != 0:
        raise CollectionError("systemctl list-unit-files failed.")
    names = [line.split()[0] for line in result.out.splitlines() if line.split()]
    timers = []
    for timer in sorted(name for name in names if "aide" in name and re.fullmatch(r"[A-Za-z0-9_.-]+\.timer", name)):
        service = timer[:-len(".timer")] + ".service"
        timers.append({
            "enabled": c.unit_state(host, "is-enabled", timer),
            "active": c.unit_state(host, "is-active", timer),
            "service_state": c.unit_state(host, "is-enabled", service),
            "runs_aide": "aide" in c.unit_property(host, "ExecStart", service),
        })
    return timers


def _cron_jobs(host):
    """(valid AIDE cron entries, unreadable sources)."""
    found, unreadable = 0, 0

    def scan(path, script):
        nonlocal found, unreadable
        try:
            if script and not host.stat(path).mode & 0o111:
                return
            text = host.read_text(path)
        except FileNotFoundError:
            return
        except OSError:
            unreadable += 1
            return
        if any(AIDE_COMMAND.search(line) for line in text.splitlines() if not line.lstrip().startswith("#")):
            found += 1

    for path in CRON_TABLES:
        scan(path, False)
    for directory, script in [(d, False) for d in CRON_TABLE_DIRS] + [(d, True) for d in CRON_SCRIPT_DIRS]:
        try:
            names = host.listdir(directory)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            unreadable += 1
            continue
        for name in names:
            if not name.startswith("."):
                scan(posixpath.join(directory, name), script)
    scan(ROOT_CRONTAB, False)
    return found, unreadable


def _database_note(host):
    try:
        text = host.read_text("/etc/aide/aide.conf")
    except FileNotFoundError:
        return "AIDE configuration not found; the baseline database was not inspected (non-scored)."
    except OSError:
        return "AIDE configuration could not be read; the baseline database was not inspected (non-scored)."
    defines = dict(re.findall(r"^@@define\s+(\S+)\s+(\S+)", text, re.M))
    match = re.search(r"^database(?:_in)?\s*=\s*(?:file:)?(\S+)", text, re.M)
    if not match:
        return "No AIDE database setting found (non-scored)."
    path = re.sub(r"@@\{(\w+)\}", lambda m: defines.get(m.group(1), m.group(0)), match.group(1))
    try:
        size = host.stat(path)
        present = size.kind == "file"
    except FileNotFoundError:
        present = False
    except OSError:
        return "The AIDE baseline database could not be inspected (non-scored)."
    if present:
        return "An AIDE baseline database is present; a schedule still does not prove successful checks (non-scored)."
    return "No AIDE baseline database was found; scheduled checks cannot succeed until it is initialised (non-scored)."


def aide_schedule(ctx):
    host = ctx.host
    try:
        installed = c.package_installed(host, "aide")
    except CollectionError as exc:
        return error("The aide package state could not be collected.", str(exc))
    saved = [("dpkg-query aide installed", installed)]
    problems, errors = [], []
    try:
        timers = _aide_timers(host)
    except CollectionError as exc:
        timers, errors = [], [str(exc)]
    valid_timer = any(t["enabled"] == "enabled" and t["active"] == "active" and t["service_state"] != "masked"
                      and t["runs_aide"] for t in timers)
    custom_timer = any(not t["runs_aide"] for t in timers)
    for t in timers:
        if t["runs_aide"] and not valid_timer:
            problems.append(f"an AIDE timer is {t['enabled']} and {t['active']} with service {t['service_state']}")
    cron_found, cron_unreadable = _cron_jobs(host)
    cron_active = None
    if cron_found:
        try:
            cron_active = c.unit_state(host, "is-active", "cron.service")
        except CollectionError as exc:
            errors.append(str(exc))
        if cron_active not in (None, "active"):
            problems.append(f"an AIDE cron job exists but cron.service is {cron_active}")
    runtime = [("AIDE timers found", len(timers)), ("valid AIDE timer", valid_timer),
               ("cron entries invoking aide", cron_found)]
    if cron_active is not None:
        runtime.append(("cron.service active state", cron_active))
    if cron_unreadable:
        runtime.append(("unreadable cron sources", cron_unreadable))
    supplemental = [_database_note(host)] if installed else []
    if valid_timer or (cron_found and cron_active == "active"):
        how = "an enabled and active AIDE timer" if valid_timer else "a cron job with cron.service active"
        return Outcome(PASS, f"AIDE checks are scheduled through {how}.", saved=saved, runtime=runtime,
                       supplemental=supplemental)
    if custom_timer:
        return Outcome(MANUAL, "An AIDE-named timer runs a command other than aide; the wrapper and its "
                       "schedule need review.", saved=saved, runtime=runtime, supplemental=supplemental)
    if cron_unreadable or errors:
        return error("No valid AIDE schedule was found, but not every schedule source could be read.",
                     " ".join(errors) or "Permission denied on a cron source (root is required).",
                     saved=saved, runtime=runtime, partial_scan=bool(cron_unreadable), supplemental=supplemental)
    if not installed:
        problems.insert(0, "aide is not installed (CIS 6.3.1 prerequisite)")
    reason = "; ".join(problems) if problems else "no AIDE timer or cron job is configured"
    return Outcome(FAIL, "No valid periodic AIDE check: " + reason + ".", saved=saved, runtime=runtime,
                   supplemental=supplemental)


CHECKS = {
    "LOG-01-JRN-FWD": forward_to_syslog,
    "LOG-02-JRN-ACT": journald_active,
    "LOG-03-LOG-PERM": logfile_access,
    "LOG-04-JRN-STOR": journald_storage,
    "LOG-05-AIDE-CHK": aide_schedule,
}
