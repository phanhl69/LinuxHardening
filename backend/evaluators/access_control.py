"""ACC-01 to ACC-05: identity file access, password expiry and sudo logging."""
from .. import collectors as c
from ..models import FAIL, MANUAL, PASS, CollectionError, Outcome, error, not_applicable
from .common import excess_bits, special_bits_note


def _identity_file(ctx, path, ceiling, allowed_groups):
    try:
        link = ctx.host.lstat(path)
        meta = ctx.host.stat(path) if link.kind == "link" else link
    except FileNotFoundError:
        if link_exists(ctx, path):
            return error(f"{path} is a broken symbolic link.", "Dangling symlink.")
        return error(f"{path} is missing.", "ENOENT on a mandatory file.")
    except PermissionError:
        return error(f"Metadata of {path} could not be read.", "EACCES on stat.")
    except OSError:
        return error(f"Metadata of {path} could not be read.", "stat failed.")
    if meta.kind != "file":
        return error(f"{path} is not a regular file.", "Unexpected file type.")
    group_name = None
    if allowed_groups != {"root"}:
        try:
            group_name = {gid: name for name, gid, _ in ctx.once("group", c.group_db)}.get(meta.gid)
        except CollectionError as exc:
            return error("The group of the file could not be resolved.", str(exc))
        if group_name is None:
            return error(f"Group id {meta.gid} of {path} does not resolve to a name.", "Unresolvable group.")
    saved = [(f"lstat {path} type", link.kind), (f"stat {path} mode", f"{meta.mode:04o}"),
             (f"stat {path} owner uid", meta.uid), (f"stat {path} group gid", meta.gid)]
    violations = []
    if meta.uid != 0:
        violations.append(f"owner uid {meta.uid} is not 0")
    if meta.gid != 0 and group_name not in allowed_groups:
        violations.append(f"group gid {meta.gid} is not " + " or ".join(sorted(allowed_groups)))
    extra = excess_bits(meta.mode, ceiling)
    if extra:
        violations.append(f"mode {meta.mode & 0o777:04o} exceeds {ceiling:04o} (extra {extra})")
    note = special_bits_note(path, meta.mode)
    supplemental = [note] if note else []
    if violations:
        return Outcome(FAIL, f"{path}: " + "; ".join(violations) + ".", saved=saved,
                       violations=violations, supplemental=supplemental)
    if link.kind == "link":
        return Outcome(MANUAL, f"{path} is a symbolic link to a compliant regular file; the link target "
                       "needs review.", saved=saved, supplemental=supplemental)
    return Outcome(PASS, f"{path} is a regular file owned by root with mode {meta.mode & 0o777:04o}.",
                   saved=saved, supplemental=supplemental)


def link_exists(ctx, path):
    try:
        return ctx.host.lstat(path).kind == "link"
    except OSError:
        return False


def passwd_file(ctx):
    return _identity_file(ctx, "/etc/passwd", 0o644, {"root"})


def shadow_file(ctx):
    return _identity_file(ctx, "/etc/shadow", 0o640, {"root", "shadow"})


def group_file(ctx):
    return _identity_file(ctx, "/etc/group", 0o644, {"root"})


def password_expiry(ctx):
    try:
        values = sorted(set(ctx.once("login.defs", c.login_defs).get("PASS_MAX_DAYS", [])))
    except CollectionError as exc:
        return error("login.defs could not be read.", str(exc))
    if len(values) > 1:
        return error("login.defs has conflicting PASS_MAX_DAYS values.", "Duplicate directive.")
    default = int(values[0]) if values and values[0].lstrip("-").isdigit() else None
    saved = [("login.defs PASS_MAX_DAYS", "not set" if not values else values[0])]
    violations = []
    if default is None or not 1 <= default <= 365:
        violations.append("login.defs PASS_MAX_DAYS is " + (values[0] if values else "not set") +
                          "; required 1 to 365")
    try:
        accounts = ctx.once("aging", c.account_aging)
        uids = {name: uid for name, uid, _ in ctx.once("passwd", c.passwd_db)}
        first_regular = c.uid_min(ctx.host)
        external = c.external_identity_sources(ctx.host)
    except CollectionError as exc:
        if violations:
            return Outcome(FAIL, violations[0] + ". Existing accounts were not verified: " + str(exc),
                           saved=saved, violations=violations)
        return error("Per-account password aging could not be verified.", str(exc), saved=saved)
    usable = [(name, days) for name, status, days in accounts if status == "P"]
    bad = [name for name, days in usable if not 1 <= days <= 365]
    runtime = [("passwd -S accounts with a usable password", len(usable)),
               ("accounts with maximum age outside 1 to 365", len(bad))]
    saved.append(("nsswitch external identity sources", ", ".join(external) or "none"))
    if bad:
        kinds = {}
        for name in bad:
            uid = uids.get(name)
            kind = "root" if uid == 0 else "regular" if uid is not None and uid >= first_regular else "system"
            kinds[kind] = kinds.get(kind, 0) + 1
        summary = ", ".join(f"{count} {kind}" for kind, count in sorted(kinds.items()))
        violations.append(f"{len(bad)} account(s) with a usable password have a maximum age outside 1 to 365 "
                          f"({summary})")
    if violations:
        return Outcome(FAIL, "; ".join(violations) + ".", saved=saved, runtime=runtime, violations=violations)
    scope = "no local account has a usable password, so only login.defs was scored" if not usable else \
        "every local account with a usable password is within 1 to 365 days"
    if external:
        return Outcome(MANUAL, f"Local policy passes ({scope}), but nsswitch uses {', '.join(external)}; "
                       "password expiry must be verified at the identity provider.", saved=saved, runtime=runtime)
    return Outcome(PASS, f"PASS_MAX_DAYS is {default} and {scope}.", saved=saved, runtime=runtime)


def sudo_logfile(ctx):
    try:
        installed = any(c.package_installed(ctx.host, name) for name in ("sudo", "sudo-ldap"))
    except CollectionError as exc:
        return error("The sudo package state could not be collected.", str(exc))
    if not installed:
        return not_applicable("sudo and sudo-ldap are not installed.")
    try:
        syntax = c.run(ctx.host, ("visudo", "-c"), "visudo -c")
        if syntax.rc != 0:
            return error("visudo -c did not report valid sudoers syntax.",
                         "Syntax error or insufficient privileges (root is required).")
        state = c.sudoers(ctx.host)
    except CollectionError as exc:
        return error("sudoers could not be read.", str(exc))
    saved = [("visudo -c", "parsed OK"), ("sudoers files parsed", state["files"]),
             ("global Defaults logfile", "set" if state["logfile"] else "not set")]
    supplemental = []
    if state["ignored_with_logfile"]:
        supplemental.append(f"{state['ignored_with_logfile']} drop-in(s) with a dot or trailing tilde in the "
                            "name mention logfile; sudo ignores these files (non-scored).")
    if state["logfile"]:
        return Outcome(PASS, "An effective global Defaults logfile directive is set; syntax is valid.",
                       saved=saved, supplemental=supplemental)
    if state["logfile"] is False:
        reason = "Defaults logfile is negated or empty in the effective resolution."
    elif state["scoped"]:
        reason = "Defaults logfile is set only for specific users, hosts or commands, not globally."
    else:
        reason = "No Defaults logfile directive is active in sudoers or its included drop-ins."
    return Outcome(FAIL, reason + " Valid syntax alone is not compliance.", saved=saved,
                   violations=[reason], supplemental=supplemental)


CHECKS = {
    "ACC-01-PASSWD": passwd_file,
    "ACC-02-SHADOW": shadow_file,
    "ACC-03-GROUP": group_file,
    "ACC-04-PW-EXP": password_expiry,
    "ACC-05-SUDO-LOG": sudo_logfile,
}
