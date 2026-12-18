# Verification checklist

## CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0 PDF status

No licensed **CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0 PDF** was found on disk in this repository or local `~/Downloads` during verification. Accordingly, **nothing in this repository is claimed as `official_pdf_verified`**:

- All 20 rules in `rules/cis_ubuntu_22_04_v3_l1_server.json` retain `verification_status: tenable_v3.0.0_verified_pdf_pending`.
- `FSK-01-TMP-SEP` through `FSK-05-ASLR` retain `assessment_type: TBD_PDF_Check`.
- Do not change any rule to `official_pdf_verified` until a team member performs line-by-line inspection against the official CIS v3.0.0 PDF and records page numbers in `source_refs`.

## Pending verification records

| Rule | Open question | Source to check | Expected impact |
|---|---|---|---|
| All | Official Automated or Manual label and PDF page for each rule (FSK-01..05 currently `TBD_PDF_Check`) | CIS PDF | `assessment_type`, `source_refs` |
| NET-01 | Does the audit require evaluating Match contexts with `sshd -T -C`? | CIS PDF 5.1.20 | Match blocks setting PermitRootLogin currently give MANUAL |
| NET-03 | Exact predicate for "configured": is iptables-persistent absence part of it? | CIS PDF 4.1.2 | Additional FAIL condition |
| NET-04 | Accepted default incoming values (deny only, or deny and reject) | CIS PDF 4.1.3 | `reject` is MANUAL today |
| NET-05 | Is a runtime value of 1 without a sysctl file accepted? Direct Tenable item URL | CIS PDF 3.3.1.18 | MANUAL branch becomes PASS or FAIL |
| FSK-01 | Does the audit require persistence (fstab or tmp.mount) or only the live mount? | CIS PDF 1.1.2.1.1 | Non-persistent mount is FAIL today |
| FSK-02..04 | Applicability when /tmp is not a separate partition | CIS PDF 1.1.2.1.2-4 | MANUAL branch becomes N/A or FAIL |
| FSK-05 | Is the kernel default randomize_va_space 2 without a file accepted? (OQ-03) | CIS PDF 1.5.1 | MANUAL branch becomes PASS or FAIL |
| ACC-01..03 | Treatment of special bits (OQ-05) | CIS PDF 7.1.1, 7.1.3, 7.1.5 | Supplemental today; could become FAIL |
| ACC-04 | Scope of accounts (all with a usable password, or UID ranges) | CIS PDF 5.4.1.1 | Per-account loop scope |
| ACC-05 | Does the audit accept `Defaults logfile` in any included file or only sudoers? | CIS PDF 5.2.3 | Drop-in handling |
| LOG-01, LOG-04 | Treatment of absent or commented directives (OQ-02) | CIS PDF 6.1.1.1.4, 6.1.1.1.5 | Absent is FAIL today |
| LOG-03 | Complete exception table, sssd vs SSSD case, owner rules for the default group (OQ-02) | CIS PDF 6.1.3.1 | Matrix in `backend/evaluators/logging_auditing.py` |
| LOG-05 | Exact cron regex and whether the baseline database is part of 6.3.2 (OQ-02) | CIS PDF 6.3.2 | D9 detection and DB supplemental |
| Lab | Confirm UFW is the lab firewall (OQ-04) | Lab configuration | NET-03, NET-04 applicability |

## Real-system verification summary (Ubuntu Server 22.04.5 LTS lab VM)

Sanitized results below summarize an authorized read-only lab experiment conducted on a provisioned **Ubuntu 22.04.5 LTS** VirtualBox VM (`clsa-ubuntu-2204`, pseudonymous `host_fingerprint: lab-vm-01`, kernel `5.15.0-208-generic`, `systemd`, `execution_euid_is_root: true`, `data_origin: lab`). Raw lab JSON artifacts (`baseline.json`, `after.json`, `comparison.json`) remain stored privately outside Git in `~/clsa-results/`.

### Baseline assessment (`baseline.json`, `2026-12-18T13:16:30Z` / `20:16:30 +07`)

- **Overall:** `5 PASS, 10 FAIL, 0 ERROR, 5 MANUAL, 0 N/A` — **33.3%** pass rate (`5 / 15`), **75.0%** binary coverage (`15 / 20`), **75.0%** applicable coverage, `2` supplemental findings.
- **By domain:**
  - `network`: `1 PASS, 3 FAIL, 0 ERROR, 1 MANUAL, 0 N/A` (`25.0%` pass rate, `80.0%` binary coverage)
  - `access_control`: `3 PASS, 2 FAIL, 0 ERROR, 0 MANUAL, 0 N/A` (`60.0%` pass rate, `100.0%` binary coverage)
  - `filesystem_kernel`: `0 PASS, 1 FAIL, 0 ERROR, 4 MANUAL, 0 N/A` (`0.0%` pass rate, `20.0%` binary coverage)
  - `logging_auditing`: `1 PASS, 4 FAIL, 0 ERROR, 0 MANUAL, 0 N/A` (`20.0%` pass rate, `100.0%` binary coverage)
- **Baseline findings:**
  - `FAIL` (10): `NET-01-SSH-ROOT` (`without-password`), `NET-03-UFW-SVC` (UFW `inactive`), `NET-04-UFW-IN` (UFW inactive), `ACC-04-PW-EXP` (`PASS_MAX_DAYS=99999`, 1 regular account outside `1..365`), `ACC-05-SUDO-LOG` (no global `Defaults logfile`), `FSK-01-TMP-SEP` (`/tmp` not a separate mount), `LOG-01-JRN-FWD` (`ForwardToSyslog` unset), `LOG-03-LOG-PERM` (18 of 47 `/var/log` files exceeding mode ceiling), `LOG-04-JRN-STOR` (`Storage` unset), `LOG-05-AIDE-CHK` (`aide` not installed).
  - `MANUAL` (5): `NET-05-SYNCOOK` and `FSK-05-ASLR` (runtime values `1` and `2` without persistent `sysctl.d` settings), `FSK-02-TMP-NDEV`, `FSK-03-TMP-NSUID`, and `FSK-04-TMP-NEXEC` (no separate `/tmp` mount).

### Manual hardening applied outside CLSA

CLSA performed zero remediation. The administrator applied manual changes outside the tool between runs:

- **SSH (`NET-01-SSH-ROOT`):** Set `PermitRootLogin no`.
- **Firewall (`NET-03-UFW-SVC`, `NET-04-UFW-IN`):** Enabled UFW (`Status: active`) with `default incoming deny` and explicit `22/tcp` allow rule(s).
- **Sysctl (`NET-05-SYNCOOK`, `FSK-05-ASLR`):** Persisted `net.ipv4.tcp_syncookies = 1` and `kernel.randomize_va_space = 2` in `60-clsa-hardening.conf` under `sysctl.d`.
- **Access control (`ACC-04-PW-EXP`, `ACC-05-SUDO-LOG`):** Set `PASS_MAX_DAYS 365` in `/etc/login.defs`, updated existing usable-password account max age, and added a global `Defaults logfile` directive in sudoers.
- **Filesystem (`FSK-01-TMP-SEP`..`FSK-04-TMP-NEXEC`):** Configured `/tmp` as a persistent `tmpfs` mount in `/etc/fstab` with `nodev,nosuid,noexec`.
- **Logging & integrity (`LOG-01-JRN-FWD`, `LOG-04-JRN-STOR`, `LOG-03-LOG-PERM`, `LOG-05-AIDE-CHK`):** Configured `ForwardToSyslog=no` and `Storage=persistent` in journald configuration, tightened `/var/log` file permissions, and installed `aide` with cron-scheduled `aide` checks (`cron.service` active).

### Reassessment (`after.json`, `2026-12-18T14:51:26Z` / `21:51:26 +07`)

- **Overall:** `19 PASS, 1 FAIL, 0 ERROR, 0 MANUAL, 0 N/A` — **95.0%** pass rate (`19 / 20`), **100.0%** binary coverage (`20 / 20`), **100.0%** applicable coverage, `4` supplemental findings.
- **By domain:**
  - `network`: `5 PASS, 0 FAIL` (`100.0%` pass rate, `100.0%` binary coverage)
  - `access_control`: `5 PASS, 0 FAIL` (`100.0%` pass rate, `100.0%` binary coverage)
  - `filesystem_kernel`: `5 PASS, 0 FAIL` (`100.0%` pass rate, `100.0%` binary coverage)
  - `logging_auditing`: `4 PASS, 1 FAIL` (`80.0%` pass rate, `100.0%` binary coverage)
- **Remaining failed control:**
  - `LOG-03-LOG-PERM` (`6.1.3.1`): `2 of 48` regular files under `/var/log` (`apt/eipp.log.xz` and `apt/history.log`) remained at mode `0644` (exceeding `0640` with world-read bit), written when `aide` was installed via `apt` after the earlier `/var/log` permission tightening.

### Matched-set comparison (`comparison.json`)

- **Comparability:** `partial_with_warning` (warnings emitted because both the binary denominator and binary coverage changed from `75.0%` to `100.0%`).
- **Matched-set (`15` checks with binary outcomes in both runs):** Pass rate improved from **33.3%** to **93.3%** (**+60.0 pp**), versus overall raw pass rate `33.3% -> 95.0%` (`+61.7 pp`).
- **Transitions:** `remediated = 9` (`NET-01`, `NET-03`, `NET-04`, `ACC-04`, `ACC-05`, `FSK-01`, `LOG-01`, `LOG-04`, `LOG-05`), `visibility_gain = 5` (`NET-05`, `FSK-02`, `FSK-03`, `FSK-04`, `FSK-05`), `unchanged = 6` (`NET-02`, `ACC-01`, `ACC-02`, `ACC-03`, `LOG-02`, `LOG-03`), `regression = 0`, `visibility_loss = 0`, `scope_shift = 0`, `other = 0`.

### Assessment limitations

- **Subset scope:** Covers 20 selected `L1_Server` checks across 4 domains (`CIS_Ubuntu_Linux_22.04_LTS` `v3.0.0`), not full CIS compliance or risk certification.
- **Pending CIS PDF review:** All 20 rules remain `tenable_v3.0.0_verified_pdf_pending` (`FSK-01..05` `TBD_PDF_Check`); independent line-by-line confirmation against the licensed CIS v3.0.0 PDF is still pending.
- **Operational & supplemental notes:** Non-scored supplemental findings in `after.json` note `2 incoming allow rule(s) for: 22/tcp` (`NET-04`), undetermined journald daemon reload state (`LOG-01`/`LOG-04`), and an uninitialized AIDE baseline database (`LOG-05`, which checks scheduling rather than database initialization or run success).

## Human-run lab smoke test (read-only)

Run only on the explicitly authorized Ubuntu Server 22.04 lab VM. The commands read the system and
write one snapshot file; they change nothing else.

1. Copy the repository to the VM (Python 3.10 is enough; no packages are installed).
2. `python3 -m backend.cli catalog` must report 20 rules.
3. Baseline as root: `sudo python3 -m backend.cli audit --output baseline.json --lab-id lab-vm-01 --confirm-authorized`.
   Optionally repeat without sudo to observe the unprivileged ERROR pattern (scenario B).
4. Apply the agreed hardening manually, outside CLSA, as the administrator.
5. Reassess with the same command and a new output name, for example `after.json`.
6. `python3 -m backend.cli compare --before baseline.json --after after.json --output comparison.json`.
7. Review the snapshots before sharing them. Import them in the viewer (Import JSON). Keep lab exports out of Git.
8. Record any status that contradicts manual inspection on the VM and reconcile it with the rule owner.

## Checklist

- [x] 20 rules, 4 domains of 5, catalog hash verified at load
- [x] JSON Schemas for run, comparison and catalog under `contracts/`
- [x] Synthetic fixtures generated by the engine, with a partial-scan ERROR and supplemental findings
- [x] Offline tests for all 20 checks, scoring, comparison, redaction, allowlist and CLI
- [x] Viewer accepts backend snapshots from several synthetic scenarios
- [x] Lab smoke test executed on the authorized Ubuntu 22.04.5 LTS VM (`lab-vm-01`) with baseline, manual hardening, reassessment, and matched-set comparison recorded
- [ ] Official CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0 PDF inspection (PDF not on disk; table above remains open)
- [ ] Independent manual OS cross-check on the lab VM and OpenSCAP/Lynis overlap (OQ-07), if still required
