# Backend design decisions

Scope: CLSA backend for CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0, Level 1 Server, 20 selected checks.
Baseline: the consolidated Phase 2 design (Part 5) and the four domain specifications, with the corrections
from the Phase 3 prompt. Anything not verified against the official CIS PDF is listed in
[verification.md](verification.md).

## Corrections to the Phase 2 design (from the Phase 3 contract)

| # | Phase 2 proposal | Phase 3 behaviour | Why |
|---|---|---|---|
| C1 | Part 5 table 4.3: parent FAIL turns NET-04 and FSK-02..04 into N/A | No propagation. Each check is evaluated on its own evidence; the parent appears only as context in the reason. `depends_on` uses `propagation: none_context_only`. | A failed parent alone cannot justify N/A. N/A that hides a failure inflates the pass rate. |
| C2 | Part 5 #8: 4-digit mask `0o7777 ^ X` also fails files with SUID, SGID or sticky bits | Status uses the CIS 3-digit ceiling only. Special bits become a non-scored supplemental finding. | Stricter-than-CIS policy must not change the official status. |

## Decisions where the sources left a choice

| # | Topic | Decision |
|---|---|---|
| D1 | Firewall | UFW is the lab firewall (Part 1 proposal). nftables or iptables-only hosts are not detected; confirm the lab uses UFW before measuring. |
| D2 | FSK-02..04 without a separate /tmp mount | MANUAL: whether the option check is N/A or FAIL without a partition is pending PDF verification. This follows C1 and the prompt rule "if the official scope is unclear, use MANUAL". |
| D3 | FSK-02..04 with a live mount but no persistent /tmp configuration | MANUAL when the live mount has the option, FAIL when it lacks it. A persistent source that lacks the option is FAIL (Part 3 dual agreement). |
| D4 | FSK-01 mount that is not persistent | FAIL (Part 3). fstab, or tmp.mount in state enabled, static, generated, alias or indirect, counts as persistent. |
| D5 | Runtime-only sysctl value (NET-05, FSK-05) | MANUAL when runtime is correct and no file sets it (Part 3 F5, applied to N5 for consistency). Any wrong runtime or wrong effective file value is FAIL. |
| D6 | NET-04 when UFW is inactive or missing | FAIL: no default policy is enforced (follows C1). Default `reject` is MANUAL until the accepted values are verified. |
| D7 | Account aging (ACC-04) | Uses `passwd -S -a` (status P/L/NP and maximum days). It never reads the password field, so no hash enters the process. Account names are not published; violations are summarised by category (root, system, regular). Conflicting `PASS_MAX_DAYS` values are ERROR; identical duplicates are accepted. |
| D8 | journald directives that are absent (LOG-01, LOG-04) | FAIL, as in Part 4. Comment handling and absent-directive treatment are pending PDF verification. |
| D9 | AIDE cron detection (LOG-05) | Matches `aide` or `aide.wrapper` followed later on the line by `--check`, `--update`, `-C` or `$AIDEARGS`. This is looser than the published CIS regex so that the Part 4 example `aide.wrapper --config ... --check` is recognised. |
| D10 | LOG-03 matrix | Uses the Part 4 grouped matrix (journal, login accounting and README, cloud, sssd and gdm, default). Non-system owners of compliant files are MANUAL. The standard `README` symlink is not flagged as out-of-tree. |
| D11 | Evidence labels | Evidence sources are logical labels such as `login.defs PASS_MAX_DAYS`. Paths are omitted except /etc/passwd, /etc/group, /etc/shadow and /tmp. LOG-03 lists paths relative to the log directory. This follows the redaction policy and keeps snapshots acceptable to the viewer's validation boundary, which rejects other absolute paths. |
| D12 | Comparison | Identity mismatch, reversed or overlapping timestamps, or the same run gives `comparable: "no"` with reasons and no numbers. Otherwise any warning (environment, privilege, tool, kernel, denominator or coverage change) gives `partial_with_warning`. `reasons` is empty unless the pair is incomparable. |
| D13 | Validation | The audit host needs only the Python 3.10 standard library. `backend/snapshot.py` enforces the contract and its cross-field rules at runtime. `contracts/*.schema.json` is the published contract, validated against catalog, fixtures and audit output in the test suite. |
| D14 | Scope guard | `audit` refuses to run without `--confirm-authorized`, fails closed outside Ubuntu 22.04, accepts no target host and never elevates privileges. Commands are fixed argument vectors on an allowlist, run without a shell, with a 20 s timeout. |
| D15 | Demo fixtures | `fixtures/demo_*.json` are produced by running the real engine on two in-memory hosts (`backend/demo.py`), marked `data_origin: synthetic` and `tool_version: synthetic-fixture`. A test fails if they are stale. |

## Exit codes (`python -m backend.cli`)

| Code | Meaning |
|---|---|
| 0 | Completed. audit: no FAIL or ERROR. compare: comparable `yes` or `partial_with_warning`. |
| 1 | Completed with findings. audit: at least one FAIL or ERROR. compare: comparable `no`. |
| 2 | Usage error. |
| 3 | Invalid input: catalog, snapshot or lab-id rejected, or the output file already exists. |
| 4 | Refused: missing `--confirm-authorized` or unsupported host. |

## Frontend integration changes

The frontend was changed only where the published backend requires it:

- `data_loader.CATALOG` points at `rules/cis_ubuntu_22_04_v3_l1_server.json`, the name the Phase 3 prompt assigns.
- The detail view reads `security_rationale` (the catalog field name) and still accepts `rationale`.
- `app.py` calls the shared pure comparator `backend.compare.compare_runs` when no comparison JSON is supplied, then passes the result through `verify_comparison` as before. The Before/After caption names the source of the comparison.
- Frontend tests load the fixture set the app uses (root `fixtures/` once the catalog is published). One test now expects the comparator to compute a comparison for a distinct serialisation instead of showing none.
