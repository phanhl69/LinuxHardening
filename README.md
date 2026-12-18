# LinuxHardening — CIS Linux Security Auditor (CLSA)

A course project that performs local, read-only security configuration assessments on an explicitly authorized Ubuntu Server 22.04 LTS lab VM. CLSA evaluates 20 selected checks from the CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0, Level 1 Server profile, explains noncompliant configurations, suggests remediation concepts, and compares results before and after manual hardening.

> **Scope:** This is an educational assessment of a selected subset of 20 checks, not a full CIS compliance audit. Rule IDs and titles were cross-checked against the Tenable listing; real-system execution has been demonstrated on an authorized Ubuntu Server 22.04.5 LTS lab VM (`lab-vm-01`), while official CIS v3.0.0 PDF verification and independent manual OS cross-checking remain pending. The application never automatically applies remediation or launches attacks.

## Features

- Read-only local Python CLI with 20 rule evaluators and explicit authorization confirmation.
- Collection of saved and runtime evidence, with redaction and structured JSON snapshots.
- Five result states: `PASS`, `FAIL`, `ERROR`, `MANUAL`, `N/A`.
- Pass rate, binary coverage, applicable coverage and per-domain results.
- Local Streamlit dashboard: Overview, Assessment Results, Before/After, Reports & Methodology.
- Shared JSON Schema v1.0 contract, catalog hash and backend comparison engine.
- Sanitized original JSON, results CSV, HTML report, A4 PDF reports (`CLSA_Assessment_Report.pdf` and `CLSA_Before_After_Report.pdf`), and comparison CSV when a valid comparison is available.

## Architecture

```mermaid
flowchart TD
    VM[Authorized Ubuntu Server 22.04 LTS VM] --> COL[Evidence Collector]
    CAT[20-rule CIS catalog] --> EV[Rule Evaluator]
    COL --> EV
    EV --> SC[Scoring Engine]
    SC --> SNAP[Validated JSON snapshot]
    SNAP --> UI[Streamlit Dashboard]
    SNAP --> CMP[Before/After Comparator]
    CMP --> UI
    UI --> REP[JSON / CSV / HTML / PDF reports]
```

The backend runs locally on the VM. The frontend is a separate, read-only viewer, receiving JSON files from the backend rather than calling an HTTP API. No database is required. The UI can also compute the comparison using the shared backend module when two valid snapshots are imported.

## Assessment scope

| Domain | Checks | Examples |
| --- | ---: | --- |
| Network | 5 | SSH root login and PAM, UFW configuration and incoming default, TCP SYN cookies |
| Access control | 5 | passwd/shadow/group permissions, password aging, sudo logging |
| Filesystem and kernel | 5 | /tmp separation and mount options, ASLR |
| Logging and auditing | 5 | journald forwarding, activity and storage, log permissions, AIDE scheduling |
| **Total** | **20** | **Selected L1 Server checks** |

See [the rule catalog](rules/cis_ubuntu_22_04_v3_l1_server.json) for exact IDs and metadata, including provisional verification status.

## Repository structure

```text
LinuxHardening/
├── .github/workflows/
│   └── ci.yml              # Automated CI running catalog check and full pytest suite
├── backend/                # CLI, evidence collection, evaluation, scoring, comparison
│   └── evaluators/         # Four domain modules
├── frontend/               # Local Streamlit dashboard and report exports
│   ├── pdf_report.py       # Minimalist A4 ReportLab PDF generator
│   ├── views/              # Overview, results, comparison, reports
│   └── demo/               # Legacy provisional frontend fixtures; not the integrated demo
├── rules/                  # Published catalog of 20 selected checks
├── contracts/              # JSON Schema v1.0 for catalog, run and comparison
├── fixtures/               # Current synthetic demo snapshots and sample PDFs
│   └── samples/            # Generated synthetic PDF samples
├── tests/
│   ├── backend/            # Offline evaluator, contract and CLI tests
│   └── frontend/           # Dashboard, validation, export and integration tests
├── docs/                   # Design decisions and verification records
├── pytest.ini              # Configures bare pytest to run all backend + frontend tests
└── README.md
```

## Quick start — synthetic demo

Requirements: Git and Python 3.11+ for the dashboard. Python 3.12 was used for the offline review and CI, and the local environment runs Python 3.14. The backend itself needs only Python 3.10+ and the standard library. Running the full test suite also requires Poppler CLI utilities (`poppler-utils`, providing `pdftotext` and `pdfinfo`) for PDF report verification tests.

```bash
git clone https://github.com/phanhl69/LinuxHardening.git
cd LinuxHardening
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r frontend/requirements.txt
python -m backend.cli catalog
cd frontend
python -m streamlit run app.py
```

Open `http://127.0.0.1:8501` in the browser. Starting from `frontend/` loads its loopback-only Streamlit configuration and disables usage statistics. Run the dashboard as a normal user, never as root.

Choose **Demo (synthetic)** in the sidebar. This uses the current `fixtures/demo_*.json` files, not real lab measurements.

| Metric (synthetic) | Before | After |
| --- | ---: | ---: |
| PASS | 6 | 16 |
| FAIL | 7 | 2 |
| ERROR | 1 | 1 |
| MANUAL | 5 | 0 |
| N/A | 1 | 1 |
| Pass rate | 46.2% | 88.9% |
| Binary coverage | 65.0% | 90.0% |

The pair is `partial_with_warning` because coverage and denominators change. On the same 12 checks with binary outcomes in both runs, the pass rate changes from 50.0% to 91.7%. These numbers are demonstration data, not an experimental result.

## Real lab experiment

### 1. Prepare the lab VM

Use an explicitly authorized Ubuntu Server 22.04 LTS VM with a snapshot/backup and the agreed UFW configuration. Do not run on production or an unauthorized host. Copy the repository to the lab VM and run the following commands from its root. The CLI has no external runtime dependencies.

Use a private local directory outside the Git repository for the lab results. Do not publish raw lab artifacts, even if the app marks its evidence as redacted. Current redaction is best-effort; review exported data before transferring it.

```bash
mkdir -p "$HOME/clsa-results"
chmod 700 "$HOME/clsa-results"
python3 -m backend.cli catalog
```

### 2. Collect baseline evidence

```bash
sudo python3 -m backend.cli audit \
  --lab-id lab-vm-01 \
  --confirm-authorized \
  --output "$HOME/clsa-results/baseline.json"
```

Root privileges are required for full evidence coverage. Without sufficient access, checks may return `ERROR` rather than `PASS`. Use an opaque pseudonym, not a real hostname, account name or IP address. Audit exit code `1` indicates completed assessment with findings; it is not a failed execution.

### 3. Perform and document manual hardening

Review failed findings, confirm the correct CIS criteria with the official PDF, and apply approved changes manually on the lab VM. CLSA does not apply changes. Record evidence and rollback steps separately.

### 4. Reassess and compare

Use the same VM, catalog, lab ID and privilege level, and a new filename. The audit refuses to overwrite existing snapshots.

```bash
sudo python3 -m backend.cli audit \
  --lab-id lab-vm-01 \
  --confirm-authorized \
  --output "$HOME/clsa-results/after.json"

python3 -m backend.cli compare \
  --before "$HOME/clsa-results/baseline.json" \
  --after "$HOME/clsa-results/after.json" \
  --output "$HOME/clsa-results/comparison.json"
```

```mermaid
flowchart TD
    A[Baseline audit on lab VM] --> B[Review failed checks and evidence]
    B --> C[Approved manual hardening]
    C --> D[Reassessment on same VM]
    D --> E[Compare snapshots]
    E --> F[Import and export reports in dashboard]
```

### 5. Review in the dashboard

Transfer only reviewed JSON files to a trusted viewer machine. Start Streamlit as described above. Select **Import JSON**, upload `baseline.json` into Before and `after.json` into After. `comparison.json` is optional because the integrated viewer can invoke the shared comparator. Check the results and coverage warnings, then download the appropriate reports.

### 6. Verified lab experiment summary (`lab-vm-01`)

An authorized read-only baseline, manual hardening, reassessment, and comparison workflow has been executed on an **Ubuntu Server 22.04.5 LTS** lab VM (`clsa-ubuntu-2204`, pseudonym `lab-vm-01`, kernel `5.15.0-208-generic`). Private lab JSONs are kept outside Git under `~/clsa-results/`.

| Metric (`lab-vm-01`) | Baseline | After manual hardening |
| --- | ---: | ---: |
| PASS | 5 | 19 |
| FAIL | 10 | 1 |
| ERROR | 0 | 0 |
| MANUAL | 5 | 0 |
| N/A | 0 | 0 |
| Pass rate | 33.3% | 95.0% |
| Binary coverage | 75.0% | 100.0% |

- **Matched-set comparison (`partial_with_warning`):** Across the 15 checks with binary outcomes in both runs, the pass rate improved from `33.3%` to `93.3%` (`+60.0 pp`), with `remediated=9`, `visibility_gain=5`, `unchanged=6`, and `regression=0`.
- **Remaining failed control:** `LOG-03-LOG-PERM` (`6.1.3.1`), where `2 of 48` log files (`apt/eipp.log.xz` and `apt/history.log`) remained at mode `0644` after installing `aide` via `apt` following earlier permission tightening.
- **Limitations:** Covers only the 20-check `L1_Server` subset; all 20 rules remain `tenable_v3.0.0_verified_pdf_pending` (`FSK-01..05` `TBD_PDF_Check`) pending inspection of the licensed CIS v3.0.0 PDF. See [verification checklist](docs/verification.md) for the full sanitized record.

## Interpretation

- `PASS`: Evidence meets the evaluator's expected condition.
- `FAIL`: Evidence shows a condition is not met.
- `ERROR`: Evidence is unavailable, inconsistent or incomplete. Existing confirmed findings are preserved for partial scans.
- `MANUAL`: Additional human verification is needed.
- `N/A`: The rule is not applicable, with a reason.

**Pass rate** = PASS / (PASS + FAIL) × 100%; not evaluated when the denominator is zero.

**Binary coverage** = (PASS + FAIL) / all selected checks × 100%.

**Applicable coverage** = (PASS + FAIL) / (all selected checks minus N/A) × 100%.

Before/After comparison verifies compatible benchmark, profile, rule-set hash, lab identity, origin and timestamps. It warns about scope or environment changes. Read the matched-set metrics and coverage together with pass rate. The pass rate is not a CIS certification or a risk score.

## Testing

From the repository root, in the activated dashboard environment (with `poppler-utils` installed on the system so `pdftotext` and `pdfinfo` are available for PDF export tests):

```bash
# Ubuntu / Debian system dependency for PDF report tests
sudo apt-get install -y poppler-utils

# Run the entire suite (pytest.ini discovers tests/backend and tests/frontend)
python -m pytest -q

# Or run suites individually
python -m pytest -q tests/backend
python -m pytest -q tests/frontend
```

The backend tests use fake hosts; they do not change the real machine. The frontend tests exercise upload validation, dashboard views, exports, A4 PDF generation, and backend-generated snapshots. GitHub Actions CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs `python -m backend.cli catalog` and `python -m pytest -q tests` on `ubuntu-latest` (Python 3.12 with `poppler-utils`) on every push and pull request.

To regenerate synthetic samples in a new directory:

```bash
mkdir -p /tmp/clsa-demo
python -m backend.cli demo --output-dir /tmp/clsa-demo
```

Sample synthetic PDF reports are available under `fixtures/samples/`. Passing offline tests does not establish real-world CIS compliance. See [verification checklist](docs/verification.md) for test scope, real-system lab observations, and pending official CIS PDF verification items.

## Project completion checklist

- [x] Implement 20 selected rule evaluators, read-only CLI and scoring.
- [x] Integrate backend catalog / schemas / synthetic fixtures with Streamlit.
- [x] Run offline tests against the integrated branch.
- [x] Address review findings, add regression tests and add `.gitignore` for local virtual environments, caches and generated lab data.
- [x] Review and merge the integration PR into `main`.
- [x] Add CI (`.github/workflows/ci.yml`) and `pytest.ini` to run the full suite (`tests/backend` + `tests/frontend`).
- [x] Execute the baseline / manual hardening / reassessment / comparison workflow on the authorized Ubuntu 22.04.5 LTS lab VM (`lab-vm-01`) and document sanitized findings.
- [ ] Cross-check all selected rules against the official CIS v3.0.0 PDF.
- [ ] Validate networking, access control, filesystem/kernel, and logging results against independent manual OS observations; record reviewed evidence and final report.

## References

- [CIS Ubuntu Linux Benchmarks](https://www.cisecurity.org/benchmark/ubuntu_linux)
- [Tenable CIS Ubuntu Linux 22.04 LTS v3.0.0 L1 Server listing](https://www.tenable.com/audits/CIS_Ubuntu_Linux_22.04_LTS_v3.0.0_L1_Server)
- [Backend design decisions](docs/decisions.md)
- [Verification checklist](docs/verification.md)
- [Frontend guide](frontend/README.md)
