# LinuxHardening — CIS Linux Security Auditor (CLSA)

A course project that performs local, read-only security configuration assessments on an explicitly authorized Ubuntu Server 22.04 LTS lab VM. CLSA evaluates 20 selected checks from the CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0, Level 1 Server profile, explains noncompliant configurations, suggests remediation concepts, and compares results before and after manual hardening.

> **Scope:** This is an educational assessment of a selected subset of checks, not a full CIS compliance audit. Rule IDs and titles were cross-checked against the Tenable listing; official CIS PDF verification and real Ubuntu lab validation are pending. The application never automatically applies remediation or launches attacks.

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
├── docs/                   # Design decisions and pending verification
└── README.md
```

## Quick start — synthetic demo

Requirements: Git and Python 3.11+ for the dashboard. Python 3.12 was used for the offline review, and the current environment runs Python 3.14. The backend itself needs only Python 3.10+ and the standard library.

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

From the repository root, in the activated dashboard environment:

```bash
python -m pytest -q tests/backend
python -m pytest -q tests/frontend
python -m pytest -q tests
```

The backend tests use fake hosts; they do not change the real machine. The frontend tests exercise upload validation, dashboard views, exports, and backend-generated snapshots. To regenerate synthetic samples in a new directory:

```bash
mkdir -p /tmp/clsa-demo
python -m backend.cli demo --output-dir /tmp/clsa-demo
```

Verification on 19 December 2026: **401 tests passed** (262 backend and 139 frontend/integration). Sample synthetic PDF reports are available under `fixtures/samples/`. Passing tests do not establish real-world CIS compliance. See also [verification checklist](docs/verification.md).

## Project completion checklist

- [x] Implement 20 selected rule evaluators, read-only CLI and scoring.
- [x] Integrate backend catalog / schemas / synthetic fixtures with Streamlit.
- [x] Run offline tests against the integrated branch.
- [x] Address review findings, add regression tests and add `.gitignore` for local virtual environments, caches and generated lab data.
- [x] Review and merge the integration PR into `main`.
- [ ] Add CI to run the full suite.
- [ ] Cross-check all selected rules against the official CIS v3.0.0 PDF.
- [ ] Execute the complete baseline / hardening / reassessment workflow on the authorized Ubuntu 22.04 lab VM.
- [ ] Validate networking, access control, filesystem/kernel, and logging results against manual observations; record reviewed evidence and final report.

## References

- [CIS Ubuntu Linux Benchmarks](https://www.cisecurity.org/benchmark/ubuntu_linux)
- [Tenable CIS Ubuntu Linux 22.04 LTS v3.0.0 L1 Server listing](https://www.tenable.com/audits/CIS_Ubuntu_Linux_22.04_LTS_v3.0.0_L1_Server)
- [Backend design decisions](docs/decisions.md)
- [Verification checklist](docs/verification.md)
- [Frontend guide](frontend/README.md)
