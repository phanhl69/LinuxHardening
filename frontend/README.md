# CLSA snapshot viewer

## Run locally

The frontend uses a separate Python 3.11+ environment. The backend can stay on Python 3.10. The pinned Streamlit release requires Python 3.11 or later. The repository's existing environment was tested with Python 3.14.

From the repository root, install the frontend requirements once into an active virtual environment. Start in the frontend directory so Streamlit reads the local configuration, binds only to loopback and disables usage statistics.

```sh
python -m pip install -r frontend/requirements.txt
cd frontend
python -m streamlit run app.py
```

Alternatively, use the existing environment from the repository root with explicit local settings.

```sh
.venv/bin/python -m streamlit run frontend/app.py --server.address 127.0.0.1 --server.headless true --browser.gatherUsageStats false --server.maxUploadSize 2 --client.showErrorDetails none
```

Open the local URL printed by Streamlit. Charts and tables work offline. Only the fixed reference links in the methodology and HTML report require internet access.

## Architecture

```mermaid
flowchart LR
    JSON["Demo or Imported JSON (max 2 MiB)"] --> DL["data_loader.py (Schema & safety gate)"]
    DL --> APP["Streamlit app.py (Read-only UI)"]
    DL --> CMP["comparison.py + backend.compare.compare_runs"]
    CMP --> APP
    APP --> EXP["report_export.py & pdf_report.py (JSON / CSV / HTML / A4 PDF)"]
```

## Testing

Running PDF report tests (`tests/frontend/test_pdf_report.py`) requires Poppler CLI utilities (`poppler-utils`, providing `pdftotext` and `pdfinfo`) on the system. From the repository root, bare `pytest` discovers both `tests/backend` and `tests/frontend` via `pytest.ini`:

```sh
sudo apt-get install -y poppler-utils
python -m pytest -q
python -m pytest -q tests/frontend
```

## Walkthrough

1. Start in **Demo**. Switch between Before and After in the sidebar. In Assessment Results, filter After to partial scans to inspect an ERROR with a preserved confirmed violation.
2. In **Before/After**, inspect the coverage change and the matched set. The demo uses a frozen comparison. A visibility gain can reflect better evidence or a resolved policy question.
3. In **Import JSON**, choose a sanitized UTF-8 snapshot for either slot. Use a pseudonymous filename. For paired review add the second snapshot; a backend comparison JSON is optional because the viewer runs the shared backend comparator when none is supplied. Each file is limited to 2 MiB. Replace a file to refresh it, or clear the imports.
4. **Reports & Methodology** downloads the selected original bytes, an escaped HTML summary, a spreadsheet-safe CSV, a formatted A4 PDF (`CLSA_Assessment_Report.pdf`), and — when a verified comparison is available — Comparison CSV and a Before/After PDF (`CLSA_Before_After_Report.pdf`). Keep lab downloads out of Git.

Run the viewer as an ordinary user. An authorized operator runs the separate read-only CLI on the local lab VM. The viewer has no collector or configuration controls. There is no persistent upload cache. Streamlit receives files in the local server session. These structural checks and text filters cannot establish authenticity or recognize every possible secret in free text. Only supply reviewed, pre-redacted exports.

## Integration status and assumptions

The checkout initially had no backend package, official PDF, local Phase 1/2 exports, published schemas or backend catalog. All ten supplied Google Docs tabs were available. The temporary catalog transcribes IDs, aliases, titles and provisional types from the [consolidated Phase 2 table](https://docs.google.com/document/d/1gu75-PVODUDZLw-9kiEKLBIIcf2ozQVws62nLuzsP1U/edit?tab=t.f2p9me5g2kmc). The four domain documents inform the interpretation notes. No official PDF verification is claimed. The [CIS landing page](https://www.cisecurity.org/benchmark/ubuntu_linux) is the primary reference and the [Tenable v3 listing](https://www.tenable.com/audits/CIS_Ubuntu_Linux_22.04_LTS_v3.0.0_L1_Server) is secondary.

- The initial root examples use older IDs and different controls, including core dumps and an older logging set. They remain untouched under `frontend/demo/demo_*.json` as fallback only when `rules/` is absent. The obsolete pre-backend generator under `tools/` was removed; generate synthetic fixtures via `python -m backend.cli demo --output-dir <dir>`.
- The contract overrides older dependency examples. A failed parent alone cannot justify N/A. Missing access remains unresolved. An incomplete multi-file review retains confirmed violations under ERROR. The viewer checks structure and totals, without determining any CIS predicate.
- The demo uses the literal tool marker `synthetic-fixture`. Its digest is SHA-256 of the UTF-8 catalog object excluding `rule_set_hash`, including `evaluation_revision`, serialized with sorted keys, no ASCII escaping and compact separators. This digest identifies only the sample. Conditional root requirements for the demo SSH checks are shown conservatively as true.
- With no backend catalog, incoming runs are checked against the provisional Phase 2 IDs and metadata. A lab digest can only be checked for format and equality across runs until a trusted digest is published. Origin is declared by the producer. Demo markers cannot be relabeled as lab.
- The backend has published `contracts/{run,comparison,catalog}.schema.json`, `rules/cis_ubuntu_22_04_v3_l1_server.json` with a `rules` array and `rule_set_hash`, and matching synthetic `fixtures/demo_before.json`, `demo_after.json` and `demo_comparison.json`; `frontend/demo/` remains only for an unpublished catalog. The loader applies each available schema offline. Local references must resolve in the schema registry. Publishing the catalog switches the demo to root fixtures. Replace the old fixture set together. Conflicts are rejected explicitly.
- Confirm schema 1.0 uses `data_origin`, string arrays for findings and references, `source/value/collected_utc` for evidence with scalar values, a boolean `requires_root`, and a count of ERROR checks containing violations. The provisional validation accepts UTC Z or +00:00 with up to six fractional digits. Unexpected fields are rejected. Confirm the transition labels in `formatting.py` before handoff.
- `app.py` uses the shared pure comparator `backend.compare.compare_runs` when no comparison file is supplied and passes its result through `verify_comparison`. Only the exact bundled synthetic pair uses the frozen comparison fixture. A supplied invalid comparison always blocks comparison output.
- After backend publication rerun the full suite (`python -m pytest -q`) and exercise the published pair and a reviewed lab export in Import JSON. Reconcile differences with the backend owner before changing the validator.
- Real-system execution on an authorized Ubuntu Server 22.04.5 LTS VM (`lab-vm-01`) has been verified with sanitized snapshots stored outside Git (`~/clsa-results/`), advancing from `33.3%` (`5/15`, `75.0%` binary coverage) to `95.0%` (`19/20`, `100.0%` binary coverage; matched set `33.3% -> 93.3%`). Scope remains limited to 20 `L1_Server` checks, and official CIS v3.0.0 PDF verification (`tenable_v3.0.0_verified_pdf_pending`) remains pending; see [verification checklist](../docs/verification.md).
