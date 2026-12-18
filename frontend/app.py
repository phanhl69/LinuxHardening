"""Start from the repository root with streamlit run frontend/app.py."""
import sys

import streamlit as st

from comparison import verify_comparison
from data_loader import (CATALOG, DEMO, MAX_UPLOAD_BYTES, ROOT, ValidationError, catalog,
                         load_json_bytes, read_bytes, require, validate_snapshot)

sys.path.append(str(ROOT))
from backend.compare import compare_runs  # noqa: E402  shared pure comparator
from formatting import fmt_timestamp
from views import render_before_after, render_overview, render_reports, render_results

st.set_page_config(page_title="CLSA · Linux Security Auditor", page_icon=":material/shield:", layout="wide")

OVERVIEW = "Overview"
RESULTS = "Assessment Results"
COMPARE = "Before/After"
PAGES = (OVERVIEW, RESULTS, COMPARE, "Reports & Methodology")
RUN_SLOTS = ("Before", "After")


def demo_folder():
    # Initial root examples predate the Phase 2 catalog.
    return ROOT / "fixtures" if CATALOG.exists() else DEMO


def sources():
    st.sidebar.subheader("CIS Linux Security Auditor")
    st.sidebar.caption("CLSA  /  Ubuntu 22.04 LTS  •  Level 1 Server")
    page = st.sidebar.radio("Workspace", PAGES, key="nav")
    st.sidebar.divider()
    mode = st.sidebar.radio("Data source", ("Demo (synthetic)", "Import JSON"), key="mode")
    demo = mode.startswith("Demo")
    files = {}
    if demo:
        folder = demo_folder()
        files = {name: read_bytes(folder / f"demo_{name.lower()}.json") for name in RUN_SLOTS}
    else:
        st.sidebar.caption("Use sanitized exports only. Files stay in this local session.")
        epoch = st.session_state.get("epoch", 0)
        for name in (*RUN_SLOTS, "Comparison"):
            upload = st.sidebar.file_uploader(
                name + (" JSON" if name == "Comparison" else " snapshot"), type="json",
                max_upload_size=MAX_UPLOAD_BYTES // 2**20, key=f"file_{epoch}_{name}")
            if upload is not None:
                files[name] = upload.getvalue()
        if st.sidebar.button("Clear imports", icon=":material/delete:"):
            st.session_state.epoch = epoch + 1
            st.rerun()
    return page, demo, files


def comparison_for_view(before, after, files, demo):
    """Resolve a comparison for both the report and comparison screens."""
    if not before or not after:
        return None, None
    raw = files.get("Comparison")
    source = "Imported comparison JSON"
    try:
        if raw is None and before["data_origin"] == after["data_origin"] == "synthetic":
            folder = demo_folder()
            path = folder / "demo_comparison.json"
            if path.exists() and (demo or all(
                read_bytes(folder / f"demo_{slot.lower()}.json") == files[slot] for slot in RUN_SLOTS
            )):
                raw = read_bytes(path)
                source = "Synthetic comparison fixture"
        if raw is None:
            comparison = compare_runs(before, after)
            source = "Computed by the backend comparator"
        else:
            comparison = load_json_bytes(raw)
        notices = verify_comparison(before, after, comparison)
    except ValidationError as exc:
        st.error("Comparison blocked")
        st.text(str(exc))
        return None, None
    if notices:
        with st.container(border=True):
            st.badge("Review before interpreting changes", icon=":material/info:", color="orange")
            st.text("\n".join(dict.fromkeys(notices)))
    return comparison, source


def main():
    page, demo, files = sources()
    pinned = catalog()
    runs = {}
    for name in RUN_SLOTS:
        if name not in files:
            continue
        try:
            run = validate_snapshot(load_json_bytes(files[name]), pinned=pinned)
            require(not demo or run["data_origin"] == "synthetic", "Expected synthetic demo data.")
            runs[name] = run
        except ValidationError as exc:
            st.error(f"{name} snapshot rejected.")
            st.text(str(exc))
    st.sidebar.caption("Read-only viewer • Run assessments separately on the authorized lab VM.")
    if not runs:
        st.info("Add a sanitized snapshot in the sidebar or switch to Demo. Add both runs and a comparison JSON to review changes.")
        return
    active = next(iter(runs))
    if len(runs) == 2:
        active = st.sidebar.radio("View snapshot", list(runs), horizontal=True, key="active",
                                  disabled=page == COMPARE)
    run = runs[active]
    origins = {r["data_origin"] for r in runs.values()} if page == COMPARE else {run["data_origin"]}
    if "synthetic" in origins:
        st.badge("DEMO / SYNTHETIC DATA", icon=":material/science:", color="orange")
        if not demo:
            st.sidebar.badge("Synthetic import", color="orange")
    else:
        st.badge("LAB / IMPORTED", icon=":material/description:", color="blue")
    st.subheader(page, anchor=False)
    if page != COMPARE:
        ts_kind = "Synthetic fixture timestamp" if run["data_origin"] != "lab" else "Assessment timestamp"
        st.text(f"{active}   /   {run['host_fingerprint']}   •   {ts_kind}: {fmt_timestamp(run['finished_utc'])}   •   {run['os_release']}")
    if not pinned.published or not pinned.digest:
        st.sidebar.caption("Provisional catalog • Backend rule-set digest unavailable.")
        if "lab" in origins:
            st.warning("Lab origin is self-reported. The backend catalog digest is unavailable for verification.")
    if page == OVERVIEW:
        render_overview(run)
    elif page == RESULTS:
        render_results(run, pinned.rules)
    else:
        before, after = runs.get("Before"), runs.get("After")
        comparison, source = comparison_for_view(before, after, files, demo)
        if page == COMPARE:
            render_before_after(before, after, comparison, source)
        else:
            render_reports(run, files[active], before, after, comparison, pinned.rules)


if __name__ == "__main__":
    try:
        main()
    except ValidationError as exc:
        st.error("Local data unavailable")
        st.text(str(exc))
