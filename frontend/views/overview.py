import streamlit as st

from components import distribution, domain_chart, domain_table, metrics
from formatting import display_timezone_name, fmt_pct, fmt_timestamp, verification_note


def render_overview(run):
    summary = run["scoring_summary"]
    counts = summary["counts"]
    privilege = "Root" if run["execution_euid_is_root"] else "Unprivileged"
    st.caption(f"CIS Ubuntu Linux v{run['benchmark_version']}  •  Level 1 Server  •  {privilege} collection  •  Read only")
    cols = st.columns(4)
    cols[0].metric("Selected checks", summary["total"], f"{len(summary['domains'])} domains",
                   delta_color="off", delta_arrow="off", border=True)
    for col, (label, field, top, bottom), unit in zip(
            cols[1:], metrics(summary), ("binary", "selected", "applicable")):
        col.metric(label, fmt_pct(summary[field]), f"{top} / {bottom} {unit}",
                   delta_color="off", delta_arrow="off", border=True)
    partial = summary["partial_scan_error_count"]
    if partial:
        st.error(f"Partial scans · {partial} incomplete. "
                 f"{summary['confirmed_violations_on_error_count']} ERROR checks retain confirmed violations. "
                 "Review the partial scan filter in Assessment Results.")
    unresolved = counts["ERROR"] + counts["MANUAL"]
    if unresolved:
        st.warning(f"**{unresolved} unresolved** · {counts['ERROR']} collection errors and "
                   f"{counts['MANUAL']} manual reviews. Only PASS and FAIL enter the pass rate.")
    left, right = st.columns([4, 5])
    with left.container(border=True):
        st.markdown("**Status distribution**")
        distribution(counts)
    with right.container(border=True):
        st.markdown("**Checks by domain**")
        domain_chart(summary["domains"])
    domain_table(summary["domains"])
    st.caption(verification_note(run))
    st.caption("Selected controls only. These results cannot establish full CIS compliance or measure overall risk.")
    with st.expander("Run details"):
        ts_kind = "Synthetic fixture" if run["data_origin"] != "lab" else "Lab assessment"
        st.text(f"Run     {run['run_id']}\nStart   {fmt_timestamp(run['started_utc'])} ({ts_kind})\n"
                f"End     {fmt_timestamp(run['finished_utc'])} ({ts_kind})\n"
                f"TZ      {display_timezone_name()}\nSystem  {run['environment_type']} / "
                f"{run['init_system']} / {run['kernel_release']}\nTool    {run['tool_version']}\n"
                f"Rules   {run['rule_set_hash']}\nOrigin  {run['data_origin']}")
