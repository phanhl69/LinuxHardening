import streamlit as st

from formatting import (
    CIS_URL,
    STATUS_EXPLANATIONS,
    TENABLE_URL,
    display_timezone_name,
    fmt_timestamp,
    status_label,
    verification_note,
)
from pdf_report import comparison_to_pdf, run_to_pdf
from report_export import comparison_to_csv, run_to_csv, run_to_html


def render_reports(run, raw, before, after, comparison, rules=None):
    stem = f"clsa_{run['data_origin']}_{run['run_id'][:8]}"
    ts_kind = "Synthetic fixture" if run["data_origin"] != "lab" else "Lab assessment"
    st.caption(
        f"Download the validated original or a summary of the selected run "
        f"({ts_kind}: {fmt_timestamp(run['finished_utc'])} • Display TZ: {display_timezone_name()})."
    )
    with st.container(horizontal=True):
        for label, content, filename, mime in (
            ("Original JSON", raw, f"{stem}.json", "application/json"),
            ("HTML report", run_to_html(run).encode(), f"{stem}.html", "text/html"),
            ("CSV summary", run_to_csv(run).encode(), f"{stem}.csv", "text/csv"),
            ("Export PDF Report", run_to_pdf(run, rules), "CLSA_Assessment_Report.pdf", "application/pdf"),
        ):
            st.download_button(label, content, filename, mime,
                               icon=":material/download:", on_click="ignore")
        if comparison:
            st.download_button("Comparison CSV", comparison_to_csv(comparison, before, after).encode(),
                               f"{stem}_comparison.csv", "text/csv", icon=":material/download:", on_click="ignore")
            st.download_button("Export Before/After PDF",
                               comparison_to_pdf(before, after, comparison, rules),
                               "CLSA_Before_After_Report.pdf", "application/pdf",
                               icon=":material/download:", on_click="ignore")
    if not comparison:
        st.caption("Comparison export (CSV and Before/After PDF) requires a validated pair and a matching comparison.")
    st.divider()
    st.markdown("#### What this tool does")
    st.write("CLSA displays a selected subset of CIS Ubuntu Linux 22.04 LTS v3.0.0, Level 1 Server. "
             "This course assessment cannot establish full CIS compliance, measure overall risk or provide a Lynis score.")
    st.info(verification_note(run))
    st.markdown("""
1. **Baseline** — An authorized operator runs the separate read-only backend CLI on the local lab VM with the required privileges. Review the sanitized export and import it as Before.
2. **Manual hardening** — An administrator approves and applies changes outside CLSA.
3. **Reassessment** — Repeat collection on the same VM. Import After and the backend comparison JSON. Review coverage and matched checks alongside changes.
""")
    with st.expander("Reading the scores", expanded=True):
        st.markdown("""
The backend supplies the scores. Let **N** be all checks, **P** passes, **F** failures, **A** non-applicable checks and **D = P + F**.

- **Pass rate** = 100 × P / D
- **Binary coverage** = 100 × D / N
- **Applicable coverage** = 100 × D / (N − A)

A zero denominator displays *Not evaluated*. ERROR and MANUAL remain unresolved. Supplemental team findings do not affect official results. Only FAIL → PASS counts as confirmed remediation.
""")
        for status, meaning in STATUS_EXPLANATIONS.items():
            st.markdown(f"**{status_label(status)}** — {meaning}")
    with st.expander("Scope and interpretation"):
        st.markdown("""
Prevention constrains actions. Detection helps administrators see changes and investigate them. Least privilege limits each service or user to the access it needs.

- **Network** covers SSH root login and PAM, UFW and TCP SYN cookies. UsePAM alone cannot establish key-only authentication.
- **Access Control** covers identity file permissions, password aging and sudo logging.
- **Filesystem & Kernel** covers separate /tmp storage, nodev, nosuid, noexec and ASLR. The noexec option limits direct execution, with no absolute guarantee.
- **Logging & Integrity** covers journald forwarding, activity and storage, grouped log permissions and scheduled AIDE checks. A static service unit can be normal. Check activity separately. Scheduling alone cannot prove successful checking.

Installation alone does not establish protection. Auditd and additional Phase 1 topics are outside this subset. The team proposal uses secondary references pending official PDF review. Material ambiguity needs manual review.
""")
    st.markdown(f"""
**References**  ·  [Official CIS benchmark]({CIS_URL})  ·  [Tenable secondary listing]({TENABLE_URL})  ·  Team Phase 2 proposal
""")
