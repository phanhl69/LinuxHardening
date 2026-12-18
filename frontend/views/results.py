"""Assessment Results page: filterable table + per-check detail."""
import streamlit as st

from formatting import (
    DOMAIN_LABELS,
    DOMAIN_ORDER,
    STATUS_ORDER,
    VERIFICATION_LABELS,
    evidence_line,
    verification_note,
    status_label,
)


def render_results(run: dict, rules: dict):
    st.caption("Select a row to inspect evidence, limitations and review notes.")

    c1, c2, c3, c4 = st.columns([2.1, 1.6, 1, 1.5])
    with c1:
        query = st.text_input("Search", placeholder="ID, title or alias", key="res_search").strip().casefold()
    with c2:
        domain = st.selectbox("Domain", ["All"] + DOMAIN_ORDER,
                              format_func=lambda d: DOMAIN_LABELS.get(d, d),
                              key="res_domain")
    with c3:
        status = st.selectbox("Status", ["All"] + STATUS_ORDER, key="res_status")
    with c4:
        verification = st.selectbox(
            "Verification", ["All", *VERIFICATION_LABELS],
            format_func=lambda v: VERIFICATION_LABELS.get(v, v), key="res_verif")
    partial_only = st.checkbox("Only partial scans", key="res_partial")

    results = run["results"]
    filters = {"domain": domain, "status": status, "verification_status": verification}
    search_fields = ("check_id", "cis_id", "cis_title", "legacy_alias")
    filtered = [
        r for r in results
        if all(value == "All" or r[key] == value for key, value in filters.items())
        and (not partial_only or r["partial_scan"])
        and (not query or query in " ".join(r[key] for key in search_fields).casefold())
    ]

    st.markdown(f"Showing **{len(filtered)}** of **{len(results)}** checks.")

    if not filtered:
        st.info("No checks match the current filters.")
        return
    rows = [{"Status": status_label(r["status"]), "CIS ID": r["cis_id"],
             "Title": r["cis_title"], "Check ID": r["check_id"],
             "Domain": DOMAIN_LABELS[r["domain"]], "Partial": r["partial_scan"]}
            for r in filtered]
    ids = ",".join(r["check_id"] for r in filtered)
    selection = st.dataframe(
        rows, width="stretch", hide_index=True, on_select="rerun",
        column_config={"Title": st.column_config.TextColumn(width="large")},
        selection_mode="single-row", key=f"table_{run['run_id']}_{ids}",
    )
    st.caption(verification_note(run))
    selected = selection.selection.rows
    index = selected[0] if selected and selected[0] < len(rows) else 0
    if not selected:
        st.caption("Previewing the first matching check.")
    result = filtered[index]
    rule = rules[result["check_id"]]
    _render_detail(result, rule.get("security_rationale") or rule.get("rationale"))


def _field(label, value):
    st.markdown(f"**{label}**")
    st.text(value or "Unavailable in this snapshot.")


def _render_detail(r, rationale):
    st.divider()
    st.markdown(f"**{status_label(r['status'])}**   ·   {DOMAIN_LABELS[r['domain']]}")
    st.text(f"{r['check_id']}   /   CIS {r['cis_id']}   •   {r['cis_title']}")
    st.text(f"{r['assessment_type']}   •   {r['verification_status']}   •   "
            f"Root required: {r['requires_root']}   •   Redacted evidence")
    if r["partial_scan"]:
        st.error("Partial scan · Evidence is incomplete. Confirmed violations are retained below.")
    with st.container(border=True):
        left, right = st.columns(2)
        with left:
            _field("Expected condition", r["expected_condition"])
            _field("Rationale", rationale)
            _field("Evaluation basis", r["evaluation_basis"])
        with right:
            _field("Reason", r["reason"])
            _field("Applicability", r["na_reason"] or "No N/A exemption recorded.")
            if r["error_detail"]:
                _field("Error detail", r["error_detail"])
    for col, field, title in zip(st.columns(2), ("saved_evidence", "runtime_evidence"),
                                 ("Saved evidence", "Runtime evidence")):
        with col.container(border=True):
            _field(title, "\n".join(evidence_line(item) for item in r[field]))
    for field, label in (("confirmed_violations", "Confirmed violations"),
                         ("supplemental_findings", "Supplemental findings (non-scored)")):
        _field(label, "\n".join(r[field]) or "None recorded.")
    _field("Limitations", r["limitation"])
    _field("Conceptual remediation", r["remediation_concept"])
    _field("Source references", "\n".join(r["source_refs"]))
