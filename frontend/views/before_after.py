import streamlit as st

from components import domain_chart, metrics, rate_label
from formatting import (DOMAIN_LABELS, TRANSITION_CLASS_LABELS, fmt_pct, fmt_pp,
                        fmt_timestamp, status_label, verification_note)


def render_before_after(before, after, comparison, source):
    if not comparison:
        if not before or not after:
            st.info("Select Before and After snapshots in the sidebar.")
        else:
            st.info("Comparison unavailable. The pair or the supplied comparison was blocked; see the message above.")
        return
    ts_kind = (
        "Synthetic fixture timestamps"
        if before["data_origin"] != "lab" or after["data_origin"] != "lab"
        else "Assessment timestamps"
    )
    st.caption(f"{source}  •  {ts_kind}: {fmt_timestamp(before['finished_utc'])} → {fmt_timestamp(after['finished_utc'])}")
    if comparison["comparable"] == "partial_with_warning":
        st.warning("Backend reports partial comparability.")
    st.write("Only **FAIL → PASS** confirms remediation. Moving from ERROR or MANUAL to PASS improves visibility or resolves ambiguity. A higher rate alone cannot establish improvement.")
    b, a = comparison["before_summary"], comparison["after_summary"]
    rows = [{"Metric": name, "Before": rate_label(b, field, bt, bn),
             "After": rate_label(a, field, at, an),
             "Change": fmt_pp(comparison["delta_" + field + "_pp"])}
            for (name, field, bt, bn), (_, _, at, an) in zip(metrics(b), metrics(a))]
    m = comparison["matched_set"]
    rows.append({"Metric": f"Matched pass rate (n={m['count']})",
                 "Before": fmt_pct(m["before_pass_rate"]), "After": fmt_pct(m["after_pass_rate"]),
                 "Change": fmt_pp(m["delta_pp"])})
    st.dataframe(rows, hide_index=True, width="stretch")
    st.caption("Matched checks have PASS or FAIL in both runs. Changes are in percentage points (pp).")
    left, right = st.columns([3, 2])
    with left:
        st.markdown("**Binary verdicts by domain**")
        domain_chart(b["domains"], a["domains"])
    with right:
        st.markdown("**Transition counts**")
        st.dataframe([{"Category": label.split(" (")[0], "Checks": comparison["transition_counts"].get(k, 0)}
                      for k, label in TRANSITION_CLASS_LABELS.items()], hide_index=True, width="stretch")
    st.markdown("**All transitions**")
    st.dataframe([{"Check ID": t["check_id"], "CIS ID": t["cis_id"], "Domain": DOMAIN_LABELS[t["domain"]],
                   "Before": status_label(t["before_status"]), "After": status_label(t["after_status"]),
                   "Classification": TRANSITION_CLASS_LABELS[t["classification"]]}
                  for t in comparison["transitions"]], hide_index=True, width="stretch")
    st.caption(verification_note(after))
