"""Plotly charts use only fixed labels and validated counts."""
import plotly.graph_objects as go
import streamlit as st

from comparison import denominators
from formatting import DOMAIN_LABELS, DOMAIN_ORDER, STATUS_COLORS, STATUS_ORDER, fmt_pct, status_label


def metrics(summary):
    binary, n, applicable = denominators(summary)
    return [
        ("Pass rate", "pass_rate", summary["counts"]["PASS"], binary),
        ("Binary coverage", "binary_coverage", binary, n),
        ("Applicable coverage", "applicable_coverage", binary, applicable),
    ]


def rate_label(summary, field, top, bottom):
    return f"{fmt_pct(summary[field])}  ({top}/{bottom})"


def domain_table(domains):
    rows = []
    for key in DOMAIN_ORDER:
        s = domains[key]
        rows.append({"Domain": DOMAIN_LABELS[key], **{k: s["counts"][k] for k in STATUS_ORDER},
                     **{name: rate_label(s, field, top, bottom)
                        for name, field, top, bottom in metrics(s)}})
    st.dataframe(rows, hide_index=True, width="stretch")


def distribution(counts):
    labels = [status_label(s) for s in STATUS_ORDER]
    fig = go.Figure(go.Pie(
        labels=labels, values=[counts[s] for s in STATUS_ORDER], sort=False,
        marker_colors=[STATUS_COLORS[s] for s in STATUS_ORDER], hole=.74,
        textinfo="none", hovertemplate="%{label} · %{value}<extra></extra>"))
    fig.update_layout(height=206, showlegend=False, margin=dict(t=6, b=6, l=0, r=0))
    fig.add_annotation(text=f"<b>{sum(counts.values())}</b><br>checks",
                       showarrow=False, font_size=16, x=.5, y=.5)
    chart, legend = st.columns([1.1, 1], vertical_alignment="center")
    chart.plotly_chart(fig, config={"displayModeBar": False}, alt="Status distribution with counts alongside")
    for key, color in zip(STATUS_ORDER, ("green", "red", "orange", "violet", "gray")):
        legend.badge(f"{status_label(key)}   ·   {counts[key]}", color=color)


def domain_chart(domains, after=None):
    fig = go.Figure()
    labels = [DOMAIN_LABELS[key].replace(" & ", " &<br>") for key in DOMAIN_ORDER]
    if after is None:
        series = [(status_label(s), STATUS_COLORS[s],
                   [domains[d]["counts"][s] for d in DOMAIN_ORDER]) for s in STATUS_ORDER]
    else:
        series = [(name, color, [denominators(source[d])[0] for d in DOMAIN_ORDER])
                  for name, color, source in (("Before", "#59697F", domains), ("After", "#225EC6", after))]
    for label, color, values in series:
        fig.add_bar(name=label, y=labels, x=values, orientation="h", marker_color=color,
                    text=[str(n) if n else "" for n in values], textposition="inside",
                    insidetextanchor="middle", textfont=dict(color="white", size=14),
                    hovertemplate=label + " · %{x}<extra></extra>")
    fig.update_layout(
        height=300 if after else 206, barmode="group" if after else "stack", bargap=.36,
        showlegend=bool(after), legend=dict(orientation="h", y=1.18),
        xaxis=dict(range=[0, max(d["total"] for d in domains.values())], dtick=1, fixedrange=True),
        yaxis=dict(autorange="reversed", fixedrange=True, automargin=True),
        margin=dict(t=4, b=10, l=2, r=10))
    st.plotly_chart(fig, config={"displayModeBar": False}, alt="Domain counts. See the table for details.")
