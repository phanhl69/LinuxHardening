"""Minimalist A4 PDF report generator for validated CLSA snapshots and comparisons."""
from __future__ import annotations

import io
from pathlib import Path
import re
from xml.sax.saxutils import escape as xml_escape

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from comparison import denominators, verify_comparison
from data_loader import ValidationError, require
from formatting import (
    CIS_URL,
    STATUS_EXPLANATIONS,
    STATUS_ORDER,
    TENABLE_URL,
    TRANSITION_CLASS_LABELS,
    display_timezone_name,
    fmt_pct,
    fmt_pp,
    fmt_timestamp,
    report_generated_timestamp,
    verification_note,
)

_DEJAVU_DIR = Path("/usr/share/fonts/truetype/dejavu")
_DEJAVU_FILES = {
    "DejaVuSans": _DEJAVU_DIR / "DejaVuSans.ttf",
    "DejaVuSans-Bold": _DEJAVU_DIR / "DejaVuSans-Bold.ttf",
    "DejaVuSans-Oblique": _DEJAVU_DIR / "DejaVuSans-Oblique.ttf",
    "DejaVuSans-BoldOblique": _DEJAVU_DIR / "DejaVuSans-BoldOblique.ttf",
}


def _resolve_fonts() -> tuple[str, str]:
    """Register Unicode DejaVu Sans TTF fonts when available; fall back to Helvetica."""
    if all(path.is_file() for path in _DEJAVU_FILES.values()):
        try:
            registered = set(pdfmetrics.getRegisteredFontNames())
            for name, path in _DEJAVU_FILES.items():
                if name not in registered:
                    pdfmetrics.registerFont(TTFont(name, str(path)))
            pdfmetrics.registerFontFamily(
                "DejaVuSans",
                normal="DejaVuSans",
                bold="DejaVuSans-Bold",
                italic="DejaVuSans-Oblique",
                boldItalic="DejaVuSans-BoldOblique",
            )
            return "DejaVuSans", "DejaVuSans-Bold"
        except Exception:
            pass
    return "Helvetica", "Helvetica-Bold"


FONT_REGULAR, FONT_BOLD = _resolve_fonts()

# Section 2.4 domain headings for the PDF report.
PDF_DOMAIN_LABELS = {
    "network": "Network Security",
    "access_control": "Access Control",
    "filesystem_kernel": "Filesystem and Kernel Security",
    "logging_auditing": "Logging and Auditing",
}
PDF_DOMAIN_ORDER = list(PDF_DOMAIN_LABELS)

# Minimalist palette: navy headings, black/dark-gray body, status colors strictly green/red/orange/gray.
NAVY = colors.HexColor("#1B365D")
NAVY_TINT = colors.HexColor("#F1F5F9")
BORDER_GRAY = colors.HexColor("#CBD5E1")
BODY_BLACK = colors.HexColor("#1A1A1A")
MUTED_GRAY = colors.HexColor("#4A5568")

PDF_STATUS_COLORS = {
    "PASS": colors.HexColor("#1B7A43"),   # green
    "FAIL": colors.HexColor("#B8252E"),   # red
    "ERROR": colors.HexColor("#C85A00"),  # orange
    "MANUAL": colors.HexColor("#D97706"), # orange (amber)
    "N/A": colors.HexColor("#64748B"),    # gray
}
PDF_STATUS_HEX = {
    "PASS": "#1B7A43",
    "FAIL": "#B8252E",
    "ERROR": "#C85A00",
    "MANUAL": "#D97706",
    "N/A": "#64748B",
}

CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
MARGIN_X = 18 * mm
MARGIN_Y = 20 * mm


def _esc(value) -> str:
    text = "" if value is None else str(value)
    text = CTRL_RE.sub(" ", text)
    return xml_escape(text, {"'": "&apos;", '"': "&quot;"})


def _status_markup(status: str) -> str:
    hex_color = PDF_STATUS_HEX.get(status, "#4A5568")
    return f'<font color="{hex_color}"><b>{_esc(status)}</b></font>'


def _styles():
    base = getSampleStyleSheet()
    return {
        "cover_kicker": ParagraphStyle(
            "CoverKicker", parent=base["Normal"], fontName=FONT_BOLD, fontSize=11,
            leading=15, textColor=NAVY, spaceAfter=6,
        ),
        "cover_title": ParagraphStyle(
            "CoverTitle", parent=base["Title"], fontName=FONT_BOLD, fontSize=19,
            leading=25, textColor=NAVY, alignment=0, spaceAfter=8,
        ),
        "cover_sub": ParagraphStyle(
            "CoverSub", parent=base["Normal"], fontName=FONT_REGULAR, fontSize=11.5,
            leading=16, textColor=MUTED_GRAY, spaceAfter=14,
        ),
        "h1": ParagraphStyle(
            "SectionH1", parent=base["Heading1"], fontName=FONT_BOLD, fontSize=14,
            leading=18, textColor=NAVY, spaceBefore=14, spaceAfter=6, keepWithNext=True,
        ),
        "h2": ParagraphStyle(
            "SectionH2", parent=base["Heading2"], fontName=FONT_BOLD, fontSize=11,
            leading=15, textColor=NAVY, spaceBefore=10, spaceAfter=4, keepWithNext=True,
        ),
        "body": ParagraphStyle(
            "BodyText", parent=base["Normal"], fontName=FONT_REGULAR, fontSize=9.5,
            leading=13.5, textColor=BODY_BLACK, spaceAfter=5, splitLongWords=1,
        ),
        "muted": ParagraphStyle(
            "MutedText", parent=base["Normal"], fontName=FONT_REGULAR, fontSize=8.5,
            leading=12, textColor=MUTED_GRAY, spaceAfter=4, splitLongWords=1,
        ),
        "muted_keep": ParagraphStyle(
            "MutedTextKeep", parent=base["Normal"], fontName=FONT_REGULAR, fontSize=8.5,
            leading=12, textColor=MUTED_GRAY, spaceAfter=4, splitLongWords=1, keepWithNext=True,
        ),
        "bullet": ParagraphStyle(
            "BulletText", parent=base["Normal"], fontName=FONT_REGULAR, fontSize=9.2,
            leading=13, textColor=BODY_BLACK, leftIndent=12, firstLineIndent=-8,
            spaceAfter=3, splitLongWords=1,
        ),
        "cell": ParagraphStyle(
            "TableCell", parent=base["Normal"], fontName=FONT_REGULAR, fontSize=8.2,
            leading=11, textColor=BODY_BLACK, splitLongWords=1,
        ),
        "cell_bold": ParagraphStyle(
            "TableCellBold", parent=base["Normal"], fontName=FONT_BOLD, fontSize=8.2,
            leading=11, textColor=NAVY, splitLongWords=1,
        ),
        "cell_muted": ParagraphStyle(
            "TableCellMuted", parent=base["Normal"], fontName=FONT_REGULAR, fontSize=7.8,
            leading=10.5, textColor=MUTED_GRAY, splitLongWords=1,
        ),
        "kpi_label": ParagraphStyle(
            "KpiLabel", parent=base["Normal"], fontName=FONT_BOLD, fontSize=8,
            leading=10.5, textColor=MUTED_GRAY,
        ),
        "kpi_value": ParagraphStyle(
            "KpiValue", parent=base["Normal"], fontName=FONT_BOLD, fontSize=15,
            leading=19, textColor=NAVY,
        ),
    }


class _NumberedCanvas(canvas.Canvas):
    """Two-pass canvas adding headers and 'Page X of Y' footers to content pages."""

    def __init__(self, *args, synthetic: bool = False, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []
        self._synthetic = synthetic

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_chrome(total)
            super().showPage()
        super().save()

    def _draw_chrome(self, total_pages: int):
        page_num = self._pageNumber
        if page_num == 1:
            return
        width, height = A4
        self.saveState()
        # Header
        self.setStrokeColor(BORDER_GRAY)
        self.setLineWidth(0.5)
        header_y = height - 13 * mm
        self.line(MARGIN_X, header_y, width - MARGIN_X, header_y)
        self.setFont(FONT_BOLD, 8)
        self.setFillColor(NAVY)
        self.drawString(MARGIN_X, header_y + 2.5 * mm, "CIS Linux Security Auditor (CLSA)")
        self.setFont(FONT_REGULAR, 8)
        self.setFillColor(MUTED_GRAY)
        tag = "Synthetic Demonstration Data" if self._synthetic else "Lab Assessment"
        self.drawRightString(width - MARGIN_X, header_y + 2.5 * mm, tag)
        # Footer
        footer_y = 13 * mm
        self.line(MARGIN_X, footer_y, width - MARGIN_X, footer_y)
        self.setFont(FONT_REGULAR, 8)
        self.setFillColor(MUTED_GRAY)
        self.drawString(MARGIN_X, footer_y - 4 * mm,
                        "Selected 20-check subset (CIS Ubuntu 22.04 v3.0.0 L1 Server) — Not full CIS compliance")
        self.drawRightString(width - MARGIN_X, footer_y - 4 * mm, f"Page {page_num} of {total_pages}")
        self.restoreState()


def _table(rows, col_widths, *, repeat_rows=0, header_tint=True):
    tbl = Table(rows, colWidths=col_widths, repeatRows=repeat_rows, splitByRow=1)
    commands = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER_GRAY),
    ]
    if header_tint and repeat_rows:
        commands.append(("BACKGROUND", (0, 0), (-1, repeat_rows - 1), NAVY_TINT))
    tbl.setStyle(TableStyle(commands))
    return tbl


def _callout(text_html: str, st, width: float):
    tbl = Table([[Paragraph(text_html, st["body"])]], colWidths=[width])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), NAVY_TINT),
        ("LINEBEFORE", (0, 0), (0, -1), 2.5, NAVY),
        ("BOX", (0, 0), (-1, -1), 0.4, BORDER_GRAY),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    return tbl


def _status_bar_chart(counts: dict, width: float) -> Drawing:
    """Compact horizontal bar chart using only the four allowed status colors."""
    height = 115
    values = [counts.get(s, 0) for s in STATUS_ORDER]
    drawing = Drawing(width, height)
    drawing.add(String(0, height - 12, "Assessment Status Distribution",
                       fontName=FONT_BOLD, fontSize=9, fillColor=NAVY))
    max_val = max(values) if values and max(values) > 0 else 1
    bar_area_x = 66
    bar_area_w = width - 102
    row_h = 18
    top_y = height - 28
    for idx, status in enumerate(STATUS_ORDER):
        val = counts.get(status, 0)
        y = top_y - idx * row_h
        drawing.add(String(0, y + 3, status, fontName=FONT_BOLD, fontSize=8.5,
                           fillColor=PDF_STATUS_COLORS[status]))
        # Track background
        drawing.add(Rect(bar_area_x, y + 1, bar_area_w, 11, fillColor=NAVY_TINT,
                         strokeColor=BORDER_GRAY, strokeWidth=0.3))
        if val > 0:
            bar_w = max(2.0, (val / max_val) * bar_area_w)
            drawing.add(Rect(bar_area_x, y + 1, bar_w, 11,
                             fillColor=PDF_STATUS_COLORS[status], strokeWidth=0))
        drawing.add(String(bar_area_x + bar_area_w + 6, y + 3, str(val),
                           fontName=FONT_BOLD, fontSize=8.5, fillColor=BODY_BLACK))
    return drawing


def _comparison_chart(before_counts: dict, after_counts: dict, width: float) -> Drawing:
    """Grouped vertical bar chart comparing Before (gray) vs After (navy) status counts."""
    height = 148
    drawing = Drawing(width, height)
    drawing.add(String(0, height - 12, "Status Distribution: Before vs After",
                       fontName=FONT_BOLD, fontSize=9, fillColor=NAVY))
    # Legend
    drawing.add(Rect(width - 120, height - 13, 8, 8, fillColor=colors.HexColor("#64748B"), strokeWidth=0))
    drawing.add(String(width - 108, height - 12, "Before", fontName=FONT_REGULAR, fontSize=8, fillColor=BODY_BLACK))
    drawing.add(Rect(width - 62, height - 13, 8, 8, fillColor=NAVY, strokeWidth=0))
    drawing.add(String(width - 50, height - 12, "After", fontName=FONT_REGULAR, fontSize=8, fillColor=BODY_BLACK))

    chart = VerticalBarChart()
    chart.x = 28
    chart.y = 22
    chart.width = width - 40
    chart.height = 100
    b_vals = [before_counts.get(s, 0) for s in STATUS_ORDER]
    a_vals = [after_counts.get(s, 0) for s in STATUS_ORDER]
    chart.data = [b_vals, a_vals]
    chart.categoryAxis.categoryNames = STATUS_ORDER
    chart.categoryAxis.labels.fontName = FONT_BOLD
    chart.categoryAxis.labels.fontSize = 8
    chart.categoryAxis.labels.fillColor = BODY_BLACK
    chart.valueAxis.valueMin = 0
    max_v = max(b_vals + a_vals) if (b_vals or a_vals) else 1
    top = max(5, ((max_v + 4) // 5) * 5)
    chart.valueAxis.valueMax = top
    chart.valueAxis.valueStep = max(1, (top + 3) // 4 if top % 5 else 5)
    chart.valueAxis.labels.fontName = FONT_REGULAR
    chart.valueAxis.labels.fontSize = 7.5
    chart.valueAxis.gridStrokeColor = BORDER_GRAY
    chart.valueAxis.gridStrokeWidth = 0.3
    chart.valueAxis.visibleGrid = True
    chart.bars[0].fillColor = colors.HexColor("#64748B")
    chart.bars[0].strokeWidth = 0
    chart.bars[1].fillColor = NAVY
    chart.bars[1].strokeWidth = 0
    chart.barLabelFormat = "%d"
    chart.barLabels.nudge = 4
    chart.barLabels.fontName = FONT_REGULAR
    chart.barLabels.fontSize = 7.5
    drawing.add(chart)
    return drawing


def _validate_run_shape(run: dict):
    require(isinstance(run, dict), "Invalid run snapshot.")
    for key in ("run_id", "benchmark_id", "benchmark_version", "profile", "os_release",
                "kernel_release", "host_fingerprint", "data_origin", "started_utc",
                "finished_utc", "scoring_summary", "results"):
        require(key in run, f"Snapshot missing required field: {key}.")
    require(isinstance(run["results"], list), "Snapshot results must be a list.")
    require(isinstance(run["scoring_summary"], dict) and isinstance(run["scoring_summary"].get("counts"), dict),
            "Snapshot scoring_summary is malformed.")


def _evidence_lines(row: dict) -> list[str]:
    lines = []
    for bucket, label in (("saved_evidence", "Saved"), ("runtime_evidence", "Runtime")):
        for item in row.get(bucket) or []:
            src = item.get("source", "unknown")
            val = item.get("value", "")
            ts = fmt_timestamp(item.get("collected_utc"))
            lines.append(f"[{label}] {src}: {val} ({ts})")
    return lines


def _add_cover(story, run: dict, st, width: float, *, comparison=None, before=None):
    is_comp = comparison is not None and before is not None
    report_type = "Before/After Comparison" if is_comp else "Single Assessment"
    synthetic = run.get("data_origin") != "lab"

    story.append(Spacer(1, 10 * mm))
    bar = Table([[""]], colWidths=[width], rowHeights=[3])
    bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), NAVY)]))
    story.append(bar)
    story.append(Spacer(1, 8 * mm))

    story.append(Paragraph("CIS Linux Security Auditor (CLSA)", st["cover_kicker"]))
    story.append(Paragraph("Linux System Hardening Assessment Report", st["cover_title"]))
    story.append(Paragraph(
        f"{_esc(run.get('benchmark_id'))} v{_esc(run.get('benchmark_version'))} "
        f"&mdash; Profile: {_esc(run.get('profile'))}",
        st["cover_sub"],
    ))

    if synthetic:
        story.append(_callout(
            "<b>DEMONSTRATION / SYNTHETIC DATA:</b> This report was generated from synthetic "
            "demonstration fixtures and does not represent measured results from an operational host.",
            st, width,
        ))
        story.append(Spacer(1, 6 * mm))

    ts_note = "Synthetic fixture timestamp" if synthetic else "Lab assessment timestamp"
    date_text = (
        f"Before: {_esc(fmt_timestamp(before.get('finished_utc')))}<br/>"
        f"After: {_esc(fmt_timestamp(run.get('finished_utc')))}<br/>"
        f"<font color='#4A5568'>({_esc(ts_note)})</font>"
        if is_comp else
        f"{_esc(fmt_timestamp(run.get('finished_utc')))}<br/>"
        f"<font color='#4A5568'>({_esc(ts_note)})</font>"
    )
    priv = "Root (euid=0)" if run.get("execution_euid_is_root") else "Unprivileged (non-root)"
    meta_rows = [
        [Paragraph("Report Type", st["cell_bold"]), Paragraph(_esc(report_type), st["cell"])],
        [Paragraph("Assessed Operating System", st["cell_bold"]),
         Paragraph(f"{_esc(run.get('os_release'))} (Kernel {_esc(run.get('kernel_release'))})", st["cell"])],
        [Paragraph("Environment / Init", st["cell_bold"]),
         Paragraph(f"{_esc(run.get('environment_type'))} / {_esc(run.get('init_system'))}", st["cell"])],
        [Paragraph("CIS Benchmark &amp; Profile", st["cell_bold"]),
         Paragraph(f"CIS Ubuntu Linux 22.04 LTS Benchmark v{_esc(run.get('benchmark_version'))} "
                   f"({_esc(run.get('profile'))})", st["cell"])],
        [Paragraph("Assessment Date", st["cell_bold"]), Paragraph(date_text, st["cell"])],
        [Paragraph("Report Generated", st["cell_bold"]),
         Paragraph(f"{_esc(report_generated_timestamp())} ({_esc(display_timezone_name())})", st["cell"])],
        [Paragraph("Host Pseudonym", st["cell_bold"]), Paragraph(_esc(run.get("host_fingerprint")), st["cell"])],
        [Paragraph("Collection Mode / Privilege", st["cell_bold"]),
         Paragraph(f"{_esc(run.get('collection_mode'))} / {_esc(priv)}", st["cell"])],
        [Paragraph("Data Origin / Tool Version", st["cell_bold"]),
         Paragraph(f"{_esc(run.get('data_origin'))} / {_esc(run.get('tool_version'))}", st["cell"])],
        [Paragraph("Rule Set Hash", st["cell_bold"]),
         Paragraph(_esc(run.get("rule_set_hash")), st["cell_muted"])],
    ]
    story.append(_table(meta_rows, [width * 0.34, width * 0.66]))
    story.append(Spacer(1, 10 * mm))

    story.append(_callout(
        "<b>Scope &amp; Verification Notice:</b> CLSA is a read-only assessment tool covering 20 selected "
        "controls across four domains. It does not automatically harden or modify the system. The pass rate "
        "reflects only the selected subset and must not be interpreted as full CIS compliance or an overall "
        f"risk score. {_esc(verification_note(run))}",
        st, width,
    ))
    story.append(PageBreak())


def _add_executive_summary(story, sec_no: int, run: dict, st, width: float, *,
                           comparison=None, before=None):
    story.append(Paragraph(f"{sec_no}. Executive Summary", st["h1"]))
    s = run["scoring_summary"]
    counts = s["counts"]
    binary, total, applicable = denominators(s)

    kpi_cells = [
        [
            Paragraph("EVALUATED CHECKS", st["kpi_label"]),
            Paragraph("OVERALL PASS RATE", st["kpi_label"]),
            Paragraph("BINARY COVERAGE", st["kpi_label"]),
            Paragraph("APPLICABLE COVERAGE", st["kpi_label"]),
        ],
        [
            Paragraph(str(s["total"]), st["kpi_value"]),
            Paragraph(_esc(fmt_pct(s.get("pass_rate"))), st["kpi_value"]),
            Paragraph(_esc(fmt_pct(s.get("binary_coverage"))), st["kpi_value"]),
            Paragraph(_esc(fmt_pct(s.get("applicable_coverage"))), st["kpi_value"]),
        ],
        [
            Paragraph(f"{len(s.get('domains', {}))} domains", st["cell_muted"]),
            Paragraph(f"{counts.get('PASS', 0)} PASS / {binary} binary", st["cell_muted"]),
            Paragraph(f"{binary} / {total} selected", st["cell_muted"]),
            Paragraph(f"{binary} / {applicable} applicable", st["cell_muted"]),
        ],
    ]
    kpi_tbl = Table(kpi_cells, colWidths=[width / 4] * 4)
    kpi_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), NAVY_TINT),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER_GRAY),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(kpi_tbl)
    story.append(Spacer(1, 5 * mm))

    dist_rows = [[
        Paragraph("Status", st["cell_bold"]),
        Paragraph("Count", st["cell_bold"]),
        Paragraph("Share", st["cell_bold"]),
        Paragraph("Meaning", st["cell_bold"]),
    ]]
    for status in STATUS_ORDER:
        cnt = counts.get(status, 0)
        share = f"{(100 * cnt / total):.1f}%" if total else "0.0%"
        dist_rows.append([
            Paragraph(_status_markup(status), st["cell"]),
            Paragraph(str(cnt), st["cell"]),
            Paragraph(share, st["cell"]),
            Paragraph(_esc(STATUS_EXPLANATIONS[status]), st["cell"]),
        ])
    story.append(_table(dist_rows, [width * 0.13, width * 0.09, width * 0.10, width * 0.68], repeat_rows=1))
    story.append(Spacer(1, 4 * mm))
    story.append(_status_bar_chart(counts, width))
    story.append(Spacer(1, 3 * mm))

    unresolved = counts.get("ERROR", 0) + counts.get("MANUAL", 0)
    summary_text = (
        f"This assessment evaluated <b>{total}</b> selected CIS controls on "
        f"<b>{_esc(run['host_fingerprint'])}</b> ({_esc(run['os_release'])}): "
        f"<b>{counts.get('PASS', 0)}</b> passed, <b>{counts.get('FAIL', 0)}</b> failed, "
        f"<b>{counts.get('ERROR', 0)}</b> reported collection or parse errors, "
        f"<b>{counts.get('MANUAL', 0)}</b> require manual review, and "
        f"<b>{counts.get('N/A', 0)}</b> were not applicable."
    )
    if comparison is not None and before is not None:
        tc = comparison["transition_counts"]
        summary_text += (
            f" Compared against the baseline run ({_esc(fmt_pct(before['scoring_summary'].get('pass_rate')))}), "
            f"<b>{tc.get('remediated', 0)}</b> check(s) were remediated (FAIL to PASS), "
            f"<b>{tc.get('visibility_gain', 0)}</b> gained visibility (ERROR/MANUAL to PASS), "
            f"and <b>{tc.get('regression', 0)}</b> regressed (PASS to FAIL)."
        )
    story.append(Paragraph(summary_text, st["body"]))

    limitation_parts = [
        "Only PASS and FAIL results enter the pass rate; "
        f"{unresolved} unresolved check(s) (ERROR/MANUAL) limit binary coverage to {_esc(fmt_pct(s.get('binary_coverage')))}.",
        _esc(verification_note(run)),
    ]
    if s.get("partial_scan_error_count"):
        limitation_parts.append(
            f"{s['partial_scan_error_count']} ERROR result(s) reflect incomplete scans with "
            f"{s.get('confirmed_violations_on_error_count', 0)} preserving confirmed violations."
        )
    if run.get("data_origin") != "lab":
        limitation_parts.append("Data origin is synthetic; metrics illustrate tool behaviour only.")
    story.append(Paragraph("<b>Key Limitations:</b> " + " ".join(limitation_parts), st["body"]))


def _add_scope_and_methodology(story, sec_no: int, run: dict, st, width: float):
    story.append(Paragraph(f"{sec_no}. Assessment Scope and Methodology", st["h1"]))
    story.append(Paragraph(
        "<b>Objectives:</b> CLSA performs a local, read-only security configuration assessment against "
        "20 selected controls from the CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0 (Level 1 Server) to "
        "identify misconfigurations, guide manual remediation outside the tool, and measure verifiable changes.",
        st["body"],
    ))
    story.append(Paragraph(
        f"<b>Supported Operating System:</b> Ubuntu Server 22.04 LTS (systemd). The evaluated host reports "
        f"<b>{_esc(run['os_release'])}</b> (kernel {_esc(run['kernel_release'])}, "
        f"{_esc(run['environment_type'])}, init={_esc(run['init_system'])}, "
        f"privilege={'root' if run.get('execution_euid_is_root') else 'non-root'}).",
        st["body"],
    ))
    story.append(Paragraph(
        "<b>Scope of the 20 Selected CIS Checks:</b> Five controls are assessed in each of four domains: "
        "Network Security (SSH root login, SSH UsePAM, UFW service, UFW incoming default, TCP SYN cookies), "
        "Access Control (/etc/passwd, /etc/shadow, /etc/group permissions, password expiration, sudo logfile), "
        "Filesystem and Kernel Security (/tmp separation, nodev, nosuid, noexec, ASLR), and "
        "Logging and Auditing (journald ForwardToSyslog, journald service, /var/log permissions, journald Storage, AIDE scheduling).",
        st["body"],
    ))
    story.append(Paragraph(
        "<b>Evidence Collection and Evaluation Methodology:</b> Collectors read approved system files and "
        "execute allowlisted read-only commands without a shell. Both saved configuration and runtime state are "
        "captured where applicable, sensitive strings and raw log/credential contents are excluded by the "
        "redaction gate, and snapshots are validated against the pinned catalog hash and JSON Schema v1.0.",
        st["body"],
    ))
    story.append(Paragraph("Scoring Formulas and Status Definitions", st["h2"]))
    formulas = [
        "Let <b>N</b> be total selected checks, <b>P</b> passed, <b>F</b> failed, <b>A</b> N/A, and <b>D = P + F</b> binary verdicts:",
        "&bull; <b>Pass Rate</b> = 100 &times; P / D (reported as <i>Not evaluated</i> when D = 0)",
        "&bull; <b>Binary Coverage</b> = 100 &times; D / N",
        "&bull; <b>Applicable Coverage</b> = 100 &times; D / (N &minus; A)",
    ]
    for line in formulas:
        story.append(Paragraph(line, st["bullet"]))
    story.append(Spacer(1, 2 * mm))
    status_rows = [[Paragraph("Status", st["cell_bold"]), Paragraph("Definition", st["cell_bold"])]]
    for status in STATUS_ORDER:
        status_rows.append([
            Paragraph(_status_markup(status), st["cell"]),
            Paragraph(_esc(STATUS_EXPLANATIONS[status]), st["cell"]),
        ])
    story.append(_table(status_rows, [width * 0.16, width * 0.84], repeat_rows=1))


def _observed_summary(row: dict) -> str:
    parts = [row.get("reason") or ""]
    if row.get("partial_scan"):
        parts.append("Partial scan (incomplete collection).")
    if row.get("na_reason"):
        parts.append(f"N/A reason: {row['na_reason']}")
    if row.get("error_detail"):
        parts.append(f"Error: {row['error_detail']}")
    text = " ".join(p for p in parts if p) or "Not recorded."
    # Keep summary table rows bounded below page height; full text appears in Detailed Findings.
    if len(text) > 360:
        return text[:357].rstrip() + "..."
    return text


def _add_assessment_results(story, sec_no: int, run: dict, st, width: float):
    story.append(Paragraph(f"{sec_no}. Assessment Results", st["h1"]))
    story.append(Paragraph(
        "The tables below summarize all evaluated controls grouped into the four CIS assessment domains.",
        st["body"],
    ))
    domains_summary = run["scoring_summary"].get("domains", {})
    col_widths = [width * 0.175, width * 0.215, width * 0.11, width * 0.245, width * 0.255]

    for domain_key in PDF_DOMAIN_ORDER:
        rows_in_domain = [r for r in run["results"] if r.get("domain") == domain_key]
        if not rows_in_domain:
            continue
        label = PDF_DOMAIN_LABELS[domain_key]
        ds = domains_summary.get(domain_key)
        story.append(Paragraph(label, st["h2"]))
        if ds:
            dc = ds["counts"]
            story.append(Paragraph(
                f"Domain summary: {dc.get('PASS', 0)} PASS, {dc.get('FAIL', 0)} FAIL, "
                f"{dc.get('ERROR', 0)} ERROR, {dc.get('MANUAL', 0)} MANUAL, {dc.get('N/A', 0)} N/A "
                f"| Pass rate: {_esc(fmt_pct(ds.get('pass_rate')))}",
                st["muted_keep"],
            ))
        tbl_rows = [[
            Paragraph("CIS Rule ID", st["cell_bold"]),
            Paragraph("Rule Title", st["cell_bold"]),
            Paragraph("Status", st["cell_bold"]),
            Paragraph("Expected Condition", st["cell_bold"]),
            Paragraph("Observed Condition", st["cell_bold"]),
        ]]
        for r in rows_in_domain:
            tbl_rows.append([
                Paragraph(f"<b>{_esc(r.get('cis_id'))}</b><br/>"
                          f"<font color='#4A5568' size='6.8'>{_esc(r.get('check_id'))}</font>", st["cell"]),
                Paragraph(_esc(r.get("cis_title")), st["cell"]),
                Paragraph(_status_markup(r.get("status", "")), st["cell"]),
                Paragraph(_esc(r.get("expected_condition")), st["cell"]),
                Paragraph(_esc(_observed_summary(r)), st["cell"]),
            ])
        story.append(_table(tbl_rows, col_widths, repeat_rows=1))


def _add_detailed_findings(story, sec_no: int, run: dict, rules: dict | None, st, width: float):
    story.append(Paragraph(f"{sec_no}. Detailed Findings", st["h1"]))
    findings = [r for r in run["results"] if r.get("status") in ("FAIL", "ERROR", "MANUAL")]
    if not findings:
        story.append(Paragraph(
            "No failed or unresolved (FAIL, ERROR, or MANUAL) checks were recorded in this assessment.",
            st["body"],
        ))
        return

    story.append(Paragraph(
        f"Details for all <b>{len(findings)}</b> failed or unresolved check(s) (FAIL, ERROR, and MANUAL) "
        "using collected evidence and catalog metadata.",
        st["body"],
    ))
    rules = rules or {}
    col_w = [width * 0.25, width * 0.75]

    for r in findings:
        cid = r.get("check_id", "")
        rule_meta = rules.get(cid, {})
        rationale = rule_meta.get("security_rationale") or rule_meta.get("rationale")
        if not rationale:
            rationale = "Security rationale not provided in supplied catalog metadata."

        story.append(Paragraph(
            f"CIS {_esc(r.get('cis_id'))} ({_esc(cid)}) &mdash; {_esc(r.get('cis_title'))} "
            f"[{_status_markup(r.get('status', ''))}]",
            st["h2"],
        ))

        lim_parts = []
        if r.get("limitation"):
            lim_parts.append(_esc(r["limitation"]))
        lim_parts.append(f"Verification status: {_esc(r.get('verification_status'))}.")

        # Short metadata rows stay in a compact table; long explanation & evidence flow as
        # splittable paragraphs outside the table so oversized values never trigger LayoutError.
        meta_rows = [
            [Paragraph("Domain / Status", st["cell_bold"]),
             Paragraph(f"{_esc(PDF_DOMAIN_LABELS.get(r.get('domain'), r.get('domain')))} &bull; "
                       f"{_status_markup(r.get('status', ''))} &bull; {_esc(r.get('assessment_type'))}", st["cell"])],
            [Paragraph("Security Rationale", st["cell_bold"]), Paragraph(_esc(rationale), st["cell"])],
            [Paragraph("Expected Configuration", st["cell_bold"]), Paragraph(_esc(r.get("expected_condition")), st["cell"])],
            [Paragraph("Recommended Remediation", st["cell_bold"]),
             Paragraph(_esc(r.get("remediation_concept") or "Not provided."), st["cell"])],
            [Paragraph("Assessment Limitations", st["cell_bold"]), Paragraph(" ".join(lim_parts), st["cell"])],
        ]
        story.append(_table(meta_rows, col_w))
        story.append(Spacer(1, 2 * mm))

        story.append(Paragraph("<b>Explanation of Finding:</b> " + _esc(r.get("reason") or "No explanation recorded."),
                               st["body"]))
        if r.get("error_detail"):
            story.append(Paragraph("<b>Error Detail:</b> " + _esc(r["error_detail"]), st["body"]))
        if r.get("partial_scan"):
            story.append(Paragraph(
                "<b>Partial Scan:</b> Collection was incomplete; confirmed violations below are retained.",
                st["body"],
            ))
        if r.get("confirmed_violations"):
            story.append(Paragraph("<b>Confirmed Violations:</b>", st["body"]))
            for v in r["confirmed_violations"]:
                story.append(Paragraph(f"&bull; {_esc(v)}", st["bullet"]))
        if r.get("supplemental_findings"):
            story.append(Paragraph("<b>Supplemental Findings (non-scored):</b>", st["body"]))
            for sup in r["supplemental_findings"]:
                story.append(Paragraph(f"&bull; {_esc(sup)}", st["bullet"]))

        ev_lines = _evidence_lines(r)
        if ev_lines:
            story.append(Paragraph("<b>Collected Evidence:</b>", st["body"]))
            for line in ev_lines:
                story.append(Paragraph(f"&bull; {_esc(line)}", st["bullet"]))
        else:
            story.append(Paragraph("<b>Collected Evidence:</b> None recorded in snapshot.", st["body"]))
        story.append(Spacer(1, 3 * mm))


def _add_comparison_section(story, sec_no: int, before: dict, after: dict, comparison: dict,
                            warnings: list[str], st, width: float):
    story.append(Paragraph(f"{sec_no}. Before/After Comparison", st["h1"]))
    b_sum, a_sum = comparison["before_summary"], comparison["after_summary"]
    b_bin, b_tot, b_app = denominators(b_sum)
    a_bin, a_tot, a_app = denominators(a_sum)
    matched = comparison["matched_set"]

    metric_rows = [
        [
            Paragraph("Metric", st["cell_bold"]),
            Paragraph("Before", st["cell_bold"]),
            Paragraph("After", st["cell_bold"]),
            Paragraph("Change", st["cell_bold"]),
        ],
        [
            Paragraph("Pass rate", st["cell"]),
            Paragraph(f"{_esc(fmt_pct(b_sum.get('pass_rate')))} ({b_sum['counts'].get('PASS', 0)}/{b_bin})", st["cell"]),
            Paragraph(f"{_esc(fmt_pct(a_sum.get('pass_rate')))} ({a_sum['counts'].get('PASS', 0)}/{a_bin})", st["cell"]),
            Paragraph(_esc(fmt_pp(comparison.get("delta_pass_rate_pp"))), st["cell"]),
        ],
        [
            Paragraph("Binary coverage", st["cell"]),
            Paragraph(f"{_esc(fmt_pct(b_sum.get('binary_coverage')))} ({b_bin}/{b_tot})", st["cell"]),
            Paragraph(f"{_esc(fmt_pct(a_sum.get('binary_coverage')))} ({a_bin}/{a_tot})", st["cell"]),
            Paragraph(_esc(fmt_pp(comparison.get("delta_binary_coverage_pp"))), st["cell"]),
        ],
        [
            Paragraph("Applicable coverage", st["cell"]),
            Paragraph(f"{_esc(fmt_pct(b_sum.get('applicable_coverage')))} ({b_bin}/{b_app})", st["cell"]),
            Paragraph(f"{_esc(fmt_pct(a_sum.get('applicable_coverage')))} ({a_bin}/{a_app})", st["cell"]),
            Paragraph(_esc(fmt_pp(comparison.get("delta_applicable_coverage_pp"))), st["cell"]),
        ],
        [
            Paragraph(f"Matched-set pass rate (n={matched['count']})", st["cell"]),
            Paragraph(_esc(fmt_pct(matched.get("before_pass_rate"))), st["cell"]),
            Paragraph(_esc(fmt_pct(matched.get("after_pass_rate"))), st["cell"]),
            Paragraph(_esc(fmt_pp(matched.get("delta_pp"))), st["cell"]),
        ],
    ]
    story.append(_table(metric_rows, [width * 0.34, width * 0.24, width * 0.24, width * 0.18], repeat_rows=1))
    story.append(Spacer(1, 4 * mm))

    if warnings:
        unique_warnings = list(dict.fromkeys(warnings))
        warn_html = "<b>Comparison Warnings:</b><br/>" + "<br/>".join(f"&bull; {_esc(w)}" for w in unique_warnings)
        story.append(_callout(warn_html, st, width))
        story.append(Spacer(1, 4 * mm))

    story.append(_comparison_chart(b_sum["counts"], a_sum["counts"], width))
    story.append(Spacer(1, 3 * mm))

    transitions = comparison["transitions"]
    after_by_id = {r["check_id"]: r for r in after["results"]}
    remediated = [t for t in transitions if t["classification"] == "remediated"]
    regressions = [t for t in transitions if t["classification"] == "regression"]
    unresolved = [r for r in after["results"] if r.get("status") in ("FAIL", "ERROR", "MANUAL")]

    def _format_list(items, empty_text):
        if not items:
            return empty_text
        return "; ".join(
            f"CIS {it.get('cis_id')} ({it.get('check_id')})" for it in items
        )

    story.append(Paragraph(
        f"<b>Successfully Remediated Checks (FAIL &rarr; PASS, {len(remediated)}):</b> "
        + _esc(_format_list(remediated, "None.")),
        st["body"],
    ))
    story.append(Paragraph(
        f"<b>Regressions (PASS &rarr; FAIL, {len(regressions)}):</b> "
        + _esc(_format_list(regressions, "None.")),
        st["body"],
    ))
    story.append(Paragraph(
        f"<b>Remaining Unresolved Checks in After ({len(unresolved)}):</b> "
        + _esc(_format_list(unresolved, "None.")),
        st["body"],
    ))
    story.append(Spacer(1, 2 * mm))

    trans_rows = [[
        Paragraph("CIS ID", st["cell_bold"]),
        Paragraph("Check ID", st["cell_bold"]),
        Paragraph("Domain", st["cell_bold"]),
        Paragraph("Before", st["cell_bold"]),
        Paragraph("After", st["cell_bold"]),
        Paragraph("Classification", st["cell_bold"]),
    ]]
    for t in transitions:
        title = after_by_id.get(t["check_id"], {}).get("cis_title", "")
        check_cell = f"{_esc(t['check_id'])}"
        if title:
            check_cell += f"<br/><font color='#4A5568' size='7'>{_esc(title)}</font>"
        trans_rows.append([
            Paragraph(_esc(t["cis_id"]), st["cell"]),
            Paragraph(check_cell, st["cell"]),
            Paragraph(_esc(PDF_DOMAIN_LABELS.get(t["domain"], t["domain"])), st["cell"]),
            Paragraph(_status_markup(t["before_status"]), st["cell"]),
            Paragraph(_status_markup(t["after_status"]), st["cell"]),
            Paragraph(_esc(TRANSITION_CLASS_LABELS.get(t["classification"], t["classification"])), st["cell"]),
        ])
    story.append(_table(
        trans_rows,
        [width * 0.11, width * 0.25, width * 0.16, width * 0.12, width * 0.12, width * 0.24],
        repeat_rows=1,
    ))


def _add_recommendations(story, sec_no: int, run: dict, st, width: float):
    story.append(Paragraph(f"{sec_no}. Recommendations", st["h1"]))
    remaining = [r for r in run["results"] if r.get("status") in ("FAIL", "ERROR", "MANUAL")]
    if not remaining:
        story.append(Paragraph(
            "All applicable evaluated controls passed in this snapshot. Continue periodic reassessment, "
            "monitor service behavior after reboots, and verify pending CIS PDF criteria before production adoption.",
            st["body"],
        ))
        return

    story.append(Paragraph(
        "CLSA is a read-only tool and does not alter the system. Administrators should review the "
        f"<b>{len(remaining)}</b> remaining check(s) below against the official CIS Benchmark PDF, take a VM "
        "snapshot before making changes, apply approved manual remediation, and reassess.",
        st["body"],
    ))
    rec_rows = [[
        Paragraph("CIS ID / Check", st["cell_bold"]),
        Paragraph("Status", st["cell_bold"]),
        Paragraph("Recommended Manual Action", st["cell_bold"]),
    ]]
    for r in remaining:
        rec_rows.append([
            Paragraph(f"<b>{_esc(r.get('cis_id'))}</b><br/>"
                      f"<font color='#4A5568' size='7'>{_esc(r.get('check_id'))}</font>", st["cell"]),
            Paragraph(_status_markup(r.get("status", "")), st["cell"]),
            Paragraph(_esc(r.get("remediation_concept") or "Manual review required."), st["cell"]),
        ])
    story.append(_table(rec_rows, [width * 0.22, width * 0.12, width * 0.66], repeat_rows=1))


def _add_conclusion(story, sec_no: int, run: dict, st, *, comparison=None, before=None):
    story.append(Paragraph(f"{sec_no}. Conclusion", st["h1"]))
    s = run["scoring_summary"]
    counts = s["counts"]
    text = (
        f"The evaluated host <b>{_esc(run['host_fingerprint'])}</b> achieved a pass rate of "
        f"<b>{_esc(fmt_pct(s.get('pass_rate')))}</b> across binary verdicts "
        f"({counts.get('PASS', 0)} PASS, {counts.get('FAIL', 0)} FAIL) with "
        f"<b>{_esc(fmt_pct(s.get('binary_coverage')))}</b> binary coverage and "
        f"<b>{_esc(fmt_pct(s.get('applicable_coverage')))}</b> applicable coverage."
    )
    if comparison is not None and before is not None:
        tc = comparison["transition_counts"]
        m = comparison["matched_set"]
        text += (
            f" Relative to the baseline run ({_esc(fmt_pct(before['scoring_summary'].get('pass_rate')))}), "
            f"{tc.get('remediated', 0)} control(s) were confirmed remediated, "
            f"{tc.get('visibility_gain', 0)} moved from unresolved to PASS, and "
            f"{tc.get('regression', 0)} regressed. Across the {m['count']} matched binary control(s), "
            f"pass rate moved from {_esc(fmt_pct(m.get('before_pass_rate')))} to "
            f"{_esc(fmt_pct(m.get('after_pass_rate')))} ({_esc(fmt_pp(m.get('delta_pp')))})."
        )
    story.append(Paragraph(text, st["body"]))

    unresolved = counts.get("ERROR", 0) + counts.get("MANUAL", 0)
    lim_text = (
        f"Remaining limitations include {counts.get('FAIL', 0)} failed check(s), "
        f"{unresolved} unresolved check(s), and the scope boundary of 20 selected controls rather than full "
        f"CIS Benchmark coverage. {_esc(verification_note(run))}"
    )
    if run.get("data_origin") != "lab":
        lim_text += " This report uses synthetic demonstration data."
    story.append(Paragraph(lim_text, st["body"]))


def _add_references(story, sec_no: int, run: dict, st):
    story.append(Paragraph(f"{sec_no}. References", st["h1"]))
    story.append(Paragraph(
        f"&bull; <b>Benchmark:</b> {_esc(run.get('benchmark_id'))} v{_esc(run.get('benchmark_version'))} "
        f"(Profile: {_esc(run.get('profile'))})",
        st["bullet"],
    ))
    story.append(Paragraph(f"&bull; <b>Official CIS Ubuntu Linux Benchmarks:</b> {_esc(CIS_URL)}", st["bullet"]))
    story.append(Paragraph(f"&bull; <b>Tenable CIS Ubuntu 22.04 v3.0.0 L1 Server Listing (secondary):</b> {_esc(TENABLE_URL)}",
                           st["bullet"]))
    seen = set()
    refs = []
    for r in run["results"]:
        for ref in r.get("source_refs") or []:
            if ref not in seen:
                seen.add(ref)
                refs.append(ref)
    if refs:
        story.append(Paragraph("Rule-Specific References Recorded in Snapshot", st["h2"]))
        for ref in refs:
            story.append(Paragraph(f"&bull; {_esc(ref)}", st["bullet"]))


def _render_pdf(story_builder, *, synthetic: bool) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=MARGIN_X,
        rightMargin=MARGIN_X,
        topMargin=MARGIN_Y,
        bottomMargin=MARGIN_Y,
        title="CLSA Linux System Hardening Assessment Report",
        author="CIS Linux Security Auditor (CLSA)",
    )
    story = story_builder(doc.width)
    doc.build(
        story,
        canvasmaker=lambda *args, **kwargs: _NumberedCanvas(*args, synthetic=synthetic, **kwargs),
    )
    return buf.getvalue()


def run_to_pdf(run: dict, rules: dict | None = None) -> bytes:
    """Generate a single-assessment A4 PDF report from a validated CLSA snapshot."""
    _validate_run_shape(run)
    st = _styles()

    def build(width: float):
        story = []
        _add_cover(story, run, st, width)
        _add_executive_summary(story, 1, run, st, width)
        _add_scope_and_methodology(story, 2, run, st, width)
        _add_assessment_results(story, 3, run, st, width)
        _add_detailed_findings(story, 4, run, rules, st, width)
        _add_recommendations(story, 5, run, st, width)
        _add_conclusion(story, 6, run, st)
        _add_references(story, 7, run, st)
        return story

    return _render_pdf(build, synthetic=run.get("data_origin") != "lab")


def comparison_to_pdf(before: dict, after: dict, comparison: dict, rules: dict | None = None) -> bytes:
    """Generate a Before/After comparison A4 PDF report after verifying comparability."""
    _validate_run_shape(before)
    _validate_run_shape(after)
    if not isinstance(comparison, dict):
        raise ValidationError("Invalid comparison document.")
    warnings = verify_comparison(before, after, comparison)
    st = _styles()

    def build(width: float):
        story = []
        _add_cover(story, after, st, width, comparison=comparison, before=before)
        _add_executive_summary(story, 1, after, st, width, comparison=comparison, before=before)
        _add_scope_and_methodology(story, 2, after, st, width)
        _add_assessment_results(story, 3, after, st, width)
        _add_detailed_findings(story, 4, after, rules, st, width)
        _add_comparison_section(story, 5, before, after, comparison, warnings, st, width)
        _add_recommendations(story, 6, after, st, width)
        _add_conclusion(story, 7, after, st, comparison=comparison, before=before)
        _add_references(story, 8, after, st)
        return story

    return _render_pdf(build, synthetic=(after.get("data_origin") != "lab" or before.get("data_origin") != "lab"))
