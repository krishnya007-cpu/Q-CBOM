"""PDF risk & migration report generator for Q-CBOM (Phase 5).

Produces a clean, handover-ready PDF using ReportLab containing:
- Scan header with target, Mosca XYZ parameters, margin status, and criticality
- Summary KPI table (Total, Critical, High, Medium, Review, Safe)
- Full cryptographic asset inventory & severity table
- Top recommended FIPS 203/204/205 migrations and human-review items
- Defensive redaction notice (private keys are never included)
"""

from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Iterable
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

try:
    from backend.schemas import AssessedFinding, BusinessCriticality
except ImportError:
    from schemas import AssessedFinding, BusinessCriticality

_NAVY = colors.HexColor("#0F172A")
_SLATE = colors.HexColor("#475569")
_BORDER = colors.HexColor("#CBD5E1")
_BG_ALT = colors.HexColor("#F8FAFC")
_BG_HEAD = colors.HexColor("#1E293B")

_SEV_COLORS: dict[str, colors.Color] = {
    "CRITICAL": colors.HexColor("#B91C1C"),
    "HIGH": colors.HexColor("#C2410C"),
    "MEDIUM": colors.HexColor("#A16207"),
    "LOW": colors.HexColor("#1D4ED8"),
    "REVIEW": colors.HexColor("#6D28D9"),
    "SAFE": colors.HexColor("#15803D"),
}


def _p(text: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape(str(text or "")), style)


def build_pdf_report(
    findings: Iterable[AssessedFinding],
    *,
    scan_id: str,
    target: str,
    mosca_x: float,
    mosca_y: float,
    mosca_z: float,
    business_criticality: BusinessCriticality = "HIGH",
) -> bytes:
    """Render a Q-CBOM scan report into PDF bytes."""
    items = list(findings)
    margin = round(mosca_z - (mosca_x + mosca_y), 2)
    overdue = margin < 0
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "REVIEW": 0, "SAFE": 0}
    review_total = 0
    for f in items:
        counts[f.risk.severity] = counts.get(f.risk.severity, 0) + 1
        if f.risk.needs_human_review:
            review_total += 1

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.5 * inch,
        rightMargin=0.5 * inch,
        topMargin=0.5 * inch,
        bottomMargin=0.5 * inch,
        title=f"Q-CBOM Report - {target}",
        author="Q-CBOM",
    )

    styles = getSampleStyleSheet()
    title_s = ParagraphStyle("QTitle", parent=styles["Heading1"], fontSize=18, textColor=_NAVY, spaceAfter=4)
    sub_s = ParagraphStyle("QSub", parent=styles["Normal"], fontSize=9, textColor=_SLATE, spaceAfter=10)
    h2_s = ParagraphStyle("QH2", parent=styles["Heading2"], fontSize=12, textColor=_NAVY, spaceBefore=12, spaceAfter=6)
    body_s = ParagraphStyle("QBody", parent=styles["Normal"], fontSize=8.5, leading=11.5, textColor=_NAVY)
    cell_s = ParagraphStyle("QCell", parent=styles["Normal"], fontSize=7.4, leading=9.5, textColor=_NAVY)
    cell_h = ParagraphStyle("QCellH", parent=styles["Normal"], fontSize=7.5, leading=9.5, textColor=colors.white, fontName="Helvetica-Bold")
    small_s = ParagraphStyle("QSmall", parent=styles["Normal"], fontSize=7.5, textColor=_SLATE, spaceBefore=8)

    story: list = []

    # Header
    story.append(_p("Q-CBOM Post-Quantum Readiness Report", title_s))
    status_word = "OVERDUE" if overdue else "WITHIN HORIZON"
    story.append(
        _p(
            f"Target: {target}  |  Scan ID: {scan_id}  |  Generated: {ts}\n"
            f"Mosca XYZ: X={mosca_x:g} yr + Y={mosca_y:g} yr vs Z={mosca_z:g} yr "
            f"(Margin: {margin:+.1f} yr — {status_word})  |  Criticality: {business_criticality}",
            sub_s,
        )
    )

    # KPI Row
    kpi_data = [
        [_p(lbl, cell_h) for lbl in ("Total Assets", "Critical", "High", "Medium", "Review (overlap)", "No Vuln Found")],
        [
            _p(str(len(items)), ParagraphStyle("KN", parent=body_s, fontSize=13, fontName="Helvetica-Bold", alignment=1)),
            _p(str(counts["CRITICAL"]), ParagraphStyle("KC", parent=body_s, fontSize=13, fontName="Helvetica-Bold", textColor=_SEV_COLORS["CRITICAL"], alignment=1)),
            _p(str(counts["HIGH"]), ParagraphStyle("KH", parent=body_s, fontSize=13, fontName="Helvetica-Bold", textColor=_SEV_COLORS["HIGH"], alignment=1)),
            _p(str(counts["MEDIUM"]), ParagraphStyle("KM", parent=body_s, fontSize=13, fontName="Helvetica-Bold", textColor=_SEV_COLORS["MEDIUM"], alignment=1)),
            _p(str(review_total), ParagraphStyle("KR", parent=body_s, fontSize=13, fontName="Helvetica-Bold", textColor=_SEV_COLORS["REVIEW"], alignment=1)),
            _p(str(counts["SAFE"]), ParagraphStyle("KS", parent=body_s, fontSize=13, fontName="Helvetica-Bold", textColor=_SEV_COLORS["SAFE"], alignment=1)),
        ],
    ]
    kpi_tbl = Table(kpi_data, colWidths=[1.25 * inch] * 6)
    kpi_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), _BG_HEAD),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("GRID", (0, 0), (-1, -1), 0.5, _BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(kpi_tbl)
    story.append(Spacer(1, 10))

    # Asset Inventory Table
    story.append(_p("Cryptographic Asset Inventory & Risk Assessment", h2_s))
    inv_rows = [
        [_p(h, cell_h) for h in ("Severity", "Score", "Asset", "Purpose", "Location", "Conf.", "Target PQC / Action")]
    ]
    for f in items:
        sev = f.risk.severity
        sev_style = ParagraphStyle("Sev", parent=cell_s, textColor=_SEV_COLORS.get(sev, _NAVY), fontName="Helvetica-Bold")
        if f.recommendation and f.recommendation.alternatives:
            alt = f.recommendation.alternatives[0]
            target_txt = f"{alt.algorithm} ({alt.standard})"
            if alt.hybrid_option:
                target_txt += f" [{alt.hybrid_option}]"
        else:
            target_txt = "-"
        inv_rows.append(
            [
                _p(sev, sev_style),
                _p(str(f.risk.priority_score), cell_s),
                _p(f.name, cell_s),
                _p(f.purpose, cell_s),
                _p(f.location, cell_s),
                _p(f.confidence, cell_s),
                _p(target_txt, cell_s),
            ]
        )

    col_widths = [0.72 * inch, 0.42 * inch, 1.38 * inch, 0.92 * inch, 1.28 * inch, 0.50 * inch, 2.28 * inch]
    inv_tbl = Table(inv_rows, colWidths=col_widths, repeatRows=1)
    inv_style = [
        ("BACKGROUND", (0, 0), (-1, 0), _BG_HEAD),
        ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]
    for row_idx in range(2, len(inv_rows), 2):
        inv_style.append(("BACKGROUND", (0, row_idx), (-1, row_idx), _BG_ALT))
    inv_tbl.setStyle(TableStyle(inv_style))
    story.append(inv_tbl)

    # Priority Actions & Considerations
    actionable = [f for f in items if f.risk.severity != "SAFE"][:6]
    if actionable:
        story.append(_p("Priority Migration Guidance & Trade-Offs", h2_s))
        for f in actionable:
            rec = f.recommendation
            header = f"{f.risk.severity} ({f.risk.priority_score}/100) — {f.name} at {f.location}"
            story.append(_p(header, ParagraphStyle("AH", parent=body_s, fontName="Helvetica-Bold", spaceBefore=5)))
            story.append(_p(f.risk.reason, body_s))
            if rec and rec.considerations:
                for note in rec.considerations[:2]:
                    story.append(_p(f"• {note}", body_s))
            if f.risk.needs_human_review and f.risk.review_reason:
                story.append(_p(f"• Review note: {f.risk.review_reason}", body_s))

    # Footer / Integrity note
    story.append(
        _p(
            "Security & Accuracy Note: Private key material is automatically redacted prior to storage and reporting. "
            "Assets marked REVIEW indicate unverified runtime conditions (e.g., LibreSSL TLS probes unable to negotiate "
            "X25519MLKEM768) and require manual confirmation before remediation. Standards reference: NIST FIPS 203 "
            "(ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), and CycloneDX 1.6 CBOM.",
            small_s,
        )
    )

    doc.build(story)
    return buf.getvalue()


if __name__ == "__main__":
    from pathlib import Path

    base = Path(__file__).resolve().parent
    demo_dir = base / "demo_target"
    if demo_dir.exists():
        from dependency_scanner import scan_dependencies
        from normalizer import normalize_findings
        from recommender import attach_recommendations
        from risk_scorer import assess_findings
        from source_scanner import scan_source_directory

        raw = scan_source_directory(demo_dir) + scan_dependencies(demo_dir)
        norm = normalize_findings(raw)
        assessed = attach_recommendations(assess_findings(norm, x=5, y=2, z=10, business_criticality="HIGH"))
        pdf_bytes = build_pdf_report(
            assessed,
            scan_id="demo-001",
            target="demo_target.zip",
            mosca_x=5,
            mosca_y=2,
            mosca_z=10,
            business_criticality="HIGH",
        )
        assert pdf_bytes.startswith(b"%PDF-")
        out_path = base / "sample_qcbom_report.pdf"
        out_path.write_bytes(pdf_bytes)
        print(f"Generated valid PDF: {out_path.name} ({len(pdf_bytes)} bytes)")
