"""
PhishGuard AI 2.0 — Threat Intelligence PDF Export Service
Generates professional cybersecurity threat dossiers using ReportLab.
"""

import io
from typing import Dict, Any, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.units import inch
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    HRFlowable,
    KeepTogether
)


def export_threat_report_pdf(report_data: Dict[str, Any]) -> bytes:
    """
    Compile a structured threat report dictionary into professional PDF bytes.
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()
    normal = styles["Normal"]

    # Custom styles
    title_style = ParagraphStyle(
        "DocTitle",
        parent=normal,
        fontName="Helvetica-Bold",
        fontSize=18,
        leading=22,
        textColor=colors.HexColor("#0f172a")
    )
    subtitle_style = ParagraphStyle(
        "DocSubtitle",
        parent=normal,
        fontName="Helvetica",
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#64748b")
    )
    section_heading = ParagraphStyle(
        "SectionHeading",
        parent=normal,
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=14,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=8,
        spaceAfter=4
    )
    body_style = ParagraphStyle(
        "BodyTextCustom",
        parent=normal,
        fontName="Helvetica",
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor("#334155")
    )
    bold_body = ParagraphStyle(
        "BoldBodyText",
        parent=body_style,
        fontName="Helvetica-Bold",
        textColor=colors.HexColor("#0f172a")
    )
    badge_style = ParagraphStyle(
        "BadgeText",
        parent=normal,
        fontName="Helvetica-Bold",
        fontSize=10,
        leading=12,
        alignment=1,  # Center
        textColor=colors.white
    )
    table_cell = ParagraphStyle(
        "TableCell",
        parent=normal,
        fontName="Helvetica",
        fontSize=7.5,
        leading=10,
        textColor=colors.HexColor("#334155")
    )
    table_header = ParagraphStyle(
        "TableHeader",
        parent=normal,
        fontName="Helvetica-Bold",
        fontSize=8,
        leading=10.5,
        textColor=colors.white
    )
    disclaimer_style = ParagraphStyle(
        "Disclaimer",
        parent=normal,
        fontName="Helvetica-Oblique",
        fontSize=7,
        leading=9,
        textColor=colors.HexColor("#94a3b8"),
        alignment=1
    )

    story = []

    # Extract metadata
    model_meta = report_data.get("model_metadata", {})
    verdict = model_meta.get("verdict", "Unknown")
    risk_score = model_meta.get("risk_score", 0)
    severity = model_meta.get("severity", "UNKNOWN")
    severity_hex = model_meta.get("severity_color", "#ef4444")
    severity_color = colors.HexColor(severity_hex)

    report_id = report_data.get("report_id", "PG-RPT-000")
    gen_time = report_data.get("generated_at", "N/A")
    target = report_data.get("target", "N/A")
    mode = report_data.get("mode", "URL")

    # =========================================================================
    # HEADER BANNER
    # =========================================================================
    header_content = [
        [
            Paragraph("<b>SHEILD-X</b><br/><font size=10 color='#0284c7'>EXPLAINABLE THREAT INTELLIGENCE DOSSIER</font>", title_style),
            Paragraph(f"<para align=right><b>REPORT ID:</b> {report_id}<br/><b>GENERATED:</b> {gen_time}<br/><b>CLASSIFICATION:</b> TLP:CLEAR</para>", subtitle_style)
        ]
    ]
    header_table = Table(header_content, colWidths=[3.8 * inch, 3.7 * inch])
    header_table.setStyle(TableStyle([
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('TOPPADDING', (0, 0), (-1, -1), 0),
        ('LEFTPADDING', (0, 0), (-1, -1), 0),
        ('RIGHTPADDING', (0, 0), (-1, -1), 0),
    ]))
    story.append(header_table)
    story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#0284c7"), spaceBefore=4, spaceAfter=8))

    # =========================================================================
    # VERDICT & TARGET SUMMARY STRIP
    # =========================================================================
    badge_text = f"{severity} RISK &bull; {verdict.upper()} &bull; SCORE: {risk_score}/100"
    target_summary_data = [
        [
            Paragraph(f"<b>TARGET ARTIFACT ({mode}):</b> <font color='#0284c7'>{target[:90]}</font>", bold_body),
            Paragraph(badge_text, badge_style)
        ]
    ]
    target_summary_table = Table(target_summary_data, colWidths=[5.2 * inch, 2.3 * inch])
    target_summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, 0), colors.HexColor("#f8fafc")),
        ('BACKGROUND', (1, 0), (1, 0), severity_color),
        ('BOX', (0, 0), (-1, -1), 1, colors.HexColor("#cbd5e1")),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('TOPPADDING', (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ('LEFTPADDING', (0, 0), (-1, -1), 8),
        ('RIGHTPADDING', (0, 0), (-1, -1), 8),
    ]))
    story.append(target_summary_table)
    story.append(Spacer(1, 6))

    # Optional QR Quishing Box
    qr_meta = report_data.get("qr_metadata")
    if qr_meta:
        qr_p = qr_meta.get("qr_payload", "")
        qr_t = qr_meta.get("payload_type", "Unknown")
        qr_box_data = [[
            Paragraph(f"<b>QUISHING ANALYSIS (QR CODE):</b> Decoded Type: <font color='#0284c7'><b>{qr_t}</b></font> &bull; Payload: <font color='#334155'><code>{qr_p[:120]}</code></font>", body_style)
        ]]
        qr_table = Table(qr_box_data, colWidths=[7.5 * inch])
        qr_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
            ('BOX', (0, 0), (-1, -1), 1, colors.HexColor("#0284c7")),
            ('LEFTPADDING', (0, 0), (-1, -1), 8),
            ('RIGHTPADDING', (0, 0), (-1, -1), 8),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ]))
        story.append(qr_table)
        story.append(Spacer(1, 6))

    # =========================================================================
    # EXECUTIVE SUMMARY
    # =========================================================================
    exec_summary_text = report_data.get("executive_summary", "")
    exec_data = [[
        Paragraph(f"<b>EXECUTIVE SUMMARY:</b> {exec_summary_text}", body_style)
    ]]
    exec_table = Table(exec_data, colWidths=[7.5 * inch])
    exec_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor("#f1f5f9")),
        ('BOX', (0, 0), (-1, -1), 1, colors.HexColor("#cbd5e1")),
        ('LEFTPADDING', (0, 0), (-1, -1), 8),
        ('RIGHTPADDING', (0, 0), (-1, -1), 8),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(exec_table)
    story.append(Spacer(1, 8))

    # =========================================================================
    # MACHINE LEARNING CORE DETECTION METRICS
    # =========================================================================
    story.append(Paragraph("1. MACHINE LEARNING DETECTION CORE", section_heading))
    metrics_data = [
        [
            Paragraph("Primary ML Model", table_header),
            Paragraph("Verdict", table_header),
            Paragraph("Risk Score", table_header),
            Paragraph("Confidence", table_header),
            Paragraph("Severity Level", table_header)
        ],
        [
            Paragraph(model_meta.get("model_name", "Random Forest (30 Features)"), table_cell),
            Paragraph(f"<b>{verdict.upper()}</b>", table_cell),
            Paragraph(f"<b>{risk_score} / 100</b>", table_cell),
            Paragraph(f"{model_meta.get('confidence_percent', 95.0)}%", table_cell),
            Paragraph(f"<b>{severity}</b>", table_cell),
        ]
    ]
    metrics_table = Table(metrics_data, colWidths=[2.5 * inch, 1.25 * inch, 1.25 * inch, 1.25 * inch, 1.25 * inch])
    metrics_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ('BACKGROUND', (0, 1), (-1, 1), colors.HexColor("#ffffff")),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ('ALIGN', (1, 1), (-1, 1), 'CENTER'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
    ]))
    story.append(metrics_table)
    story.append(Spacer(1, 8))

    # =========================================================================
    # SHAP MATHEMATICAL EXPLAINABILITY ATTRIBUTION
    # =========================================================================
    story.append(Paragraph("2. EXPLAINABLE AI (XAI) & SHAP FEATURE ATTRIBUTION", section_heading))
    shap_analysis = report_data.get("shap_analysis", {})
    shap_summary_str = shap_analysis.get("summary", "")
    story.append(Paragraph(f"<i>Model Attribution Summary: {shap_summary_str}</i>", body_style))
    story.append(Spacer(1, 4))

    shap_rows = [
        [
            Paragraph("Observed Indicator / Feature", table_header),
            Paragraph("Category", table_header),
            Paragraph("Impact Direction", table_header),
            Paragraph("Attribution Rationale", table_header)
        ]
    ]

    top_phish = shap_analysis.get("top_phishing_factors", [])
    top_safe = shap_analysis.get("top_safe_factors", [])

    factors_to_render = (top_phish[:3] + top_safe[:2]) if top_phish else top_safe[:4]
    if not factors_to_render:
        shap_rows.append([
            Paragraph("No abnormal feature deviations", table_cell),
            Paragraph("Standard", table_cell),
            Paragraph("Neutral (0.00)", table_cell),
            Paragraph("Feature vector within baseline norms for legitimate domains.", table_cell)
        ])
    else:
        for f in factors_to_render:
            is_phish = f.get("direction") == "phishing" or f.get("shap_value", 0) > 0
            dir_label = "<font color='#dc2626'><b>Increases Risk (+)</b></font>" if is_phish else "<font color='#16a34a'><b>Confirms Safe (-)</b></font>"
            fname = f.get("human_name") or f.get("feature_code", "Unknown")
            cat = f.get("category", "General")
            rationale = f.get("evidence_rationale") or f.get("description", "")
            shap_rows.append([
                Paragraph(f"<b>{fname}</b>", table_cell),
                Paragraph(cat, table_cell),
                Paragraph(dir_label, table_cell),
                Paragraph(rationale[:95], table_cell)
            ])

    shap_table = Table(shap_rows, colWidths=[2.2 * inch, 1.2 * inch, 1.4 * inch, 2.7 * inch])
    shap_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.HexColor("#ffffff"), colors.HexColor("#f8fafc")]),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
    ]))
    story.append(shap_table)
    story.append(Spacer(1, 8))

    # =========================================================================
    # HEURISTIC & RULE INDICATORS
    # =========================================================================
    risk_flags = report_data.get("risk_flags", [])
    if risk_flags:
        story.append(Paragraph("3. TRIGGERED THREAT INDICATORS & HEURISTICS", section_heading))
        flag_items = []
        for flag in risk_flags[:6]:
            flag_items.append([Paragraph("&bull;", bold_body), Paragraph(flag, body_style)])
        flag_table = Table(flag_items, colWidths=[0.25 * inch, 7.25 * inch])
        flag_table.setStyle(TableStyle([
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('TOPPADDING', (0, 0), (-1, -1), 1),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 1),
            ('LEFTPADDING', (0, 0), (-1, -1), 0),
        ]))
        story.append(flag_table)
        story.append(Spacer(1, 8))

    # =========================================================================
    # HYPOTHETICAL ATTACK SEQUENCE LIFECYCLE
    # =========================================================================
    attack_seq = report_data.get("hypothetical_attack_sequence", [])
    if attack_seq:
        story.append(Paragraph("4. HYPOTHETICAL ATTACK LIFECYCLE SEQUENCE", section_heading))
        seq_rows = [
            [
                Paragraph("Stage", table_header),
                Paragraph("Phase & MITRE Technique", table_header),
                Paragraph("Operational Description", table_header)
            ]
        ]
        for stage in attack_seq:
            num = stage.get("stage_number", "1")
            name = stage.get("stage_name", "")
            tech = stage.get("technique", "")
            desc = stage.get("description", "")
            seq_rows.append([
                Paragraph(f"<b>Stage {num}</b>", table_cell),
                Paragraph(f"<b>{name}</b><br/><font color='#0284c7'>{tech}</font>", table_cell),
                Paragraph(desc, table_cell)
            ])
        seq_table = Table(seq_rows, colWidths=[0.8 * inch, 2.5 * inch, 4.2 * inch])
        seq_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.HexColor("#ffffff"), colors.HexColor("#f8fafc")]),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ]))
        story.append(seq_table)
        story.append(Spacer(1, 8))

    # =========================================================================
    # DEFENSIVE RECOMMENDATIONS & PLAYBOOK
    # =========================================================================
    recs = report_data.get("recommendations", {})
    user_recs = recs.get("immediate_user_actions", [])
    soc_recs = recs.get("soc_and_admin_actions", [])

    if user_recs or soc_recs:
        story.append(Paragraph("5. ACTIONABLE DEFENSE RECOMMENDATIONS", section_heading))
        rec_data = []
        if user_recs:
            rec_data.append([Paragraph("<b>Immediate User Actions:</b>", bold_body)])
            for idx, r in enumerate(user_recs, 1):
                rec_data.append([Paragraph(f"{idx}. {r}", body_style)])
        if soc_recs:
            rec_data.append([Paragraph("<b>SOC & Security Administrator Playbook:</b>", bold_body)])
            for idx, r in enumerate(soc_recs, 1):
                rec_data.append([Paragraph(f"{idx}. {r}", body_style)])

        rec_table = Table(rec_data, colWidths=[7.5 * inch])
        rec_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('TOPPADDING', (0, 0), (-1, -1), 2),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 2),
            ('LEFTPADDING', (0, 0), (-1, -1), 6),
            ('RIGHTPADDING', (0, 0), (-1, -1), 6),
        ]))
        story.append(rec_table)
        story.append(Spacer(1, 10))

    # =========================================================================
    # FOOTER & DISCLAIMER
    # =========================================================================
    disclaimer = report_data.get("disclaimer", "")
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#cbd5e1"), spaceBefore=4, spaceAfter=4))
    story.append(Paragraph(
        f"Sheild-X Platform &bull; BCA Final-Year Project &bull; {disclaimer}",
        disclaimer_style
    ))

    # Build PDF
    doc.build(story)
    return buffer.getvalue()
