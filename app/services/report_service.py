"""Professional PDF security report generation using actual analysis results."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from app.models.database import (
    ActivityLog,
    AnalysisJob,
    BlockchainRecord,
    ModelRecord,
    ReportRecord,
    ThreatEvent,
    TrafficFlow,
)
from config.settings import AppConfig


def generate_job_pdf_report(
    session: Session,
    job_id: int,
    config: AppConfig,
) -> ReportRecord:
    """Generate a structured PDF report from actual database records for an AnalysisJob."""
    job = session.get(AnalysisJob, job_id)
    if job is None:
        raise LookupError(f"AnalysisJob id={job_id} not found.")

    config.reports_dir.mkdir(parents=True, exist_ok=True)
    report_uid = f"rpt_{uuid.uuid4().hex[:14]}"
    pdf_path = config.reports_dir / f"{report_uid}.pdf"

    flows = (
        session.query(TrafficFlow)
        .filter(TrafficFlow.job_id == job.id)
        .order_by(TrafficFlow.is_suspicious.desc(), TrafficFlow.id.asc())
        .all()
    )
    events = (
        session.query(ThreatEvent)
        .filter(ThreatEvent.job_id == job.id)
        .order_by(ThreatEvent.id.asc())
        .all()
    )
    event_ids = [e.id for e in events]
    bc_records = (
        session.query(BlockchainRecord)
        .filter(BlockchainRecord.threat_event_id.in_(event_ids))
        .all()
        if event_ids
        else []
    )
    active_model = (
        session.query(ModelRecord)
        .filter(ModelRecord.is_active.is_(True))
        .order_by(ModelRecord.id.desc())
        .first()
    )

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"Security Analysis Report - {job.filename}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Heading1"],
        fontSize=16,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "SectionHeader",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#1E293B"),
        spaceBefore=10,
        spaceAfter=4,
    )
    body_style = styles["BodyText"]
    body_style.fontSize = 9.5
    body_style.leading = 13

    elements = [
        Paragraph("Unidirectional IP Traffic Threat Analysis Report", title_style),
        Paragraph(
            f"Report ID: <b>{report_uid}</b> | Generated (UTC): "
            f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
            body_style,
        ),
        Spacer(1, 8),
        Paragraph("1. Capture & Analysis Summary", h2_style),
    ]

    summary_table = Table(
        [
            ["Field", "Value"],
            ["Job UID", job.job_uid],
            ["Capture Filename", job.filename],
            ["SHA-256 File Hash", job.file_hash],
            ["File Size (bytes)", str(job.file_size_bytes)],
            ["Job Status", job.status],
            ["Total / Processed Packets", f"{job.total_packets} / {job.processed_packets}"],
            ["Skipped (Non-IP / Fragments)", f"{job.skipped_non_ip} / {job.skipped_fragments}"],
            ["Extracted Unidirectional Flows", str(job.total_flows)],
            ["Suspicious Flows", str(job.suspicious_flows)],
            ["Threat Events Generated", str(len(events))],
        ],
        colWidths=[62 * mm, 110 * mm],
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    elements.extend([summary_table, Spacer(1, 10)])

    elements.append(Paragraph("2. Threat Findings & Severity Distribution", h2_style))
    if not events:
        elements.append(
            Paragraph(
                "No suspicious threat events were detected in the observed unidirectional flows.",
                body_style,
            )
        )
    else:
        sev_counts: dict[str, int] = {}
        for evt in events:
            sev_counts[evt.severity] = sev_counts.get(evt.severity, 0) + 1
        sev_text = ", ".join(f"{k}: {v}" for k, v in sorted(sev_counts.items()))
        elements.append(Paragraph(f"Severity Distribution: {sev_text}", body_style))
        elements.append(Spacer(1, 4))

        evt_rows = [["Event UID", "Category", "Severity", "Source -> Destination", "Canonical Hash (Prefix)"]]
        for evt in events[:20]:
            dst_disp = f"{evt.dst_ip}:{evt.dst_port}" if evt.dst_port else evt.dst_ip
            evt_rows.append(
                [
                    evt.event_uid,
                    evt.threat_category,
                    evt.severity,
                    f"{evt.src_ip} -> {dst_disp}",
                    f"{evt.canonical_hash[:18]}...",
                ]
            )
        evt_table = Table(
            evt_rows,
            colWidths=[28 * mm, 42 * mm, 20 * mm, 48 * mm, 34 * mm],
        )
        evt_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#7F1D1D")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ]
            )
        )
        elements.extend([evt_table, Spacer(1, 8)])

    elements.append(Paragraph("3. AI/ML Model Information", h2_style))
    if active_model is not None:
        metrics = json.loads(active_model.metrics_json or "{}")
        best_metrics = metrics.get(active_model.best_model_name, {})
        elements.append(
            Paragraph(
                f"Active Model: <b>{active_model.best_model_name}</b> "
                f"(Version: {active_model.model_version}) | "
                f"Accuracy: {best_metrics.get('accuracy', 'N/A')} | "
                f"Weighted F1: {best_metrics.get('f1_weighted', 'N/A')}",
                body_style,
            )
        )
    else:
        elements.append(
            Paragraph("No persisted ML model metadata record found.", body_style)
        )

    elements.append(Paragraph("4. Blockchain Integrity Verification", h2_style))
    if not bc_records:
        elements.append(
            Paragraph("No blockchain audit records associated with this job.", body_style)
        )
    else:
        bc_rows = [["Event UID", "Network", "Reg. Status", "Verification", "Tx / Chain Ref"]]
        for rec in bc_records[:20]:
            bc_rows.append(
                [
                    rec.event_uid,
                    rec.network_name,
                    rec.registration_status,
                    rec.verification_status,
                    (rec.tx_hash or "N/A")[:22] + "...",
                ]
            )
        bc_table = Table(bc_rows, colWidths=[28 * mm, 34 * mm, 30 * mm, 26 * mm, 54 * mm])
        bc_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#064E3B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ]
            )
        )
        elements.extend([bc_table, Spacer(1, 8)])

    elements.append(Paragraph("5. Unidirectional Limitations & Recommendations", h2_style))
    elements.append(
        Paragraph(
            "Limitation: Analysis is strictly constrained to observed unidirectional IP "
            "traffic. Reverse-direction packets, TCP handshake completion from the remote "
            "peer, and encrypted application payloads are not assumed or fabricated. "
            "Recommendation: Analysts should correlate High/Critical alerts with host logs "
            "and firewall telemetry before taking automated blocking actions.",
            body_style,
        )
    )

    doc.build(elements)

    record = ReportRecord(
        report_uid=report_uid,
        job_id=job.id,
        title=f"Security Report - {job.filename}",
        file_path=str(pdf_path),
    )
    session.add(record)
    session.add(
        ActivityLog(
            level="INFO",
            module="report_service",
            action="pdf_generated",
            details=f"Generated PDF report {report_uid} for job {job.job_uid}.",
        )
    )
    session.commit()
    return record
